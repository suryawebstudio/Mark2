import { markApi } from "./api-client.ts";

type LiveVoiceState = "connecting" | "listening" | "speaking";
export type LiveVoiceDiagnostics = {
  connection: "connecting" | "connected" | "reconnecting" | "ended";
  reconnectAttempt: number;
  maxReconnectAttempts: number;
  bufferState: "empty" | "buffering" | "ready" | "draining";
  bufferedMs: number;
};
type LiveTokenResponse = {
  token: string;
  expiresAt: string;
  setup: Record<string, unknown>;
};
type LiveTurn = { userText: string; assistantText: string };
type LiveVoiceCallbacks = {
  onStatus: (state: LiveVoiceState, message: string) => void;
  onDiagnostics?: (diagnostics: LiveVoiceDiagnostics) => void;
  onTranscript: (message: string) => void;
  onTurn: (turn: LiveTurn) => void;
  onError: (message: string) => void;
  onEnded: (message: string) => void;
};
type LiveInlineData = { data?: string; mimeType?: string };
type LiveServerContent = {
  modelTurn?: { parts?: Array<{ inlineData?: LiveInlineData }> };
  inputTranscription?: { text?: string };
  interimInputTranscription?: { text?: string };
  outputTranscription?: { text?: string };
  interrupted?: boolean;
  turnComplete?: boolean;
  waitingForInput?: boolean;
};
type LiveServerMessage = {
  setupComplete?: unknown;
  error?: { message?: string } | string;
  serverContent?: LiveServerContent;
  voiceActivity?: { type?: string };
  goAway?: unknown;
};

const LIVE_SOCKET_URL = "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContentConstrained";
const LIVE_PCM_MIME = "audio/pcm;rate=16000";
const LIVE_OUTPUT_RATE = 24_000;
const SETUP_TIMEOUT_MS = 15_000;
const MAX_RECONNECT_ATTEMPTS = 8;
const INITIAL_RECONNECT_DELAY_MS = 1_000;
const MAX_RECONNECT_DELAY_MS = 30_000;

function mergeTranscript(current: string, next: string): string {
  const value = next.trim();
  if (!value) return current;
  if (!current) return value;
  if (value.startsWith(current)) return value;
  if (current.startsWith(value) || current.endsWith(value)) return current;
  return `${current}${/[\s\p{P}]$/u.test(current) ? "" : " "}${value}`;
}

function encodeBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
  }
  return btoa(binary);
}

function mapMicrophoneError(error: unknown): string {
  const name = error instanceof DOMException ? error.name : "";
  if (name === "NotAllowedError" || name === "PermissionDeniedError") {
    return "Microphone access is blocked. Allow it in your browser settings, then try again.";
  }
  if (name === "NotFoundError" || name === "DevicesNotFoundError") {
    return "No microphone is available on this device.";
  }
  if (name === "NotReadableError" || name === "TrackStartError") {
    return "The microphone is busy or unavailable. Close other apps using it and try again.";
  }
  return error instanceof Error ? error.message : "Live voice could not start.";
}

function serverErrorMessage(error: LiveServerMessage["error"]): string {
  if (typeof error === "string") return error;
  return error?.message || "Gemini Live returned an error.";
}

export class LiveVoiceClient {
  private readonly callbacks: LiveVoiceCallbacks;
  private stopped = true;
  private setupComplete = false;
  private audioInputEnabled = false;
  private ignoreAudioUntilTurnComplete = false;
  private turnCompleteSeen = false;
  private socket: WebSocket | null = null;
  private microphone: MediaStream | null = null;
  private inputContext: AudioContext | null = null;
  private outputContext: AudioContext | null = null;
  private inputSource: MediaStreamAudioSourceNode | null = null;
  private inputWorklet: AudioWorkletNode | null = null;
  private muteGain: GainNode | null = null;
  private outputGain: GainNode | null = null;
  private readonly playbackSources = new Set<AudioBufferSourceNode>();
  private playbackAt = 0;
  private setupTimeout: number | undefined;
  private finalizeTimeout: number | undefined;
  private reconnectTimer: number | undefined;
  private connectionGeneration = 0;
  private reconnectAttempt = 0;
  private setupResolve: (() => void) | null = null;
  private setupReject: ((error: Error) => void) | null = null;
  private currentUserText = "";
  private currentInterimText = "";
  private currentAssistantText = "";

  constructor(callbacks: LiveVoiceCallbacks) {
    this.callbacks = callbacks;
    this.emitDiagnostics("ended");
  }

  async connect(): Promise<void> {
    if (!window.isSecureContext) throw new Error("Live voice requires a secure HTTPS connection.");
    if (!navigator.mediaDevices?.getUserMedia || typeof AudioWorkletNode === "undefined" || typeof WebSocket === "undefined") {
      throw new Error("Live voice is not supported in this browser. Try a current version of Chrome, Edge, or Safari over HTTPS.");
    }
    if (!this.stopped) return;

    this.stopped = false;
    this.reconnectAttempt = 0;
    this.connectionGeneration += 1;
    this.emitDiagnostics("connecting");

    try {
      await this.initializeAudio();
      await this.openSocket(true);
    } catch (error) {
      this.stopped = true;
      this.cancelReconnect();
      this.cleanup();
      if (error instanceof Error && error.message === "Voice connection cancelled.") throw error;
      throw new Error(mapMicrophoneError(error));
    }
  }

  stop(): void {
    if (this.stopped) return;
    if (this.turnCompleteSeen) this.finalizeTurn();
    this.stopped = true;
    this.connectionGeneration += 1;
    this.cancelReconnect();
    this.rejectSetup(new Error("Voice connection cancelled."));

    const socket = this.socket;
    this.socket = null;
    this.setupComplete = false;
    this.audioInputEnabled = false;
    if (socket) {
      this.detachSocket(socket);
      if (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING) {
        try { socket.close(1000, "Voice chat ended"); } catch { /* It may already be closing. */ }
      }
    }
    this.cleanup();
    this.emitDiagnostics("ended");
  }

  private async initializeAudio(): Promise<void> {
    this.callbacks.onStatus("connecting", "Requesting microphone access…");
    const microphone = await navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
    });
    if (this.stopped) {
      microphone.getTracks().forEach(track => track.stop());
      throw new Error("Voice connection cancelled.");
    }
    this.microphone = microphone;

    this.inputContext = new AudioContext({ sampleRate: 16_000 });
    this.outputContext = new AudioContext({ sampleRate: LIVE_OUTPUT_RATE });
    await Promise.all([this.inputContext.resume(), this.outputContext.resume()]);
    await this.inputContext.audioWorklet.addModule(new URL("/live-audio-worklet.js", window.location.origin));
    if (this.stopped) throw new Error("Voice connection cancelled.");

    this.inputSource = this.inputContext.createMediaStreamSource(microphone);
    this.inputWorklet = new AudioWorkletNode(this.inputContext, "mark-live-pcm-capture", {
      numberOfInputs: 1,
      numberOfOutputs: 1,
      outputChannelCount: [1],
      processorOptions: { targetRate: 16_000, frameMs: 100 },
    });
    this.muteGain = this.inputContext.createGain();
    this.muteGain.gain.value = 0;
    this.outputGain = this.outputContext.createGain();
    this.outputGain.gain.value = 0.92;
    this.outputGain.connect(this.outputContext.destination);
    this.inputWorklet.port.onmessage = event => this.sendAudioFrame(event.data);
    this.inputSource.connect(this.inputWorklet);
    this.inputWorklet.connect(this.muteGain);
    this.muteGain.connect(this.inputContext.destination);
  }

  private async openSocket(isInitialConnection: boolean): Promise<void> {
    if (this.stopped) throw new Error("Voice connection cancelled.");
    const generation = this.connectionGeneration;
    this.setupComplete = false;
    this.audioInputEnabled = false;
    this.emitDiagnostics(isInitialConnection ? "connecting" : "reconnecting");
    this.callbacks.onStatus("connecting", isInitialConnection ? "Connecting to Mark’s live voice…" : "Reconnecting to Mark’s live voice…");

    const token = await markApi.request<LiveTokenResponse>("/v1/voice/live-token", {
      method: "POST",
      body: JSON.stringify({}),
    });
    if (this.stopped || generation !== this.connectionGeneration) throw new Error("Voice connection cancelled.");

    const socket = new WebSocket(`${LIVE_SOCKET_URL}?access_token=${encodeURIComponent(token.token)}`);
    this.socket = socket;
    let failureHandled = false;
    let setupReceived = false;

    await new Promise<void>((resolve, reject) => {
      this.setupResolve = resolve;
      this.setupReject = reject;
      this.setupTimeout = window.setTimeout(() => {
        failureHandled = true;
        this.rejectSetup(new Error("Mark’s live voice connection timed out. Please try again."));
        this.handleConnectionFailure(socket, "Gemini Live setup timed out.", true);
      }, SETUP_TIMEOUT_MS);

      socket.onopen = () => {
        if (this.stopped || generation !== this.connectionGeneration || socket.readyState !== WebSocket.OPEN) return;
        try {
          socket.send(JSON.stringify({ setup: token.setup }));
        } catch {
          failureHandled = true;
          this.rejectSetup(new Error("Gemini Live setup could not be sent."));
          this.handleConnectionFailure(socket, "Gemini Live setup could not be sent.", setupReceived);
        }
      };
      socket.onmessage = event => {
        void this.handleSocketMessage(event.data, socket, () => {
          setupReceived = true;
        });
      };
      socket.onerror = () => {
        if (failureHandled) return;
        failureHandled = true;
        const message = "Could not connect to Gemini Live. Check the API’s Gemini Live access and try again.";
        this.rejectSetup(new Error(message));
        this.handleConnectionFailure(socket, message, setupReceived);
      };
      socket.onclose = event => {
        if (failureHandled && !setupReceived) return;
        failureHandled = true;
        const message = `Gemini Live connection closed (${event.code}${event.reason ? `: ${event.reason}` : ""}).`;
        this.rejectSetup(new Error(message));
        this.handleConnectionFailure(socket, message, setupReceived);
      };
    });
  }

  private async handleSocketMessage(data: unknown, socket: WebSocket, onSetup: () => void): Promise<void> {
    if (this.stopped || this.socket !== socket) return;
    try {
      let raw: string;
      if (typeof data === "string") raw = data;
      else if (data instanceof Blob) raw = await data.text();
      else if (data instanceof ArrayBuffer) raw = new TextDecoder().decode(data);
      else if (ArrayBuffer.isView(data)) raw = new TextDecoder().decode(data);
      else return;
      if (this.stopped || this.socket !== socket) return;
      const message = JSON.parse(raw) as LiveServerMessage;

      if (message.error) {
        const detail = serverErrorMessage(message.error);
        this.handleConnectionFailure(socket, detail, this.setupComplete);
        return;
      }

      if (message.setupComplete) {
        this.setupComplete = true;
        this.audioInputEnabled = true;
        this.reconnectAttempt = 0;
        onSetup();
        this.clearSetupTimer();
        this.setupResolve?.();
        this.setupResolve = null;
        this.setupReject = null;
        this.emitDiagnostics("connected");
        this.callbacks.onStatus("listening", "Live conversation active. Speak naturally; you can interrupt Mark by talking.");
      }

      if (message.voiceActivity?.type === "ACTIVITY_START") {
        if (this.turnCompleteSeen) this.finalizeTurn();
        this.callbacks.onStatus("listening", "Listening…");
      }

      if (message.goAway) {
        this.handleConnectionFailure(socket, "Gemini Live requested a new session.", true);
        return;
      }

      const server = message.serverContent;
      if (!server) return;

      if (server.interimInputTranscription?.text) {
        this.currentInterimText = server.interimInputTranscription.text.trim();
        this.notifyTranscript();
      }
      if (server.inputTranscription?.text) {
        this.currentUserText = mergeTranscript(this.currentUserText, server.inputTranscription.text);
        this.currentInterimText = "";
        this.notifyTranscript();
        this.rescheduleFinalizeIfNeeded();
      }
      if (server.outputTranscription?.text) {
        this.currentAssistantText = mergeTranscript(this.currentAssistantText, server.outputTranscription.text);
        this.notifyTranscript();
        this.rescheduleFinalizeIfNeeded();
      }

      if (server.interrupted) {
        this.ignoreAudioUntilTurnComplete = true;
        this.clearPlayback();
        this.callbacks.onStatus("listening", "Mark paused. Go ahead — he’s listening.");
      }

      const parts = server.modelTurn?.parts ?? [];
      for (const part of parts) {
        const inlineData = part.inlineData;
        if (inlineData?.data && !this.ignoreAudioUntilTurnComplete) {
          const sampleRate = Number(inlineData.mimeType?.match(/rate=(\d+)/)?.[1]) || LIVE_OUTPUT_RATE;
          this.playPcmAudio(inlineData.data, sampleRate);
        }
      }

      if (server.waitingForInput && this.playbackSources.size === 0) {
        this.callbacks.onStatus("listening", "Listening…");
      }
      if (server.turnComplete) {
        this.turnCompleteSeen = true;
        this.ignoreAudioUntilTurnComplete = false;
        this.rescheduleFinalizeIfNeeded();
        if (this.playbackSources.size === 0) this.callbacks.onStatus("listening", "Listening…");
      }
    } catch {
      this.handleConnectionFailure(socket, "Mark’s live voice message could not be processed.", this.setupComplete);
    }
  }

  private sendAudioFrame(frame: { type?: string; buffer?: ArrayBuffer }): void {
    const socket = this.socket;
    if (!this.audioInputEnabled || !socket || socket.readyState !== WebSocket.OPEN || frame.type !== "pcm16" || !frame.buffer) return;
    try {
      socket.send(JSON.stringify({
        realtimeInput: {
          audio: { data: encodeBase64(frame.buffer), mimeType: LIVE_PCM_MIME },
        },
      }));
    } catch {
      this.handleConnectionFailure(socket, "Microphone audio could not be sent to Gemini Live.", this.setupComplete);
    }
  }

  private handleConnectionFailure(socket: WebSocket, message: string, hadSetup: boolean): void {
    if (this.stopped || this.socket !== socket) return;
    this.audioInputEnabled = false;
    this.setupComplete = false;
    this.clearSetupTimer();
    this.detachSocket(socket);
    if (this.socket === socket) this.socket = null;
    try { if (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING) socket.close(); } catch { /* Already closing. */ }

    if (!hadSetup) {
      this.setupReject?.(new Error(message));
      this.setupReject = null;
      this.setupResolve = null;
      return;
    }
    this.callbacks.onError(message);
    this.scheduleReconnect(message);
  }

  private scheduleReconnect(reason: string): void {
    if (this.stopped || this.reconnectTimer !== undefined) return;
    if (this.reconnectAttempt >= MAX_RECONNECT_ATTEMPTS) {
      this.stopped = true;
      this.cleanup();
      this.emitDiagnostics("ended");
      this.callbacks.onEnded("Live voice could not reconnect. Please start a new voice session.");
      return;
    }

    this.reconnectAttempt += 1;
    const delay = Math.min(
      INITIAL_RECONNECT_DELAY_MS * (2 ** (this.reconnectAttempt - 1)),
      MAX_RECONNECT_DELAY_MS,
    );
    const generation = this.connectionGeneration;
    this.callbacks.onStatus("connecting", `${reason} Reconnecting in ${Math.ceil(delay / 1000)}s…`);
    this.emitDiagnostics("reconnecting");
    this.reconnectTimer = window.setTimeout(() => {
      this.reconnectTimer = undefined;
      if (this.stopped || generation !== this.connectionGeneration) return;
      void this.openSocket(false).catch(error => {
        if (this.stopped) return;
        this.callbacks.onError(error instanceof Error ? error.message : "Live voice reconnect failed.");
        this.scheduleReconnect(error instanceof Error ? error.message : "Live voice reconnect failed.");
      });
    }, delay);
  }

  private playPcmAudio(base64: string, sampleRate: number): void {
    if (!this.outputContext || !this.outputGain || this.stopped) return;
    try {
      const binary = atob(base64);
      const bytes = Uint8Array.from(binary, character => character.charCodeAt(0));
      const sampleCount = Math.floor(bytes.byteLength / 2);
      if (sampleCount === 0) return;
      const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      const audio = this.outputContext.createBuffer(1, sampleCount, sampleRate);
      const channel = audio.getChannelData(0);
      for (let index = 0; index < sampleCount; index += 1) channel[index] = view.getInt16(index * 2, true) / 32768;

      const source = this.outputContext.createBufferSource();
      source.buffer = audio;
      source.connect(this.outputGain);
      const startAt = Math.max(this.outputContext.currentTime + 0.02, this.playbackAt);
      this.playbackAt = startAt + audio.duration;
      this.playbackSources.add(source);
      this.emitDiagnostics("connected");
      source.onended = () => {
        this.playbackSources.delete(source);
        try { source.disconnect(); } catch { /* Already disconnected. */ }
        this.emitDiagnostics("connected");
        if (this.playbackSources.size === 0 && this.turnCompleteSeen && !this.stopped) {
          this.callbacks.onStatus("listening", "Listening…");
        }
      };
      void this.outputContext.resume().then(() => {
        if (!this.stopped && this.playbackSources.has(source)) source.start(startAt);
      }).catch(() => this.handleConnectionFailure(this.socket!, "Audio playback is unavailable in this browser.", this.setupComplete));
      this.callbacks.onStatus("speaking", "Mark is speaking. You can interrupt him by talking.");
    } catch {
      if (this.socket) this.handleConnectionFailure(this.socket, "Mark’s audio response could not be played.", this.setupComplete);
    }
  }

  private clearPlayback(): void {
    for (const source of this.playbackSources) {
      source.onended = null;
      try { source.stop(); } catch { /* It may not have started yet. */ }
      try { source.disconnect(); } catch { /* Already disconnected. */ }
    }
    this.playbackSources.clear();
    this.playbackAt = this.outputContext?.currentTime ?? 0;
    this.emitDiagnostics("connected");
  }

  private emitDiagnostics(connection: LiveVoiceDiagnostics["connection"]): void {
    const currentTime = this.outputContext?.currentTime ?? 0;
    const bufferedMs = Math.max(0, Math.round((this.playbackAt - currentTime) * 1000));
    const bufferState = bufferedMs <= 20
      ? "empty"
      : bufferedMs < 180
        ? "buffering"
        : bufferedMs > 900
          ? "ready"
          : "draining";
    this.callbacks.onDiagnostics?.({
      connection,
      reconnectAttempt: this.reconnectAttempt,
      maxReconnectAttempts: MAX_RECONNECT_ATTEMPTS,
      bufferState,
      bufferedMs,
    });
  }

  private notifyTranscript(): void {
    const user = this.currentInterimText || this.currentUserText;
    const assistant = this.currentAssistantText;
    const preview = [user ? `You: ${user}` : "", assistant ? `Mark: ${assistant}` : ""].filter(Boolean).join(" · ");
    this.callbacks.onTranscript(preview);
  }

  private rescheduleFinalizeIfNeeded(): void {
    if (!this.turnCompleteSeen) return;
    if (this.finalizeTimeout !== undefined) window.clearTimeout(this.finalizeTimeout);
    this.finalizeTimeout = window.setTimeout(() => this.finalizeTurn(), 700);
  }

  private finalizeTurn(): void {
    if (this.finalizeTimeout !== undefined) window.clearTimeout(this.finalizeTimeout);
    this.finalizeTimeout = undefined;
    const turn = { userText: this.currentUserText.trim(), assistantText: this.currentAssistantText.trim() };
    if (turn.userText && turn.assistantText) this.callbacks.onTurn(turn);
    this.currentUserText = "";
    this.currentInterimText = "";
    this.currentAssistantText = "";
    this.turnCompleteSeen = false;
    this.notifyTranscript();
  }

  private rejectSetup(error: Error): void {
    this.clearSetupTimer();
    this.setupReject?.(error);
    this.setupReject = null;
    this.setupResolve = null;
  }

  private clearSetupTimer(): void {
    if (this.setupTimeout !== undefined) window.clearTimeout(this.setupTimeout);
    this.setupTimeout = undefined;
  }

  private cancelReconnect(): void {
    if (this.reconnectTimer !== undefined) window.clearTimeout(this.reconnectTimer);
    this.reconnectTimer = undefined;
  }

  private detachSocket(socket: WebSocket): void {
    socket.onopen = null;
    socket.onmessage = null;
    socket.onerror = null;
    socket.onclose = null;
  }

  private cleanup(): void {
    this.audioInputEnabled = false;
    this.setupComplete = false;
    this.clearSetupTimer();
    this.cancelReconnect();
    if (this.finalizeTimeout !== undefined) window.clearTimeout(this.finalizeTimeout);
    this.finalizeTimeout = undefined;
    this.clearPlayback();
    if (this.inputWorklet) {
      this.inputWorklet.port.onmessage = null;
      try { this.inputWorklet.disconnect(); } catch { /* Already disconnected. */ }
      this.inputWorklet = null;
    }
    if (this.inputSource) {
      try { this.inputSource.disconnect(); } catch { /* Already disconnected. */ }
      this.inputSource = null;
    }
    if (this.muteGain) {
      try { this.muteGain.disconnect(); } catch { /* Already disconnected. */ }
      this.muteGain = null;
    }
    this.microphone?.getTracks().forEach(track => track.stop());
    this.microphone = null;
    if (this.inputContext && this.inputContext.state !== "closed") void this.inputContext.close().catch(() => undefined);
    if (this.outputContext && this.outputContext.state !== "closed") void this.outputContext.close().catch(() => undefined);
    this.inputContext = null;
    this.outputContext = null;
    this.outputGain = null;
  }
}
