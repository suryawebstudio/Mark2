class MarkLivePcmCapture extends AudioWorkletProcessor {
  constructor(options) {
    super();
    const settings = options.processorOptions || {};
    this.targetRate = settings.targetRate || 16000;
    this.frameSize = Math.max(160, Math.round(this.targetRate * (settings.frameMs || 100) / 1000));
    this.step = sampleRate / this.targetRate;
    this.previous = new Float32Array(0);
    this.position = 0;
    this.frame = new Int16Array(this.frameSize);
    this.frameOffset = 0;
  }

  process(inputs, outputs) {
    const outputChannels = outputs[0] || [];
    for (const output of outputChannels) output.fill(0);

    const channels = inputs[0];
    if (!channels || channels.length === 0 || channels[0].length === 0) return true;

    const frameCount = channels[0].length;
    const mono = new Float32Array(frameCount);
    for (let channel = 0; channel < channels.length; channel += 1) {
      const input = channels[channel];
      for (let sample = 0; sample < frameCount; sample += 1) mono[sample] += input[sample] / channels.length;
    }

    const combined = new Float32Array(this.previous.length + mono.length);
    combined.set(this.previous);
    combined.set(mono, this.previous.length);

    const resampled = [];
    while (this.position < combined.length - 1) {
      const lower = Math.floor(this.position);
      const fraction = this.position - lower;
      resampled.push(combined[lower] + (combined[lower + 1] - combined[lower]) * fraction);
      this.position += this.step;
    }

    const consumed = Math.floor(this.position);
    this.previous = combined.slice(consumed);
    this.position -= consumed;

    for (const sample of resampled) {
      const clamped = Math.max(-1, Math.min(1, sample));
      this.frame[this.frameOffset] = clamped < 0 ? Math.round(clamped * 32768) : Math.round(clamped * 32767);
      this.frameOffset += 1;
      if (this.frameOffset === this.frameSize) {
        const pcmBuffer = this.frame.buffer;
        this.port.postMessage({ type: "pcm16", buffer: pcmBuffer }, [pcmBuffer]);
        this.frame = new Int16Array(this.frameSize);
        this.frameOffset = 0;
      }
    }

    return true;
  }
}

registerProcessor("mark-live-pcm-capture", MarkLivePcmCapture);
