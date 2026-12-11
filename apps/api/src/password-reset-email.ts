type PasswordResetEmailOptions = {
  apiKey: string;
  from: string;
  to: string;
  webUrl: string;
  token: string;
};

export function buildPasswordResetUrl(webUrl: string, token: string): string {
  const url = new URL(webUrl);
  url.pathname = "/";
  url.search = "";
  url.hash = `reset-password?token=${encodeURIComponent(token)}`;
  return url.toString();
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export async function sendPasswordResetEmail(options: PasswordResetEmailOptions): Promise<void> {
  const resetUrl = buildPasswordResetUrl(options.webUrl, options.token);
  const safeUrl = escapeHtml(resetUrl);
  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${options.apiKey}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      from: options.from,
      to: [options.to],
      subject: "Reset your Mark password",
      text: `Use this link to reset your Mark password. It expires in 30 minutes.\n\n${resetUrl}\n\nIf you did not request this, you can ignore this email.`,
      html: `<p>Use the link below to reset your Mark password. It expires in 30 minutes.</p><p><a href="${safeUrl}">Reset password</a></p><p>If you did not request this, you can ignore this email.</p>`,
    }),
  });

  if (!response.ok) {
    // Avoid putting provider response bodies, email addresses, or reset tokens in logs.
    throw new Error(`Password reset email delivery failed (${response.status})`);
  }
}
