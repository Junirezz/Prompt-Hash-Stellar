import { createLogger, format, transports } from "winston";

const SENSITIVE_FIELDS = [
  "prompt", "encryptedPrompt", "encryptionIv", "wrappedKey",
  "secret", "token", "signature", "privateKey", "mnemonic",
  "password", "apiKey", "authorization", "cookie", "wallet"
];

export function redact(obj: any): any {
  if (!obj || typeof obj !== "object") return obj;
  if (Array.isArray(obj)) return obj.map(redact);
  const out: any = {};
  for (const [k, v] of Object.entries(obj)) {
    if (SENSITIVE_FIELDS.some(s => k.toLowerCase().includes(s))) {
      out[k] = "[REDACTED]";
    } else {
      out[k] = redact(v);
    }
  }
  return out;
}

const logger = createLogger({
  level: process.env.LOG_LEVEL || "info",
  format: format.combine(
    format.timestamp(),
    format.json(),
    format((info) => {
      info.message = redact(info.message);
      info.metadata = redact(info.metadata);
      return info;
    })()
  ),
  transports: [new transports.Console()]
});

export { logger };
