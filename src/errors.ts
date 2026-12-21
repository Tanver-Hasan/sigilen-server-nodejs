export type ServerEvent = { readonly event: string; readonly code?: string };

const SERVER_CODE_RE = /^[a-z0-9_]+$/;

/** A server `error` value that matches the code shape passes through; anything else maps to a fallback (CONTRACT §10). */
export function serverErrorCode(raw: unknown, fallback: string): string {
  return typeof raw === "string" && SERVER_CODE_RE.test(raw) ? raw : fallback;
}

/** Generic, safe description: control characters stripped, capped at 256 chars, never a token. */
export function sanitizeDescription(raw: unknown): string {
  if (typeof raw !== "string") return "";
  // eslint-disable-next-line no-control-regex
  return raw.replace(/\p{Cc}/gu, " ").trim().slice(0, 256);
}

export class SigilenServerError extends Error {
  readonly code: string;
  readonly status: number;
  readonly description: string;

  constructor(code: string, status: number, description: string, options?: { cause?: unknown }) {
    super(description);
    this.name = "SigilenServerError";
    this.code = code;
    this.status = status;
    this.description = description;
    if (options?.cause !== undefined) this.cause = options.cause;
  }

  toJSON(): { error: string; error_description: string } {
    return { error: this.code, error_description: this.description };
  }
}

export function isSigilenServerError(e: unknown): e is SigilenServerError {
  return e instanceof SigilenServerError;
}

/** Network/timeout/non-JSON failures talking to Sigilen. */
export function networkError(cause: unknown): SigilenServerError {
  return new SigilenServerError("network_error", 503, "Sigilen could not be reached.", { cause });
}
