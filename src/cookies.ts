/** Cookie parse/serialize helpers. Values are JWE compact strings — already cookie-safe. */

export function parseCookies(request: Request): Map<string, string> {
  const header = request.headers.get("cookie");
  const out = new Map<string, string>();
  if (header === null) return out;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const name = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (name !== "" && !out.has(name)) out.set(name, value);
  }
  return out;
}

export interface CookieOptions {
  readonly formPost?: boolean;
  readonly secure: boolean;
  readonly maxAgeSeconds?: number;
}

export function serializeCookie(name: string, value: string, options: CookieOptions): string {
  let c = `${name}=${value}; HttpOnly; SameSite=${options.formPost && options.secure ? "None" : "Lax"}; Path=/`;
  if (options.maxAgeSeconds !== undefined) c += `; Max-Age=${Math.max(0, Math.floor(options.maxAgeSeconds))}`;
  if (options.secure) c += "; Secure";
  return c;
}

export function deleteCookie(name: string, secure: boolean): string {
  let c = `${name}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`;
  if (secure) c += "; Secure";
  return c;
}
