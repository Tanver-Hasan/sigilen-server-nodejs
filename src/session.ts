import { isRecord } from "./crypto.js";
import type { AuthorizationDetail } from "./authorization.js";

export interface AccessTokenEntry {
  readonly authorizationDetails?: readonly AuthorizationDetail[];
  readonly audience: string;
  readonly token: string;
  readonly expiresAt: number; // epoch seconds
  readonly scope: string;
}

/** The session payload: everything lives server-side of the cookie boundary. JSON-serializable. */
export interface StoredSession {
  readonly dpopJkt?: string;
  readonly id: string;
  readonly user: Record<string, unknown>;
  readonly idToken: string | null;
  readonly refreshToken: string | null;
  readonly accessTokens: readonly AccessTokenEntry[];
  readonly oidcSid: string | null;
  readonly sub: string;
  readonly authTime: number | null;
  readonly createdAt: number; // epoch seconds
  readonly lastActiveAt: number; // epoch seconds
  readonly resources: readonly string[];
  readonly scope: string;
}

export interface SessionStore {
  get(id: string): Promise<StoredSession | null>;
  set(id: string, data: StoredSession, expiresAtSec: number): Promise<void>;
  delete(id: string): Promise<void>;
  deleteBy?(criteria: { sub?: string; sid?: string }): Promise<void>;
}

export function isStoredSession(value: unknown): value is StoredSession {
  if (!isRecord(value)) return false;
  return (
    typeof value["id"] === "string" &&
    isRecord(value["user"]) &&
    (value["idToken"] === null || typeof value["idToken"] === "string") &&
    (value["refreshToken"] === null || typeof value["refreshToken"] === "string") &&
    Array.isArray(value["accessTokens"]) &&
    typeof value["sub"] === "string" &&
    typeof value["createdAt"] === "number" &&
    typeof value["lastActiveAt"] === "number" &&
    Array.isArray(value["resources"]) &&
    typeof value["scope"] === "string"
  );
}

/** Dev/test store. Bounded; expired entries purge lazily. Per isolate on Workers — not for production. */
export class MemorySessionStore implements SessionStore {
  private readonly entries = new Map<string, { data: StoredSession; expiresAtSec: number }>();
  constructor(private readonly maxSize = 1000) {}

  async get(id: string): Promise<StoredSession | null> {
    const entry = this.entries.get(id);
    if (entry === undefined) return null;
    if (entry.expiresAtSec <= Date.now() / 1000) {
      this.entries.delete(id);
      return null;
    }
    return entry.data;
  }

  async set(id: string, data: StoredSession, expiresAtSec: number): Promise<void> {
    if (this.entries.size >= this.maxSize && !this.entries.has(id)) {
      const now = Date.now() / 1000;
      for (const [k, e] of this.entries) {
        if (e.expiresAtSec > now) break;
        this.entries.delete(k);
      }
      if (this.entries.size >= this.maxSize) {
        const oldest = this.entries.keys().next();
        if (!oldest.done) this.entries.delete(oldest.value);
      }
    }
    this.entries.delete(id);
    this.entries.set(id, { data, expiresAtSec });
  }

  async delete(id: string): Promise<void> {
    this.entries.delete(id);
  }

  async deleteBy(criteria: { sub?: string; sid?: string }): Promise<void> {
    for (const [id, entry] of this.entries) {
      const s = entry.data;
      const subMatch = criteria.sub !== undefined && s.sub === criteria.sub;
      const sidMatch = criteria.sid !== undefined && s.oidcSid === criteria.sid;
      if (subMatch || sidMatch) this.entries.delete(id);
    }
  }
}
