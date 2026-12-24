// credential.ts — the operator credential (token or JWT) for the Inbox sign-in.
// Kept ONLY in memory and in sessionStorage under one key (never localStorage, never a URL, never logged).
// The storage is injected so it can be tested without a DOM, and every access tolerates a storage that throws.

export const CREDENTIAL_KEY = "sentinel.inbox.credential";

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

export interface CredentialStore {
  get(): string | null;
  /** Returns false (and stores nothing) for an empty/blank credential. */
  set(credential: string): boolean;
  /** `why`: "rejected" when a server refused it, else the operator signed out. */
  clear(why?: "signed_out" | "rejected"): void;
  /** Called after every successful set() and every clear(), with what happened; returns the unsubscribe function. */
  subscribe(listener: (change: CredentialChange) => void): () => void;
}

export type CredentialChange = "set" | "signed_out" | "rejected";

export function createCredentialStore(storage: StorageLike | null): CredentialStore {
  let memory: string | null = null;
  let loaded = false;
  const listeners = new Set<(change: CredentialChange) => void>();
  const notify = (change: CredentialChange) => {
    for (const l of [...listeners]) {
      try {
        l(change);
      } catch {
        /* one broken listener must not stop the others */
      }
    }
  };
  return {
    get() {
      if (memory === null && !loaded) {
        loaded = true;
        try {
          const v = storage?.getItem(CREDENTIAL_KEY);
          if (typeof v === "string" && v.length > 0) memory = v;
        } catch {
          /* storage blocked: memory only */
        }
      }
      return memory;
    },
    set(credential) {
      const c = credential.trim();
      if (!c) return false;
      memory = c;
      loaded = true;
      try {
        storage?.setItem(CREDENTIAL_KEY, c);
      } catch {
        /* memory only */
      }
      notify("set");
      return true;
    },
    clear(why = "signed_out") {
      memory = null;
      loaded = true;
      try {
        storage?.removeItem(CREDENTIAL_KEY);
      } catch {
        /* nothing to clear */
      }
      notify(why);
    },
    subscribe(listener) {
      listeners.add(listener);
      return () => void listeners.delete(listener);
    },
  };
}

/** window.sessionStorage when it is usable, else null. */
export function browserSessionStorage(): StorageLike | null {
  try {
    return typeof window !== "undefined" ? window.sessionStorage : null;
  } catch {
    return null;
  }
}

/** THE operator credential of this tab, shared by the Inbox (/inbox/ws) and the Session tab (/ws): one sign-in serves both. */
export const operatorCredentials: CredentialStore = createCredentialStore(browserSessionStorage());

/** The first frame sent after the socket opens. The credential never goes into the URL. */
export function authFrame(credential: string): { event: "auth"; token: string } {
  return { event: "auth", token: credential };
}


/** Should the Inbox open a socket now? In legacy mode (build-time token) always. In identity mode only with a stored credential: without one the hub would just
 *  wait out its first-frame window, so the Sign in panel is shown immediately instead and no socket is opened. */
export function shouldOpenSocket(legacyMode: boolean, hasCredential: boolean): boolean {
  return legacyMode || hasCredential;
}
