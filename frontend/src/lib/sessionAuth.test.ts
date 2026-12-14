import { describe, expect, it } from "vitest";
import { createCredentialStore, type StorageLike } from "./credential";
import { createSessionAuth, refusalMessage } from "./sessionAuth";

const fake = (): StorageLike & { data: Map<string, string> } => {
  const data = new Map<string, string>();
  return { data, getItem: (k) => data.get(k) ?? null, setItem: (k, v) => void data.set(k, v), removeItem: (k) => void data.delete(k) };
};

describe("Session tab (/ws) operator sign-in", () => {
  it("sends the Inbox credential as the FIRST frame, never in the URL", () => {
    const creds = createCredentialStore(fake());
    creds.set("tok-alice");
    const a = createSessionAuth(false, creds);
    expect(a.openFrames()).toEqual([JSON.stringify({ event: "auth", token: "tok-alice" })]);
  });
  it("sends nothing without a credential, and nothing in legacy (build-time token) mode", () => {
    expect(createSessionAuth(false, createCredentialStore(fake())).openFrames()).toEqual([]);
    const creds = createCredentialStore(fake());
    creds.set("tok-alice");
    expect(createSessionAuth(true, creds).openFrames()).toEqual([]);
  });
  it("auth_ok is consumed; a later normal close is not a refusal (reconnect as before)", () => {
    const creds = createCredentialStore(fake());
    creds.set("tok-bob");
    const a = createSessionAuth(false, creds);
    a.openFrames();
    expect(a.onMessage({ event: "auth_ok", principal: { id: "bob", tenant: "acme", role: "approver" } })).toBe(true);
    expect(a.operator()).toEqual({ id: "bob", tenant: "acme", role: "approver" });
    expect(a.onMessage({ event: "reasoning" })).toBe(false);
    expect(a.onClose(1000)).toBeNull();
    expect(a.onClose(1008)).toBeNull();          // after a successful sign-in a 1008 is not a sign-in problem
  });
  it("1008 with no credential sent = sign-in required (the server's first-frame window ran out)", () => {
    const a = createSessionAuth(false, createCredentialStore(fake()));
    a.openFrames();
    expect(a.onClose(1008)).toBe("signin_required");
    expect(a.refusal()).toBe("signin_required");
  });
  it("a 1008 after a session event (e.g. a protocol error in open mode) is not a sign-in refusal", () => {
    const a = createSessionAuth(false, createCredentialStore(fake()));
    a.openFrames();
    expect(a.onMessage({ event: "error", message: "Expected 'start_task' event" })).toBe(false);
    expect(a.onClose(1008)).toBeNull();
  });
  it("auth_error unauthorized: refused and the rejected credential is dropped (never retried against the throttle)", () => {
    const st = fake();
    const creds = createCredentialStore(st);
    creds.set("tok-wrong");
    const a = createSessionAuth(false, creds);
    a.openFrames();
    expect(a.onMessage({ event: "auth_error", reason: "unauthorized" })).toBe(true);
    expect(a.onClose(1008)).toBe("unauthorized");
    expect(creds.get()).toBeNull();
    expect(st.data.size).toBe(0);
  });
  it("auth_error forbidden (viewer): refused but the credential is KEPT (it still works in the Inbox)", () => {
    const creds = createCredentialStore(fake());
    creds.set("tok-carol");
    const a = createSessionAuth(false, creds);
    a.openFrames();
    a.onMessage({ event: "auth_error", reason: "forbidden" });
    expect(a.onClose(1008)).toBe("forbidden");
    expect(creds.get()).toBe("tok-carol");
  });
  it("throttled is its own refusal; an unknown reason counts as unauthorized", () => {
    const a = createSessionAuth(false, createCredentialStore(fake()));
    a.openFrames();
    a.onMessage({ event: "auth_error", reason: "throttled" });
    expect(a.onClose(1008)).toBe("throttled");
    const bc = createCredentialStore(fake());
    bc.set("tok-x");
    const b = createSessionAuth(false, bc);
    b.openFrames();
    b.onMessage({ event: "auth_error", reason: "<script>" });
    expect(b.onClose(1008)).toBe("unauthorized");
  });
  it("legacy mode: a 1008 is never a sign-in refusal (reconnect loop unchanged)", () => {
    const a = createSessionAuth(true, createCredentialStore(fake()));
    a.openFrames();
    expect(a.onMessage({ event: "auth_error", reason: "unauthorized" })).toBe(false);
    expect(a.onClose(1008)).toBeNull();
  });
  it("a new connection starts clean (refusal cleared, operator forgotten)", () => {
    const creds = createCredentialStore(fake());
    const a = createSessionAuth(false, creds);
    a.openFrames();
    a.onClose(1008);
    creds.set("tok-alice");
    a.clearRefusal();
    expect(a.refusal()).toBeNull();
    expect(a.openFrames()).toHaveLength(1);
    expect(a.operator()).toBeNull();
  });
  it("messages say which role is needed and where to sign in", () => {
    expect(refusalMessage("signin_required")).toMatch(/sign in/i);
    expect(refusalMessage("signin_required")).toMatch(/Inbox/);
    expect(refusalMessage("forbidden")).toMatch(/approver or admin/);
    expect(refusalMessage("throttled")).toMatch(/too many/i);
    expect(refusalMessage("unauthorized")).toMatch(/not accepted/i);
  });
});

describe("B6 browser race: sign-out then sign-in while a credential-less socket is open", () => {
  it("an auth_error for a socket that carried NO credential never wipes the credential signed in meanwhile", () => {
    const creds = createCredentialStore(fake());
    const a = createSessionAuth(false, creds);
    a.openFrames();                         // opened right after the viewer signed out: no credential sent
    creds.set("tok-alice");                 // the approver signs in on the Inbox tab
    a.onMessage({ event: "auth_error", reason: "unauthorized" });   // Run sent start_task as the first frame
    expect(creds.get()).toBe("tok-alice");
    // the credential stored now was never judged: not a refusal, reconnect with it (merge review, item 2)
    expect(a.onClose(1008)).toBeNull();
    expect(a.refusal()).toBeNull();
  });
  it("the socket must be re-opened when the stored credential is not the one this connection authenticated with", () => {
    const creds = createCredentialStore(fake());
    const a = createSessionAuth(false, creds);
    a.openFrames();
    expect(a.credentialChanged()).toBe(false);
    creds.set("tok-alice");
    expect(a.credentialChanged()).toBe(true);
    a.openFrames();
    expect(a.credentialChanged()).toBe(false);
    creds.clear();
    expect(a.credentialChanged()).toBe(true);
    expect(createSessionAuth(true, creds).credentialChanged()).toBe(false);   // legacy: never
  });
});

describe("a stale refusal never outlives a new connection attempt", () => {
  it("forbidden, then a different sign-in, then the new socket closes BEFORE it opens: not 'forbidden' again, and it reconnects", () => {
    const creds = createCredentialStore(fake());
    creds.set("tok-carol");
    const a = createSessionAuth(false, creds);
    a.openFrames();
    a.onMessage({ event: "auth_error", reason: "forbidden" });
    expect(a.onClose(1008)).toBe("forbidden");
    creds.set("tok-alice");
    a.clearRefusal();
    a.connecting();                          // new socket created; the server is restarting, so it never opens
    expect(a.onClose(1006)).toBeNull();      // ordinary backoff reconnect
    expect(a.refusal()).toBeNull();
  });
  it("clearRefusal alone also forgets the last auth_error", () => {
    const a = createSessionAuth(false, createCredentialStore(fake()));
    a.openFrames();
    a.onMessage({ event: "auth_error", reason: "throttled" });
    a.onClose(1008);
    a.clearRefusal();
    expect(a.onClose(1006)).toBeNull();
  });
});

describe("a refusal is about the credential this socket used", () => {
  it("1008 with no credential sent, but a sign-in landed meanwhile: reconnect, not signin_required", () => {
    const creds = createCredentialStore(fake());
    const a = createSessionAuth(false, creds);
    a.openFrames();
    creds.set("tok-alice");
    expect(a.onClose(1008)).toBeNull();
  });
  it("our own clear() after unauthorized leaves nothing stored: the refusal stands", () => {
    const creds = createCredentialStore(fake());
    creds.set("tok-wrong");
    const a = createSessionAuth(false, creds);
    a.openFrames();
    a.onMessage({ event: "auth_error", reason: "unauthorized" });
    expect(a.onClose(1008)).toBe("unauthorized");
  });
  it("a sign-out while closing keeps the refusal (nothing new to try)", () => {
    const creds = createCredentialStore(fake());
    creds.set("tok-carol");
    const a = createSessionAuth(false, creds);
    a.openFrames();
    a.onMessage({ event: "auth_error", reason: "forbidden" });
    creds.clear();
    expect(a.onClose(1008)).toBe("forbidden");
  });
});

describe("should-fix B: only an explicit auth_error unauthorized drops the credential", () => {
  it("a 1008 before auth_ok WITHOUT auth_error (first-frame timeout on a slow link) keeps the credential and just reconnects", () => {
    const creds = createCredentialStore(fake());
    creds.set("tok-bob");
    const a = createSessionAuth(false, creds);
    a.openFrames();
    expect(a.onClose(1008)).toBeNull();
    expect(creds.get()).toBe("tok-bob");
  });
});

describe("credential store change notifications", () => {
  it("subscribers hear set and clear, and can unsubscribe", () => {
    const creds = createCredentialStore(fake());
    const seen: Array<string | null> = [];
    const off = creds.subscribe(() => seen.push(creds.get()));
    creds.set("tok-1");
    creds.set("   ");                    // rejected: no notification
    creds.clear();
    off();
    creds.set("tok-2");
    expect(seen).toEqual(["tok-1", null]);
  });
  it("a throwing subscriber does not break the others", () => {
    const creds = createCredentialStore(fake());
    let n = 0;
    creds.subscribe(() => { throw new Error("x"); });
    creds.subscribe(() => { n += 1; });
    creds.set("tok");
    expect(n).toBe(1);
  });
});

describe("ws-revocation: the server stops an open session whose operator was revoked or changed", () => {
  it("auth_error AFTER auth_ok is a revocation (not 'not accepted'): its own refusal, the dropped credential stays dropped", () => {
    const creds = createCredentialStore(fake());
    creds.set("tok-bob");
    const a = createSessionAuth(false, creds);
    a.openFrames();
    a.onMessage({ event: "auth_ok", principal: { id: "bob", tenant: "acme", role: "approver" } });
    expect(a.onMessage({ event: "reasoning" })).toBe(false);
    expect(a.onMessage({ event: "auth_error", reason: "unauthorized" })).toBe(true);
    expect(a.onClose(1008)).toBe("revoked");
    expect(a.refusal()).toBe("revoked");
    expect(creds.get()).toBeNull();               // as the Inbox does on the same frame: sign in again
  });
  it("auth_error before auth_ok is still a sign-in refusal", () => {
    const creds = createCredentialStore(fake());
    creds.set("tok-bob");
    const a = createSessionAuth(false, creds);
    a.openFrames();
    a.onMessage({ event: "auth_error", reason: "unauthorized" });
    expect(a.onClose(1008)).toBe("unauthorized");
  });
  it("a new connection forgets the last one's auth_ok (a later sign-in refusal is not called a revocation)", () => {
    const creds = createCredentialStore(fake());
    creds.set("tok-bob");
    const a = createSessionAuth(false, creds);
    a.openFrames();
    a.onMessage({ event: "auth_ok", principal: { id: "bob", tenant: "acme", role: "approver" } });
    a.onClose(1000);
    a.openFrames();
    a.onMessage({ event: "auth_error", reason: "unauthorized" });
    expect(a.onClose(1008)).toBe("unauthorized");
  });
  it("the message says the session was stopped because the operator's access was revoked or changed", () => {
    expect(refusalMessage("revoked")).toMatch(/revoked or changed/i);
    expect(refusalMessage("revoked")).toMatch(/stopped/i);
    expect(refusalMessage("revoked")).toMatch(/Inbox/);
  });
});
