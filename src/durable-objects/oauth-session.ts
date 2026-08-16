/**
 * One Durable Object per authorization.
 *
 * A session is the thread that stitches three otherwise unrelated requests
 * together: the game client's `POST /oauth/session`, the *browser's*
 * `GET /oauth/callback/{provider}`, and the game client's polling
 * `POST /oauth/ticket`. Those three can arrive from three different networks —
 * a player may authorize on a phone while the game runs on a desktop — which is
 * exactly why nothing here is bound to an IP.
 *
 * **What holds the flow together instead** (PKCE in spirit):
 *  - The **state nonce** binds the provider redirect to the session that started
 *    it and is consumed on first use. Without it a third party could drive a
 *    victim's session to completion.
 *  - The **verifier** is proof of possession. The client keeps 32 secret bytes
 *    and sends only `challenge = b64url(sha256(verifier))` up front; the ticket
 *    is released only to a caller that can produce the pre-image.
 *
 * **Why a Durable Object.** Every state change here is a read-check-write that
 * must happen exactly once: consuming a nonce, releasing a ticket, refusing a
 * replay. Workers KV is eventually consistent and cannot express that. A Durable
 * Object is a single-threaded writer, so these methods need no locking — but
 * they must also never await anything external while holding that position,
 * which is why the provider round-trip happens in the Worker and not here.
 *
 * **Uniform failure**: unknown, expired, already-consumed and verifier-mismatch
 * all collapse to `gone`. Distinguishing them would turn polling into a
 * session-id oracle.
 */
import { DurableObject } from "cloudflare:workers";
import { sha256B64url, timingSafeEqualText } from "../crypto/primitives";

const SESSION_KEY = "session";
const STORED_VERSION = 1;

export type SessionStatus = "pending" | "processing" | "ready" | "denied";

interface StoredSession {
  version: number;
  provider: string;
  /** `b64url_nopad(sha256(verifier))`, supplied by the client at creation. */
  challenge: string;
  /** Digest of the state nonce. The nonce itself is never stored. */
  nonceDigest: string;
  nonceUsed: boolean;
  status: SessionStatus;
  processingSince?: number;
  ticket?: string;
  displayName?: string;
  ticketExpiresAt?: number;
  createdAt: number;
  expiresAt: number;
}

export interface InitInput {
  provider: string;
  challenge: string;
  nonce: string;
  nowUnix: number;
  ttlSecs: number;
}

export type CallbackClaim =
  { ok: true; provider: string } | { ok: false; reason: "gone" | "replay" };

export type PollResult =
  | { kind: "pending" }
  | { kind: "denied" }
  | { kind: "gone" }
  | { kind: "ready"; ticket: string; displayName?: string; expiresIn: number };

export interface CompleteInput {
  ticket: string;
  displayName?: string;
  ticketExpiresAt: number;
  nowUnix: number;
}

export interface PollInput {
  verifier: string;
  nowUnix: number;
  providerDeadlineSecs: number;
}

export class OAuthSession extends DurableObject {
  /**
   * Create the session and arm its cleanup alarm.
   *
   * The nonce is stored only as a digest: this object is the thing an attacker
   * would have to read to forge a redirect, and a digest is not forgeable into
   * one.
   */
  async init(input: InitInput): Promise<void> {
    const session: StoredSession = {
      version: STORED_VERSION,
      provider: input.provider,
      challenge: input.challenge,
      nonceDigest: await sha256B64url(input.nonce),
      nonceUsed: false,
      status: "pending",
      createdAt: input.nowUnix,
      expiresAt: input.nowUnix + input.ttlSecs,
    };
    await this.ctx.storage.put(SESSION_KEY, session);
    await this.ctx.storage.setAlarm(session.expiresAt * 1000);
  }

  /**
   * Spend the state nonce and move into `processing`.
   *
   * Spending it here is what binds this redirect to the session that started it
   * and what makes a replayed redirect inert. The provider name is *returned*
   * rather than checked, because the caller compares it against the URL path and
   * a mismatch there is a different failure than a bad nonce.
   */
  async beginCallback(nonce: string, nowUnix: number): Promise<CallbackClaim> {
    const session = await this.load(nowUnix);
    if (!session) return { ok: false, reason: "gone" };
    if (session.nonceUsed) return { ok: false, reason: "replay" };

    const presented = await sha256B64url(nonce);
    if (!timingSafeEqualText(presented, session.nonceDigest)) {
      return { ok: false, reason: "gone" };
    }

    session.nonceUsed = true;
    session.status = "processing";
    session.processingSince = nowUnix;
    await this.ctx.storage.put(SESSION_KEY, session);
    return { ok: true, provider: session.provider };
  }

  /** Record a refusal. The client sees 409 and stops polling. */
  async deny(nowUnix: number): Promise<void> {
    const session = await this.load(nowUnix);
    if (!session) return;
    session.status = "denied";
    await this.ctx.storage.put(SESSION_KEY, session);
  }

  /** Attach a minted ticket. Returns false if the session expired meanwhile. */
  async complete(input: CompleteInput): Promise<boolean> {
    const session = await this.load(input.nowUnix);
    if (!session) return false;
    session.status = "ready";
    session.ticket = input.ticket;
    session.displayName = input.displayName;
    session.ticketExpiresAt = input.ticketExpiresAt;
    await this.ctx.storage.put(SESSION_KEY, session);
    return true;
  }

  /**
   * Drop the session after a failure the flow cannot recover from.
   *
   * The next poll is then an immediate `410` instead of a wait for the full
   * session TTL, which is the difference between a player retrying now and a
   * player staring at a spinner for five minutes.
   */
  async fail(): Promise<void> {
    await this.wipe();
  }

  /**
   * Poll for a ticket, proving possession with `verifier`.
   *
   * A successful hand-out **consumes** the session: the ticket is single-use and
   * so is the session that carried it.
   */
  async poll(input: PollInput): Promise<PollResult> {
    const session = await this.load(input.nowUnix);
    if (!session) return { kind: "gone" };

    // Proof of possession before anything else is revealed — a wrong verifier
    // must be indistinguishable from a wrong session id, and must not burn the
    // session, or anyone who guesses an id could deny service to its owner.
    const presented = await sha256B64url(input.verifier);
    if (input.verifier.length === 0 || !timingSafeEqualText(presented, session.challenge)) {
      return { kind: "gone" };
    }

    switch (session.status) {
      case "pending":
        return { kind: "pending" };

      case "processing": {
        const startedAt = session.processingSince ?? session.createdAt;
        // The callback invocation can die between spending the nonce and
        // completing the exchange. Its state is already unusable — the nonce is
        // spent, so the redirect cannot be retried — so past the deadline this
        // is reported as gone rather than left pending for the whole TTL.
        if (input.nowUnix - startedAt >= input.providerDeadlineSecs) {
          await this.wipe();
          return { kind: "gone" };
        }
        return { kind: "pending" };
      }

      case "denied":
        // Deliberately not consumed: a client that polls again must keep seeing
        // 409, which is a different message to a player than 410.
        return { kind: "denied" };

      case "ready": {
        const ticket = session.ticket;
        const expiresAt = session.ticketExpiresAt ?? 0;
        await this.wipe();
        // A ticket that rotted before it was claimed is not handed over: it
        // would only produce a confusing rejection at the game server.
        if (!ticket || expiresAt <= input.nowUnix) return { kind: "gone" };
        return {
          kind: "ready",
          ticket,
          displayName: session.displayName,
          expiresIn: expiresAt - input.nowUnix,
        };
      }
    }
  }

  /** Idempotent cancellation. The endpoint answers 204 either way. */
  async cancel(): Promise<void> {
    await this.wipe();
  }

  /**
   * Expiry sweep. Every read path checks expiry for itself, so this is resource
   * reclamation rather than the only source of correctness — and it has to be
   * idempotent, because an alarm can run after the object was already emptied.
   */
  override async alarm(): Promise<void> {
    await this.wipe();
  }

  private async load(nowUnix: number): Promise<StoredSession | null> {
    const session = await this.ctx.storage.get<StoredSession>(SESSION_KEY);
    if (!session || session.version !== STORED_VERSION) return null;
    if (nowUnix >= session.expiresAt) {
      await this.wipe();
      return null;
    }
    return session;
  }

  private async wipe(): Promise<void> {
    await this.ctx.storage.deleteAll();
    await this.ctx.storage.deleteAlarm();
  }
}
