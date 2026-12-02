// The audit summary (ADR 0031, plan decision B8): the plugin subscribes to a
// closed list of Paperclip domain events and forwards a summary of each to
// wsm's tenant API, which writes it to wsm's hash-chained audit. Only IDs,
// types, times and status tokens cross: never text from Paperclip, which may
// carry injected content or secrets. wsm checks the same rules again.

/** The event types wsm accepts; keep in sync with tenant.EventTypes. */
export const AUDIT_EVENT_TYPES = [
  "agent.run.started",
  "agent.run.finished",
  "agent.run.failed",
  "agent.run.cancelled",
  "approval.created",
  "approval.decided",
  "issue.created",
  "agent.created",
  "agent.status_changed",
  "budget.incident.opened",
  "budget.incident.resolved",
] as const;

export type AuditEventType = (typeof AUDIT_EVENT_TYPES)[number];

const TYPES = new Set<string>(AUDIT_EVENT_TYPES);
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/;
const TOKEN_RE = /^[a-z][a-z0-9_]{0,31}$/;
const ACTOR_TYPES = new Set(["user", "agent", "system", "plugin"]);

/** The batch and queue bounds; the tenant API takes at most 50 per request. */
export const MAX_BATCH = 20;
export const MAX_QUEUE = 1000;
export const FLUSH_MS = 2000;
export const MAX_ATTEMPTS = 3;

/** AuditEvent is the summary wsm stores, as POST /v1/tenant/events takes it. */
export interface AuditEvent {
  id: string;
  type: AuditEventType;
  at: string;
  actor_type?: string;
  actor?: string;
  entity_type?: string;
  entity?: string;
  company?: string;
  run?: string;
  issue?: string;
  agent?: string;
  status?: string;
}

/** The part of Paperclip's PluginEvent envelope the summary reads. */
export interface DomainEvent {
  eventId: string;
  eventType: string;
  occurredAt: string;
  actorId?: string;
  actorType?: string;
  entityId?: string;
  entityType?: string;
  companyId?: string;
  payload?: unknown;
}

function id(v: unknown): string | undefined {
  return typeof v === "string" && ID_RE.test(v) ? v : undefined;
}

function token(v: unknown): string | undefined {
  return typeof v === "string" && TOKEN_RE.test(v) ? v : undefined;
}

/**
 * summarize maps a domain event to its summary, or returns null when the
 * event is not on the list or its envelope is malformed. Optional fields that
 * do not match their pattern are left out rather than sent.
 */
export function summarize(e: DomainEvent): AuditEvent | null {
  if (!TYPES.has(e.eventType) || !id(e.eventId)) return null;
  const at = new Date(typeof e.occurredAt === "string" ? e.occurredAt : NaN);
  if (Number.isNaN(at.getTime())) return null;
  const p = e.payload !== null && typeof e.payload === "object" && !Array.isArray(e.payload) ? (e.payload as Record<string, unknown>) : {};
  const out: AuditEvent = { id: e.eventId, type: e.eventType as AuditEventType, at: at.toISOString() };
  const set = (k: keyof AuditEvent, v: string | undefined) => {
    if (v !== undefined) (out as unknown as Record<string, string>)[k] = v;
  };
  set("actor_type", typeof e.actorType === "string" && ACTOR_TYPES.has(e.actorType) ? e.actorType : undefined);
  set("actor", id(e.actorId));
  set("entity_type", token(e.entityType));
  set("entity", id(e.entityId));
  set("company", id(e.companyId));
  set("run", id(p.runId));
  set("issue", id(p.issueId));
  set("agent", id(p.agentId));
  set("status", token(p.status) ?? token(p.decision));
  return out;
}

export interface EventSink {
  postEvents(events: AuditEvent[]): Promise<{ accepted: number; duplicates: number }>;
}

export interface ForwarderLog {
  info(msg: string): void;
  warn(msg: string): void;
}

/**
 * EventForwarder queues summaries and sends them in batches. It never blocks
 * Paperclip: a full queue drops the oldest event, and a batch that fails
 * MAX_ATTEMPTS times is dropped. Both are logged with counts.
 */
export class EventForwarder {
  private queue: AuditEvent[] = [];
  private timer: ReturnType<typeof setTimeout> | null = null;
  private sending: Promise<void> | null = null;
  private attempts = 0;
  dropped = 0;
  sent = 0;

  private sink: EventSink;
  private log: ForwarderLog;
  private flushMs: number;

  constructor(sink: EventSink, log: ForwarderLog, flushMs: number = FLUSH_MS) {
    this.sink = sink;
    this.log = log;
    this.flushMs = flushMs;
  }

  /** add queues the summary of e, if it has one. */
  add(e: DomainEvent): void {
    const s = summarize(e);
    if (!s) return;
    this.queue.push(s);
    if (this.queue.length > MAX_QUEUE) {
      this.queue.shift();
      this.dropped++;
      if (this.dropped % 100 === 1) this.log.warn(`wsm audit events: queue full, ${this.dropped} dropped`);
    }
    if (this.queue.length >= MAX_BATCH) void this.flush();
    else this.schedule();
  }

  private schedule(): void {
    if (this.timer || this.queue.length === 0) return;
    this.timer = setTimeout(() => {
      this.timer = null;
      void this.flush();
    }, this.flushMs);
    this.timer.unref?.();
  }

  /** flush sends what is queued, one batch at a time. */
  async flush(): Promise<void> {
    if (this.sending) return this.sending;
    this.sending = (async () => {
      while (this.queue.length > 0) {
        const batch = this.queue.slice(0, MAX_BATCH);
        try {
          await this.sink.postEvents(batch);
          this.queue.splice(0, batch.length);
          this.sent += batch.length;
          this.attempts = 0;
        } catch (e) {
          this.attempts++;
          if (this.attempts < MAX_ATTEMPTS) {
            this.log.warn(`wsm audit events: send failed (attempt ${this.attempts}): ${e instanceof Error ? e.message : String(e)}`);
            break;
          }
          this.queue.splice(0, batch.length);
          this.dropped += batch.length;
          this.attempts = 0;
          this.log.warn(`wsm audit events: dropped a batch of ${batch.length} after ${MAX_ATTEMPTS} attempts`);
        }
      }
    })();
    try {
      await this.sending;
    } finally {
      this.sending = null;
      this.schedule();
    }
  }
}
