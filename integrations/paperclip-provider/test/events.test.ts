import assert from "node:assert/strict";
import { test } from "node:test";
import { EventForwarder, MAX_ATTEMPTS, MAX_BATCH, MAX_QUEUE, summarize, type AuditEvent, type DomainEvent } from "../src/events.ts";

const RUN = "3f1c2a9e-1111-4c2d-8e5f-0123456789ab";

function runEvent(over: Partial<DomainEvent> = {}): DomainEvent {
  return {
    eventId: "e-1",
    eventType: "agent.run.finished",
    occurredAt: "2026-12-03T10:00:00.000Z",
    actorId: "agent-1",
    actorType: "agent",
    entityId: RUN,
    entityType: "heartbeat_run",
    companyId: "c-1",
    payload: { runId: RUN, agentId: "agent-1", issueId: "i-1", status: "succeeded", error: "secret=hunter2 in a stack trace", triggerDetail: "free text" },
    ...over,
  };
}

test("summarize keeps IDs and tokens only", () => {
  const s = summarize(runEvent());
  assert.deepEqual(s, {
    id: "e-1",
    type: "agent.run.finished",
    at: "2026-12-03T10:00:00.000Z",
    actor_type: "agent",
    actor: "agent-1",
    entity_type: "heartbeat_run",
    entity: RUN,
    company: "c-1",
    run: RUN,
    issue: "i-1",
    agent: "agent-1",
    status: "succeeded",
  });
  assert.ok(!JSON.stringify(s).includes("hunter2"));
});

test("summarize refuses other types and malformed envelopes", () => {
  assert.equal(summarize(runEvent({ eventType: "activity.logged" })), null);
  assert.equal(summarize(runEvent({ eventType: "issue.comment.created" })), null);
  assert.equal(summarize(runEvent({ eventId: "has space" })), null);
  assert.equal(summarize(runEvent({ occurredAt: "never" })), null);
});

test("summarize drops optional fields that do not match", () => {
  const s = summarize(runEvent({ actorType: "root", actorId: "x".repeat(65), payload: { runId: "../etc", status: "Done!" } }));
  assert.ok(s);
  assert.equal(s.actor_type, undefined);
  assert.equal(s.actor, undefined);
  assert.equal(s.run, undefined);
  assert.equal(s.status, undefined);
});

const quiet = { info() {}, warn() {} };

test("the forwarder sends in batches", async () => {
  const sent: AuditEvent[][] = [];
  const f = new EventForwarder({ async postEvents(b) { sent.push(b); return { accepted: b.length, duplicates: 0 }; } }, quiet, 60_000);
  for (let i = 0; i < MAX_BATCH + 5; i++) f.add(runEvent({ eventId: `e-${i}` }));
  await f.flush();
  assert.deepEqual(sent.map((b) => b.length), [MAX_BATCH, 5]);
  assert.equal(f.sent, MAX_BATCH + 5);
});

test("the forwarder retries, then drops a failing batch", async () => {
  let calls = 0;
  const f = new EventForwarder({ async postEvents() { calls++; throw new Error("tenant API events: status 503"); } }, quiet, 60_000);
  f.add(runEvent());
  for (let i = 0; i < MAX_ATTEMPTS; i++) await f.flush();
  assert.equal(calls, MAX_ATTEMPTS);
  assert.equal(f.dropped, 1);
  await f.flush();
  assert.equal(calls, MAX_ATTEMPTS);
});

test("the forwarder's queue is bounded", async () => {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const f = new EventForwarder({ async postEvents(b) { await gate; return { accepted: b.length, duplicates: 0 }; } }, quiet, 60_000);
  for (let i = 0; i < MAX_QUEUE + MAX_BATCH + 10; i++) f.add(runEvent({ eventId: `q-${i}` }));
  assert.ok(f.dropped >= 10);
  release();
  await f.flush();
});
