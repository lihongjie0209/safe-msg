import { it, expect } from "vitest";
import {
  pullMetadata,
  publishMetadata,
} from "../src/observability/delivery-audit";
it("delivery audit preserves all 100 longest IDs in bounded chunks and 100 audit rows fit the trusted 1MiB limit", () => {
  const channel = "c".repeat(80),
    t = Number.MAX_SAFE_INTEGER;
  const rows = Array.from({ length: 100 }, (_, i) => ({
    id: String(i).padStart(3, "0") + "m".repeat(77),
    data: JSON.stringify({
      created_at: t,
      expires_at: t,
      ciphertext: "DO_NOT_LOG",
      signature: "DO_NOT_LOG",
      recipients: [{ wrapped_key: "DO_NOT_LOG" }],
    }),
  }));
  const chunks = pullMetadata(channel, rows);
  expect(chunks).toHaveLength(5);
  expect(chunks.flatMap((c) => c.messages.map((m) => m.message_id))).toEqual(
    rows.map((row) => row.id),
  );
  expect(new Set(chunks.map((c) => c.batch_id)).size).toBe(1);
  for (let i = 0; i < chunks.length; i++) {
    expect(chunks[i]).toMatchObject({
      channel_id: channel,
      count: 20,
      offset: i * 20,
      total_count: 100,
    });
    expect(chunks[i].messages).toHaveLength(20);
    expect(
      new TextEncoder().encode(JSON.stringify(chunks[i])).length,
    ).toBeLessThan(8192);
  }
  const response = {
    events: Array.from({ length: 100 }, (_, i) => ({
      id: Number.MAX_SAFE_INTEGER,
      created_at: t,
      device_id: "d".repeat(80),
      event: "message.pulled",
      metadata: chunks[i % 5],
    })),
  };
  expect(
    new TextEncoder().encode(JSON.stringify(response)).length,
  ).toBeLessThan(1024 * 1024);
  expect(JSON.stringify(response)).not.toContain("DO_NOT_LOG");
  const single = pullMetadata(channel, rows.slice(0, 1));
  expect(single[0]).not.toHaveProperty("batch_id");
  expect(single[0].count).toBe(1);
});
it("delivery audit publish metadata whitelists actual public recipients and original envelope times", () => {
  const envelope = {
    channel_id: "sms",
    message_id: "message",
    created_at: 10,
    expires_at: 20,
    recipients: [
      { device_id: "internet", wrapped_key: "DO_NOT_LOG" },
      { device_id: "gov", wrapped_key: "DO_NOT_LOG" },
    ],
    ciphertext: "DO_NOT_LOG",
    nonce: "DO_NOT_LOG",
    signature: "DO_NOT_LOG",
  };
  expect(publishMetadata(envelope)).toEqual({
    channel_id: "sms",
    message_id: "message",
    created_at: 10,
    expires_at: 20,
    recipient_ids: ["internet", "gov"],
  });
});
