import { z } from "zod";
const id = z.string().regex(/^[a-zA-Z0-9_-]{1,80}$/);
const bin = z.string().regex(/^[A-Za-z0-9_-]+$/);
export const deviceSchema = z
  .object({
    id,
    name: z.string().min(1).max(100),
    type: z.enum(["Android", "Desktop", "CLI", "Server", "Agent", "Other"]),
    key_id: id,
    signing_key: bin.length(43),
    encryption_key: bin.length(43),
  })
  .strict();
export const channelSchema = z
  .object({
    id,
    name: z.string().min(1).max(80),
    enabled: z.boolean().default(true),
    ttl: z.number().int().min(1).max(300).default(120),
    max_size: z.number().int().min(1).max(16384).default(16384),
    max_pending: z.number().int().min(1).max(100).default(100),
    realtime: z.boolean().default(true),
  })
  .strict();
export const permissions = z.array(
  z.enum([
    "workspace:manage",
    "device:read",
    "device:approve",
    "device:revoke",
    "channel:manage",
    "message:publish",
    "message:consume",
    "message:ack",
    "event:subscribe",
    "audit:read",
  ]),
);
export const authorizationSchema = z
  .object({
    version: z.number().int().positive(),
    workspace_id: id,
    device_id: id,
    signing_key: bin.length(43),
    encryption_key: bin.length(43),
    key_id: id,
    permissions,
    channels: z.record(
      id,
      z.array(
        z.enum([
          "message:publish",
          "message:consume",
          "message:ack",
          "event:subscribe",
        ]),
      ),
    ),
    expires_at: z.number().int(),
    forwarding_policy_digest: bin.length(43).optional(),
    signature: bin,
  })
  .strict();
export const envelopeSchema = z
  .object({
    version: z.literal(1),
    message_id: id,
    workspace_id: id,
    channel_id: id,
    sender_id: id,
    sender_key_id: id,
    authorization_version: z.number().int().positive(),
    created_at: z.number().int(),
    expires_at: z.number().int(),
    algorithm: z.literal("XChaCha20-Poly1305"),
    nonce: bin.length(32),
    ciphertext: bin.min(22),
    recipients: z
      .array(
        z
          .object({
            device_id: id,
            key_id: id,
            hpke_suite: z.literal(
              "DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/ChaCha20Poly1305",
            ),
            encapsulated_key: bin.length(43),
            wrapped_key: bin.length(64),
          })
          .strict(),
      )
      .min(1)
      .max(10),
    signature: bin,
  })
  .strict();
// Routing configuration, never plaintext SMS. Conditions within a rule are AND; rules are OR.
export const forwardingPolicySchema = z
  .object({
    version: z.literal(1),
    kind: z.literal("sms"),
    default_action: z.literal("deny"),
    rules: z
      .array(
        z
          .object({
            id,
            senders: z.array(z.string().min(1).max(64)).max(30).default([]),
            sms_signatures: z
              .array(z.string().min(1).max(64))
              .max(30)
              .default([]),
            keywords_all: z
              .array(z.string().min(1).max(64))
              .max(20)
              .default([]),
            keywords_any: z
              .array(z.string().min(1).max(64))
              .max(20)
              .default([]),
          })
          .strict()
          .refine(
            (r) =>
              r.senders.length +
                r.sms_signatures.length +
                r.keywords_all.length +
                r.keywords_any.length >
              0,
            "An allow rule needs a condition",
          ),
      )
      .max(20),
  })
  .strict();
