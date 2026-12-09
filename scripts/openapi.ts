import { writeFile } from "node:fs/promises";
import { z } from "zod";
import {
  deviceSchema,
  channelSchema,
  authorizationSchema,
  envelopeSchema,
  forwardingPolicySchema,
} from "../src/protocol";
const paths: Record<string, any> = {};
function route(
  path: string,
  methods: string[],
  summary: string,
  body?: any,
  publicRoute = false,
) {
  const parameters = [...path.matchAll(/\{([^}]+)\}/g)].map((m) => ({
    name: m[1],
    in: "path",
    required: true,
    schema: { type: "string" },
  }));
  if (!publicRoute)
    parameters.push({
      name: "x-workspace-id",
      in: "header",
      required: true,
      schema: { type: "string" },
    });
  paths[path] ??= {};
  for (const method of methods)
    paths[path][method.toLowerCase()] = {
      summary,
      operationId: method.toLowerCase() + path.replace(/[^a-zA-Z0-9]/g, "_"),
      parameters,
      security: publicRoute ? [] : [{ DeviceSignature: [] }],
      ...(body
        ? {
            requestBody: {
              required: true,
              content: { "application/json": { schema: body } },
            },
          }
        : {}),
      responses: {
        "200": {
          description:
            "Success; messages are filtered to the authenticated recipient.",
        },
        "201": { description: "Created (initialization and pairing)" },
        ...Object.fromEntries(
          [400, 401, 403, 404, 409, 413, 422, 429, 500, 503].map((s) => [
            s,
            {
              description: (
                {
                  400: "Invalid parameters",
                  401: "Authentication failed",
                  403: "Forbidden",
                  404: "Not found or not visible",
                  409: "Conflict / replay",
                  413: "Body too large",
                  422: "Protocol validation failed",
                  429: "Quota or rate limit",
                  500: "Internal error",
                  503: "Unavailable",
                } as any
              )[s],
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/Error" },
                },
              },
            },
          ]),
        ),
      },
    };
}
const ref = (name: string) => ({ $ref: "#/components/schemas/" + name });
route("/healthz", ["GET"], "Health", undefined, true);
route("/v1/version", ["GET"], "Protocol version", undefined, true);
route(
  "/v1/workspaces",
  ["POST"],
  "Initialize once with Bootstrap bearer credential; requires owner possession proof",
  {
    type: "object",
    required: ["name", "owner", "proof"],
    properties: {
      workspace_id: { type: "string", default: "primary" },
      name: { type: "string" },
      owner: ref("Device"),
      proof: { type: "string" },
    },
  },
  true,
);
paths["/v1/workspaces"].post.security = [{ Bootstrap: [] }];
route(
  "/v1/workspaces/{wid}",
  ["GET", "PATCH", "DELETE"],
  "Read, rename, adjust audit_days (1..30), or delete workspace",
);
paths["/v1/workspaces/{wid}"].patch.requestBody = {
  required: true,
  content: {
    "application/json": {
      schema: {
        type: "object",
        properties: {
          name: { type: "string" },
          audit_days: { type: "integer", minimum: 1, maximum: 30 },
        },
      },
    },
  },
};
route(
  "/v1/pairings",
  ["POST"],
  "Create candidate-signed pairing; optional signed SMS policy",
  {
    type: "object",
    required: ["device", "challenge", "proof"],
    properties: {
      device: ref("Device"),
      challenge: { type: "string" },
      proof: { type: "string" },
      forwarding_policy: ref("ForwardingPolicy"),
      policy_proof: { type: "string" },
    },
  },
  true,
);
paths["/v1/pairings"].post.parameters.push({
  name: "x-workspace-id",
  in: "header",
  required: true,
  schema: { type: "string" },
});
route(
  "/v1/pairings/{id}",
  ["GET"],
  "Poll with pairing token; APPROVED includes the public Owner-signed authorization",
  undefined,
  true,
);
paths["/v1/pairings/{id}"].get.responses["200"] = {
  description:
    "Unexpired pairing status. Only APPROVED includes the complete public Owner-signed authorization; the token and its hash are never returned. Polling does not renew the original 60-second session. A stale authorization version is still returned; completion retains its existing conflict checks.",
  content: {
    "application/json": {
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["id", "status", "expires_at"],
        properties: {
          id: { type: "string", pattern: "^[a-zA-Z0-9_-]{1,80}$" },
          status: { type: "string" },
          expires_at: {
            type: "integer",
            description: "Original pairing expiry, UTC Unix seconds",
          },
          forwarding_policy: ref("ForwardingPolicy"),
          forwarding_policy_digest: {
            type: "string",
            pattern: "^[A-Za-z0-9_-]{43}$",
          },
          authorization: ref("Authorization"),
        },
        allOf: [
          {
            if: {
              properties: { status: { const: "APPROVED" } },
              required: ["status"],
            },
            then: { required: ["authorization"] },
            else: { not: { required: ["authorization"] } },
          },
        ],
      },
    },
  },
};
route(
  "/v1/pairings/{id}/complete",
  ["POST"],
  "Activate with private-key proof",
  {
    type: "object",
    required: ["proof"],
    properties: { proof: { type: "string" } },
  },
  true,
);
for (const path of ["/v1/pairings/{id}", "/v1/pairings/{id}/complete"]) {
  Object.values(paths[path]).forEach((op: any) => {
    op.security = [{ PairingToken: [] }];
    op.parameters.push({
      name: "x-workspace-id",
      in: "header",
      required: true,
      schema: { type: "string" },
    });
  });
}
route(
  "/v1/pairings/{id}/approve",
  ["POST"],
  "Approve owner-signed authorization bound to candidate and requested policy",
  {
    type: "object",
    required: ["authorization"],
    properties: { authorization: ref("Authorization") },
  },
);
route("/v1/devices", ["GET"], "List devices and signed authorization history");
route(
  "/v1/devices/{id}",
  ["GET", "PATCH", "DELETE"],
  "Read, rename or revoke device",
);
paths["/v1/devices/{id}"].patch.requestBody = {
  required: true,
  content: {
    "application/json": {
      schema: {
        type: "object",
        required: ["name"],
        properties: { name: { type: "string" } },
      },
    },
  },
};
paths["/v1/devices/{id}"].delete.requestBody = {
  required: true,
  content: {
    "application/json": {
      schema: {
        type: "object",
        required: ["signature"],
        properties: {
          signature: {
            type: "string",
            description:
              "Owner signature over JCS {action:revoke,workspace_id,device_id,version}",
          },
        },
      },
    },
  },
};
route(
  "/v1/channels",
  ["GET", "POST"],
  "List or create channel",
  ref("Channel"),
);
delete paths["/v1/channels"].get.requestBody;
route(
  "/v1/channels/{id}",
  ["GET", "PATCH", "DELETE"],
  "Read, modify or delete channel",
);
paths["/v1/channels/{id}"].patch.requestBody = {
  required: true,
  content: {
    "application/json": {
      schema: { ...z.toJSONSchema(channelSchema), required: [] },
    },
  },
};
route(
  "/v1/channels/{id}/permissions",
  ["PUT"],
  "Replace device authorization with fresh owner-signed version, optionally updated policy",
  {
    type: "object",
    required: ["authorization"],
    properties: {
      authorization: ref("Authorization"),
      forwarding_policy: ref("ForwardingPolicy"),
    },
  },
);
route(
  "/v1/channels/{id}/messages",
  ["POST", "GET"],
  "Publish or pull pending ciphertext",
  ref("Envelope"),
);
delete paths["/v1/channels/{id}/messages"].get.requestBody;
paths["/v1/channels/{id}/messages"].get.parameters.push(
  ...["cursor", "message_id", "limit"].map((name) => ({
    name,
    in: "query",
    schema:
      name === "limit"
        ? { type: "integer", minimum: 1, maximum: 100 }
        : { type: "string" },
  })),
);
route(
  "/v1/messages/{id}",
  ["GET"],
  "Get authenticated device ciphertext and own wrap",
);
route("/v1/messages/{id}/ack", ["POST"], "Idempotent per-device ACK");
route(
  "/v1/events/tickets",
  ["POST"],
  "Issue single-use 30-second WebSocket ticket",
);
route(
  "/v1/events/ws",
  ["GET"],
  "WebSocket upgrade using workspace_id and ticket query parameters",
  undefined,
  true,
);
paths["/v1/events/ws"].get.parameters = [
  {
    name: "workspace_id",
    in: "query",
    required: true,
    schema: { type: "string" },
  },
  { name: "ticket", in: "query", required: true, schema: { type: "string" } },
  {
    name: "channels",
    in: "query",
    schema: {
      type: "string",
      description:
        "Optional comma-separated channel IDs. Default all authorized channels.",
    },
  },
];
paths["/v1/events/ws"].get.responses["101"] = {
  description: "Switching protocols",
};
route("/v1/audit/events", ["GET"], "Read redacted audit events");
paths["/v1/audit/events"].get.parameters.push({
  name: "cursor",
  in: "query",
  schema: { type: "integer" },
});
// Delivery audit metadata is additive; historical v1 rows have no metadata.
const auditId = {
  type: "string",
  pattern: "^[a-zA-Z0-9_-]{1,80}$",
  maxLength: 80,
};
const auditTime = {
  type: "integer",
  minimum: 0,
  maximum: Number.MAX_SAFE_INTEGER,
};
const object = (
  properties: Record<string, unknown>,
  required = Object.keys(properties),
) => ({ type: "object", additionalProperties: false, properties, required });
const messageTime = object({
  message_id: auditId,
  created_at: auditTime,
  expires_at: auditTime,
});
const publishAudit = object({
  channel_id: auditId,
  message_id: auditId,
  created_at: auditTime,
  expires_at: auditTime,
  recipient_ids: { type: "array", minItems: 1, maxItems: 10, items: auditId },
});
const pulledAudit = {
  ...object(
    {
      channel_id: auditId,
      count: { type: "integer", minimum: 1, maximum: 20 },
      messages: {
        type: "array",
        minItems: 1,
        maxItems: 20,
        items: messageTime,
      },
      batch_id: { type: "string", format: "uuid" },
      offset: { type: "integer", minimum: 0, maximum: 80 },
      total_count: { type: "integer", minimum: 21, maximum: 100 },
    },
    ["channel_id", "count", "messages"],
  ),
  dependentRequired: {
    batch_id: ["offset", "total_count"],
    offset: ["batch_id", "total_count"],
    total_count: ["batch_id", "offset"],
  },
};
const emptyAudit = object({
  channel_id: auditId,
  count: { const: 0 },
  messages: { type: "array", maxItems: 0 },
  poll_count: { type: "integer", minimum: 1, maximum: 1000000000 },
  bucket_start: auditTime,
  bucket_seconds: { const: 60 },
  first_poll_at: auditTime,
  last_poll_at: auditTime,
});
const ackAudit = object(
  {
    channel_id: { anyOf: [auditId, { type: "null" }] },
    message_id: auditId,
    duplicate: { type: "boolean" },
    legacy_receipt: { const: true },
  },
  ["channel_id", "message_id", "duplicate"],
);
const auditEvent = object(
  {
    id: { type: "integer", minimum: 1 },
    created_at: auditTime,
    device_id: { type: "string", maxLength: 80 },
    event: { type: "string", maxLength: 64 },
    metadata: { oneOf: [publishAudit, pulledAudit, emptyAudit, ackAudit] },
  },
  ["id", "created_at", "device_id", "event"],
);
paths["/v1/audit/events"].get.responses["200"] = {
  description:
    "At most 100 audit rows. metadata is present only for new delivery events; no historical backfill. Empty-pull rows update in place: re-read active buckets or rescan the window, rather than treating an incremental cursor as a complete poll history. Multi-row nonempty pulls use batch_id/offset/total_count and at most 20 message times per row. Requires existing audit:read; no new grant.",
  content: {
    "application/json": {
      schema: object({
        events: { type: "array", maxItems: 100, items: auditEvent },
      }),
    },
  },
};
route(
  "/v1/metrics",
  ["GET"],
  "Read counters and current queue / socket gauges",
);
const doc = {
  openapi: "3.1.0",
  info: {
    title: "Secure Relay",
    version: "1.0.0",
    description:
      "See docs/protocol.md for exact HTTP Message Signatures profile, recipient commitments and pairing proofs. Unix seconds and Base64URL binary fields.",
  },
  servers: [{ url: "https://safe-message.lihongjie.cn" }],
  paths,
  components: {
    securitySchemes: {
      DeviceSignature: {
        type: "apiKey",
        in: "header",
        name: "Signature",
        description:
          "RFC 9421 constrained profile. Also requires Signature-Input, Content-Digest, X-Workspace-ID and X-Device-ID.",
      },
      Bootstrap: { type: "http", scheme: "bearer" },
      PairingToken: { type: "apiKey", in: "header", name: "X-Pairing-Token" },
    },
    schemas: {
      Device: z.toJSONSchema(deviceSchema),
      Channel: z.toJSONSchema(channelSchema),
      Authorization: z.toJSONSchema(authorizationSchema),
      Envelope: z.toJSONSchema(envelopeSchema),
      ForwardingPolicy: z.toJSONSchema(forwardingPolicySchema),
      Error: {
        type: "object",
        required: ["error"],
        properties: {
          error: {
            type: "object",
            required: ["code", "request_id"],
            properties: {
              code: { type: "string" },
              request_id: { type: "string" },
            },
          },
        },
      },
    },
  },
};
await writeFile("docs/openapi.json", JSON.stringify(doc, null, 2) + "\n");
