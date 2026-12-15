import { Hono } from "hono";
import { DurableObject } from "cloudflare:workers";
import { z } from "zod";
import { schema } from "./storage/schema";
import { schemaV2 } from "./storage/schema-v2";
import { publishMetadata, pullMetadata } from "./observability/delivery-audit";
import {
  b64,
  canonicalize,
  components,
  hash,
  signatureBase,
  verify,
} from "./security/crypto";
import {
  forwardingPolicySchema,
  authorizationSchema,
  channelSchema,
  deviceSchema,
  envelopeSchema,
} from "./protocol";
interface Env {
  WORKSPACES: DurableObjectNamespace<Workspace>;
  BOOTSTRAP_TOKEN: string;
  EDGE_LIMITER: RateLimit;
  REGISTRY: DurableObjectNamespace<BootstrapRegistry>;
}
class Failure extends Error {
  constructor(
    public status: number,
    public code: string,
  ) {
    super(code);
  }
}
function fail(s: number, c: string): never {
  throw new Failure(s, c);
}
const now = () => Math.floor(Date.now() / 1000);
const app = new Hono<{ Bindings: Env }>();
app.all("*", async (c) => {
  const requestId = crypto.randomUUID();
  try {
    const u = new URL(c.req.url);
    if (u.pathname === "/healthz")
      return c.json({ status: "ok", request_id: requestId });
    if (u.pathname === "/v1/version")
      return c.json({ version: 1, service: "secure-relay" });
    if (
      c.req.header("cf-connecting-ip") &&
      !(
        await c.env.EDGE_LIMITER.limit({
          key: "ip:" + c.req.header("cf-connecting-ip"),
        })
      ).success
    )
      fail(429, "RATE_LIMITED");
    if (!u.pathname.startsWith("/v1/")) fail(404, "NOT_FOUND");
    if (
      c.req.method !== "GET" &&
      c.req.method !== "DELETE" &&
      c.req.method !== "POST" &&
      c.req.method !== "PUT" &&
      c.req.method !== "PATCH"
    )
      fail(405, "METHOD_NOT_ALLOWED");
    let body = "";
    if (c.req.raw.body) {
      const reader = c.req.raw.body.getReader();
      const chunks: Uint8Array[] = [];
      let size = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > 16384) {
          await reader.cancel();
          fail(413, "BODY_TOO_LARGE");
        }
        chunks.push(value);
      }
      const all = new Uint8Array(size);
      let offset = 0;
      for (const chunk of chunks) {
        all.set(chunk, offset);
        offset += chunk.length;
      }
      body = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(
        all,
      );
    }
    let wid = c.req.header("x-workspace-id");
    if (u.pathname === "/v1/events/ws")
      wid = u.searchParams.get("workspace_id") ?? wid;
    if (u.pathname === "/v1/workspaces" && c.req.method === "POST") {
      if (
        !c.env.BOOTSTRAP_TOKEN ||
        c.req.header("authorization") !== `Bearer ${c.env.BOOTSTRAP_TOKEN}`
      )
        fail(401, "BOOTSTRAP_DENIED");
      let init: Data;
      try {
        init = z.record(z.string(), z.unknown()).parse(JSON.parse(body));
      } catch {
        fail(400, "INVALID_JSON");
      }
      wid = z
        .string()
        .regex(/^[a-zA-Z0-9_-]{1,80}$/)
        .parse(init.workspace_id ?? "primary");
      if (
        !(await c.env.REGISTRY.get(
          c.env.REGISTRY.idFromName("registry"),
        ).reserve(await hash(c.env.BOOTSTRAP_TOKEN), wid))
      )
        fail(401, "BOOTSTRAP_CONSUMED");
    }
    const match = u.pathname.match(/^\/v1\/workspaces\/([^/]+)$/);
    if (match) {
      if (wid !== match[1]) fail(404, "NOT_FOUND");
    }
    if (!wid || !/^[a-zA-Z0-9_-]{1,80}$/.test(wid))
      fail(400, "WORKSPACE_REQUIRED");
    if (
      !(await c.env.REGISTRY.get(
        c.env.REGISTRY.idFromName("registry"),
      ).contains(wid))
    )
      fail(404, "NOT_FOUND");
    const headers = new Headers(c.req.raw.headers);
    headers.delete("authorization");
    headers.set("x-request-id", requestId);
    headers.set("x-workspace-id", wid);
    if (u.pathname === "/v1/workspaces" && c.req.method === "POST")
      headers.set("x-bootstrap", "1");
    else headers.delete("x-bootstrap");
    const result = await c.env.WORKSPACES.get(
      c.env.WORKSPACES.idFromName(wid),
    ).fetch(
      new Request(c.req.url, {
        method: c.req.method,
        headers,
        body: body || undefined,
      }),
    );
    if (result.status === 101) return result;
    const response = new Response(result.body, result);
    response.headers.set("x-request-id", requestId);
    response.headers.set("cache-control", "no-store");
    response.headers.set("x-content-type-options", "nosniff");
    return response;
  } catch (e) {
    const f =
      e instanceof Failure
        ? e
        : e instanceof z.ZodError
          ? new Failure(400, "INVALID_PARAMETERS")
          : new Failure(500, "INTERNAL_ERROR");
    return c.json(
      { error: { code: f.code, request_id: requestId } },
      f.status as 400,
    );
  }
});
export default app;
type Data = Record<string, any>;
export class Workspace extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.storage.transactionSync(() => {
      ctx.storage.sql.exec(
        "CREATE TABLE IF NOT EXISTS migrations(version INTEGER PRIMARY KEY)",
      );
      if (
        !ctx.storage.sql
          .exec("SELECT 1 FROM migrations WHERE version=1")
          .toArray().length
      )
        ctx.storage.sql.exec(schema);
      if (
        !ctx.storage.sql
          .exec("SELECT 1 FROM migrations WHERE version=2")
          .toArray().length
      )
        ctx.storage.sql.exec(schemaV2);
    });
  }
  sql(query: string, ...args: (string | number | null)[]) {
    return this.ctx.storage.sql.exec(query, ...args).toArray() as Data[];
  }
  get(table: string, id: string): Data | undefined {
    const row = this.sql(`SELECT data FROM ${table} WHERE id=?`, id)[0];
    return row ? JSON.parse(row.data) : undefined;
  }
  put(table: string, id: string, data: Data) {
    this.sql(
      `INSERT OR REPLACE INTO ${table}(id,data) VALUES(?,?)`,
      id,
      JSON.stringify(data),
    );
  }
  ws() {
    const row = this.sql("SELECT data FROM workspace")[0];
    return row ? JSON.parse(row.data) : undefined;
  }
  audit(event: string, device = "", metadata?: Record<string, unknown>) {
    if (["signature.failed", "replay.blocked", "rate_limited"].includes(event))
      this.metric("security." + event);
    this.sql(
      "INSERT INTO audit_events(created_at,device_id,event,metadata) VALUES(?,?,?,?)",
      now(),
      device,
      event,
      metadata === undefined ? null : JSON.stringify(metadata),
    );
  }
  limit(id: string, max = 60) {
    const t = now();
    const row = this.sql("SELECT * FROM rate_limits WHERE id=?", id)[0];
    if (row && row.expires_at > t) {
      if (row.count >= max) fail(429, "RATE_LIMITED");
      this.sql("UPDATE rate_limits SET count=count+1 WHERE id=?", id);
    } else
      this.sql("INSERT OR REPLACE INTO rate_limits VALUES(?,1,?)", id, t + 60);
  }
  permit(d: Data, permission: string, channel?: string) {
    if (d.id === this.ws().owner_id) return;
    if (
      !d.authorization ||
      (d.authorization.expires_at !== 0 &&
        d.authorization.expires_at <= now()) ||
      !d.authorization.permissions.includes(permission)
    )
      fail(403, "FORBIDDEN");
    if (channel && !d.authorization.channels[channel]?.includes(permission))
      fail(403, "FORBIDDEN");
  }
  async auth(r: Request, body: string) {
    const d = this.get("devices", r.headers.get("x-device-id") || "");
    if (!d || d.status !== "ACTIVE") fail(401, "AUTH_FAILED");
    const si = r.headers.get("signature-input") || "";
    const m = si.match(
      /^sig1=(\([^)]*\);created=(\d+);expires=(\d+);nonce="([A-Za-z0-9_-]{16,128})";keyid="([A-Za-z0-9_-]{1,80})";alg="ed25519")$/,
    );
    if (!m || !m[1].startsWith(components + ";")) {
      this.audit("signature.failed", d.id);
      fail(401, "SIGNATURE_INVALID");
    }
    const t = now(),
      created = Number(m[2]),
      expires = Number(m[3]);
    if (
      created > t + 30 ||
      created < t - 30 ||
      expires < t ||
      expires > created + 30 ||
      expires < created ||
      m[5] !== d.key_id
    )
      fail(401, "SIGNATURE_EXPIRED");
    const digest =
      "sha-256=:" +
      (await hash(body)).replaceAll("-", "+").replaceAll("_", "/") +
      "=:";
    const sig = r.headers.get("signature")?.match(/^sig1=:([A-Za-z0-9+/=]+):$/);
    if (
      r.headers.get("content-digest") !== digest ||
      !sig ||
      !(await verify(
        d.signing_key,
        b64(Uint8Array.from(atob(sig[1]), (c) => c.charCodeAt(0))),
        signatureBase(r, digest, m[1]),
      ))
    ) {
      this.audit("signature.failed", d.id);
      fail(401, "SIGNATURE_INVALID");
    }
    // Re-read after asynchronous verification: revocation may have committed while verifying.
    const current = this.get("devices", d.id);
    if (!current || current.status !== "ACTIVE") fail(401, "AUTH_FAILED");
    if (
      this.sql("SELECT 1 FROM nonces WHERE device_id=? AND nonce=?", d.id, m[4])
        .length
    ) {
      this.audit("replay.blocked", d.id);
      fail(409, "REPLAY");
    }
    try {
      this.limit(d.id);
    } catch (e) {
      this.audit("rate_limited", d.id);
      throw e;
    }
    this.sql("INSERT INTO nonces VALUES(?,?,?)", d.id, m[4], t + 120);
    return current;
  }
  async fetch(r: Request) {
    let status = 200;
    let output: any;
    const rid = r.headers.get("x-request-id"),
      started = Date.now();
    this.metric("api.requests");
    try {
      const u = new URL(r.url),
        p = u.pathname,
        method = r.method,
        body = await r.text();
      let input: Data = {};
      if (body) {
        try {
          input = z.record(z.string(), z.unknown()).parse(JSON.parse(body));
        } catch {
          fail(400, "INVALID_JSON");
        }
      }
      if (
        p === "/v1/workspaces" &&
        method === "POST" &&
        r.headers.get("x-bootstrap") === "1"
      ) {
        const d = deviceSchema.parse(input.owner);
        if (this.ws()) fail(409, "ALREADY_INITIALIZED");
        const w = {
          id: r.headers.get("x-workspace-id") || "primary",
          name: z.string().min(1).max(100).parse(input.name),
          owner_id: d.id,
          authorization_version: 1,
          status: "ACTIVE",
          created_at: now(),
          audit_days: 7,
        };
        if (
          !(await verify(
            d.signing_key,
            input.proof,
            canonicalize({
              action: "initialize",
              workspace_id: w.id,
              name: w.name,
              owner: d,
            }),
          ))
        )
          fail(401, "PROOF_INVALID");
        if (this.ws()) fail(409, "ALREADY_INITIALIZED");
        this.ctx.storage.transactionSync(() => {
          this.put("workspace", w.id, w);
          this.put("devices", d.id, { ...d, status: "ACTIVE" });
          this.sql(
            "INSERT INTO device_keys VALUES(?,?,?)",
            d.id,
            d.key_id,
            JSON.stringify(d),
          );
          this.audit("workspace.created", d.id);
        });
        output = w;
        status = 201;
      } else {
        const w = this.ws();
        if (!w || w.status !== "ACTIVE") fail(404, "NOT_FOUND");
        if (p === "/v1/events/ws" && method === "GET")
          return await this.upgrade(r, u);
        let d: Data;
        if (p === "/v1/pairings" && method === "POST") {
          this.limit("pairing", 10);
          const candidate = deviceSchema.parse(input.device);
          if (this.get("devices", candidate.id)) fail(409, "DEVICE_EXISTS");
          const challenge = z
            .string()
            .regex(/^[A-Za-z0-9_-]{32,128}$/)
            .parse(input.challenge);
          if (
            !(await verify(
              candidate.signing_key,
              input.proof,
              canonicalize({
                action: "pair",
                workspace_id: w.id,
                device: candidate,
                challenge,
              }),
            ))
          )
            fail(401, "PROOF_INVALID");
          const forwarding_policy =
            input.forwarding_policy === undefined
              ? undefined
              : forwardingPolicySchema.parse(input.forwarding_policy);
          if (
            forwarding_policy &&
            !(await verify(
              candidate.signing_key,
              input.policy_proof,
              canonicalize({
                action: "request-forwarding",
                workspace_id: w.id,
                challenge,
                forwarding_policy,
              }),
            ))
          )
            fail(401, "POLICY_PROOF_INVALID");
          const forwarding_policy_digest = forwarding_policy
            ? await hash(canonicalize(forwarding_policy))
            : undefined;
          const id = crypto.randomUUID(),
            token = b64(crypto.getRandomValues(new Uint8Array(32)));
          const data = {
            id,
            device: candidate,
            challenge,
            forwarding_policy,
            forwarding_policy_digest,
            token_hash: await hash(token),
            status: "PENDING",
            expires_at: now() + 60,
          };
          if (
            this.sql("SELECT count(*) AS n FROM pairing_sessions").at(0)!.n >=
            20
          )
            fail(429, "PAIRING_QUOTA");
          this.sql(
            "INSERT INTO pairing_sessions VALUES(?,?,?)",
            id,
            data.expires_at,
            JSON.stringify(data),
          );
          this.audit("pairing.created", candidate.id);
          output = {
            ...data,
            token_hash: undefined,
            pairing_token: token,
            workspace_id: w.id,
            server: u.origin,
            version: 1,
          };
          status = 201;
        } else if (
          /^\/v1\/pairings\/[^/]+(?:\/complete)?$/.test(p) &&
          (method === "GET" || (method === "POST" && p.endsWith("/complete")))
        ) {
          const id = p.split("/")[3],
            pair = this.get("pairing_sessions", id);
          if (!pair || pair.expires_at <= now()) fail(404, "NOT_FOUND");
          if (
            (await hash(r.headers.get("x-pairing-token") || "")) !==
            pair.token_hash
          )
            fail(401, "PAIRING_DENIED");
          if (method === "GET") {
            // Hash verification yields: re-read so expiry/deletion during it cannot expose a stale session.
            const current = this.get("pairing_sessions", id);
            if (!current || current.expires_at <= now()) fail(404, "NOT_FOUND");
            output = {
              id,
              status: current.status,
              expires_at: current.expires_at,
              forwarding_policy: current.forwarding_policy,
              forwarding_policy_digest: current.forwarding_policy_digest,
              ...(current.status === "APPROVED"
                ? { authorization: current.authorization }
                : {}),
            };
          } else {
            if (
              pair.status !== "APPROVED" ||
              !(await verify(
                pair.device.signing_key,
                input.proof,
                canonicalize({
                  action: "complete",
                  workspace_id: w.id,
                  pairing_id: id,
                  challenge: pair.challenge,
                  authorization: pair.authorization,
                }),
              ))
            )
              fail(401, "PROOF_INVALID");
            this.ctx.storage.transactionSync(() => {
              const live = this.get("pairing_sessions", id);
              if (
                !live ||
                live.status !== "APPROVED" ||
                live.expires_at <= now() ||
                this.get("devices", pair.device.id)
              )
                fail(409, "PAIRING_CONFLICT");
              if (
                this.ws()?.authorization_version !== pair.authorization.version
              )
                fail(409, "AUTHORIZATION_STALE");
              // Revoked identities remain as tombstones; only non-revoked devices use slots.
              if (
                this.sql(
                  "SELECT count(*) AS n FROM devices WHERE json_extract(data, '$.status') IS NOT 'REVOKED'",
                ).at(0)!.n >= 20
              )
                fail(429, "DEVICE_QUOTA");
              this.put("devices", pair.device.id, {
                ...pair.device,
                status: "ACTIVE",
                authorization: pair.authorization,
                forwarding_policy: pair.forwarding_policy,
              });
              this.sql(
                "INSERT INTO device_keys VALUES(?,?,?)",
                pair.device.id,
                pair.device.key_id,
                JSON.stringify(pair.device),
              );
              this.sql("DELETE FROM pairing_sessions WHERE id=?", id);
              this.audit("device.activated", pair.device.id);
            });
            output = { status: "ACTIVE" };
          }
        } else {
          d = await this.auth(r, body); // No awaits occur between the replay insertion and synchronous business writes except explicit signature verification paths.
          output = await this.route(r, u, input, d, w);
        }
      }
      this.metric("api.duration_ms", Date.now() - started);
      await this.schedule();
      return Response.json(output ?? { ok: true }, { status });
    } catch (e) {
      this.metric("api.failures");
      this.metric("api.duration_ms", Date.now() - started);
      await this.schedule();
      const f =
        e instanceof Failure
          ? e
          : e instanceof z.ZodError
            ? new Failure(400, "INVALID_PARAMETERS")
            : new Failure(500, "INTERNAL_ERROR");
      return Response.json(
        { error: { code: f.code, request_id: rid } },
        { status: f.status },
      );
    }
  }
  async route(r: Request, u: URL, input: Data, d: Data, w: Data): Promise<any> {
    const p = u.pathname,
      method = r.method,
      parts = p.split("/"),
      id = parts[3];
    if (p === `/v1/workspaces/${w.id}`) {
      this.permit(d, "workspace:manage");
      if (method === "GET") return w;
      if (method === "PATCH") {
        w.name = z
          .string()
          .min(1)
          .max(100)
          .parse(input.name ?? w.name);
        w.audit_days = z
          .number()
          .int()
          .min(1)
          .max(30)
          .parse(input.audit_days ?? w.audit_days);
        this.put("workspace", w.id, w);
        this.audit("workspace.updated", d.id);
        return w;
      }
      if (method === "DELETE") {
        w.status = "DELETED";
        this.put("workspace", w.id, w);
        for (const table of [
          "messages",
          "message_recipients",
          "deliveries",
          "pairing_sessions",
          "connection_tickets",
          "devices",
          "device_keys",
          "device_authorizations",
          "channels",
          "channel_permissions",
          "nonces",
          "ack_receipts",
          "ack_audit_context",
          "message_ids",
        ])
          this.sql(`DELETE FROM ${table}`);
        for (const s of this.ctx.getWebSockets())
          s.close(1008, "Workspace deleted");
        this.audit("workspace.deleted", d.id);
        return { ok: true };
      }
    }
    if (p === "/v1/devices" || p === `/v1/devices/${id}`) {
      this.permit(d, method === "DELETE" ? "device:revoke" : "device:read");
      if (method === "GET") {
        if (id) {
          const device = this.get("devices", id);
          if (!device) fail(404, "NOT_FOUND");
          return device;
        }
        return {
          devices: this.sql("SELECT data FROM devices").map((x) =>
            JSON.parse(x.data),
          ),
          authorization_version: w.authorization_version,
          authorizations: this.sql(
            "SELECT data FROM device_authorizations ORDER BY version",
          ).map((x) => JSON.parse(x.data)),
        };
      }
      if (method === "PATCH") {
        this.permit(d, "workspace:manage");
        const device = this.get("devices", id);
        if (!device) fail(404, "NOT_FOUND");
        device.name = z
          .string()
          .min(1)
          .max(100)
          .parse(input.name ?? device.name);
        if (input.status !== undefined && input.status !== device.status) {
          const status = z.enum(["ACTIVE", "SUSPENDED"]).parse(input.status);
          if (id === w.owner_id || device.status === "REVOKED")
            fail(409, "DEVICE_STATE_CONFLICT");
          const record = {
            action: status === "SUSPENDED" ? "suspend" : "resume",
            workspace_id: w.id,
            device_id: id,
            version: w.authorization_version + 1,
          };
          if (
            !(await verify(
              this.get("devices", w.owner_id)!.signing_key,
              input.signature,
              canonicalize(record),
            ))
          )
            fail(401, "OWNER_SIGNATURE_INVALID");
          this.assertLive(d, w);
          this.ctx.storage.transactionSync(() => {
            device.status = status;
            w.authorization_version++;
            this.put("workspace", w.id, w);
            this.sql(
              "INSERT INTO device_authorizations VALUES(?,?)",
              w.authorization_version,
              JSON.stringify({ ...record, signature: input.signature }),
            );
            this.put("devices", id, device);
            this.sql("DELETE FROM connection_tickets WHERE device_id=?", id);
            this.audit("device." + record.action, d.id);
          });
          if (status === "SUSPENDED")
            for (const socket of this.ctx.getWebSockets())
              if (socket.deserializeAttachment()?.device_id === id)
                socket.close(1008, "Suspended");
          this.broadcast("authorization.updated", {
            authorization_version: w.authorization_version,
          });
          return device;
        }
        this.audit("device.updated", d.id);
        this.put("devices", id, device);
        return device;
      }
      if (method === "DELETE") {
        if (id === w.owner_id) fail(409, "OWNER_REQUIRED");
        const device = this.get("devices", id);
        if (!device) fail(404, "NOT_FOUND");
        const record = {
          action: "revoke",
          workspace_id: w.id,
          device_id: id,
          version: w.authorization_version + 1,
        };
        if (
          !(await verify(
            this.get("devices", w.owner_id)!.signing_key,
            input.signature,
            canonicalize(record),
          ))
        )
          fail(401, "OWNER_SIGNATURE_INVALID");
        this.assertLive(d, w);
        this.ctx.storage.transactionSync(() => {
          device.status = "REVOKED";
          this.put("devices", id, device);
          w.authorization_version++;
          this.put("workspace", w.id, w);
          this.sql(
            "INSERT INTO device_authorizations VALUES(?,?)",
            w.authorization_version,
            JSON.stringify({ ...record, signature: input.signature }),
          );
          this.sql("DELETE FROM deliveries WHERE device_id=?", id);
          this.sql("DELETE FROM message_recipients WHERE device_id=?", id);
          this.sql("DELETE FROM connection_tickets WHERE device_id=?", id);
          this.collect();
          this.audit("device.revoked", d.id);
        });
        for (const s of this.ctx.getWebSockets()) {
          if (s.deserializeAttachment()?.device_id === id) {
            try {
              s.send(JSON.stringify({ type: "device.revoked", device_id: id }));
            } catch {
              /* A disconnected device must not interrupt revocation of other sockets. */
            } finally {
              try {
                s.close(1008, "Revoked");
              } catch {}
            }
          }
        }
        this.broadcast("authorization.updated", {
          authorization_version: w.authorization_version,
        });
        return { ok: true };
      }
    }
    if (p.match(/^\/v1\/pairings\/[^/]+\/approve$/) && method === "POST") {
      this.permit(d, "device:approve");
      const pair = this.get("pairing_sessions", id);
      if (!pair || pair.expires_at <= now() || pair.status !== "PENDING")
        fail(404, "NOT_FOUND");
      const a = authorizationSchema.parse(input.authorization);
      const { signature, ...unsigned } = a;
      if (a.forwarding_policy_digest !== pair.forwarding_policy_digest)
        fail(422, "POLICY_DIGEST_MISMATCH");
      if (
        a.version !== w.authorization_version + 1 ||
        a.workspace_id !== w.id ||
        a.device_id !== pair.device.id ||
        a.signing_key !== pair.device.signing_key ||
        a.encryption_key !== pair.device.encryption_key ||
        a.key_id !== pair.device.key_id ||
        (a.expires_at !== 0 &&
          (a.expires_at <= now() || a.expires_at > now() + 86400 * 7))
      )
        fail(422, "AUTHORIZATION_INVALID");
      if (
        !(await verify(
          this.get("devices", w.owner_id)!.signing_key,
          signature,
          canonicalize(unsigned),
        ))
      )
        fail(401, "OWNER_SIGNATURE_INVALID");
      this.assertLive(d, w);
      const live = this.get("pairing_sessions", id);
      if (!live || live.status !== "PENDING" || live.expires_at <= now())
        fail(409, "PAIRING_CONFLICT");
      this.ctx.storage.transactionSync(() => {
        pair.status = "APPROVED";
        pair.authorization = a;
        this.sql(
          "UPDATE pairing_sessions SET data=? WHERE id=?",
          JSON.stringify(pair),
          id,
        );
        w.authorization_version = a.version;
        this.put("workspace", w.id, w);
        this.sql(
          "INSERT INTO device_authorizations VALUES(?,?)",
          a.version,
          JSON.stringify(a),
        );
        this.audit("device.approved", d.id);
      });
      this.broadcast("authorization.updated", {
        authorization_version: a.version,
      });
      return { ok: true };
    }
    if (
      parts[2] === "channels" &&
      (parts.length === 3 ||
        parts.length === 4 ||
        (parts.length === 5 && parts[4] === "permissions" && method === "PUT"))
    ) {
      this.permit(d, "channel:manage");
      if (method === "GET") {
        if (id) {
          const c = this.get("channels", id);
          if (!c) fail(404, "NOT_FOUND");
          return c;
        }
        return {
          channels: this.sql("SELECT data FROM channels").map((x) =>
            JSON.parse(x.data),
          ),
        };
      }
      if (method === "POST" && p === "/v1/channels") {
        const c = channelSchema.parse(input);
        if (
          this.get("channels", c.id) ||
          this.sql("SELECT 1 FROM channels WHERE name=?", c.name).length
        )
          fail(409, "CHANNEL_EXISTS");
        if (this.sql("SELECT count(*) AS n FROM channels")[0].n >= 20)
          fail(429, "CHANNEL_QUOTA");
        this.sql(
          "INSERT INTO channels VALUES(?,?,?)",
          c.id,
          c.name,
          JSON.stringify(c),
        );
        this.audit("channel.created", d.id);
        return c;
      }
      const c = this.get("channels", id);
      if (!c) fail(404, "NOT_FOUND");
      if (method === "PATCH") {
        const next = channelSchema.parse({ ...c, ...input, id: c.id });
        if (
          this.sql(
            "SELECT 1 FROM channels WHERE name=? AND id<>?",
            next.name,
            id,
          ).length
        )
          fail(409, "CHANNEL_EXISTS");
        this.sql(
          "UPDATE channels SET name=?,data=? WHERE id=?",
          next.name,
          JSON.stringify(next),
          id,
        );
        this.audit("channel.updated", d.id);
        this.broadcast("channel.updated", { channel_id: id }, id);
        return next;
      }
      if (method === "DELETE") {
        this.ctx.storage.transactionSync(() => {
          for (const m of this.sql(
            "SELECT id FROM messages WHERE channel_id=?",
            id,
          ))
            this.deleteMessage(m.id);
          this.sql("DELETE FROM channels WHERE id=?", id);
          this.sql("DELETE FROM channel_permissions WHERE channel_id=?", id);
          this.audit("channel.deleted", d.id);
        });
        this.broadcast("channel.updated", { channel_id: id }, id);
        return { ok: true };
      }
      if (method === "PUT" && p.endsWith("/permissions")) {
        const a = authorizationSchema.parse(input.authorization);
        const updatedPolicy =
          input.forwarding_policy === undefined
            ? undefined
            : forwardingPolicySchema.parse(input.forwarding_policy);
        if (
          updatedPolicy &&
          (await hash(canonicalize(updatedPolicy))) !==
            a.forwarding_policy_digest
        )
          fail(422, "POLICY_DIGEST_MISMATCH");
        const target = this.get("devices", a.device_id);
        const { signature, ...unsigned } = a;
        if (
          !target ||
          target.status !== "ACTIVE" ||
          a.device_id === w.owner_id ||
          a.version !== w.authorization_version + 1 ||
          a.workspace_id !== w.id ||
          a.signing_key !== target.signing_key ||
          a.encryption_key !== target.encryption_key ||
          a.key_id !== target.key_id ||
          (a.expires_at !== 0 &&
            (a.expires_at <= now() || a.expires_at > now() + 604800))
        )
          fail(422, "AUTHORIZATION_INVALID");
        if (
          !(await verify(
            this.get("devices", w.owner_id)!.signing_key,
            signature,
            canonicalize(unsigned),
          ))
        )
          fail(401, "OWNER_SIGNATURE_INVALID");
        this.assertLive(d, w);
        this.ctx.storage.transactionSync(() => {
          if (
            !updatedPolicy &&
            a.forwarding_policy_digest !==
              target.authorization?.forwarding_policy_digest
          )
            fail(422, "POLICY_REQUIRED");
          if (updatedPolicy) target.forwarding_policy = updatedPolicy;
          target.authorization = a;
          this.put("devices", target.id, target);
          w.authorization_version = a.version;
          this.put("workspace", w.id, w);
          this.sql(
            "INSERT INTO device_authorizations VALUES(?,?)",
            a.version,
            JSON.stringify(a),
          );
          for (const [channel_id, grants] of Object.entries(a.channels))
            this.sql(
              "INSERT OR REPLACE INTO channel_permissions VALUES(?,?,?)",
              channel_id,
              target.id,
              JSON.stringify(grants),
            );
          this.audit("authorization.updated", d.id);
        });
        this.broadcast("authorization.updated", {
          authorization_version: a.version,
        });
        return { ok: true };
      }
    }
    if (
      parts[2] === "channels" &&
      parts[4] === "messages" &&
      parts.length === 5
    ) {
      const c = this.get("channels", id);
      if (!c) fail(404, "NOT_FOUND");
      this.permit(
        d,
        method === "POST" ? "message:publish" : "message:consume",
        id,
      );
      if (method === "POST") {
        if (!c.enabled) fail(409, "CHANNEL_DISABLED");
        const e = envelopeSchema.parse(input);
        if (new TextEncoder().encode(JSON.stringify(input)).length > c.max_size)
          fail(413, "MESSAGE_TOO_LARGE");
        if (
          e.workspace_id !== w.id ||
          e.channel_id !== id ||
          e.sender_id !== d.id ||
          e.sender_key_id !== d.key_id ||
          e.authorization_version !== w.authorization_version ||
          e.created_at > now() + 30 ||
          e.created_at < now() - 300 ||
          e.expires_at <= now() ||
          e.expires_at <= e.created_at ||
          e.expires_at - e.created_at > c.ttl
        )
          fail(422, "ENVELOPE_INVALID");
        const { signature, ...unsigned } = e;
        const commitments = await Promise.all(
          e.recipients.map(async (recipient) => ({
            device_id: recipient.device_id,
            digest: await hash(canonicalize(recipient)),
          })),
        );
        const signed = { ...unsigned, recipients: commitments };
        if (!(await verify(d.signing_key, signature, canonicalize(signed))))
          fail(422, "ENVELOPE_SIGNATURE_INVALID");
        this.assertLive(d, w);
        this.permit(this.get("devices", d.id)!, "message:publish", id);
        const digest = await hash(canonicalize(e));
        this.assertLive(d, w);
        if (e.expires_at <= now()) fail(422, "MESSAGE_EXPIRED");
        return this.ctx.storage.transactionSync(() => {
          const seen = this.sql(
            "SELECT digest FROM message_ids WHERE id=?",
            e.message_id,
          )[0];
          if (seen) {
            if (seen.digest !== digest) fail(409, "MESSAGE_CONFLICT");
            this.audit("message.publish.duplicate", d.id, publishMetadata(e));
            return { message_id: e.message_id, duplicate: true };
          }
          const currentChannel = this.get("channels", id);
          if (!currentChannel?.enabled) fail(409, "CHANNEL_DISABLED");
          if (
            e.expires_at - e.created_at > currentChannel.ttl ||
            new TextEncoder().encode(JSON.stringify(e)).length >
              currentChannel.max_size
          )
            fail(422, "CHANNEL_POLICY_CHANGED");
          if (
            this.sql(
              "SELECT count(*) AS n FROM messages WHERE expires_at>?",
              now(),
            )[0].n >= 1000 ||
            this.sql(
              "SELECT count(*) AS n FROM messages WHERE channel_id=? AND expires_at>?",
              id,
              now(),
            )[0].n >= currentChannel.max_pending
          )
            fail(429, "MESSAGE_QUOTA");
          const targets = new Set<string>();
          for (const recipient of e.recipients) {
            if (targets.has(recipient.device_id))
              fail(422, "DUPLICATE_RECIPIENT");
            targets.add(recipient.device_id);
            const target = this.get("devices", recipient.device_id);
            if (
              !target ||
              target.status !== "ACTIVE" ||
              target.key_id !== recipient.key_id
            )
              fail(422, "RECIPIENT_INVALID");
            this.permit(target, "message:consume", id);
          }
          this.sql(
            "INSERT INTO messages VALUES(?,?,?,?,?)",
            e.message_id,
            id,
            e.expires_at,
            digest,
            JSON.stringify({ ...e, recipient_commitments: commitments }),
          );
          this.sql(
            "INSERT INTO message_ids VALUES(?,?,?)",
            e.message_id,
            digest,
            e.expires_at + 300,
          );
          for (const recipient of e.recipients) {
            this.sql(
              "INSERT INTO message_recipients VALUES(?,?,?)",
              e.message_id,
              recipient.device_id,
              JSON.stringify(recipient),
            );
            this.sql(
              "INSERT INTO deliveries VALUES(?,?,?,?)",
              e.message_id,
              recipient.device_id,
              id,
              "PENDING",
            );
          }
          this.audit("message.published", d.id, publishMetadata(e));
          this.metric("messages.published");
          // Notifications are scheduled after persistence using the storage output gate.
          if (c.realtime)
            this.broadcast(
              "message.available",
              { message_id: e.message_id, channel_id: id },
              id,
              targets,
            );
          return { message_id: e.message_id, duplicate: false };
        });
      }
      if (method === "GET") return this.pull(d, id, u);
    }
    if (
      parts[2] === "messages" &&
      id &&
      (parts.length === 4 || (parts.length === 5 && parts[4] === "ack"))
    ) {
      const row = this.sql(
        "SELECT m.* FROM messages m JOIN deliveries d ON m.id=d.message_id WHERE m.id=? AND d.device_id=?",
        id,
        d.id,
      )[0];
      if (!row || row.expires_at <= now()) {
        if (
          method === "POST" &&
          p.endsWith("/ack") &&
          this.sql(
            "SELECT 1 FROM ack_receipts WHERE message_id=? AND device_id=? AND expires_at>?",
            id,
            d.id,
            now(),
          ).length
        ) {
          this.permit(d, "message:ack");
          const receipt = this.sql(
            "SELECT channel_id FROM ack_audit_context WHERE message_id=? AND device_id=?",
            id,
            d.id,
          )[0];
          this.audit("message.acknowledged", d.id, {
            channel_id: receipt?.channel_id ?? null,
            message_id: id,
            duplicate: true,
            ...(receipt?.channel_id == null ? { legacy_receipt: true } : {}),
          });
          return { ok: true };
        }
        fail(404, "NOT_FOUND");
      }
      this.permit(
        d,
        p.endsWith("/ack") ? "message:ack" : "message:consume",
        row.channel_id,
      );
      if (method === "POST" && p.endsWith("/ack")) {
        this.ctx.storage.transactionSync(() => {
          const duplicate =
            this.sql(
              "SELECT status FROM deliveries WHERE message_id=? AND device_id=?",
              id,
              d.id,
            )[0].status === "ACKED";
          this.sql(
            "UPDATE deliveries SET status='ACKED' WHERE message_id=? AND device_id=?",
            id,
            d.id,
          );
          this.sql(
            "INSERT OR REPLACE INTO ack_receipts(message_id,device_id,expires_at) VALUES(?,?,?)",
            id,
            d.id,
            row.expires_at + 300,
          );
          this.sql(
            "INSERT OR REPLACE INTO ack_audit_context VALUES(?,?,?,?)",
            id,
            d.id,
            row.channel_id,
            row.expires_at + 300,
          );
          this.collect();
          this.audit("message.acknowledged", d.id, {
            channel_id: row.channel_id,
            message_id: id,
            duplicate,
          });
          this.metric("deliveries.acked");
        });
        return { ok: true };
      }
      if (method === "GET") {
        if (
          this.sql(
            "SELECT 1 FROM deliveries WHERE message_id=? AND device_id=? AND status='ACKED'",
            id,
            d.id,
          ).length
        )
          fail(404, "NOT_FOUND");
        this.sql(
          "UPDATE deliveries SET status='DELIVERED' WHERE message_id=? AND device_id=?",
          id,
          d.id,
        );
        this.auditPull("message.fetched", d.id, row.channel_id, [
          row as { id: string; data: string },
        ]);
        return this.view(row, d.id);
      }
    }
    if (p === "/v1/events/tickets" && method === "POST") {
      this.permit(d, "event:subscribe");
      const token = b64(crypto.getRandomValues(new Uint8Array(32)));
      const digest = await hash(token);
      this.assertLive(d, w);
      if (
        this.sql(
          "SELECT count(*) AS n FROM connection_tickets WHERE device_id=? AND expires_at>?",
          d.id,
          now(),
        )[0].n >= 3
      )
        fail(429, "TICKET_QUOTA");
      this.sql(
        "INSERT INTO connection_tickets VALUES(?,?,?)",
        digest,
        d.id,
        now() + 30,
      );
      return { ticket: token, expires_at: now() + 30 };
    }
    if (p === "/v1/metrics" && method === "GET") {
      this.permit(d, "audit:read");
      return {
        counters: this.sql("SELECT * FROM metrics"),
        pending_messages: this.sql(
          "SELECT count(*) AS n FROM messages WHERE expires_at>?",
          now(),
        )[0].n,
        websocket_connections: this.ctx.getWebSockets().length,
      };
    }
    if (p === "/v1/audit/events" && method === "GET") {
      this.permit(d, "audit:read");
      return {
        events: this.sql(
          "SELECT id,created_at,device_id,event,metadata FROM audit_events WHERE id>? ORDER BY id LIMIT 100",
          Number(u.searchParams.get("cursor")) || 0,
        ).map((row) => {
          const { metadata, ...event } = row;
          return metadata === null
            ? event
            : { ...event, metadata: JSON.parse(metadata) };
        }),
      };
    }
    fail(404, "NOT_FOUND");
  }
  assertLive(d: Data, w: Data) {
    const live = this.get("devices", d.id);
    if (!live || live.status !== "ACTIVE") fail(401, "AUTH_FAILED");
    if (
      this.ws()?.authorization_version !== w.authorization_version ||
      this.ws()?.status !== "ACTIVE"
    )
      fail(409, "AUTHORIZATION_STALE");
  }
  view(row: Data, device: string) {
    const e = JSON.parse(row.data); // Signature is over a recipient commitment so clients can verify without learning other wraps.
    const recipients = e.recipients.filter((x: Data) => x.device_id === device);
    return { ...e, recipients };
  }
  pull(d: Data, channel: string, u: URL) {
    const limit = Number(u.searchParams.get("limit") || 100);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100)
      fail(400, "INVALID_LIMIT");
    const cursor = u.searchParams.get("cursor") || "";
    const mid = u.searchParams.get("message_id");
    const rows = this.sql(
      "SELECT m.* FROM messages m JOIN deliveries d ON m.id=d.message_id WHERE d.device_id=? AND m.channel_id=? AND d.status<>'ACKED' AND m.expires_at>? AND m.id>? AND (? IS NULL OR m.id=?) ORDER BY m.id LIMIT ?",
      d.id,
      channel,
      now(),
      cursor,
      mid,
      mid,
      limit,
    );
    for (const row of rows)
      this.sql(
        "UPDATE deliveries SET status='DELIVERED' WHERE message_id=? AND device_id=?",
        row.id,
        d.id,
      );
    if (rows.length)
      this.auditPull(
        "message.pulled",
        d.id,
        channel,
        rows as { id: string; data: string }[],
      );
    else this.auditEmptyPull(d.id, channel);
    return {
      messages: rows.map((row) => this.view(row, d.id)),
      cursor: rows.at(-1)?.id ?? cursor,
    };
  }
  auditPull(
    event: "message.pulled" | "message.fetched",
    device: string,
    channel: string,
    rows: { id: string; data: string }[],
  ) {
    for (const metadata of pullMetadata(channel, rows))
      this.audit(event, device, metadata);
  }
  auditEmptyPull(device: string, channel: string) {
    const t = now(),
      bucket = Math.floor(t / 60) * 60;
    const metadata = {
      channel_id: channel,
      count: 0,
      messages: [],
      poll_count: 1,
      bucket_start: bucket,
      bucket_seconds: 60,
      first_poll_at: t,
      last_poll_at: t,
    };
    // First request inserts immediately. Later requests update that same bounded row, never sample/drop.
    this.sql(
      `INSERT INTO audit_events(created_at,device_id,event,metadata,bucket_key) VALUES(?,?,?,?,?)
      ON CONFLICT(device_id,bucket_key) DO UPDATE SET metadata=json_set(audit_events.metadata,
      '$.poll_count',MIN(json_extract(audit_events.metadata,'$.poll_count')+1,1000000000),'$.last_poll_at',?)`,
      t,
      device,
      "message.pull.empty",
      JSON.stringify(metadata),
      channel + ":" + bucket,
      t,
    );
  }
  deleteMessage(id: string) {
    this.sql("DELETE FROM message_recipients WHERE message_id=?", id);
    this.sql("DELETE FROM deliveries WHERE message_id=?", id);
    this.sql("DELETE FROM messages WHERE id=?", id);
  }
  collect() {
    for (const row of this.sql(
      "SELECT id FROM messages WHERE NOT EXISTS(SELECT 1 FROM deliveries WHERE message_id=messages.id AND status<>'ACKED')",
    ))
      this.deleteMessage(row.id);
  }
  broadcast(type: string, data: Data, channel?: string, targets?: Set<string>) {
    for (const socket of this.ctx.getWebSockets()) {
      try {
        const a = socket.deserializeAttachment();
        const d = this.get("devices", a.device_id);
        if (!d || d.status !== "ACTIVE") continue;
        if (targets && !targets.has(d.id)) continue;
        if (channel && a.channels && !a.channels.includes(channel)) continue;
        this.permit(d, "event:subscribe", channel);
        socket.send(JSON.stringify({ type, ...data }));
      } catch {
        /* Isolate a disconnected or unauthorized socket. */
      }
    }
  }
  async upgrade(r: Request, u: URL) {
    if (r.headers.get("upgrade")?.toLowerCase() !== "websocket")
      fail(400, "UPGRADE_REQUIRED");
    const digest = await hash(u.searchParams.get("ticket") || "");
    const row = this.sql(
      "SELECT * FROM connection_tickets WHERE id=?",
      digest,
    )[0];
    if (!row || row.expires_at <= now()) fail(401, "TICKET_INVALID");
    this.sql("DELETE FROM connection_tickets WHERE id=?", digest);
    const d = this.get("devices", row.device_id);
    if (!d || d.status !== "ACTIVE") fail(401, "AUTH_FAILED");
    this.permit(d, "event:subscribe");
    if (
      this.ctx
        .getWebSockets()
        .filter((s) => s.deserializeAttachment()?.device_id === d.id).length >=
      3
    )
      fail(429, "CONNECTION_QUOTA");
    const channels = u.searchParams.get("channels")?.split(",");
    if (channels) {
      if (channels.length > 20) fail(400, "INVALID_CHANNELS");
      for (const channel of channels)
        this.permit(d, "event:subscribe", channel);
    }
    const pair = new WebSocketPair();
    this.ctx.acceptWebSocket(pair[1]);
    pair[1].serializeAttachment({ device_id: d.id, channels });
    return new Response(null, { status: 101, webSocket: pair[0] });
  }
  webSocketMessage(socket: WebSocket) {
    const d = this.get("devices", socket.deserializeAttachment()?.device_id);
    if (!d || d.status !== "ACTIVE") {
      socket.close(1008, "Revoked");
      return;
    }
    socket.send(
      JSON.stringify({ type: "server.error", code: "SERVER_PUSH_ONLY" }),
    );
    socket.close(1008, "Server push only");
  }
  webSocketClose(socket: WebSocket, code: number) {
    socket.close(code);
  }
  metric(name: string, delta = 1) {
    this.sql(
      "INSERT INTO metrics VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value",
      name,
      delta,
    );
  }
  async schedule() {
    const times: number[] = [];
    for (const table of [
      "messages",
      "nonces",
      "pairing_sessions",
      "connection_tickets",
      "message_ids",
      "rate_limits",
      "ack_receipts",
      "ack_audit_context",
    ]) {
      const t = this.sql(`SELECT MIN(expires_at) AS t FROM ${table}`)[0]?.t;
      if (t != null) times.push(t);
    }
    const audit = this.sql("SELECT MIN(created_at) AS t FROM audit_events")[0]
      ?.t;
    if (audit != null) times.push(audit + (this.ws()?.audit_days ?? 7) * 86400);
    if (times.length)
      await this.ctx.storage.setAlarm(
        Math.max(Date.now() + 1000, Math.min(...times) * 1000),
      );
    else await this.ctx.storage.deleteAlarm();
  }
  async alarm() {
    this.metric("alarms.executions");
    try {
      const t = now();
      for (const m of this.sql(
        "SELECT id,channel_id FROM messages WHERE expires_at<=?",
        t,
      )) {
        this.broadcast(
          "message.expired",
          { message_id: m.id, channel_id: m.channel_id },
          m.channel_id,
        );
        this.deleteMessage(m.id);
        this.metric("messages.expired");
      }
      for (const table of [
        "nonces",
        "pairing_sessions",
        "connection_tickets",
        "message_ids",
        "rate_limits",
        "ack_receipts",
        "ack_audit_context",
      ])
        this.sql(`DELETE FROM ${table} WHERE expires_at<=?`, t);
      this.sql(
        "DELETE FROM audit_events WHERE created_at<=?",
        t - (this.ws()?.audit_days ?? 7) * 86400,
      );
      await this.schedule();
    } catch (error) {
      this.metric("alarms.failures");
      throw error;
    }
  }
}

/** One bootstrap credential can reserve only one workspace, including concurrent attempts. */
export class BootstrapRegistry extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS bootstrap_claims(fingerprint TEXT PRIMARY KEY, workspace_id TEXT UNIQUE NOT NULL)",
    );
  }
  reserve(fingerprint: string, wid: string): boolean {
    const row = this.ctx.storage.sql
      .exec<{ workspace_id: string }>(
        "SELECT workspace_id FROM bootstrap_claims WHERE fingerprint=?",
        fingerprint,
      )
      .toArray()[0];
    if (row) return row.workspace_id === wid;
    const existing = this.ctx.storage.sql
      .exec("SELECT 1 FROM bootstrap_claims WHERE workspace_id=?", wid)
      .toArray();
    if (existing.length) return false;
    this.ctx.storage.sql.exec(
      "INSERT INTO bootstrap_claims VALUES(?,?)",
      fingerprint,
      wid,
    );
    return true;
  }
  contains(wid: string): boolean {
    return (
      this.ctx.storage.sql
        .exec("SELECT 1 FROM bootstrap_claims WHERE workspace_id=?", wid)
        .toArray().length > 0
    );
  }
}
