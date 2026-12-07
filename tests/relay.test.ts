import {
  env,
  SELF,
  runInDurableObject,
  runDurableObjectAlarm,
  evictDurableObject,
} from "cloudflare:test";
import { describe, it, expect, beforeEach } from "vitest";
import {
  b64,
  canonicalize,
  components,
  hash,
  signatureBase,
  verify,
} from "../src/security/crypto";
const relayFetch: typeof SELF.fetch = async (...args: any[]) => {
  const response = await SELF.fetch(args[0], args[1]);
  return response.status === 101
    ? response
    : new Response(await response.arrayBuffer(), response);
};
const origin = "https://safe-message.lihongjie.cn";
const bytes = (n: number) => b64(crypto.getRandomValues(new Uint8Array(n)));
async function identity(id: string) {
  const keys = (await crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  return {
    device: {
      id,
      name: id,
      type: "CLI",
      key_id: "key1",
      signing_key: b64(await crypto.subtle.exportKey("raw", keys.publicKey)),
      encryption_key: bytes(32),
    },
    sign: async (data: unknown) =>
      b64(
        await crypto.subtle.sign(
          "Ed25519",
          keys.privateKey,
          new TextEncoder().encode(
            typeof data === "string" ? data : canonicalize(data),
          ),
        ),
      ),
  };
}
async function signed(
  who: Awaited<ReturnType<typeof identity>>,
  path: string,
  method = "GET",
  data?: unknown,
  nonce = bytes(24),
) {
  const body = data === undefined ? "" : JSON.stringify(data);
  const digest =
    "sha-256=:" +
    (await hash(body)).replaceAll("-", "+").replaceAll("_", "/") +
    "=:";
  const t = Math.floor(Date.now() / 1000);
  const params = `${components};created=${t};expires=${t + 30};nonce="${nonce}";keyid="key1";alg="ed25519"`;
  const headers = new Headers({
    "x-workspace-id": "primary",
    "x-device-id": who.device.id,
    "content-digest": digest,
    "signature-input": "sig1=" + params,
  });
  const req = new Request(origin + path, {
    method,
    headers,
    body: body || undefined,
  });
  const sig = await who.sign(signatureBase(req, digest, params));
  headers.set(
    "signature",
    "sig1=:" + sig.replaceAll("-", "+").replaceAll("_", "/") + "==:",
  );
  return new Request(origin + path, {
    method,
    headers,
    body: body || undefined,
  });
}
async function bootstrap(owner: Awaited<ReturnType<typeof identity>>) {
  return relayFetch(origin + "/v1/workspaces", {
    method: "POST",
    headers: { authorization: "Bearer test-bootstrap" },
    body: JSON.stringify({
      name: "Test",
      owner: owner.device,
      proof: await owner.sign({
        action: "initialize",
        workspace_id: "primary",
        name: "Test",
        owner: owner.device,
      }),
    }),
  });
}
async function pendingPair(
  owner: Awaited<ReturnType<typeof identity>>,
  candidate: Awaited<ReturnType<typeof identity>>,
  version = 2,
) {
  const challenge = bytes(32);
  const created = await relayFetch(origin + "/v1/pairings", {
    method: "POST",
    headers: { "x-workspace-id": "primary" },
    body: JSON.stringify({
      device: candidate.device,
      challenge,
      proof: await candidate.sign({
        action: "pair",
        workspace_id: "primary",
        device: candidate.device,
        challenge,
      }),
    }),
  });
  expect(created.status).toBe(201);
  const pair = (await created.json()) as any;
  const unsigned = {
    version,
    workspace_id: "primary",
    device_id: candidate.device.id,
    signing_key: candidate.device.signing_key,
    encryption_key: candidate.device.encryption_key,
    key_id: candidate.device.key_id,
    permissions: ["device:read", "message:consume", "message:ack"],
    channels: { sms: ["message:consume", "message:ack"] },
    expires_at: Math.floor(Date.now() / 1000) + 3600,
  };
  const authorization = { ...unsigned, signature: await owner.sign(unsigned) };
  const poll = (token: string | undefined = pair.pairing_token) =>
    relayFetch(origin + `/v1/pairings/${pair.id}`, {
      headers: {
        "x-workspace-id": "primary",
        ...(token === undefined ? {} : { "x-pairing-token": token }),
      },
    });
  const approve = () =>
    signed(owner, `/v1/pairings/${pair.id}/approve`, "POST", {
      authorization,
    }).then((request) => relayFetch(request));
  const complete = async (received = authorization) =>
    relayFetch(origin + `/v1/pairings/${pair.id}/complete`, {
      method: "POST",
      headers: {
        "x-workspace-id": "primary",
        "x-pairing-token": pair.pairing_token,
      },
      body: JSON.stringify({
        proof: await candidate.sign({
          action: "complete",
          workspace_id: "primary",
          pairing_id: pair.id,
          challenge,
          authorization: received,
        }),
      }),
    });
  return { pair, authorization, poll, approve, complete };
}
describe("secure relay", () => {
  beforeEach(async () => {
    const stub = env.WORKSPACES.get(env.WORKSPACES.idFromName("primary"));
    await runInDurableObject(stub, async (_instance, state) => {
      for (const row of state.storage.sql
        .exec(
          "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'",
        )
        .toArray())
        state.storage.sql.exec(`DELETE FROM ${row.name}`);
      await state.storage.deleteAlarm();
    });
  });
  it("rejects unauthorized initialization and oversized streaming requests", async () => {
    expect(
      (
        await relayFetch(origin + "/v1/workspaces", {
          method: "POST",
          body: "{}",
        })
      ).status,
    ).toBe(401);
    expect(
      (
        await relayFetch(origin + "/v1/workspaces", {
          method: "POST",
          body: "x".repeat(16385),
        })
      ).status,
    ).toBe(413);
  });
  it("authenticates, isolates, deduplicates, acknowledges and cleans alarms", async () => {
    const owner = await identity("owner");
    expect((await bootstrap(owner)).status).toBe(201);
    expect((await bootstrap(owner)).status).toBe(409);
    expect(
      (await relayFetch(await signed(owner, "/v1/workspaces/primary"))).status,
    ).toBe(200);
    const replay = await signed(owner, "/v1/devices");
    const results = await Promise.all([
      relayFetch(replay.clone()),
      relayFetch(replay.clone()),
    ]);
    expect(results.map((r) => r.status).sort()).toEqual([200, 409]);
    const bad = await signed(owner, "/v1/channels", "POST", {
      id: "sms",
      name: "SMS",
    });
    const tampered = new Request(bad, {
      body: JSON.stringify({ id: "evil", name: "evil" }),
    });
    expect((await relayFetch(tampered)).status).toBe(401);
    expect(
      (
        await relayFetch(
          await signed(owner, "/v1/channels", "POST", {
            id: "sms",
            name: "SMS",
          }),
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await relayFetch(
          await signed(owner, "/v1/channels/sms/permissions", "DELETE", {}),
        )
      ).status,
    ).toBe(404);
    expect(
      (await relayFetch(await signed(owner, "/v1/channels/sms"))).status,
    ).toBe(200);
    const t = Math.floor(Date.now() / 1000);
    const recipient = {
      device_id: "owner",
      key_id: "key1",
      hpke_suite: "DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/ChaCha20Poly1305",
      encapsulated_key: bytes(32),
      wrapped_key: bytes(48),
    };
    const unsigned = {
      version: 1,
      message_id: "msg1",
      workspace_id: "primary",
      channel_id: "sms",
      sender_id: "owner",
      sender_key_id: "key1",
      authorization_version: 1,
      created_at: t,
      expires_at: t + 120,
      algorithm: "XChaCha20-Poly1305",
      nonce: bytes(24),
      ciphertext: bytes(32),
      recipients: [recipient],
    };
    const envelope = {
      ...unsigned,
      signature: await owner.sign({
        ...unsigned,
        recipients: [
          { device_id: "owner", digest: await hash(canonicalize(recipient)) },
        ],
      }),
    };
    const publish = () =>
      signed(owner, "/v1/channels/sms/messages", "POST", envelope).then((r) =>
        relayFetch(r),
      );
    expect((await publish()).status).toBe(200);
    expect(await (await publish()).json()).toMatchObject({ duplicate: true });
    await evictDurableObject(
      env.WORKSPACES.get(env.WORKSPACES.idFromName("primary")),
    );
    const pull = await relayFetch(
      await signed(owner, "/v1/channels/sms/messages"),
    );
    expect(await pull.json()).toMatchObject({
      messages: [{ message_id: "msg1", recipients: [recipient] }],
    });
    expect(
      (
        await relayFetch(
          await signed(owner, "/v1/messages/msg1/ack", "POST", {}),
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await relayFetch(
          await signed(owner, "/v1/messages/msg1/ack", "POST", {}),
        )
      ).status,
    ).toBe(200);
    expect(
      (await relayFetch(await signed(owner, "/v1/messages/msg1"))).status,
    ).toBe(404);
    const expiredUnsigned = { ...unsigned, message_id: "expired" };
    const expiredEnvelope = {
      ...expiredUnsigned,
      signature: await owner.sign({
        ...expiredUnsigned,
        recipients: [
          { device_id: "owner", digest: await hash(canonicalize(recipient)) },
        ],
      }),
    };
    expect(
      (
        await relayFetch(
          await signed(
            owner,
            "/v1/channels/sms/messages",
            "POST",
            expiredEnvelope,
          ),
        )
      ).status,
    ).toBe(200);
    const stub = env.WORKSPACES.get(env.WORKSPACES.idFromName("primary"));
    await runInDurableObject(stub, async (_instance, state) => {
      state.storage.sql.exec("UPDATE nonces SET expires_at=0");
      state.storage.sql.exec("UPDATE messages SET expires_at=0");
    });
    expect(
      (await relayFetch(await signed(owner, "/v1/messages/expired"))).status,
    ).toBe(404);
    await runDurableObjectAlarm(stub);
    await runInDurableObject(stub, async (_instance, state) => {
      expect(
        state.storage.sql
          .exec("SELECT * FROM nonces WHERE expires_at=0")
          .toArray(),
      ).toHaveLength(0);
      expect(
        state.storage.sql.exec("SELECT * FROM messages").toArray(),
      ).toHaveLength(0);
    });
  });
  it("requires owner-signed pairing and holder proof, revokes active sessions", async () => {
    const owner = await identity("owner"),
      consumer = await identity("consumer");
    await bootstrap(owner);
    const challenge = bytes(32);
    const forwarding_policy = {
      version: 1,
      kind: "sms",
      default_action: "deny",
      rules: [
        {
          id: "dev",
          senders: ["106123"],
          sms_signatures: ["开发平台"],
          keywords_all: [],
          keywords_any: ["验证码"],
        },
      ],
    };
    const pairing = await relayFetch(origin + "/v1/pairings", {
      method: "POST",
      headers: { "x-workspace-id": "primary" },
      body: JSON.stringify({
        device: consumer.device,
        challenge,
        forwarding_policy,
        policy_proof: await consumer.sign({
          action: "request-forwarding",
          workspace_id: "primary",
          challenge,
          forwarding_policy,
        }),
        proof: await consumer.sign({
          action: "pair",
          workspace_id: "primary",
          device: consumer.device,
          challenge,
        }),
      }),
    });
    expect(pairing.status).toBe(201);
    const pair = (await pairing.json()) as any;
    const unsigned = {
      forwarding_policy_digest: await hash(canonicalize(forwarding_policy)),
      version: 2,
      workspace_id: "primary",
      device_id: "consumer",
      signing_key: consumer.device.signing_key,
      encryption_key: consumer.device.encryption_key,
      key_id: "key1",
      permissions: ["message:consume", "message:ack", "event:subscribe"],
      channels: { sms: ["message:consume", "message:ack", "event:subscribe"] },
      expires_at: Math.floor(Date.now() / 1000) + 3600,
    };
    const authorization = {
      ...unsigned,
      signature: await owner.sign(unsigned),
    };
    expect(
      (
        await relayFetch(
          await signed(owner, `/v1/pairings/${pair.id}/approve`, "POST", {
            authorization,
          }),
        )
      ).status,
    ).toBe(200);
    const approvedStatus = await relayFetch(
      origin + `/v1/pairings/${pair.id}`,
      {
        headers: {
          "x-workspace-id": "primary",
          "x-pairing-token": pair.pairing_token,
        },
      },
    );
    expect(await approvedStatus.json()).toEqual({
      id: pair.id,
      status: "APPROVED",
      expires_at: pair.expires_at,
      forwarding_policy,
      forwarding_policy_digest: unsigned.forwarding_policy_digest,
      authorization,
    });
    const complete = () =>
      relayFetch(origin + `/v1/pairings/${pair.id}/complete`, {
        method: "POST",
        headers: {
          "x-workspace-id": "primary",
          "x-pairing-token": pair.pairing_token,
        },
        body: JSON.stringify({ proof: "" }),
      });
    expect((await complete()).status).toBe(401);
    expect(
      (
        await relayFetch(origin + `/v1/pairings/${pair.id}/complete`, {
          method: "POST",
          headers: {
            "x-workspace-id": "primary",
            "x-pairing-token": pair.pairing_token,
          },
          body: JSON.stringify({
            proof: await consumer.sign({
              action: "complete",
              workspace_id: "primary",
              pairing_id: pair.id,
              challenge,
              authorization,
            }),
          }),
        })
      ).status,
    ).toBe(200);
    expect((await complete()).status).toBe(404);
    expect(
      (await relayFetch(await signed(consumer, "/v1/devices"))).status,
    ).toBe(403);
    expect(
      (await relayFetch(await signed(owner, "/v1/workspaces/other"))).status,
    ).toBe(404);
    await relayFetch(
      await signed(owner, "/v1/channels", "POST", { id: "sms", name: "SMS" }),
    );
    const sentAt = Math.floor(Date.now() / 1000);
    const wraps = ["owner", "consumer"].map((device_id) => ({
      device_id,
      key_id: "key1",
      hpke_suite: "DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/ChaCha20Poly1305",
      encapsulated_key: bytes(32),
      wrapped_key: bytes(48),
    }));
    const multi = {
      version: 1,
      message_id: "multi",
      workspace_id: "primary",
      channel_id: "sms",
      sender_id: "owner",
      sender_key_id: "key1",
      authorization_version: 2,
      created_at: sentAt,
      expires_at: sentAt + 120,
      algorithm: "XChaCha20-Poly1305",
      nonce: bytes(24),
      ciphertext: bytes(32),
      recipients: wraps,
    };
    const multiEnvelope = {
      ...multi,
      signature: await owner.sign({
        ...multi,
        recipients: await Promise.all(
          wraps.map(async (wrap) => ({
            device_id: wrap.device_id,
            digest: await hash(canonicalize(wrap)),
          })),
        ),
      }),
    };
    expect(
      (
        await relayFetch(
          await signed(
            owner,
            "/v1/channels/sms/messages",
            "POST",
            multiEnvelope,
          ),
        )
      ).status,
    ).toBe(200);
    const consumerCopy = (await (
      await relayFetch(await signed(consumer, "/v1/messages/multi"))
    ).json()) as any;
    expect(consumerCopy.recipients).toEqual([wraps[1]]);
    expect(JSON.stringify(consumerCopy)).not.toContain(wraps[0].wrapped_key);
    expect(
      (
        await relayFetch(
          await signed(consumer, "/v1/messages/multi/ack", "POST", {}),
        )
      ).status,
    ).toBe(200);
    expect(
      (await relayFetch(await signed(owner, "/v1/messages/multi"))).status,
    ).toBe(200);
    const tickets = await relayFetch(
      await signed(consumer, "/v1/events/tickets", "POST", {}),
    );
    expect(tickets.status).toBe(200);
    const { ticket } = (await tickets.json()) as any;
    const ws = await relayFetch(
      origin + `/v1/events/ws?workspace_id=primary&ticket=${ticket}`,
      { headers: { upgrade: "websocket" } },
    );
    expect(ws.status).toBe(101);
    ws.webSocket!.accept();
    expect(
      (
        await relayFetch(
          origin + `/v1/events/ws?workspace_id=primary&ticket=${ticket}`,
          { headers: { upgrade: "websocket" } },
        )
      ).status,
    ).toBe(401);
    await evictDurableObject(
      env.WORKSPACES.get(env.WORKSPACES.idFromName("primary")),
    );
    const record = {
      action: "revoke",
      workspace_id: "primary",
      device_id: "consumer",
      version: 3,
    };
    expect(
      (
        await relayFetch(
          await signed(owner, "/v1/devices/consumer", "DELETE", {
            signature: await owner.sign(record),
          }),
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await relayFetch(
          await signed(consumer, "/v1/events/tickets", "POST", {}),
        )
      ).status,
    ).toBe(401);
    ws.webSocket!.close();
  });
  it("returns approved public authorization only to the matching pairing-token holder and completes without a second QR", async () => {
    const owner = await identity("owner"),
      candidate = await identity("polling-consumer");
    await bootstrap(owner);
    const pending = await pendingPair(owner, candidate);
    const before = await (await pending.poll()).json();
    expect(before).toEqual({
      id: pending.pair.id,
      status: "PENDING",
      expires_at: pending.pair.expires_at,
    });
    const wrongWorkspace = await relayFetch(
      origin + `/v1/pairings/${pending.pair.id}`,
      {
        headers: {
          "x-workspace-id": "another-workspace",
          "x-pairing-token": pending.pair.pairing_token,
        },
      },
    );
    expect(wrongWorkspace.status).toBe(404);
    const other = await pendingPair(owner, await identity("other-consumer"));
    for (const token of ["", bytes(32), other.pair.pairing_token]) {
      const denied = await pending.poll(token);
      expect(denied.status).toBe(401);
      expect(await denied.json()).toMatchObject({
        error: { code: "PAIRING_DENIED" },
      });
    }
    expect((await pending.approve()).status).toBe(200);
    for (const headers of [
      { "x-workspace-id": "primary" },
      {
        "x-workspace-id": "primary",
        "x-pairing-token": other.pair.pairing_token,
      },
    ]) {
      const denied = await relayFetch(
        origin + `/v1/pairings/${pending.pair.id}`,
        { headers },
      );
      expect(denied.status).toBe(401);
      expect(Object.keys(await denied.json())).toEqual(["error"]);
    }
    for (let i = 0; i < 2; i++) {
      const response = await pending.poll();
      expect(response.status).toBe(200);
      expect(response.headers.get("cache-control")).toBe("no-store");
      const snapshot = (await response.json()) as any;
      expect(snapshot).toEqual({
        id: pending.pair.id,
        status: "APPROVED",
        expires_at: pending.pair.expires_at,
        authorization: pending.authorization,
      });
      const { signature, ...unsigned } = snapshot.authorization;
      expect(
        await verify(
          owner.device.signing_key,
          signature,
          canonicalize(unsigned),
        ),
      ).toBe(true);
      expect(JSON.stringify(snapshot)).not.toContain(
        pending.pair.pairing_token,
      );
      expect(snapshot).not.toHaveProperty("token_hash");
      expect(snapshot).not.toHaveProperty("device");
      if (i === 1)
        expect((await pending.complete(snapshot.authorization)).status).toBe(
          200,
        );
    }
    expect((await pending.poll()).status).toBe(404);
    expect((await pending.complete()).status).toBe(404);
    const revoke = {
      action: "revoke",
      workspace_id: "primary",
      device_id: candidate.device.id,
      version: 3,
    };
    expect(
      (
        await relayFetch(
          await signed(owner, `/v1/devices/${candidate.device.id}`, "DELETE", {
            signature: await owner.sign(revoke),
          }),
        )
      ).status,
    ).toBe(200);
    expect((await pending.poll()).status).toBe(404);
    expect((await pending.complete()).status).toBe(404);
  });
  it("does not expose an approved authorization or permit completion after the original pairing expiry", async () => {
    const owner = await identity("owner");
    await bootstrap(owner);
    const pending = await pendingPair(
      owner,
      await identity("expired-consumer"),
    );
    expect((await pending.approve()).status).toBe(200);
    await runInDurableObject(
      env.WORKSPACES.get(env.WORKSPACES.idFromName("primary")),
      async (_instance, state) => {
        const row = state.storage.sql
          .exec<{ data: string }>(
            "SELECT data FROM pairing_sessions WHERE id=?",
            pending.pair.id,
          )
          .one();
        const data = JSON.parse(row.data);
        data.expires_at = 0;
        state.storage.sql.exec(
          "UPDATE pairing_sessions SET expires_at=0,data=? WHERE id=?",
          JSON.stringify(data),
          pending.pair.id,
        );
      },
    );
    for (const token of [pending.pair.pairing_token, ""]) {
      const expired = await pending.poll(token);
      expect(expired.status).toBe(404);
      expect(await expired.json()).toMatchObject({
        error: { code: "NOT_FOUND" },
      });
    }
    expect((await pending.complete()).status).toBe(404);
  });
  it("returns the original approved record during authorization-version competition while completion remains a conflict", async () => {
    const owner = await identity("owner");
    await bootstrap(owner);
    const earlier = await pendingPair(
      owner,
      await identity("earlier-consumer"),
    );
    expect((await earlier.approve()).status).toBe(200);
    const later = await pendingPair(owner, await identity("later-consumer"), 3);
    expect((await later.approve()).status).toBe(200);
    const snapshot = (await (await earlier.poll()).json()) as any;
    expect(snapshot.authorization).toEqual(earlier.authorization);
    expect(snapshot.expires_at).toBe(earlier.pair.expires_at);
    const conflict = await earlier.complete(snapshot.authorization);
    expect(conflict.status).toBe(409);
    expect(await conflict.json()).toMatchObject({
      error: { code: "AUTHORIZATION_STALE" },
    });
    expect((await earlier.poll()).status).toBe(200);
    expect(
      (
        await later.complete(
          ((await (await later.poll()).json()) as any).authorization,
        )
      ).status,
    ).toBe(200);
  });
  it.each([
    { otherLive: 18, expectedStatus: 200 },
    { otherLive: 19, expectedStatus: 429 },
  ])(
    "counts live and suspended devices but not revoked history ($otherLive other live devices)",
    async ({ otherLive, expectedStatus }) => {
      const owner = await identity("owner"),
        candidate = await identity("replacement");
      expect((await bootstrap(owner)).status).toBe(201);
      const stub = env.WORKSPACES.get(env.WORKSPACES.idFromName("primary"));
      await runInDurableObject(stub, async (_instance, state) => {
        for (let i = 0; i < otherLive; i++)
          state.storage.sql.exec(
            "INSERT INTO devices VALUES(?,?)",
            "live-" + i,
            JSON.stringify({
              ...candidate.device,
              id: "live-" + i,
              status: i === 0 ? "SUSPENDED" : "ACTIVE",
            }),
          );
        for (let i = 0; i < 25; i++)
          state.storage.sql.exec(
            "INSERT INTO devices VALUES(?,?)",
            "revoked-" + i,
            JSON.stringify({
              ...candidate.device,
              id: "revoked-" + i,
              status: "REVOKED",
            }),
          );
        state.storage.sql.exec(
          "INSERT INTO device_keys VALUES(?,?,?)",
          "revoked-0",
          "key1",
          JSON.stringify(candidate.device),
        );
        state.storage.sql.exec(
          "INSERT INTO device_authorizations VALUES(?,?)",
          1,
          JSON.stringify({ action: "revoke", device_id: "revoked-0" }),
        );
        state.storage.sql.exec(
          "INSERT INTO audit_events(created_at,device_id,event) VALUES(?,?,?)",
          Math.floor(Date.now() / 1000),
          "revoked-0",
          "device.revoked",
        );
      });
      const challenge = bytes(32);
      const requestPair = async (device: typeof candidate.device) =>
        relayFetch(origin + "/v1/pairings", {
          method: "POST",
          headers: { "x-workspace-id": "primary" },
          body: JSON.stringify({
            device,
            challenge,
            proof: await candidate.sign({
              action: "pair",
              workspace_id: "primary",
              device,
              challenge,
            }),
          }),
        });
      const pairing = await requestPair(candidate.device);
      expect(pairing.status).toBe(201);
      const pair = (await pairing.json()) as any;
      const unsigned = {
        version: 2,
        workspace_id: "primary",
        device_id: candidate.device.id,
        key_id: candidate.device.key_id,
        signing_key: candidate.device.signing_key,
        encryption_key: candidate.device.encryption_key,
        permissions: [],
        channels: {},
        expires_at: Math.floor(Date.now() / 1000) + 3600,
      };
      const authorization = {
        ...unsigned,
        signature: await owner.sign(unsigned),
      };
      expect(
        (
          await relayFetch(
            await signed(owner, `/v1/pairings/${pair.id}/approve`, "POST", {
              authorization,
            }),
          )
        ).status,
      ).toBe(200);
      const complete = await relayFetch(
        origin + `/v1/pairings/${pair.id}/complete`,
        {
          method: "POST",
          headers: {
            "x-workspace-id": "primary",
            "x-pairing-token": pair.pairing_token,
          },
          body: JSON.stringify({
            proof: await candidate.sign({
              action: "complete",
              workspace_id: "primary",
              pairing_id: pair.id,
              challenge,
              authorization,
            }),
          }),
        },
      );
      expect(complete.status).toBe(expectedStatus);
      if (expectedStatus === 429)
        expect(await complete.json()).toMatchObject({
          error: { code: "DEVICE_QUOTA" },
        });
      expect(
        (await requestPair({ ...candidate.device, id: "revoked-0" })).status,
      ).toBe(409);
      await runInDurableObject(stub, async (_instance, state) => {
        expect(
          state.storage.sql
            .exec(
              "SELECT count(*) AS n FROM devices WHERE json_extract(data,'$.status')='REVOKED'",
            )
            .one().n,
        ).toBe(25);
        expect(
          state.storage.sql
            .exec("SELECT 1 FROM device_keys WHERE device_id=?", "revoked-0")
            .toArray(),
        ).toHaveLength(1);
        expect(
          state.storage.sql
            .exec("SELECT 1 FROM device_authorizations WHERE version=1")
            .toArray(),
        ).toHaveLength(1);
        expect(
          state.storage.sql
            .exec(
              "SELECT 1 FROM audit_events WHERE device_id='revoked-0' AND event='device.revoked'",
            )
            .toArray(),
        ).toHaveLength(1);
      });
    },
  );
  it("measures a local 12-message publish/pull/ACK workload", async () => {
    const owner = await identity("benchmark");
    await bootstrap(owner);
    await relayFetch(
      await signed(owner, "/v1/channels", "POST", {
        id: "bench",
        name: "Benchmark",
      }),
    );
    const samples: Record<string, number[]> = {
      publish: [],
      pull: [],
      ack: [],
    };
    for (let i = 0; i < 12; i++) {
      const t = Math.floor(Date.now() / 1000),
        recipient = {
          device_id: owner.device.id,
          key_id: "key1",
          hpke_suite: "DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/ChaCha20Poly1305",
          encapsulated_key: bytes(32),
          wrapped_key: bytes(48),
        };
      const unsigned = {
        version: 1,
        message_id: "bench-" + String(i).padStart(3, "0"),
        workspace_id: "primary",
        channel_id: "bench",
        sender_id: owner.device.id,
        sender_key_id: "key1",
        authorization_version: 1,
        created_at: t,
        expires_at: t + 120,
        algorithm: "XChaCha20-Poly1305",
        nonce: bytes(24),
        ciphertext: bytes(128),
        recipients: [recipient],
      };
      const envelope = {
        ...unsigned,
        signature: await owner.sign({
          ...unsigned,
          recipients: [
            {
              device_id: owner.device.id,
              digest: await hash(canonicalize(recipient)),
            },
          ],
        }),
      };
      for (const [operation, path, method, payload] of [
        ["publish", "/v1/channels/bench/messages", "POST", envelope],
        ["pull", "/v1/channels/bench/messages", "GET", undefined],
        ["ack", `/v1/messages/${unsigned.message_id}/ack`, "POST", {}],
      ] as const) {
        const request = await signed(owner, path, method, payload);
        const start = performance.now();
        const response = await relayFetch(request);
        samples[operation].push(performance.now() - start);
        expect(response.status).toBe(200);
      }
    }
    console.log(
      "PERFORMANCE_RESULT",
      JSON.stringify(
        Object.fromEntries(
          Object.entries(samples).map(([operation, values]) => [
            operation,
            {
              samples: values.length,
              p50_ms: values.toSorted((a, b) => a - b)[
                Math.floor(values.length * 0.5)
              ],
              p95_ms: values.toSorted((a, b) => a - b)[
                Math.ceil(values.length * 0.95) - 1
              ],
            },
          ]),
        ),
      ),
    );
  });
});
