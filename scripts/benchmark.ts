import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { writeFile } from "node:fs/promises";
import { signedRequest } from "../clients/http";
import { b64, canonicalize, hash } from "../src/security/crypto";
const origin = "https://benchmark.invalid";
const mf = new Miniflare(
  convertV4MiniflareOptions({
    modules: true,
    scriptPath: ".wrangler/build/index.js",
    compatibilityDate: "2026-12-01",
    durableObjects: {
      WORKSPACES: { className: "Workspace", useSQLite: true },
      REGISTRY: { className: "BootstrapRegistry", useSQLite: true },
    },
    ratelimits: {
      EDGE_LIMITER: {
        namespace_id: "7819241",
        simple: { limit: 120, period: 60 },
      },
    },
    bindings: { BOOTSTRAP_TOKEN: "benchmark-initialization-only" },
  }),
);
const samples: Record<string, number[]> = {
  publish: [],
  pull: [],
  ack: [],
  notification: [],
};
const random = (n: number) => b64(crypto.getRandomValues(new Uint8Array(n)));
const keys = (await crypto.subtle.generateKey("Ed25519", true, [
  "sign",
  "verify",
])) as CryptoKeyPair;
const sign = async (data: unknown) =>
  b64(
    await crypto.subtle.sign(
      "Ed25519",
      keys.privateKey,
      new TextEncoder().encode(canonicalize(data)),
    ),
  );
async function call(path: string, method = "GET", body?: unknown) {
  const req = await signedRequest(
    origin + path,
    method,
    "benchmark",
    "owner",
    "k1",
    keys.privateKey,
    body,
  );
  const start = performance.now();
  const res = await mf.dispatchFetch(req.url, {
    method: req.method,
    headers: Object.fromEntries(req.headers),
    body: req.body ? await req.text() : undefined,
  });
  const data = await res.json();
  if (!res.ok) throw Error(JSON.stringify({ status: res.status, data }));
  return { data, ms: performance.now() - start };
}
try {
  const owner = {
    id: "owner",
    name: "Benchmark",
    type: "CLI",
    key_id: "k1",
    signing_key: b64(
      (await crypto.subtle.exportKey("raw", keys.publicKey)) as ArrayBuffer,
    ),
    encryption_key: random(32),
  };
  const start = performance.now();
  const init = await mf.dispatchFetch(origin + "/v1/workspaces", {
    method: "POST",
    headers: { authorization: "Bearer benchmark-initialization-only" },
    body: JSON.stringify({
      workspace_id: "benchmark",
      name: "Benchmark",
      owner,
      proof: await sign({
        action: "initialize",
        workspace_id: "benchmark",
        name: "Benchmark",
        owner,
      }),
    }),
  });
  if (!init.ok) throw Error(await init.text());
  await init.text();
  const coldInit = performance.now() - start;
  await call("/v1/channels", "POST", { id: "bench", name: "Benchmark" });
  const ticket = await call("/v1/events/tickets", "POST", {});
  const ws = await mf.dispatchFetch(
    origin +
      "/v1/events/ws?workspace_id=benchmark&ticket=" +
      ticket.data.ticket,
    { headers: { upgrade: "websocket" } },
  );
  if (ws.status !== 101) throw Error("WebSocket failed");
  ws.webSocket!.accept();
  let notificationStart = 0;
  ws.webSocket!.addEventListener("message", (event) => {
    const message = JSON.parse(String(event.data));
    if (message.type === "message.available")
      samples.notification.push(performance.now() - notificationStart);
  });
  for (let i = 0; i < 15; i++) {
    const t = Math.floor(Date.now() / 1000),
      recipient = {
        device_id: "owner",
        key_id: "k1",
        hpke_suite: "DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/ChaCha20Poly1305",
        encapsulated_key: random(32),
        wrapped_key: random(48),
      };
    const envelope = {
      version: 1,
      message_id: "bench-" + String(i).padStart(3, "0"),
      workspace_id: "benchmark",
      channel_id: "bench",
      sender_id: "owner",
      sender_key_id: "k1",
      authorization_version: 1,
      created_at: t,
      expires_at: t + 120,
      algorithm: "XChaCha20-Poly1305",
      nonce: random(24),
      ciphertext: random(128),
      recipients: [recipient],
    };
    const signed = {
      ...envelope,
      signature: await sign({
        ...envelope,
        recipients: [
          { device_id: "owner", digest: await hash(canonicalize(recipient)) },
        ],
      }),
    };
    notificationStart = performance.now();
    samples.publish.push(
      (await call("/v1/channels/bench/messages", "POST", signed)).ms,
    );
    samples.pull.push((await call("/v1/channels/bench/messages")).ms);
    samples.ack.push(
      (await call(`/v1/messages/${envelope.message_id}/ack`, "POST", {})).ms,
    );
  }
  ws.webSocket!.close();
  const report = {
    measured_at: new Date().toISOString(),
    environment:
      "Local Miniflare/workerd on WSL; no Cloudflare network or regional cold-start coverage",
    cold_workspace_initialization_ms: coldInit,
    operations: Object.fromEntries(
      Object.entries(samples).map(([name, values]) => {
        const sorted = values.toSorted((a, b) => a - b);
        return [
          name,
          {
            samples: values.length,
            p50_ms: sorted[Math.floor(sorted.length * 0.5)],
            p95_ms: sorted[Math.ceil(sorted.length * 0.95) - 1],
            max_ms: sorted.at(-1),
          },
        ];
      }),
    ),
  };
  await writeFile(
    "docs/performance-results.json",
    JSON.stringify(report, null, 2) + "\n",
  );
  console.log(JSON.stringify(report, null, 2));
} finally {
  await mf.dispose();
}
