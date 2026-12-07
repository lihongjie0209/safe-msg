import { readFile, writeFile, mkdir } from "node:fs/promises";
import { resolve, dirname } from "node:path";
import { b64, canonicalize } from "../src/security/crypto";
import { suite } from "./crypto";
import { signedRequest } from "./http";
const [command, ...args] = process.argv.slice(2);
const identityPath = resolve(
  process.env.RELAY_IDENTITY ?? ".secrets/owner.json",
);
async function save(value: unknown) {
  await mkdir(dirname(identityPath), { recursive: true, mode: 0o700 });
  await writeFile(identityPath, JSON.stringify(value, null, 2), {
    mode: 0o600,
    flag: "wx",
  });
}
if (command === "keygen") {
  const signing = (await crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const encryption = await suite.kem.generateKeyPair();
  const id = args[0] ?? "owner";
  await save({
    server: process.env.RELAY_SERVER ?? "https://safe-message.lihongjie.cn",
    workspace_id: process.env.RELAY_WORKSPACE ?? "primary",
    device: {
      id,
      name: id,
      type: "CLI",
      key_id: "key1",
      signing_key: b64(
        (await crypto.subtle.exportKey(
          "raw",
          signing.publicKey,
        )) as ArrayBuffer,
      ),
      encryption_key: b64(
        await suite.kem.serializePublicKey(encryption.publicKey),
      ),
    },
    signing_private_jwk: await crypto.subtle.exportKey(
      "jwk",
      signing.privateKey,
    ),
    encryption_private_key: b64(
      await suite.kem.serializePrivateKey(encryption.privateKey),
    ),
  });
  console.log("Identity saved:", identityPath);
} else if (command === "init" || command === "request") {
  const identity = JSON.parse(await readFile(identityPath, "utf8"));
  const privateKey = await crypto.subtle.importKey(
    "jwk",
    identity.signing_private_jwk,
    "Ed25519",
    false,
    ["sign"],
  );
  let response: Response;
  if (command === "init") {
    if (!process.env.BOOTSTRAP_TOKEN)
      throw Error("Inject BOOTSTRAP_TOKEN with passman run");
    const name = args[0] ?? "Secure Relay";
    const owner = identity.device;
    const proof = b64(
      await crypto.subtle.sign(
        "Ed25519",
        privateKey,
        new TextEncoder().encode(
          canonicalize({
            action: "initialize",
            workspace_id: identity.workspace_id,
            name,
            owner,
          }),
        ),
      ),
    );
    response = await fetch(identity.server + "/v1/workspaces", {
      method: "POST",
      headers: {
        authorization: "Bearer " + process.env.BOOTSTRAP_TOKEN,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        workspace_id: identity.workspace_id,
        name,
        owner,
        proof,
      }),
    });
  } else {
    const [method, path, file] = args;
    if (!method || !path?.startsWith("/v1/"))
      throw Error("request METHOD /v1/path [json-file]");
    const input = file ? JSON.parse(await readFile(file, "utf8")) : undefined;
    response = await fetch(
      await signedRequest(
        identity.server + path,
        method,
        identity.workspace_id,
        identity.device.id,
        identity.device.key_id,
        privateKey,
        input,
      ),
    );
  }
  const data = await response.json();
  console.log(JSON.stringify({ status: response.status, data }, null, 2));
  if (!response.ok) process.exitCode = 1;
} else
  throw Error(
    "Usage: keygen [device-id] | init [workspace-name] | request METHOD /v1/path [json-file]",
  );
