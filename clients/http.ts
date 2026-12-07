import { b64, components, hash, signatureBase } from "../src/security/crypto";
/** Each retry needs a fresh HTTP nonce, but MUST retain its message_id and original envelope. */
export async function signedRequest(
  url: string,
  method: string,
  workspaceId: string,
  deviceId: string,
  keyId: string,
  privateKey: CryptoKey,
  input?: unknown,
) {
  const body = input === undefined ? "" : JSON.stringify(input);
  const t = Math.floor(Date.now() / 1000),
    nonce = b64(crypto.getRandomValues(new Uint8Array(24)));
  const params = `${components};created=${t};expires=${t + 30};nonce="${nonce}";keyid="${keyId}";alg="ed25519"`;
  const digest =
    "sha-256=:" +
    (await hash(body)).replaceAll("-", "+").replaceAll("_", "/") +
    "=:";
  const headers = new Headers({
    "content-type": "application/json",
    "content-digest": digest,
    "x-workspace-id": workspaceId,
    "x-device-id": deviceId,
    "signature-input": "sig1=" + params,
  });
  const req = new Request(url, { method, headers, body: body || undefined });
  const sig = b64(
    await crypto.subtle.sign(
      "Ed25519",
      privateKey,
      new TextEncoder().encode(signatureBase(req, digest, params)),
    ),
  );
  headers.set(
    "signature",
    "sig1=:" + sig.replaceAll("-", "+").replaceAll("_", "/") + "==:",
  );
  return new Request(url, { method, headers, body: body || undefined });
}
