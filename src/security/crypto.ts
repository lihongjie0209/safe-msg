import { canonicalize } from "json-canonicalize";
export { canonicalize };
export const enc = new TextEncoder();
export function b64(b: ArrayBuffer | Uint8Array): string {
  return btoa(String.fromCharCode(...new Uint8Array(b)))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}
export function unb64(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(s)) throw Error("base64url");
  return Uint8Array.from(
    atob(
      s.replaceAll("-", "+").replaceAll("_", "/") +
        "=".repeat((4 - (s.length % 4)) % 4),
    ),
    (c) => c.charCodeAt(0),
  );
}
export async function hash(s: string) {
  return b64(await crypto.subtle.digest("SHA-256", enc.encode(s)));
}
export async function verify(key: string, signature: string, data: string) {
  try {
    return await crypto.subtle.verify(
      "Ed25519",
      await crypto.subtle.importKey("raw", unb64(key), "Ed25519", false, [
        "verify",
      ]),
      unb64(signature),
      enc.encode(data),
    );
  } catch {
    return false;
  }
}
export function signatureBase(r: Request, digest: string, params: string) {
  const u = new URL(r.url);
  return [
    '"@method": ' + r.method,
    '"@authority": ' + u.host,
    '"@path": ' + u.pathname,
    '"@query": ' + (u.search || "?"),
    '"content-digest": ' + digest,
    '"x-workspace-id": ' + r.headers.get("x-workspace-id"),
    '"x-device-id": ' + r.headers.get("x-device-id"),
    '"@signature-params": ' + params,
  ].join("\n");
}
export const components =
  '("@method" "@authority" "@path" "@query" "content-digest" "x-workspace-id" "x-device-id")';
