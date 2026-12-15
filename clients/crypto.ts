// Client-only reference implementation. This module is never imported by the Worker.
import { CipherSuite, HkdfSha256 } from "@hpke/core";
import { DhkemX25519HkdfSha256 } from "@hpke/dhkem-x25519";
import { Chacha20Poly1305 } from "@hpke/chacha20poly1305";
import { xchacha20poly1305 } from "@noble/ciphers/chacha";
import {
  b64,
  unb64,
  canonicalize,
  hash,
  verify,
  enc,
} from "../src/security/crypto";
export const suite = new CipherSuite({
  kem: new DhkemX25519HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Chacha20Poly1305(),
});
export const hpkeSuite =
  "DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/ChaCha20Poly1305";
type Meta = {
  version: 1;
  message_id: string;
  workspace_id: string;
  channel_id: string;
  sender_id: string;
  sender_key_id: string;
  authorization_version: number;
  created_at: number;
  expires_at: number;
  algorithm: "XChaCha20-Poly1305";
};
type Recipient = {
  device_id: string;
  key_id: string;
  hpke_suite: string;
  encapsulated_key: string;
  wrapped_key: string;
};
export type Envelope = Meta & {
  nonce: string;
  ciphertext: string;
  recipients: Recipient[];
  signature: string;
  recipient_commitments?: { device_id: string; digest: string }[];
};
export function aad(meta: Meta) {
  const {
    version,
    message_id,
    workspace_id,
    channel_id,
    sender_id,
    sender_key_id,
    authorization_version,
    created_at,
    expires_at,
    algorithm,
  } = meta;
  return enc.encode(
    canonicalize({
      version,
      message_id,
      workspace_id,
      channel_id,
      sender_id,
      sender_key_id,
      authorization_version,
      created_at,
      expires_at,
      algorithm,
    }),
  );
}
export async function encrypt(
  meta: Meta,
  plaintext: Uint8Array,
  targets: { device_id: string; key_id: string; public_key: string }[],
  signingPrivateKey: CryptoKey,
): Promise<Envelope> {
  const dek = crypto.getRandomValues(new Uint8Array(32)),
    nonce = crypto.getRandomValues(new Uint8Array(24)),
    associated = aad(meta);
  try {
    const ciphertext = xchacha20poly1305(dek, nonce, associated).encrypt(
      plaintext,
    );
    const recipients: Recipient[] = [];
    for (const target of targets) {
      const info = enc.encode(
        canonicalize({
          protocol: "secure-relay-dek-v1",
          message_id: meta.message_id,
          device_id: target.device_id,
          key_id: target.key_id,
        }),
      );
      const wrapped = await suite.seal(
        {
          recipientPublicKey: await suite.kem.deserializePublicKey(
            unb64(target.public_key),
          ),
          info,
        },
        dek,
        associated,
      );
      recipients.push({
        device_id: target.device_id,
        key_id: target.key_id,
        hpke_suite: hpkeSuite,
        encapsulated_key: b64(wrapped.enc),
        wrapped_key: b64(wrapped.ct),
      });
    }
    const unsigned = {
      ...meta,
      nonce: b64(nonce),
      ciphertext: b64(ciphertext),
      recipients,
    };
    const commitments = await Promise.all(
      recipients.map(async (recipient) => ({
        device_id: recipient.device_id,
        digest: await hash(canonicalize(recipient)),
      })),
    );
    const signature = b64(
      await crypto.subtle.sign(
        "Ed25519",
        signingPrivateKey,
        enc.encode(canonicalize({ ...unsigned, recipients: commitments })),
      ),
    );
    return { ...unsigned, signature };
  } finally {
    dek.fill(0);
  }
}
export async function decrypt(
  envelope: Envelope,
  deviceId: string,
  keyId: string,
  privateKey: CryptoKey,
  trustedSenderKey: string,
  expected: {
    workspace_id: string;
    channel_id: string;
    minimum_authorization_version: number;
  },
  seen: ReadonlySet<string>,
): Promise<Uint8Array> {
  if (
    envelope.version !== 1 ||
    envelope.algorithm !== "XChaCha20-Poly1305" ||
    envelope.expires_at <= Math.floor(Date.now() / 1000) ||
    envelope.created_at > Math.floor(Date.now() / 1000) + 30 ||
    envelope.expires_at - envelope.created_at > 300 ||
    envelope.expires_at <= envelope.created_at ||
    envelope.workspace_id !== expected.workspace_id ||
    envelope.channel_id !== expected.channel_id ||
    envelope.authorization_version < expected.minimum_authorization_version ||
    seen.has(envelope.message_id)
  )
    throw Error("Message rejected");
  const { signature, recipient_commitments, ...unsigned } = envelope;
  const commitments =
    recipient_commitments ??
    (await Promise.all(
      envelope.recipients.map(async (recipient) => ({
        device_id: recipient.device_id,
        digest: await hash(canonicalize(recipient)),
      })),
    ));
  if (
    new Set(commitments.map((c) => c.device_id)).size !== commitments.length ||
    !(await verify(
      trustedSenderKey,
      signature,
      canonicalize({ ...unsigned, recipients: commitments }),
    ))
  )
    throw Error("Signature invalid");
  const recipient = envelope.recipients.find(
    (r) => r.device_id === deviceId && r.key_id === keyId,
  );
  if (!recipient || recipient.hpke_suite !== hpkeSuite)
    throw Error("Recipient invalid");
  const commitment = await hash(canonicalize(recipient));
  if (
    !commitments.some(
      (c) => c.device_id === deviceId && c.digest === commitment,
    )
  )
    throw Error("Recipient commitment invalid");
  const associated = aad(envelope),
    info = enc.encode(
      canonicalize({
        protocol: "secure-relay-dek-v1",
        message_id: envelope.message_id,
        device_id: deviceId,
        key_id: keyId,
      }),
    );
  const dek = new Uint8Array(
    await suite.open(
      {
        recipientKey: privateKey,
        enc: unb64(recipient.encapsulated_key),
        info,
      },
      unb64(recipient.wrapped_key),
      associated,
    ),
  );
  try {
    return xchacha20poly1305(dek, unb64(envelope.nonce), associated).decrypt(
      unb64(envelope.ciphertext),
    );
  } finally {
    dek.fill(0);
  }
}
export async function verifyAuthorization(
  authorization: Record<string, any>,
  trustedOwnerKey: string,
  minimumVersion: number,
) {
  const { signature, ...unsigned } = authorization;
  if (
    authorization.version < minimumVersion ||
    !Number.isSafeInteger(authorization.expires_at) ||
    authorization.expires_at < 0 ||
    (authorization.expires_at !== 0 &&
      authorization.expires_at <= Math.floor(Date.now() / 1000)) ||
    !(await verify(trustedOwnerKey, signature, canonicalize(unsigned)))
  )
    throw Error("Authorization invalid");
  return unsigned;
}
