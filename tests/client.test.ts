import { it, expect } from "vitest";
import {
  encrypt,
  decrypt,
  suite,
  verifyAuthorization,
} from "../clients/crypto";
import { b64, canonicalize, hash } from "../src/security/crypto";
import { shouldForward } from "../src/security/forwarding";
import { forwardingPolicySchema } from "../src/protocol";
it("encrypts end to end; verifies filtered wraps and rejects forgery and known rollback", async () => {
  const signing = (await crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const receiver = await suite.kem.generateKeyPair();
  const t = Math.floor(Date.now() / 1000);
  const key = b64(await crypto.subtle.exportKey("raw", signing.publicKey));
  const envelope = await encrypt(
    {
      version: 1,
      message_id: "e2ee",
      workspace_id: "primary",
      channel_id: "sms",
      sender_id: "phone",
      sender_key_id: "k1",
      authorization_version: 3,
      created_at: t,
      expires_at: t + 120,
      algorithm: "XChaCha20-Poly1305",
    },
    new TextEncoder().encode("test message"),
    [
      {
        device_id: "desktop",
        key_id: "k2",
        public_key: b64(await suite.kem.serializePublicKey(receiver.publicKey)),
      },
    ],
    signing.privateKey,
  );
  const response = {
    ...envelope,
    recipient_commitments: await Promise.all(
      envelope.recipients.map(async (r) => ({
        device_id: r.device_id,
        digest: await hash(canonicalize(r)),
      })),
    ),
  };
  const expected = {
    workspace_id: "primary",
    channel_id: "sms",
    minimum_authorization_version: 3,
  };
  const open = (e = response) =>
    decrypt(e, "desktop", "k2", receiver.privateKey, key, expected, new Set());
  expect(new TextDecoder().decode(await open())).toBe("test message");
  await expect(
    open({
      ...response,
      ciphertext: response.ciphertext.replace(
        /^./,
        response.ciphertext[0] === "A" ? "B" : "A",
      ),
    }),
  ).rejects.toThrow();
  await expect(
    decrypt(
      response,
      "desktop",
      "k2",
      receiver.privateKey,
      key,
      { ...expected, minimum_authorization_version: 4 },
      new Set(),
    ),
  ).rejects.toThrow();
  await expect(
    verifyAuthorization(
      { version: 1, expires_at: t + 100, signature: "bad" },
      key,
      3,
    ),
  ).rejects.toThrow();
});
it("applies AND conditions, OR rules, source allowlist and high-risk deny", () => {
  const policy = forwardingPolicySchema.parse({
    version: 1,
    kind: "sms",
    default_action: "deny",
    rules: [
      {
        id: "dev",
        senders: ["106123"],
        sms_signatures: ["开发平台"],
        keywords_any: ["验证码", "登录码"],
      },
    ],
  });
  const sms = { sender: "106123", text: "【开发平台】验证码 123456" };
  expect(
    shouldForward(policy, sms, { sourceAllowlisted: true, highRisk: false }),
  ).toBe(true);
  expect(
    shouldForward(policy, sms, { sourceAllowlisted: true, highRisk: true }),
  ).toBe(false);
  expect(
    shouldForward(
      policy,
      { ...sms, sender: "other" },
      { sourceAllowlisted: true, highRisk: false },
    ),
  ).toBe(false);
  expect(
    shouldForward(policy, sms, { sourceAllowlisted: false, highRisk: false }),
  ).toBe(false);
  expect(() =>
    forwardingPolicySchema.parse({
      version: 1,
      kind: "sms",
      default_action: "deny",
      rules: [{ id: "all" }],
    }),
  ).toThrow();
});

it("verifies permanent authorization signatures without making envelopes permanent", async () => {
  const keys = (await crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const key = b64(await crypto.subtle.exportKey("raw", keys.publicKey));
  const unsigned = { version: 3, expires_at: 0 };
  const signature = b64(
    await crypto.subtle.sign(
      "Ed25519",
      keys.privateKey,
      new TextEncoder().encode(canonicalize(unsigned)),
    ),
  );
  await expect(
    verifyAuthorization({ ...unsigned, signature }, key, 3),
  ).resolves.toEqual(unsigned);
  await expect(
    verifyAuthorization({ ...unsigned, signature }, key, 4),
  ).rejects.toThrow();
  await expect(
    verifyAuthorization({ ...unsigned, expires_at: -1, signature }, key, 3),
  ).rejects.toThrow();
  await expect(
    verifyAuthorization({ ...unsigned, version: 4, signature }, key, 3),
  ).rejects.toThrow();
});
