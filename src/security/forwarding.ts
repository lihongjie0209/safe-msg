import { z } from "zod";
import { forwardingPolicySchema } from "../protocol";
/** Client-only helper: never submit SMS plaintext to the relay. The caller must enforce source allowlists and high-risk classification first. */
export function shouldForward(
  policy: z.infer<typeof forwardingPolicySchema>,
  sms: { sender: string; text: string },
  safety: { sourceAllowlisted: boolean; highRisk: boolean },
): boolean {
  if (!safety.sourceAllowlisted || safety.highRisk) return false;
  const p = forwardingPolicySchema.parse(policy);
  return p.rules.some(
    (rule) =>
      (!rule.senders.length || rule.senders.includes(sms.sender)) &&
      (!rule.sms_signatures.length ||
        rule.sms_signatures.some((signature) =>
          sms.text.includes(`【${signature}】`),
        )) &&
      rule.keywords_all.every((keyword) => sms.text.includes(keyword)) &&
      (!rule.keywords_any.length ||
        rule.keywords_any.some((keyword) => sms.text.includes(keyword))),
  );
}
