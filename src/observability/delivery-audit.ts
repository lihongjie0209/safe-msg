// These projections intentionally never spread or retain a request/envelope.
export const AUDIT_PULL_CHUNK_SIZE = 20;
export function publishMetadata(envelope: {
  channel_id: string;
  message_id: string;
  created_at: number;
  expires_at: number;
  recipients: { device_id: string }[];
}) {
  return {
    channel_id: envelope.channel_id,
    message_id: envelope.message_id,
    created_at: envelope.created_at,
    expires_at: envelope.expires_at,
    recipient_ids: envelope.recipients.map((recipient) => recipient.device_id),
  };
}
export function pullMetadata(
  channel: string,
  rows: { id: string; data: string }[],
) {
  const batch =
    rows.length > AUDIT_PULL_CHUNK_SIZE ? crypto.randomUUID() : undefined;
  const chunks = [];
  for (let offset = 0; offset < rows.length; offset += AUDIT_PULL_CHUNK_SIZE) {
    const selected = rows.slice(offset, offset + AUDIT_PULL_CHUNK_SIZE);
    chunks.push({
      channel_id: channel,
      count: selected.length,
      messages: selected.map((row) => {
        const envelope = JSON.parse(row.data);
        return {
          message_id: row.id,
          created_at: envelope.created_at,
          expires_at: envelope.expires_at,
        };
      }),
      ...(batch ? { batch_id: batch, offset, total_count: rows.length } : {}),
    });
  }
  return chunks;
}
