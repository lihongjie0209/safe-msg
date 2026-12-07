const base = "https://api.cloudflare.com/client/v4";
async function get(path) {
  const r = await fetch(base + path, {
    headers: { Authorization: `Bearer ${process.env.CLOUDFLARE_API_TOKEN}` },
  });
  const data = await r.json();
  if (!data.success) throw Error(JSON.stringify(data.errors));
  return data.result;
}
const zones = await get("/zones?name=lihongjie.cn");
if (zones.length !== 1) throw Error("Zone not uniquely found");
const zone = zones[0];
console.log(JSON.stringify({ zone_id: zone.id, account_id: zone.account.id }));
console.log(
  "existing_dns",
  JSON.stringify(
    await get(`/zones/${zone.id}/dns_records?name=safe-message.lihongjie.cn`),
  ),
);
console.log(
  "existing_worker_domains",
  JSON.stringify(
    (await get(`/accounts/${zone.account.id}/workers/domains`)).filter(
      (x) => x.hostname === "safe-message.lihongjie.cn",
    ),
  ),
);
console.log(
  "existing_service",
  JSON.stringify(
    (await get(`/accounts/${zone.account.id}/workers/scripts`))
      .filter((x) => x.id === "secure-relay")
      .map((x) => ({ id: x.id, modified_on: x.modified_on })),
  ),
);
