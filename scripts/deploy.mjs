import { spawnSync } from "node:child_process";
if (!process.env.CLOUDFLARE_API_TOKEN || !process.env.BOOTSTRAP_TOKEN)
  throw Error("Missing deployment secrets");
for (const [args, input] of [
  [["deploy"], undefined],
  [["secret", "put", "BOOTSTRAP_TOKEN"], process.env.BOOTSTRAP_TOKEN],
]) {
  const result = spawnSync("node_modules/.bin/wrangler", args, {
    env: process.env,
    input,
    stdio: ["pipe", "inherit", "inherit"],
  });
  if (result.status !== 0) process.exit(result.status ?? 1);
}
