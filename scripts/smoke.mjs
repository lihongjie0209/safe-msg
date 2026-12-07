const base = process.env.RELAY_SERVER ?? "https://safe-message.lihongjie.cn";
let last;
for (let attempt = 0; attempt < 12; attempt++) {
  try {
    const health = await fetch(base + "/healthz");
    if (health.ok && (await health.json()).status === "ok") {
      const version = await fetch(base + "/v1/version");
      if (!version.ok || (await version.json()).version !== 1)
        throw Error("Unexpected protocol");
      const init = await fetch(base + "/v1/workspaces", {
        method: "POST",
        body: "{}",
      });
      if (init.status !== 401)
        throw Error("Anonymous initialization not denied");
      console.log("Smoke passed:", base);
      process.exit(0);
    }
    last = "HTTP " + health.status;
  } catch (e) {
    last = e.message;
  }
  await new Promise((r) => setTimeout(r, 5000));
}
throw Error("Smoke failed: " + last);
