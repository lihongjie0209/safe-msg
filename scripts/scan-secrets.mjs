import { execFileSync } from "node:child_process";
const git = (...args) =>
  execFileSync("git", args, { maxBuffer: 32 * 1024 * 1024 }).toString();
const patterns = [
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
  /\b(?:ghp_|gho_|ghu_|ghs_|github_pat_)[A-Za-z0-9_]{20,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /(?:api[_-]?token|api[_-]?key|bootstrap_token|password|secret)\s*[:=]\s*["'][A-Za-z0-9_\-/+]{32,}["']/gi,
  /"(?:signing_private_jwk|encryption_private_key)"\s*:\s*(?:\{|"[A-Za-z0-9_-]{32,}")/g,
];
let failures = 0,
  checked = 0;
const scanned = new Set();
function scan(label, data) {
  checked++;
  for (const pattern of patterns) {
    pattern.lastIndex = 0;
    if (pattern.test(data)) {
      console.error(
        "Potential secret:",
        label,
        "rule",
        patterns.indexOf(pattern) + 1,
      );
      failures++;
    }
  }
}
for (const file of git("ls-files", "-z").split("\0").filter(Boolean)) {
  if (/(^|\/)(?:\.env[^/]*|\.dev.vars|\.secrets)(\/|$)/.test(file)) {
    console.error("Forbidden tracked path:", file);
    failures++;
  }
  scan("index:" + file, git("show", ":" + file));
}
const commits = git("rev-list", "--all").trim().split("\n").filter(Boolean);
for (const commit of commits) {
  const rows = git("ls-tree", "-r", commit).trim().split("\n").filter(Boolean);
  for (const row of rows) {
    const match = row.match(/^\d+ blob ([0-9a-f]+)\t(.+)$/);
    if (!match || scanned.has(match[1])) continue;
    scanned.add(match[1]);
    scan("history:" + match[2], git("cat-file", "blob", match[1]));
  }
}
console.log(
  JSON.stringify({
    scanned: checked,
    commits: commits.length,
    findings: failures,
  }),
);
if (failures) process.exit(1);
