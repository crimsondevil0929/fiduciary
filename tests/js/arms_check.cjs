// Runs report/meter.js or report/proof.js with Node's Web Crypto, for tests/test_site_arms.py.
//   node arms_check.cjs meter <statement.json> [--cosign F] [--inputs DIR] [--pin K] [--cosigner ROLE=K]...
//   node arms_check.cjs proof <verdict.json> [--bundle F] [--logs DIR] [--pin K]
// Prints one JSON object: {ok, complete, checks}.
"use strict";
const fs = require("fs");
const path = require("path");
const { webcrypto } = require("crypto");
const report = path.join(__dirname, "..", "..", "src", "fiduciary", "report");

const [arm, first, ...rest] = process.argv.slice(2);
const opts = { cosigners: {} };
for (let i = 0; i < rest.length; i += 2) {
  const [name, value] = [rest[i], rest[i + 1]];
  if (name === "--cosigner") { const [role, key] = value.split("="); opts.cosigners[role] = key; }
  else opts[name.slice(2)] = value;
}
function folder(dir) {
  const out = {};
  if (!dir) return out;
  for (const name of fs.readdirSync(dir)) out[name] = new Uint8Array(fs.readFileSync(path.join(dir, name)));
  return out;
}
const text = (file) => (file ? fs.readFileSync(file, "utf8") : undefined);
(async () => {
  let result;
  if (arm === "meter") {
    const verifier = require(path.join(report, "meter.js"));
    const files = { statement: text(first), cosign: text(opts.cosign), inputs: folder(opts.inputs) };
    result = await verifier.check(files, webcrypto.subtle, { key: opts.pin || null, cosigners: opts.cosigners });
  } else if (arm === "proof") {
    const verifier = require(path.join(report, "proof.js"));
    const files = { verdict: text(first), bundle: text(opts.bundle), logs: folder(opts.logs) };
    result = await verifier.check(files, webcrypto.subtle, opts.pin || null);
  } else {
    throw new Error("the first argument is meter or proof");
  }
  process.stdout.write(JSON.stringify({ ok: result.ok, complete: result.complete, checks: result.checks }));
})().catch((e) => { process.stderr.write(String((e && e.stack) || e)); process.exit(1); });
