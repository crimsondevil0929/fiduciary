// What a browser can check of a proof verdict from `fiduciary proof` (1.23.0), with Web Crypto
// alone. It needs signed.js (window.FiduSigned) loaded first.
//
//   format       verdict.json is a FIDU1 proof verdict
//   canonical    verdict.json is the one canonical spelling of what it holds
//   signature    the verdict's Ed25519 signature, domain "FIDU1/proof-verdict/v1\n", by the
//                runner's key you pinned, or (unpinned) by the key it names
//   bundle       with the bundle: the verdict names its digest, its two commits, and each
//                check's command and expectations
//   checks       with the bundle: each check's status and reasons are what the recorded
//                outcomes give, judged as the runner judges them
//   claims       each claim's status follows from its checks, and the verdict from the claims
//                and the environment files
//   logs         each run log you chose has the SHA-256 the verdict records
//   replay       not run here: running the checks again needs the repository and runs its
//                code, which `fiduciary proof check --replay --allow-run` does
//
// It mirrors fiduciary/proof/verdict.py; tests/test_site_arms.py runs both over the same files,
// tampered and not, and holds them to the same result.
//
// check({verdict, bundle, logs: {name: Uint8Array}}, subtle, pin) ->
//   Promise of { ok, complete, checks: [{id, status: "pass"|"fail"|"open", detail}], verdict }
(function (root) {
  "use strict";
  var S = (typeof module !== "undefined" && module.exports) ? require("./signed.js") : root.FiduSigned;
  var SCHEMA = "fidproof/bundle/v1";

  function expectedHolds(expected, observed) {
    return expected === "any" || expected === "skip" || observed.every(function (o) { return o === expected; });
  }

  // verdict.judge_check(), from one check's recorded outcomes and what the bundle reported
  function judgeCheck(check, observed, reported) {
    var details = [];
    var stuck = observed.before.concat(observed.after).filter(function (o) { return o === "timeout" || o === "error"; });
    if (stuck.length) return ["error", [stuck.indexOf("timeout") >= 0 ? "A run timed out." : "A command could not start."]];
    function mixed(side) { return side.some(function (o) { return o !== side[0]; }); }
    if (mixed(observed.before) || mixed(observed.after)) return ["flaky", ["Repeated runs on the same side disagreed, so the check is flaky."]];
    var contradicted = false;
    if (observed.before.length && !expectedHolds(check.before, observed.before)) {
      contradicted = true;
      details.push(check.before === "fail" ? "The check passes without the change, so it does not show the problem the change claims to fix." : "The check already fails before the change.");
    }
    if (!expectedHolds(check.after, observed.after)) {
      contradicted = true;
      details.push(check.after === "pass" ? "The check fails with the change applied." : "The check passes with the change, but the bundle expects a failure.");
    }
    Object.keys(reported || {}).sort().forEach(function (phase) {
      var seen = observed[phase];
      if (seen.length && seen[0] !== reported[phase]) {
        contradicted = true;
        details.push("The bundle reports " + reported[phase] + " " + phase + " the change; the re-run saw " + seen[0] + ".");
      }
    });
    return [contradicted ? "contradicted" : "verified", details];
  }

  // verdict.judge()'s claims and verdict, from the checks' statuses
  function judgeClaims(doc) {
    var status = {};
    doc.checks.forEach(function (c) { status[c.id] = c.status; });
    var claims = {};
    doc.claims.forEach(function (claim) {
      var seen = claim.checks.map(function (id) { return status[id]; });
      claims[claim.id] = !seen.length ? "unverifiable" : seen.indexOf("contradicted") >= 0 ? "contradicted"
        : seen.every(function (s) { return s === "verified"; }) ? "verified" : "incomplete";
    });
    var values = Object.keys(claims).map(function (k) { return claims[k]; });
    var match = doc.environment.match === true && doc.environment.claimed === doc.environment.observed;
    var verdict = !match || values.indexOf("contradicted") >= 0 ? "contradicted" : values.every(function (s) { return s === "verified"; }) ? "verified" : "incomplete";
    return { claims: claims, verdict: verdict };
  }

  function check(files, subtle, pin) {
    if (!subtle) return Promise.reject(new Error("no Web Crypto here, so no check ran"));
    var out = [];
    function add(id, status, detail) { out.push({ id: id, status: status, detail: detail || "" }); }
    function done(doc) {
      return { ok: out.every(function (c) { return c.status !== "fail"; }), complete: out.every(function (c) { return c.status === "pass"; }), checks: out, verdict: doc };
    }
    var doc, bundle = null;
    if (typeof files.verdict !== "string") { add("format", "fail", "choose verdict.json"); return Promise.resolve(done(null)); }
    try { doc = JSON.parse(files.verdict); } catch (e) { add("format", "fail", "verdict.json is not JSON"); return Promise.resolve(done(null)); }
    if (!doc || doc.v !== "FIDU1" || doc.type !== "proof-verdict" || !Array.isArray(doc.checks) || !Array.isArray(doc.claims) || !doc.environment) { add("format", "fail", "this is not a FIDU1 proof verdict"); return Promise.resolve(done(null)); }
    add("format", "pass", "verdict " + doc.verdict + ", " + doc.checks.length + " checks, " + doc.claims.length + " claims");
    add("canonical", S.canonical(files.verdict) ? "pass" : "fail", S.canonical(files.verdict) ? "" : "verdict.json not in canonical form");
    if (typeof files.bundle === "string") {
      try { bundle = JSON.parse(files.bundle); } catch (e) { bundle = undefined; }
    }

    return S.verify(doc, "proof-verdict", subtle, pin || null).then(function (r) {
      add("signature", r.ok ? "pass" : "fail", r.ok ? (pin ? "made by the pinned key" : "made by " + r.key + ", the key it names: pin the runner's key to know who signed") : r.detail);
      if (bundle === null) { add("bundle", "open", "no bundle chosen"); add("checks", "open", "judging each check again needs the bundle"); return; }
      if (bundle === undefined || !bundle || bundle.schema !== SCHEMA || !Array.isArray(bundle.checks) || !Array.isArray(bundle.claims)) { add("bundle", "fail", "the bundle is not a " + SCHEMA + " file"); add("checks", "open", "judging each check again needs the bundle"); return; }
      return S.digest(subtle, bundle).then(function (d) {
        var off = [];
        if (!doc.bundle || doc.bundle.digest !== d) off.push("the verdict was made for a different bundle");
        if (!doc.change || !bundle.change || doc.change.base !== bundle.change.base || doc.change.head !== bundle.change.head) off.push("the commits differ");
        var shape = bundle.checks.map(function (c) { return [c.id, c.argv, c.before, c.after]; });
        var said = doc.checks.map(function (c) { return [c.id, c.argv, c.before && c.before.expected, c.after && c.after.expected]; });
        if (S.canon(shape) !== S.canon(said)) off.push("the checks' commands or expectations differ");
        var claims = bundle.claims.map(function (c) { return [c.id, c.text, c.checks]; });
        if (S.canon(claims) !== S.canon(doc.claims.map(function (c) { return [c.id, c.text, c.checks]; }))) off.push("the claims differ");
        add("bundle", off.length ? "fail" : "pass", off.length ? off.join("; ") : "made for this bundle, digest " + d.slice(0, 16) + "...");
        var wrong = [];
        doc.checks.forEach(function (c, i) {
          var b = bundle.checks[i] || {};
          var j = judgeCheck({ before: b.before, after: b.after }, { before: c.before.observed, after: c.after.observed }, (bundle.reported || {})[c.id] || {});
          if (j[0] !== c.status || S.canon(j[1]) !== S.canon(c.details)) wrong.push(c.id + " says " + c.status + "; its recorded outcomes give " + j[0]);
        });
        add("checks", wrong.length ? "fail" : "pass", wrong.length ? wrong.join("; ") : "each status is what the recorded outcomes give");
      });
    }).then(function () {
      var j = judgeClaims(doc), off = [];
      doc.claims.forEach(function (c) { if (c.status !== j.claims[c.id]) off.push("claim " + c.id + " says " + c.status + "; its checks give " + j.claims[c.id]); });
      if (doc.verdict !== j.verdict) off.push("the verdict says " + doc.verdict + "; the claims give " + j.verdict);
      add("claims", off.length ? "fail" : "pass", off.length ? off.join("; ") : "the verdict, " + doc.verdict + ", follows from the claims");
      var given = files.logs || {}, listed = {};
      doc.checks.forEach(function (c) { ["before", "after"].forEach(function (side) { (c[side].logs || []).forEach(function (l) { listed[l.path] = l.sha256; }); }); });
      var names = Object.keys(given).filter(function (n) { return n in listed; });
      if (!names.length) { add("logs", "open", "no run logs chosen"); return; }
      return Promise.all(names.map(function (n) { return S.sha256(subtle, given[n]); })).then(function (hashes) {
        var bad = names.filter(function (n, i) { return hashes[i] !== listed[n]; });
        add("logs", bad.length ? "fail" : "pass", bad.length ? "these logs differ from the ones the verdict records: " + bad.join(", ") : names.length + " of " + Object.keys(listed).length + " logs match");
      });
    }).then(function () {
      add("replay", "open", "running the checks again runs the repository's code: fiduciary proof check verdict.json --bundle bundle.json --replay --repo <path> --allow-run");
      return done(doc);
    }).catch(function (e) {
      add("read", "fail", "the files cannot be read: " + e.message);
      return done(doc);
    });
  }

  var api = { check: check, judgeCheck: judgeCheck, judgeClaims: judgeClaims };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.ProofVerify = api;
})(typeof self !== "undefined" ? self : this);
