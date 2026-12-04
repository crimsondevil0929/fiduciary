// What a browser can check of an outcome statement from `fiduciary meter` (1.23.0), with Web
// Crypto alone. It needs signed.js (window.FiduSigned) loaded first.
//
//   format       statement.json is a FIDU1 outcome statement
//   canonical    statement.json (and the sidecar) is the one canonical spelling of what it
//                holds, so its digest is the digest of its content
//   signature    the statement's Ed25519 signature, domain "FIDU1/outcome-statement/v1\n",
//                by the key you pinned, or (unpinned) by the key it names
//   inputs       each input file you chose has the SHA-256 the statement records, and the
//                contract's canonical digest is the one the statement names
//   lines        each line's verdict is the most serious one its findings reach (or the
//                reviewer's, where a reviewer may overrule), and only a billable line is
//                supported, never above what it billed
//   totals       every total is the sum of the lines: counts and amounts by verdict, by
//                rule, sampled and reviewed lines, and the disputed share
//   invoice      the stated invoice total against the sum of the billed lines
//   countersignatures   with the sidecar: each counter-signature names this statement's
//                digest and holds under "FIDU1/countersignature/v1\n"; with roles pinned,
//                each role was signed by its pinned key
//   replay       not run here: rebuilding each line from the records is the meter's own rules,
//                which `fiduciary meter verify` runs
//
// It mirrors fiduciary/meter/statement.py and cosign.py; tests/test_site_arms.py runs both
// over the same files, tampered and not, and holds them to the same result.
//
// check({statement, cosign, inputs: {name: Uint8Array}}, subtle, {key, cosigners}) ->
//   Promise of { ok, complete, checks: [{id, status: "pass"|"fail"|"open", detail}], statement }
(function (root) {
  "use strict";
  var S = (typeof module !== "undefined" && module.exports) ? require("./signed.js") : root.FiduSigned;
  var SEVERITY = { confirmed: 0, assumed: 1, contradicted: 2, not_billable: 3, unmatched: 4 };
  var VERDICTS = Object.keys(SEVERITY);
  var REVIEWABLE = ["confirmed", "assumed", "contradicted"];
  var ROLES = ["auditor", "vendor", "buyer"];
  var FIELDS = ["issuer", "role", "sig", "signed_at", "statement", "type", "v"];

  function shareBp(part, whole) { return whole ? Math.floor((part * 10000 + Math.floor(whole / 2)) / whole) : 0; }

  // statement.totals(), from the lines the statement holds
  function totals(lines) {
    var byVerdict = {}, byRule = {}, billed = 0, supported = 0, sampled = 0, reviewed = 0, agreed = 0;
    VERDICTS.forEach(function (v) { byVerdict[v] = { cents: 0, lines: 0 }; });
    lines.forEach(function (line) {
      byVerdict[line.verdict].lines += 1;
      byVerdict[line.verdict].cents += line.amount_cents;
      billed += line.amount_cents;
      supported += line.supported_cents;
      if (line.sampled) sampled += 1;
      line.findings.forEach(function (f) { byRule[f.rule] = (byRule[f.rule] || 0) + 1; });
      if (line.review !== null && REVIEWABLE.indexOf(line.meter_verdict) >= 0) {
        reviewed += 1;
        var expected = line.meter_verdict === "contradicted" ? "contradicted" : "confirmed";
        if (line.review.verdict === expected) agreed += 1;
      }
    });
    return {
      lines: lines.length, billed_cents: billed, supported_cents: supported,
      disputed_cents: billed - supported, disputed_share_bp: shareBp(billed - supported, billed),
      by_verdict: byVerdict, by_rule: byRule, sampled_lines: sampled,
      reviewed: { lines: reviewed, agreed: agreed }
    };
  }

  // rules.verdict_of() and reconcile()'s review rule, from one line's findings
  function lineProblem(line) {
    if (VERDICTS.indexOf(line.verdict) < 0 || VERDICTS.indexOf(line.meter_verdict) < 0) return "has a verdict the meter does not give";
    var reached = "confirmed";
    line.findings.forEach(function (f) { if (f.effect in SEVERITY && SEVERITY[f.effect] > SEVERITY[reached]) reached = f.effect; });
    if (reached !== line.meter_verdict) return "says " + line.meter_verdict + "; its findings reach " + reached;
    var overruled = line.review !== null && REVIEWABLE.indexOf(line.meter_verdict) >= 0;
    if (!overruled && line.verdict !== line.meter_verdict) return "says " + line.verdict + " with no review that may overrule " + line.meter_verdict;
    if (overruled && line.verdict !== line.review.verdict) return "says " + line.verdict + "; its reviewer said " + line.review.verdict;
    if (line.supported_cents < 0 || line.supported_cents > line.amount_cents) return "supports more than it billed";
    if (line.supported_cents > 0 && line.verdict !== "confirmed" && line.verdict !== "assumed") return "is " + line.verdict + " but supported";
    return null;
  }

  function cosignProblems(sidecar, statementDigest, expected, subtle) {
    var problems = [], good = [];
    if (!sidecar || sidecar.v !== "FIDU1" || sidecar.type !== "countersignatures") return Promise.resolve({ good: good, problems: ["the sidecar is not a FIDU1 countersignatures file"] });
    if (sidecar.statement !== statementDigest) problems.push("the sidecar was made for a statement with digest " + String(sidecar.statement).slice(0, 16) + ", not this one (" + statementDigest.slice(0, 16) + ")");
    var entries = sidecar.countersignatures;
    if (!Array.isArray(entries) || !entries.length) return Promise.resolve({ good: good, problems: problems.concat(["the sidecar holds none"]) });
    return entries.reduce(function (chain, entry) {
      return chain.then(function () {
        if (!entry || typeof entry !== "object" || Array.isArray(entry)) { problems.push("an entry is not an object"); return; }
        var role = String(entry.role || ""), key = entry.issuer && typeof entry.issuer === "object" ? String(entry.issuer.key || "") : "";
        var who = (key || "an unnamed key") + " as " + (role || "no role");
        if (Object.keys(entry).sort().join(",") !== FIELDS.join(",") || entry.v !== "FIDU1" || entry.type !== "countersignature") { problems.push("the entry for " + who + " is malformed"); return; }
        if (ROLES.indexOf(role) < 0) { problems.push(key + " signed in role '" + role + "', which is not one of " + ROLES.join(", ")); return; }
        if (entry.statement !== statementDigest) { problems.push(who + " signed a different statement (digest " + String(entry.statement).slice(0, 16) + "); this one is " + statementDigest.slice(0, 16)); return; }
        return S.verify(entry, "countersignature", subtle, null).then(function (r) {
          if (!r.ok) problems.push("the signature naming " + who + " fails: " + r.detail);
          else good.push({ role: role, key: key, signed_at: entry.signed_at });
        });
      });
    }, Promise.resolve()).then(function () {
      Object.keys(expected || {}).forEach(function (role) {
        var mine = good.filter(function (c) { return c.role === role; });
        if (!mine.length) problems.push("no good " + role + " counter-signature");
        else if (mine.every(function (c) { return c.key !== expected[role]; })) problems.push("the " + role + " counter-signature is by " + mine.map(function (c) { return c.key; }).join(", ") + ", not by the expected " + expected[role]);
      });
      return { good: good, problems: problems };
    });
  }

  function check(files, subtle, pins) {
    if (!subtle) return Promise.reject(new Error("no Web Crypto here, so no check ran"));
    pins = pins || {};
    var out = [];
    function add(id, status, detail) { out.push({ id: id, status: status, detail: detail || "" }); }
    function done(doc) {
      return { ok: out.every(function (c) { return c.status !== "fail"; }), complete: out.every(function (c) { return c.status === "pass"; }), checks: out, statement: doc };
    }
    var doc, sidecar = null;
    if (typeof files.statement !== "string") { add("format", "fail", "choose statement.json"); return Promise.resolve(done(null)); }
    try { doc = JSON.parse(files.statement); } catch (e) { add("format", "fail", "statement.json is not JSON"); return Promise.resolve(done(null)); }
    if (!doc || doc.v !== "FIDU1" || doc.type !== "outcome-statement" || !Array.isArray(doc.lines) || !doc.totals) { add("format", "fail", "this is not a FIDU1 outcome statement"); return Promise.resolve(done(null)); }
    add("format", "pass", doc.lines.length + " lines, signed " + String(doc.issued_at).slice(0, 10));
    if (typeof files.cosign === "string") {
      try { sidecar = JSON.parse(files.cosign); } catch (e) { sidecar = undefined; }
    }
    var spelled = [S.canonical(files.statement) ? null : "statement.json", sidecar !== null && !S.canonical(files.cosign) ? "the sidecar" : null].filter(Boolean);
    add("canonical", spelled.length ? "fail" : "pass", spelled.length ? spelled.join(" and ") + " not in canonical form" : "");

    return S.verify(doc, "outcome-statement", subtle, pins.key || null).then(function (r) {
      add("signature", r.ok ? "pass" : "fail", r.ok ? (pins.key ? "made by the pinned key" : "made by " + r.key + ", the key it names: pin the buyer's key to know who signed") : r.detail);
      var given = files.inputs || {}, named = doc.inputs || {}, names = Object.keys(given).filter(function (n) { return n in named; });
      if (!names.length) { add("inputs", "open", "no input files chosen, so their digests were not checked"); return; }
      return Promise.all(names.map(function (n) { return S.sha256(subtle, given[n]); })).then(function (hashes) {
        var bad = [], missing = Object.keys(named).filter(function (n) { return named[n] !== null && !(n in given); });
        names.forEach(function (n, i) { if (named[n] === null) bad.push(n + " was not part of the statement"); else if (hashes[i] !== named[n]) bad.push(n + " differs"); });
        if ("contract.json" in given && named["contract.json"] !== null) {
          try {
            var contract = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(given["contract.json"]));
            return S.digest(subtle, contract).then(function (d) {
              if (!doc.contract || d !== doc.contract.digest) bad.push("the contract's digest is not the one the statement names");
              finish();
            });
          } catch (e) { bad.push("contract.json does not read as JSON"); }
        }
        finish();
        function finish() {
          if (bad.length) add("inputs", "fail", "these files differ from the ones the statement was built from: " + bad.join("; "));
          else if (missing.length) add("inputs", "open", names.length + " files match; not chosen: " + missing.join(", "));
          else add("inputs", "pass", names.length + " files match the digests the statement records");
        }
      });
    }).then(function () {
      var wrong = [];
      doc.lines.forEach(function (line) { var p = lineProblem(line); if (p) wrong.push("line " + line.line + " " + p); });
      add("lines", wrong.length ? "fail" : "pass", wrong.length ? wrong.slice(0, 5).join("; ") + (wrong.length > 5 ? "; and " + (wrong.length - 5) + " more" : "") : "every verdict follows from its findings");
      var sums = totals(doc.lines), stated = doc.totals, off = [];
      ["lines", "billed_cents", "supported_cents", "disputed_cents", "disputed_share_bp", "sampled_lines"].forEach(function (k) { if (stated[k] !== sums[k]) off.push(k); });
      ["by_verdict", "by_rule", "reviewed"].forEach(function (k) { if (S.canon(stated[k]) !== S.canon(sums[k])) off.push(k); });
      add("totals", off.length ? "fail" : "pass", off.length ? "these totals are not the sum of the lines: " + off.join(", ") : "every total is the sum of the lines");
      var stated_total = doc.invoice_total;
      if (stated_total === null || stated_total === undefined) add("invoice", "pass", "no invoice total was stated");
      else {
        var fits = stated_total.export_cents === sums.billed_cents && stated_total.difference_cents === stated_total.stated_cents - stated_total.export_cents && stated_total.matches === (stated_total.difference_cents === 0);
        add("invoice", fits ? "pass" : "fail", fits ? (stated_total.matches ? "the stated total is the sum of the billed lines" : "the stated total differs from the billed lines by " + stated_total.difference_cents + " cents, as the statement says") : "the invoice total section does not add up");
      }
      if (sidecar === null) {
        var wanted = Object.keys(pins.cosigners || {});
        add("countersignatures", wanted.length ? "fail" : "open", wanted.length ? "no sidecar chosen, and " + wanted.join(", ") + " must have countersigned" : "no sidecar chosen");
        return;
      }
      if (sidecar === undefined) { add("countersignatures", "fail", "the sidecar is not JSON"); return; }
      return S.digest(subtle, doc).then(function (d) { return cosignProblems(sidecar, d, pins.cosigners, subtle); }).then(function (r) {
        add("countersignatures", r.problems.length ? "fail" : "pass", r.problems.length ? r.problems.join("; ") : r.good.map(function (c) { return c.role + " " + c.key.slice(0, 20) + "... on " + String(c.signed_at).slice(0, 10); }).join("; "));
      });
    }).then(function () {
      add("replay", "open", "rebuilding each line from the records runs the meter's rules: fiduciary meter verify statement.json --inputs <folder>");
      return done(doc);
    }).catch(function (e) {
      add("read", "fail", "the files cannot be read: " + e.message);
      return done(doc);
    });
  }

  var api = { check: check, totals: totals, lineProblem: lineProblem };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.MeterVerify = api;
})(typeof self !== "undefined" ? self : this);
