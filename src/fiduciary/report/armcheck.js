// The two browser check pages (1.23.0): meter/check.html and proof/check.html. Each page loads
// signed.js, then meter.js or proof.js, then this file, and carries a JSON config:
//   {"arm": "meter", "files": [...], "keys": {"buyer": ..., "auditor": ...}}
//   {"arm": "proof", "keys": {"runner": ...}}
// It reads the files a person chooses, or fetches the sample files beside the page, runs the
// checks with Web Crypto and lists the result. Nothing is sent anywhere: the sample files come
// from this site, and the checks run in the page.
(function () {
  "use strict";
  var config = JSON.parse(document.getElementById("arm-config").textContent);
  var list = document.getElementById("arm-result");
  function el(id) { return document.getElementById(id); }
  function text(u8) { return new TextDecoder("utf-8").decode(u8); }
  function json(u8) { try { return JSON.parse(text(u8)); } catch (e) { return null; } }
  function encode(doc) { return new TextEncoder().encode(window.FiduSigned.canon(doc) + "\n"); }

  function item(kind, words) {
    var li = document.createElement("li");
    li.className = kind;
    li.textContent = words;
    list.appendChild(li);
  }
  function show(result, note) {
    list.textContent = "";
    if (note) item("note", note);
    result.checks.forEach(function (c) {
      item(c.status, c.status.toUpperCase() + " " + c.id + (c.detail ? ": " + c.detail : ""));
    });
    item("summary", !result.ok ? "These files do not check out."
      : result.complete ? "Every check passed."
        : "Nothing failed. Each open item needs the files or the command it gives.");
  }
  function failed(error) {
    list.textContent = "";
    item("fail", "No check ran: " + error.message);
  }
  function chosen() {
    return Promise.all(Array.prototype.slice.call(el("arm-files").files).map(function (file) {
      return file.arrayBuffer().then(function (ab) { return [file.name, new Uint8Array(ab)]; });
    }));
  }
  function fetched(names) {
    return Promise.all(names.map(function (name) {
      return fetch("sample/" + name, { cache: "no-store" }).then(function (r) {
        if (!r.ok) throw new Error("sample/" + name + " is not beside this page (" + r.status + ")");
        return r.arrayBuffer();
      }).then(function (ab) { return [name.split("/").pop(), new Uint8Array(ab)]; });
    }));
  }
  var subtle = window.crypto && window.crypto.subtle;

  // -- the meter: a statement, its sidecar and its input files ------------------------------
  function meter(pairs, note) {
    var files = { inputs: {} };
    pairs.forEach(function (pair) {
      var doc = /\.json$/.test(pair[0]) ? json(pair[1]) : null;
      if (doc && doc.type === "outcome-statement") files.statement = text(pair[1]);
      else if (doc && doc.type === "countersignatures") files.cosign = text(pair[1]);
      else files.inputs[pair[0]] = pair[1];
    });
    var pins = { key: el("arm-pin").value.trim() || null, cosigners: {} };
    var role = el("arm-cosigner").value.trim();
    if (role) pins.cosigners[role.split("=")[0]] = role.split("=").slice(1).join("=");
    return window.MeterVerify.check(files, subtle, pins).then(function (r) { show(r, note); }, failed);
  }
  function meterSample(change) {
    el("arm-pin").value = config.keys.buyer;
    el("arm-cosigner").value = "auditor=" + config.keys.auditor;
    return fetched(config.files).then(function (pairs) {
      var note = "The sample month: " + config.files.join(", ") + ".";
      if (change) {
        pairs = pairs.map(function (pair) {
          if (pair[0] !== "statement.json") return pair;
          var doc = JSON.parse(text(pair[1]));
          var line = doc.lines.filter(function (l) { return l.verdict === "contradicted"; })[0];
          line.verdict = "confirmed";
          line.supported_cents = line.amount_cents;
          note = "The sample, with line " + line.line + " edited from contradicted to confirmed. " +
            "Nothing else was changed.";
          return [pair[0], encode(doc)];
        });
      }
      return meter(pairs, note);
    }).catch(failed);
  }

  // -- proof: a verdict, its bundle and its run logs ----------------------------------------
  function proof(pairs, note) {
    var files = { logs: {} };
    pairs.forEach(function (pair) {
      var doc = /\.json$/.test(pair[0]) ? json(pair[1]) : null;
      if (doc && doc.type === "proof-verdict") files.verdict = text(pair[1]);
      else if (doc && doc.schema === "fidproof/bundle/v1") files.bundle = text(pair[1]);
      else files.logs[pair[0]] = pair[1];
    });
    var pin = el("arm-pin").value.trim() || null;
    return window.ProofVerify.check(files, subtle, pin).then(function (r) { show(r, note); }, failed);
  }
  function proofSample(name, change) {
    el("arm-pin").value = config.keys.runner;
    return fetched([name + ".bundle.json", name + ".verdict.json"]).then(function (pairs) {
      var note = "The " + name + " sample: " + name + ".bundle.json and " + name + ".verdict.json.";
      if (change) {
        pairs = pairs.map(function (pair) {
          if (!/\.verdict\.json$/.test(pair[0])) return pair;
          var doc = JSON.parse(text(pair[1]));
          doc.verdict = "verified";
          doc.reasons = [];
          doc.claims.forEach(function (c) { c.status = "verified"; });
          doc.checks.forEach(function (c) { c.status = "verified"; c.details = []; });
          note = "The overclaiming verdict, edited to say verified everywhere it gives a status.";
          return [pair[0], encode(doc)];
        });
      }
      return proof(pairs, note);
    }).catch(failed);
  }

  function on(id, run) { var b = el(id); if (b) b.addEventListener("click", run); }
  if (config.arm === "meter") {
    on("arm-sample", function () { meterSample(false); });
    on("arm-changed", function () { meterSample(true); });
  } else {
    on("arm-honest", function () { proofSample("honest", false); });
    on("arm-overclaim", function () { proofSample("overclaim", false); });
    on("arm-changed", function () { proofSample("overclaim", true); });
  }
  el("arm-form").addEventListener("submit", function (event) {
    event.preventDefault();
    chosen().then(function (pairs) { return config.arm === "meter" ? meter(pairs, null) : proof(pairs, null); });
  });
})();
