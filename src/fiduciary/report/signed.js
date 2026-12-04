// FIDU1 documents that carry their signer (1.23.0), checked in a browser with Web Crypto
// alone: what fiduciary/signed.py's verify() does, for the meter's statements and
// counter-signatures and proof's verdicts (meter.js and proof.js build on it).
//
//   canon(value)          ARC1's canonical JSON: keys sorted by UTF-16 code units, no
//                         whitespace, safe integers only (a float or a large number throws)
//   canonical(text)       whether a file is the one canonical spelling of what it holds,
//                         followed by one newline, as the meter and proof write it
//   verify(doc, kind, subtle, pin) -> Promise of {ok, key, detail}
//                         the issuer's key is well formed and, with a pin, is the pinned key;
//                         the key id is the key's (SHA-256 of "ARC1/ed25519/v1\n" + raw, 16 hex);
//                         the Ed25519 signature holds over "FIDU1/<kind>/v1\n" followed by
//                         SHA-512 of the canonical document with sig reduced to {alg, key_id}
//   sha256(bytes), digest(value)  hex SHA-256 of raw bytes, and of a value's canonical bytes
//
// Loaded before meter.js and proof.js in the browser (window.FiduSigned), and by Node for
// their tests (module.exports).
(function (root) {
  "use strict";
  var KINDS = ["outcome-statement", "countersignature", "proof-verdict"];

  function utf8(text) { return new TextEncoder().encode(text); }
  function hexBytes(hex) {
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }
  function bytesHex(u8) {
    var s = "";
    for (var i = 0; i < u8.length; i++) s += ("0" + u8[i].toString(16)).slice(-2);
    return s;
  }
  function concat(a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a, 0); out.set(b, a.length);
    return out;
  }

  function canon(v) {
    if (v === null || typeof v !== "object") {
      if (typeof v === "number" && !Number.isSafeInteger(v)) throw new Error("a number that is not a safe integer");
      return JSON.stringify(v);
    }
    if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
    return "{" + Object.keys(v).sort().map(function (k) { return JSON.stringify(k) + ":" + canon(v[k]); }).join(",") + "}";
  }

  function canonical(text) {
    try { return canon(JSON.parse(text)) + "\n" === text; } catch (e) { return false; }
  }

  function sha(subtle, alg, bytes) {
    return subtle.digest(alg, bytes).then(function (ab) { return new Uint8Array(ab); });
  }
  function sha256(subtle, bytes) { return sha(subtle, "SHA-256", bytes).then(bytesHex); }
  function digest(subtle, value) { return sha256(subtle, utf8(canon(value))); }

  function keyId(subtle, spec) {
    return sha(subtle, "SHA-256", concat(utf8("ARC1/ed25519/v1\n"), hexBytes(spec.slice(8))))
      .then(function (h) { return bytesHex(h).slice(0, 16); });
  }

  // The same order and words as signed.verify(): who signed, then how, then whether it holds.
  function verify(doc, kind, subtle, pin) {
    function no(detail) { return Promise.resolve({ ok: false, key: null, detail: detail }); }
    if (KINDS.indexOf(kind) < 0) return no(kind + " is not a type this page checks");
    var issuer = doc && doc.issuer, sig = doc && doc.sig;
    if (!issuer || typeof issuer !== "object" || !sig || typeof sig !== "object") return no("the document has no issuer or no sig");
    var spec = issuer.key;
    if (typeof spec !== "string" || !/^ed25519:[0-9a-f]{64}$/.test(spec)) return no("a key is written ed25519:<64 lowercase hex>");
    if (pin && spec !== pin) return no("signed by " + spec + ", not by the expected key " + pin);
    if (sig.alg !== "ed25519") return no("the signature algorithm is " + (typeof sig.alg === "string" ? "'" + sig.alg + "'" : String(sig.alg)) + ", not 'ed25519'");
    return keyId(subtle, spec).then(function (id) {
      if (sig.key_id !== id) return { ok: false, key: null, detail: "the key id does not belong to the issuer's key" };
      if (typeof sig.signature !== "string" || !/^[0-9a-f]{128}$/.test(sig.signature)) return { ok: false, key: null, detail: "the signature is not 128 lowercase hex characters" };
      var reduced = {};
      Object.keys(doc).forEach(function (k) { reduced[k] = doc[k]; });
      reduced.sig = { alg: sig.alg, key_id: sig.key_id };
      var text;
      try { text = canon(reduced); } catch (e) { return { ok: false, key: null, detail: "the document is outside canonical JSON: " + e.message }; }
      return sha(subtle, "SHA-512", utf8(text)).then(function (h512) {
        var message = concat(utf8("FIDU1/" + kind + "/v1\n"), h512);
        return subtle.importKey("raw", hexBytes(spec.slice(8)), { name: "Ed25519" }, false, ["verify"])
          .then(function (k) { return subtle.verify({ name: "Ed25519" }, k, hexBytes(sig.signature), message); })
          .then(function (good) { return good ? { ok: true, key: spec, detail: "" } : { ok: false, key: null, detail: "the signature does not match the document" }; });
      });
    });
  }

  var api = { KINDS: KINDS, canon: canon, canonical: canonical, verify: verify, sha256: sha256, digest: digest, utf8: utf8 };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.FiduSigned = api;
})(typeof self !== "undefined" ? self : this);
