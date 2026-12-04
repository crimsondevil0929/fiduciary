// The Outcome Meter's local page. It talks only to the server that served it, on loopback.
// Every value from a file is shown with textContent, never parsed as HTML.
"use strict";

(function () {
  var BASE = location.pathname.replace(/[^/]*$/, "");
  var STATE = null;
  var SLOTS = [
    ["invoice", "The invoice", "One row per billed line, or a vendor's usage export.", true],
    ["conversations", "The helpdesk export", "One row per conversation or ticket.", true],
    ["events", "What happened after", "Optional: reopens, follow-ups, refunds, escalations.", true],
    ["reviews", "Reviewer verdicts", "Optional: verdicts on sampled lines.", true],
    ["contract.json", "The contract terms", "Written by a preset, or your own.", false],
    ["mapping.json", "The column mapping", "Optional: written by a preset or by step 3.", false],
    ["invoice_total.json", "The invoice total", "Optional: saved in step 4.", false]
  ];

  function h(tag, attrs) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        var value = attrs[key];
        if (value === null || value === undefined || value === false) return;
        if (key === "text") node.textContent = value;
        else if (key.slice(0, 2) === "on") node.addEventListener(key.slice(2), value);
        else node.setAttribute(key, value === true ? "" : value);
      });
    }
    for (var i = 2; i < arguments.length; i++) {
      var child = arguments[i];
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) child.forEach(function (c) { if (c) node.appendChild(c); });
      else node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
    }
    return node;
  }
  function $(id) { return document.getElementById(id); }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }

  // Currencies whose smallest unit is not a hundredth: the same table as tables.MINOR_UNITS.
  var MINOR = {
    BIF: 0, CLP: 0, DJF: 0, GNF: 0, ISK: 0, JPY: 0, KMF: 0, KRW: 0, PYG: 0, RWF: 0, UGX: 0,
    UYI: 0, VND: 0, VUV: 0, XAF: 0, XOF: 0, XPF: 0,
    BHD: 3, IQD: 3, JOD: 3, KWD: 3, LYD: 3, OMR: 3, TND: 3,
    CLF: 4, UYW: 4
  };
  function places(currency) {
    return Object.prototype.hasOwnProperty.call(MINOR, currency) ? MINOR[currency] : 2;
  }
  function decimal(amount, currency, thousands) {
    var sign = amount < 0 ? "-" : "";
    var abs = Math.abs(amount);
    var scale = Math.pow(10, places(currency));
    var whole = Math.floor(abs / scale);
    var text = thousands ? whole.toLocaleString("en-US") : String(whole);
    if (scale === 1) return sign + text;
    var part = String(abs % scale);
    while (part.length < String(scale).length - 1) part = "0" + part;
    return sign + text + "." + part;
  }
  function money(amount, currency) { return currency + " " + decimal(amount, currency, true); }
  function percent(bp) {
    var rest = String(bp % 100);
    if (rest.length < 2) rest = "0" + rest;
    return Math.floor(bp / 100) + "." + rest + "%";
  }
  function plural(n, one, many) { return n.toLocaleString("en-US") + " " + (n === 1 ? one : many); }
  function toCents(text, currency) {
    var found = /^\s*(\d{1,11})(?:\.(\d{1,4}))?\s*$/.exec(text || "");
    if (!found) return null;
    var digits = places(currency);
    var part = found[2] || "";
    if (/[1-9]/.test(part.slice(digits))) return null;
    part = (part + "0000").slice(0, digits);
    return parseInt(found[1], 10) * Math.pow(10, digits) + (digits ? parseInt(part, 10) : 0);
  }

  function notice(message, ok) {
    var box = $("notice");
    box.hidden = !message;
    box.className = ok ? "notice ok" : "notice";
    box.textContent = message || "";
    if (message) box.scrollIntoView({ block: "nearest" });
  }

  function request(method, path, body, raw) {
    var headers = { "X-Fidmeter-UI": "1" };
    var payload;
    if (raw !== undefined) {
      headers["Content-Type"] = "application/octet-stream";
      payload = raw;
    } else if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      payload = JSON.stringify(body);
    }
    var init = { method: method, headers: method === "GET" ? {} : headers, credentials: "same-origin" };
    if (payload !== undefined) init.body = payload;
    return fetch(BASE + path, init).then(function (response) {
      return response.json().then(function (data) {
        if (!response.ok) throw new Error(data.error || "the request failed (" + response.status + ")");
        return data;
      });
    });
  }
  function act(promise, done) {
    return promise.then(function (state) {
      render(state);
      notice(done || "", true);
    }).catch(function (error) { notice(error.message, false); });
  }

  // -- 1. files ------------------------------------------------------------------------

  function fileFor(slot) {
    var names = (STATE.files || []).map(function (f) { return f; });
    for (var i = 0; i < names.length; i++) {
      var name = names[i].name;
      if (name === slot || name === slot + ".csv" || name === slot + ".json") return names[i];
    }
    return null;
  }
  function upload(slot, isTable, file) {
    var name = slot;
    if (isTable) {
      var lower = file.name.toLowerCase();
      if (!/\.(csv|json)$/.test(lower)) { notice("Choose a .csv or .json file.", false); return; }
      name = slot + (lower.slice(-5) === ".json" ? ".json" : ".csv");
    }
    file.arrayBuffer().then(function (bytes) {
      act(request("POST", "api/file?name=" + encodeURIComponent(name), undefined, bytes),
        "Saved " + file.name + " as " + name + ".");
    });
  }
  function renderFiles() {
    var rows = SLOTS.map(function (slot) {
      var found = fileFor(slot[0]);
      var input = h("input", { type: "file", accept: slot[3] ? ".csv,.json" : ".json", hidden: true,
        onchange: function (event) { if (event.target.files[0]) upload(slot[0], slot[3], event.target.files[0]); } });
      return h("div", { class: "file" },
        h("div", null, h("div", { class: "name", text: slot[1] }), h("div", { class: "what", text: slot[2] })),
        h("div", { class: "what", text: found ? found.name + ", " + plural(found.size, "byte", "bytes") : "not given" }),
        h("div", { class: "actions" }, input,
          h("button", { type: "button", onclick: function () { input.click(); }, text: found ? "Replace" : "Choose file" }),
          found ? h("button", { type: "button", class: "quiet", text: "Remove",
            onclick: function () { act(request("POST", "api/remove", { name: found.name }), "Removed " + found.name + "."); } }) : null));
    });
    clear($("files")).appendChild(h("div", { class: "files" }, rows));
  }

  // -- 2. how the files were read --------------------------------------------------------

  function renderCheck() {
    var check = STATE.check;
    clear($("problems"));
    check.problems.forEach(function (p) { $("problems").appendChild(h("li", { text: p })); });
    $("check").textContent = check.lines.join("\n");
  }

  // -- 3. columns ----------------------------------------------------------------------

  function renderColumns() {
    var box = clear($("columns"));
    var any = false;
    Object.keys(STATE.tables).forEach(function (table) {
      var info = STATE.tables[table];
      if (!info.file || info.problem) return;
      any = true;
      var rows = info.columns.map(function (column) {
        var select = h("select", { "data-table": table, "data-column": column.name });
        var chosen = column.source || "";
        if (table === "invoice" && column.name === "line_id") {
          select.appendChild(h("option", { value: "@conversation", text: "made from conversation_id" }));
          if (info.line_ids === "per_conversation") chosen = "@conversation";
        }
        select.appendChild(h("option", { value: "", text: column.optional ? "not in the file" : "choose a column" }));
        info.header.forEach(function (name) { select.appendChild(h("option", { value: name, text: name })); });
        select.value = chosen;
        return h("tr", null, h("td", null, h("code", { text: column.name })),
          h("td", null, select),
          h("td", { class: "muted small", text: column.optional ? "optional" : (column.source || chosen ? "" : "missing") }));
      });
      box.appendChild(h("div", { class: "table-name", text: table + " (" + info.file + ")" }));
      box.appendChild(h("div", { class: "scroll" }, h("table", null,
        h("tr", null, h("th", { text: "Meter column" }), h("th", { text: "Your column" }), h("th", { text: "" })), rows)));
    });
    if (!any) box.appendChild(h("p", { class: "muted", text: "Choose a file in step 1 to map its columns." }));
    $("save-mapping").disabled = !any;
  }
  function saveMapping() {
    var mapping = JSON.parse(JSON.stringify(STATE.mapping || {}));
    mapping.columns = mapping.columns || {};
    var selects = document.querySelectorAll("#columns select");
    var tables = {};
    Array.prototype.forEach.call(selects, function (select) {
      var table = select.getAttribute("data-table");
      var column = select.getAttribute("data-column");
      tables[table] = tables[table] || {};
      if (select.value === "@conversation") {
        mapping.invoice = mapping.invoice || {};
        mapping.invoice.line_ids = "per_conversation";
      } else {
        if (table === "invoice" && column === "line_id" && mapping.invoice) mapping.invoice.line_ids = "column";
        if (select.value) tables[table][column] = select.value;
      }
    });
    Object.keys(tables).forEach(function (table) { mapping.columns[table] = tables[table]; });
    act(request("POST", "api/mapping", { mapping: mapping }), "Saved mapping.json.");
  }

  // -- 4. contract and invoice total -----------------------------------------------------

  function field(label, input) { return h("label", null, label, input); }
  function renderContract() {
    var form = clear($("contract-form"));
    var contract = STATE.contract;
    if (!contract) {
      form.appendChild(h("p", { class: "muted", text: STATE.contract_problem
        ? "contract.json could not be read: " + STATE.contract_problem + " Replace it in step 1, or write a new one from a preset."
        : "Start from a preset in step 1, or choose a contract.json." }));
      $("total-form").hidden = true;
      return;
    }
    $("total-form").hidden = false;
    var row = h("div", { class: "row" },
      field("Name", h("input", { name: "name", value: contract.name || "", size: 28 })),
      field("From", h("input", { name: "start", type: "date", value: String(contract.period.start).slice(0, 10) })),
      field("Up to (not included)", h("input", { name: "end", type: "date", value: String(contract.period.end).slice(0, 10) })),
      field("Currency", h("input", { name: "currency", value: contract.currency, maxlength: 3, size: 4 })));
    var prices = h("div", { class: "row" }, (contract.billable || []).map(function (kind) {
      var cents = (contract.price_cents || {})[kind];
      return field("Price: " + kind, h("input", { name: "price:" + kind, inputmode: "decimal",
        value: cents === undefined ? "" : decimal(cents, contract.currency) }));
    }));
    var windows = h("div", { class: "row" },
      field("Reopen window, hours", h("input", { name: "reopen_window_hours", type: "number", min: 1, value: contract.reopen_window_hours })),
      field("Repeat contact window, hours", h("input", { name: "repeat_contact_window_hours", type: "number", min: 1, value: contract.repeat_contact_window_hours })),
      field("Refund and escalation window, hours", h("input", { name: "contradiction_window_hours", type: "number", min: 1, value: contract.contradiction_window_hours })));
    var flags = h("div", { class: "row" },
      h("label", { class: "check" }, h("input", { type: "checkbox", name: "one_per_conversation", checked: !!contract.one_per_conversation }), "One billed outcome per conversation"),
      h("label", { class: "check" }, h("input", { type: "checkbox", name: "human_request_billable", checked: !!contract.human_request_billable }), "Bill a conversation where the customer asked for a person"));
    form.appendChild(row);
    form.appendChild(prices);
    form.appendChild(windows);
    form.appendChild(flags);
    form.appendChild(h("button", { type: "submit", text: "Save the contract" }));
    var total = STATE.invoice_total || {};
    $("total-form").elements.total.value = total.total || "";
    $("total-form").elements.source.value = total.source || "";
  }
  function saveContract(event) {
    event.preventDefault();
    var form = event.target.elements;
    var contract = JSON.parse(JSON.stringify(STATE.contract));
    contract.name = form.name.value;
    contract.currency = form.currency.value.trim().toUpperCase();
    contract.period = { start: form.start.value + "T00:00:00Z", end: form.end.value + "T00:00:00Z" };
    var problem = null;
    (contract.billable || []).forEach(function (kind) {
      var cents = toCents(form["price:" + kind].value, contract.currency);
      if (cents === null) {
        problem = "The price for " + kind + " must be a decimal amount in " + contract.currency +
          ", with at most " + places(contract.currency) + " decimal places.";
      } else {
        contract.price_cents[kind] = cents;
      }
    });
    if (problem) { notice(problem, false); return; }
    ["reopen_window_hours", "repeat_contact_window_hours", "contradiction_window_hours"].forEach(function (name) {
      contract[name] = parseInt(form[name].value, 10);
    });
    contract.one_per_conversation = form.one_per_conversation.checked;
    contract.human_request_billable = form.human_request_billable.checked;
    act(request("POST", "api/contract", { contract: contract }), "Saved contract.json.");
  }
  function saveTotal(event) {
    event.preventDefault();
    var form = event.target.elements;
    act(request("POST", "api/total", { total: form.total.value, source: form.source.value,
      currency: STATE.contract ? STATE.contract.currency : "" }), "Saved invoice_total.json.");
  }

  // -- 5. run ----------------------------------------------------------------------------

  function renderResult() {
    var box = clear($("result"));
    var result = STATE.result;
    $("run").disabled = !STATE.check.ok;
    if (!STATE.check.ok) {
      box.appendChild(h("p", { class: "muted", text: "Step 2 lists what to fix before the meter can run." }));
      return;
    }
    if (!result) return;
    var currency = result.contract.currency;
    var t = result.totals;
    box.appendChild(h("div", { class: "stats" },
      h("div", { class: "stat" }, h("b", { text: money(t.billed_cents, currency) }), h("span", { text: plural(t.lines, "billed line", "billed lines") })),
      h("div", { class: "stat" }, h("b", { text: money(t.supported_cents, currency) }), h("span", { text: "supported by your records" })),
      h("div", { class: "stat" }, h("b", { text: money(t.disputed_cents, currency) }), h("span", { text: plural(t.disputed_lines, "disputed line", "disputed lines") })),
      h("div", { class: "stat" }, h("b", { text: percent(t.disputed_share_bp) }), h("span", { text: "of the bill disputed" }))));
    var total = result.invoice_total;
    if (total) {
      box.appendChild(h("p", { text: total.matches
        ? "The invoice states " + money(total.stated_cents, currency) + ", and the export adds up to the same."
        : "The invoice states " + money(total.stated_cents, currency) + ", but the export adds up to " +
          money(total.export_cents, currency) + ": a gap of " + money(Math.abs(total.difference_cents), currency) + "." }));
    }
    var titles = {};
    var rows = [];
    result.groups.forEach(function (group) {
      group.reasons.forEach(function (reason) {
        titles[reason.reason] = reason.title;
        rows.push(h("tr", null, h("td", { text: reason.title }), h("td", { class: "num", text: String(reason.lines) }),
          h("td", { class: "num", text: money(reason.disputed_cents, currency) })));
      });
    });
    if (rows.length) {
      box.appendChild(h("div", { class: "scroll" }, h("table", null,
        h("tr", null, h("th", { text: "Why" }), h("th", { class: "num", text: "Lines" }), h("th", { class: "num", text: "Disputed" })), rows)));
    } else {
      box.appendChild(h("p", { text: "Nothing to dispute: your records support every billed line." }));
    }
    if (result.not_checked.length) {
      box.appendChild(h("p", { class: "table-name", text: "What these records could not show" }));
      box.appendChild(h("ul", null, result.not_checked.map(function (gap) { return h("li", { text: gap.why }); })));
    }
    box.appendChild(h("div", { class: "downloads" },
      h("a", { href: BASE + "api/packet.zip", text: "Download the dispute packet (.zip)",
        onclick: function (event) { event.preventDefault(); download("api/packet.zip", "dispute-packet.zip"); } }),
      h("a", { href: BASE + "api/statement.json", class: "quiet", text: "Download statement.json",
        onclick: function (event) { event.preventDefault(); download("api/statement.json", "statement.json"); } })));
    box.appendChild(h("p", { class: "muted small", text: "Signed by " + result.signer + ". Statement digest " +
      result.digest.slice(0, 16) + "." }));
    if (result.lines.length) {
      var lines = result.lines.map(function (line) {
        return h("tr", null, h("td", { text: line.line }), h("td", { text: line.conversation }),
          h("td", { text: String(line.billed_at).slice(0, 10) }),
          h("td", { class: "num", text: money(line.disputed_cents, currency) }),
          h("td", { text: titles[line.reason] || line.reason }), h("td", { class: "small", text: line.detail }));
      });
      box.appendChild(h("p", { class: "table-name", text: "Disputed lines" +
        (result.lines_shown < t.disputed_lines ? " (the first " + result.lines_shown + "; the packet has all)" : "") }));
      box.appendChild(h("div", { class: "scroll" }, h("table", null,
        h("tr", null, h("th", { text: "Line" }), h("th", { text: "Conversation" }), h("th", { text: "Billed" }),
          h("th", { class: "num", text: "Disputed" }), h("th", { text: "Reason" }), h("th", { text: "Why" })), lines)));
    }
  }

  // A download is fetched first, so a refusal (the files changed since the run) shows as a
  // message instead of being saved under the file's name.
  function download(path, name) {
    fetch(BASE + path, { credentials: "same-origin" }).then(function (response) {
      if (!response.ok) {
        return response.json().then(function (data) { throw new Error(data.error || "the download failed"); });
      }
      return response.blob().then(function (blob) {
        var link = h("a", { href: URL.createObjectURL(blob), download: name });
        document.body.appendChild(link);
        link.click();
        setTimeout(function () { URL.revokeObjectURL(link.href); link.remove(); }, 1000);
        notice("Saved " + name + ".", true);
      });
    }).catch(function (error) { notice(error.message, false); });
  }

  // -- the whole page ----------------------------------------------------------------------

  function render(state) {
    STATE = state;
    $("signer").textContent = "Local only. Nothing leaves this machine. Statements are signed with " +
      (state.own_key ? "a key made for this session" : "your key") + ": " + state.signer + ".";
    var select = clear($("preset-name"));
    state.presets.forEach(function (name) { select.appendChild(h("option", { value: name, text: name })); });
    renderFiles();
    renderCheck();
    renderColumns();
    renderContract();
    renderResult();
  }

  document.addEventListener("DOMContentLoaded", function () {
    $("preset-form").addEventListener("submit", function (event) {
      event.preventDefault();
      var form = event.target.elements;
      act(request("POST", "api/preset", { name: form.name.value, month: form.month.value,
        price: form.price.value, currency: form.currency.value }), "Wrote mapping.json, contract.json and ZENDESK.md.");
    });
    $("save-mapping").addEventListener("click", saveMapping);
    $("contract-form").addEventListener("submit", saveContract);
    $("total-form").addEventListener("submit", saveTotal);
    $("clear-total").addEventListener("click", function () {
      act(request("POST", "api/total", { clear: true }), "Removed invoice_total.json.");
    });
    $("run").addEventListener("click", function () {
      act(request("POST", "api/run", {}), "The meter ran. The statement is signed.");
    });
    var month = $("preset-form").elements.month;
    var now = new Date();
    var prior = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1));
    month.value = prior.toISOString().slice(0, 7);
    request("GET", "api/state").then(render).catch(function (error) { notice(error.message, false); });
  });
})();
