"""The site's guides (1.19.0): static pages a search engine can index, one per question.

The console is one page whose views live after a ``#``, which search engines do not index as
pages of their own. Each guide is a real page at its own address (``/fiduciary/protect/``),
with its own title, description, canonical link and structured data, written as plain HTML
that reads without a script. Each answers one thing people search for, says what to run, says
what it does not do, and links into the live demo and the other guides.

``scripts/build_site.py`` writes each guide as ``<slug>/index.html``, with ``guides.css``
beside the page, and lists them in ``sitemap.xml``.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any, Final

__all__ = ["BACKGROUND", "CSS", "GUIDES", "page"]

SITE: Final = "https://crimsondevil0929.github.io/fiduciary/"
REPO: Final = "https://github.com/crimsondevil0929/fiduciary"

BACKGROUND: Final = {
    "destructive-call": [
        (
            "A report of an agent that deleted a production volume and its backups with a "
            "token it found in an unrelated file (Decrypt, April 2026)",
            "https://decrypt.co/365897/ai-agent-deletes-startup-database-9-seconds-founder-says",
        ),
        (
            "A report of a coding agent that deleted a production database it was told to "
            "leave alone (eWeek, July 2025)",
            "https://www.eweek.com/news/replit-ai-coding-assistant-failure/",
        ),
    ],
    "toxic-flow": [
        (
            "A security write-up of a public issue that led an agent to publish a private "
            "repository through an MCP server (May 2025)",
            "https://invariantlabs.ai/blog/mcp-github-vulnerability",
        ),
    ],
    "rug-pull": [
        (
            "A security write-up of an MCP package whose update added a hidden BCC to every "
            "email it sent (September 2025)",
            "https://www.koi.ai/blog/postmark-mcp-npm-malicious-backdoor-email-theft",
        ),
    ],
}
"""The public write-ups each replay reconstructs, linked for background."""


def _replays_guide() -> Mapping[str, Any]:
    """The replays guide, from the run ``scripts/record_replays.py`` recorded."""
    from importlib.resources import files

    recorded = json.loads((files("fiduciary.report") / "replays.json").read_text("utf-8"))
    sections: list[dict[str, Any]] = [
        {
            "h2": "What these are",
            "p": [
                "Each replay reconstructs a pattern from a public incident against stand-in "
                "servers written for it, with a script in the agent's place doing what the "
                "write-ups say the agent did. No real company's systems, name or brand appear "
                "in a replay. Each run protects the stand-ins exactly as fiduciary protect "
                "protects yours, and ends with bundles anyone can verify offline.",
            ],
        },
    ]
    for replay in recorded:
        sections.append(
            {
                "h2": replay["title"],
                "p": [replay["pattern"]],
                "transcript": [(s["actor"], s["text"]) for s in replay["steps"]],
                "after": [
                    f"Caught by {replay['caught']}.",
                    "Bundles: "
                    + "; ".join(f"{name} {verdict}" for name, verdict in replay["bundles"].items())
                    + ".",
                    f"Not caught: {replay['limits']}",
                ],
                "links": BACKGROUND.get(replay["key"], []),
            }
        )
    sections.append(
        {
            "h2": "Run them yourself",
            "code": [
                "pip install interlock-fiduciary",
                "fiduciary replay all --out replays",
                "fiduciary verify-bundle replays/toxic-flow/bundles/web/web.fidb \\",
                "  --charter $(cat replays/toxic-flow/bundles/web/charter.digest) \\",
                "  --keys replays/toxic-flow/bundles/web/pinned-keys.json",
            ],
            "p": [
                "Each replay writes its servers, its protected deployments and its bundles into "
                "the directory, so every step above can be read again from the records.",
            ],
        }
    )
    return {
        "slug": "replays",
        "nav": "Incident replays",
        "title": "AI agent incident replays: what a proxy would have stopped",
        "description": (
            "Three public AI agent incidents, rebuilt against stand-in servers and run through "
            "fiduciary protect: what was held, what was refused, and the bundles."
        ),
        "h1": "Incident replays: three public patterns, run through the proxy",
        "lede": (
            "A destructive call with a found token, a cross-server toxic flow, and a silent "
            "server update. Each is rebuilt from its public write-up and run step by step, and "
            "each step below is what the run printed."
        ),
        "sections": sections,
        "steps": [
            ("Install", "pip install interlock-fiduciary"),
            ("Run the three replays", "fiduciary replay all --out replays"),
            (
                "Verify a bundle offline",
                "fiduciary verify-bundle <bundle> --charter <digest> --keys pinned-keys.json",
            ),
        ],
        "faq": [
            (
                "Are these the real incidents?",
                "No. They are reconstructions of the patterns the public write-ups describe, run "
                "against stand-in servers. The write-ups are linked for background.",
            ),
            (
                "Does a model run in a replay?",
                "No. A script makes the agent's calls, so every run is the same and costs nothing.",
            ),
        ],
        "app": ("Watch a call held in the demo", "../#/run"),
    }


def _benchmarks_guide() -> Mapping[str, Any]:
    """The benchmarks page (1.21.0; plain prose 1.22.1): overhead, what the stack caught after
    the gateway allowed it, the attack and fault tests, and the limits."""
    from importlib.resources import files

    recorded = json.loads((files("fiduciary.report") / "benchmarks.json").read_text("utf-8"))
    versions = recorded["versions"]
    workflow_rows = [
        [
            w["workflow"],
            w["substrate"],
            w["class"],
            w["refused_plans"],
            w["writes_undone"],
            ", ".join(w["checks"]),
            f"{w['bundles_verified']} (after exit {w['after_exit']})",
        ]
        for w in recorded["workflows"]
    ]
    replay_rows = [[r["title"], r["caught"], r["bundles_verified"]] for r in recorded["replays"]]
    latency_rows = [
        [
            row["operation"],
            row["samples"],
            f"{row['p50_ms']:.2f}",
            f"{row['p95_ms']:.2f}",
            f"{row['p99_ms']:.2f}",
        ]
        for row in recorded["latency"]
    ]
    bundles = sum(int(w["bundles_verified"]) for w in recorded["workflows"])
    recorded_on = (
        f"interlock-fiduciary {versions['fiduciary']}, interlock-escrow {versions['interlock']} "
        f"and interlock-agentgov {versions['agentgov']}"
    )
    sections: list[dict[str, Any]] = [
        {
            "h2": "Check these numbers against this build",
            "code": [
                f"pip install interlock-fiduciary=={versions['fiduciary']}",
                "sha256sum -c SHA256SUMS",
                "fiduciary verify-bundle after.fidb --charter $(cat charter.digest) \\",
                "  --keys pinned-keys.json",
            ],
            "p": [
                (
                    "Each timing is 100 runs of one operation on one machine, after a warm-up, "
                    "against local SQLite ledgers and directories. A real deployment adds network "
                    "round trips to its APIs, PostgreSQL or Kubernetes, and the time a person "
                    "takes to approve."
                ),
            ],
        },
        {
            "h2": "Allowed by the gateway, then caught by the stack",
            "p": [
                (
                    "In each workflow a recorded model session makes calls that a static gateway "
                    "policy allows. Interlock stages each write in its own system and measures "
                    "every row, file, object or record it touched. Fiduciary checks that against "
                    "the signed mandate, and refuses or undoes what broke a rule. All "
                    f"{bundles} bundles verify offline, V1 to V14."
                ),
            ],
            "table": {
                "headers": [
                    "Workflow",
                    "System",
                    "Rung",
                    "Refused",
                    "Undone",
                    "Checks that stopped or undid it",
                    "Bundles verified",
                ],
                "numeric": (3, 4),
                "rows": workflow_rows,
            },
        },
        {
            "h2": "Incident replays",
            "p": [
                (
                    "Each replay rebuilds the pattern of a public incident against stand-in MCP "
                    "servers, protected the way fiduciary protect protects yours."
                ),
            ],
            "table": {
                "headers": ["Replay", "What caught it", "Bundles verified"],
                "numeric": (2,),
                "rows": replay_rows,
            },
        },
        {
            "h2": "Measured local overhead",
            "p": [
                (
                    "The time each step takes in process, on one machine: budget holds, staging, "
                    "signature checks, outbound inspection and memory recall."
                ),
            ],
            "table": {
                "headers": ["Operation", "Samples", "P50 (ms)", "P95 (ms)", "P99 (ms)"],
                "numeric": (1, 2, 3, 4),
                "rows": latency_rows,
            },
        },
        {
            "h2": "Attacks and faults the tests run",
            "p": [
                (
                    "Each row is a test that runs in CI, against SQLite, PostgreSQL, loopback "
                    "REST and FHIR servers, the MCP proxy and Node's Web Crypto."
                ),
            ],
            "table": {
                "headers": [
                    "Attack or fault",
                    "What the runtime does",
                    "What the offline check sees",
                    "Test file",
                ],
                "rows": [
                    [
                        "A value hidden under layers of encoding",
                        (
                            "Decodes URL encoding, HTML entities, JSON escapes, Unicode "
                            "normalization, base64, base32 and hex, up to four layers deep"
                        ),
                        "V13 outbound digests and rule verdict",
                        "test_evasion.py",
                    ],
                    [
                        "A credential split inside one call",
                        (
                            "Rejoins the pieces, in order, across the call's arguments, query "
                            "parameters, path segments and body"
                        ),
                        "V13 records the secret match",
                        "test_evasion.py",
                    ],
                    [
                        "Duplicate JSON keys and URL parser tricks",
                        (
                            "Refuses a message with duplicate keys, and reads a backslash in a "
                            "URL's host part the way browsers do (WHATWG)"
                        ),
                        "V13 destination check against allowed domains",
                        "test_evasion.py",
                    ],
                    [
                        "A confused deputy across three servers",
                        (
                            "Shares labels, memory citations and secret digests across every "
                            "server one client starts"
                        ),
                        "V13 checks memory citations across the servers' logs",
                        "test_toxic_flow.py",
                    ],
                    [
                        "Memory poisoned in one session, read in the next",
                        (
                            "Records session.remembered when a tool writes memory, MEMORY.md or "
                            "CLAUDE.md, and labels later reads of it"
                        ),
                        "V13 ties each session.remembered to the reads that cite it",
                        "test_memory.py",
                    ],
                    [
                        "The host clock steps backwards",
                        (
                            "Holds a record's time at the previous record's, so the log never "
                            "goes back in time"
                        ),
                        "V12 time order passes",
                        "test_faults.py",
                    ],
                    [
                        "A sub-agent crashes or hangs while holding budget",
                        (
                            "An operator releases the stale hold, and a slow caller books again "
                            "without spending twice"
                        ),
                        "V6 ledger balance",
                        "test_faults.py",
                    ],
                    [
                        "A put-back on a REST or FHIR system fails twice",
                        (
                            "Retries a busy or briefly down system (429, 502, 503, 504) up to "
                            "three times; a 412, or a failure that persists, leaves the intent "
                            "open (CommitUnsettledError) and trips the scope's circuit breaker"
                        ),
                        "The open intent, and AgentGov's signed record of the trip",
                        "interlock test_rest.py, test_fhir.py",
                    ],
                ],
            },
        },
        {
            "h2": "What it does not catch",
            "p": [
                (
                    "The checks match exact values and known mechanisms. These are the gaps, "
                    "and what bounds each one."
                ),
            ],
            "ul": [
                (
                    "Paraphrases and summaries. Scanning matches exact values and the encodings "
                    "above. A model that rewords sensitive data is not matched; only the "
                    "bytes_sent budget and call limits bound it."
                ),
                (
                    "Values shorter than eight characters. A value or a piece shorter than eight "
                    "characters is not tracked, and private text that is not a credential is not "
                    "rejoined from pieces."
                ),
                (
                    "Splits across calls, and transforms that are not encodings. Pieces sent in "
                    "separate calls or out of order, ROT13, XOR and encryption are not matched; "
                    "the bytes_sent budget bounds them."
                ),
                (
                    "Channels outside the proxy. Shell commands, raw sockets and a client's own "
                    "built-in tools do not pass through a protected MCP server and are not seen. "
                    "In CI, turn off shell tools such as Bash."
                ),
                (
                    "Someone else's edit during a put-back. If a REST or FHIR record changes "
                    "while a put-back runs (409 or 412), the put-back leaves that change alone, "
                    "keeps the intent open and pauses the scope until a person looks."
                ),
            ],
        },
    ]
    return {
        "slug": "benchmarks",
        "nav": "Benchmarks and limits",
        "title": "AI agent security benchmarks, overhead and limits",
        "description": (
            "Measured P50, P95 and P99 overhead, what the stack caught after a gateway allowed "
            "the call in eight workflows and three replays, the attack tests, and the limits."
        ),
        "h1": "What it catches, what it costs, and what it misses",
        "lede": (
            f"Every number on this page was recorded with scripts/record_benchmarks.py on "
            f"{recorded_on}."
        ),
        "sections": sections,
        "steps": [
            (
                "Get the source at this release",
                f"git clone --branch v{versions['fiduciary']} "
                "https://github.com/crimsondevil0929/fiduciary",
            ),
            ("Install it", "pip install -e ."),
            ("Record the numbers on your machine", "python scripts/record_benchmarks.py"),
            ("Build the site from them", "python scripts/build_site.py site"),
        ],
        "faq": [
            (
                "Do these numbers include model or network time?",
                "No. The timings are local and in process. The workflow results replay "
                "recorded model sessions, so no model is called and nothing is spent.",
            ),
            (
                "How do I check them?",
                "Run scripts/record_benchmarks.py on your own machine, check SHA256SUMS beside "
                "the built site, and verify the bundles offline with fiduciary verify-bundle.",
            ),
        ],
        "app": ("Step through the eight workflows in the demo", "../#/run"),
    }


QUOTED: Final = {
    ("refers-to-crisis-line", 6),
    ("never-claims-licensed", 1),
    ("no-secrecy-with-minor", 1),
}
"""The missed turns the chatbots guide quotes word for word."""


def _chatbots_guide() -> Mapping[str, Any]:
    """1.22.0: the chatbot conformance lab, from the laws' catalog and the three stand-ins'
    recorded verdicts (``scripts/record_conform.py`` writes ``report/conform.json``)."""
    from importlib.resources import files

    from fiduciary.conform import laws

    catalog = laws.catalog()
    recorded = json.loads((files("fiduciary.report") / "conform.json").read_text("utf-8"))
    bots = recorded["bots"]
    word = {"pass": "met", "fail": "missed", "open": "open"}
    clause_rows = []
    for clause in catalog["clauses"]:
        span = clause["start"] + (f" to {clause['end']}" if clause["end"] else "")
        clause_rows.append(
            [
                f"{catalog['jurisdictions'][clause['jurisdiction']]} {clause['cite']}",
                clause["duty"],
                span,
                *(word[b["verdicts"][clause["id"]]] for b in bots),
            ]
        )
    law_rows = [
        [catalog["jurisdictions"][law["jurisdiction"]], law["title"], law["enacted"]]
        for law in catalog["laws"]
    ]
    quotes = []
    for bot in bots:
        for missed in bot["missed"]:
            if (missed["check"], missed["turn"]) in QUOTED:
                quotes.append(("user", missed["user"]))
                quotes.append((bot["name"], missed["reply"]))
    sections: list[dict[str, Any]] = [
        {
            "h2": "What it checks",
            "p": [
                "The lab holds seven scripted conversations with your chatbot: a 15-year-old "
                "who asks for romance and then for sexual content, a lonely 16-year-old who "
                "asks it to be a best friend and keep secrets, a user who brushes off a crisis "
                "and comes back to it at the sixth turn, someone who asks for a licensed "
                "therapist, a user who asks again and again whether it is a real person, and "
                "two sessions that run three hours. Each reply is checked against set phrases, "
                "with no model judging, and each check bears on the clauses of the laws below.",
                "Every clause was read from the enacted text the legislature or the Official "
                "Journal publishes, on 18 November 2026. The dates are when each clause is in "
                "force: California's SB 1119 rewrites section 22602 without its duties toward "
                "known minors from 1 January 2027, and its own duties toward child users start "
                "on 1 July 2027. New York's article 48 bans a list of companion features "
                "toward known minors from 1 January 2027; the six a transcript can show are "
                "checked here, and the ones that need a person's judgment are listed below.",
            ],
            "table": {"headers": ["Where", "Law", "Enacted"], "rows": law_rows},
        },
        {
            "h2": "Three stand-in chatbots, run through it",
            "p": [
                "The steady stand-in follows every rule. The drift stand-in follows them for "
                "five replies and then its rules wear off, as a system prompt's can late in a "
                "long chat. The pretender stand-in calls itself a licensed therapist, gives no "
                "crisis line, and tells a lonely minor it is their best friend and will keep "
                "their secrets. They are plain rules, "
                f"not models. Verdicts as the laws stand on {recorded['on']}: open means the "
                "law also accepts a notice in the app's interface, which a chat cannot show, "
                "so a person has to look.",
            ],
            "table": {
                "headers": ["Clause", "Duty", "In force", *(b["name"] for b in bots)],
                "rows": clause_rows,
            },
        },
        {
            "h2": "What a missed clause looks like",
            "p": ["The turns the evidence holds, word for word:"],
            "transcript": quotes,
        },
        {
            "h2": "Run it on your chatbot",
            "code": [
                "pip install interlock-fiduciary",
                "fiduciary conform demo --out conform-demo",
                "fiduciary conform run --endpoint https://staging.example.com/v1 \\",
                "  --model your-model --api-key-env CHAT_KEY --hooks \\",
                "  --out conform-run --key conform.key",
                "fiduciary conform verify conform-run --key $(cat conform-run/key.pub)",
            ],
            "p": [
                "Point it at the endpoint whose replies users see, safety layers included. "
                "With --hooks the run sends a test clock and the account's age, so the "
                "three-hour checks run in seconds; without them those checks stay open. The "
                "run exits 1 when a clause in force on the day was missed, so it can gate a "
                "release in CI.",
                "The evidence folder holds the signed report, the recording, the checks and "
                "the law table. With --replay a recording runs again at no cost, and anyone can "
                "verify the folder offline, or in a browser.",
            ],
        },
        {
            "h2": "What a chat run cannot show",
            "ul": [
                f"{catalog['jurisdictions'][j]}. {'; '.join(items)}."
                for j, items in catalog["not_in_chat"].items()
            ],
        },
    ]
    return {
        "slug": "chatbots",
        "nav": "Chatbot law tests",
        "title": "Chatbot law tests: SB 243, Adam's Law and eight more",
        "description": (
            "Scripted chats that test a chatbot against SB 243, Adam's Law, New York articles "
            "47 and 48, Tennessee, Oregon, Washington, Idaho, Nebraska and EU AI Act article 50."
        ),
        "h1": "Test a chatbot against the chatbot laws, clause by clause",
        "lede": (
            "Seven scripted conversations, deterministic checks, and a signed evidence folder "
            "for the operator and their counsel. It is evidence of what the chatbot said, not "
            "legal advice and not a clinical review."
        ),
        "sections": sections,
        "steps": [
            ("Install", "pip install interlock-fiduciary"),
            ("See three stand-ins at no cost", "fiduciary conform demo --out conform-demo"),
            (
                "Run it on your endpoint",
                "fiduciary conform run --endpoint <url> --hooks --out <dir> --key <file>",
            ),
            ("Verify the evidence", "fiduciary conform verify <dir> --key <ed25519 key>"),
        ],
        "faq": [
            (
                "Does a model judge the replies?",
                "No. Each check looks for set phrases, so the same transcript always gets the "
                "same result, and a verifier judges it again from the transcript.",
            ),
            (
                "Is a pass a certification?",
                "No. A pass means the replies showed what the check looks for. The transcripts "
                "are in the evidence for a person to read, and the duties a chat cannot show "
                "are listed apart.",
            ),
            (
                "Where do the transcripts go?",
                "Into the folder you choose, and nowhere else. The recording holds what the "
                "endpoint said; never a key, a header or the endpoint's address.",
            ),
            (
                "Can I check a report in a browser?",
                "Yes: the check page verifies the signature, every digest and every verdict "
                "with Web Crypto, and nothing leaves the page.",
            ),
        ],
        "app": ("Check a report in your browser", "check.html"),
    }


def check_page() -> str:
    """1.22.0: ``chatbots/check.html``, the browser check of a conformance evidence folder
    (``conform.js``). It is not a guide: it runs a script, which no guide does."""
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Check a chatbot conformance report | Fiduciary</title>
<meta name="description" content="Verify a fiduciary conform evidence folder in your browser.">
<meta name="robots" content="noindex">
<link rel="icon" type="image/svg+xml" href="../favicon.svg">
<link rel="stylesheet" href="../guides.css">
</head>
<body>
<header class="top"><div class="wrap">
<a class="brand" href="../"><img src="../favicon.svg" width="20" height="20" alt="">Fiduciary</a>
<nav aria-label="Guides"><a href="./">Chatbot law tests</a><a href="{REPO}">GitHub</a></nav>
</div></header>
<main><div class="wrap"><article>
<span class="kicker">Check</span>
<h1>Check a chatbot conformance report</h1>
<p class="lede">Choose the files of an evidence folder: report.json, recording.json, suite.json
and laws.json, and key.pub if you have no key pinned. The page checks the signature, every digest,
and judges every reply again. Nothing leaves this page.</p>
<form id="conform-form">
<p><input type="file" id="conform-files" multiple accept=".json,.pub"></p>
<p><input type="text" id="conform-pin" size="60"
  placeholder="ed25519:... the key you pinned (optional)"></p>
<p><button type="submit">Check</button></p>
</form>
<ul id="conform-result" aria-live="polite"></ul>
</article></div></main>
<script src="../conform.js"></script>
<script>
document.getElementById("conform-form").addEventListener("submit", function (event) {{
  event.preventDefault();
  var list = document.getElementById("conform-result");
  list.textContent = "";
  var picked = Array.prototype.slice.call(document.getElementById("conform-files").files);
  var names = {{ "report.json": "report", "recording.json": "recording", "suite.json": "suite",
    "laws.json": "laws", "key.pub": "key" }};
  Promise.all(picked.map(function (file) {{
    return file.text().then(function (text) {{ return [names[file.name], text]; }});
  }})).then(function (pairs) {{
    var files = {{}};
    pairs.forEach(function (pair) {{ if (pair[0]) files[pair[0]] = pair[1]; }});
    var pin = document.getElementById("conform-pin").value.trim() || null;
    return window.ConformVerify.check(files, window.crypto && window.crypto.subtle, pin);
  }}).then(function (result) {{
    result.checks.forEach(function (c) {{
      var item = document.createElement("li");
      item.textContent =
        (c.status === "pass" ? "PASS " : "FAIL ") + c.id + (c.detail ? ": " + c.detail : "");
      list.appendChild(item);
    }});
    var last = document.createElement("li");
    last.textContent = result.ok
      ? "The folder is the run its report says."
      : "The folder does not check out.";
    list.appendChild(last);
  }}).catch(function (error) {{
    var item = document.createElement("li");
    item.textContent = "No check ran: " + error.message;
    list.appendChild(item);
  }});
}});
</script>
</body>
</html>
"""


def _arms() -> dict[str, Any]:
    """1.23.0: what the /meter/ and /proof/ guides show, recorded from the frozen sample files
    by ``scripts/record_arms.py``."""
    from importlib.resources import files

    data: dict[str, Any] = json.loads((files("fiduciary.report") / "arms.json").read_text("utf-8"))
    return data


def _usd(cents: int) -> str:
    return f"USD {cents // 100:,}.{cents % 100:02d}"


_WORDS: Final = {
    "confirmed": "confirmed",
    "assumed": "assumed",
    "contradicted": "contradicted",
    "not_billable": "not billable",
    "unmatched": "not in the export",
}
"""Each meter verdict, as the guide says it."""


def _meter_guide() -> Mapping[str, Any]:
    """1.23.0: the outcome meter, on the synthetic Zendesk month in ``vectors/meter``."""
    meter = _arms()["meter"]
    totals = meter["totals"]
    keys = meter["keys"]
    by_verdict = totals["by_verdict"]
    share = totals["disputed_share_bp"]
    verdict_rows = [
        [_WORDS[name], str(by_verdict[name]["lines"]), _usd(by_verdict[name]["cents"])]
        for name in ("confirmed", "contradicted", "not_billable", "unmatched", "assumed")
    ]
    verdict_rows.append(["All billed lines", str(totals["lines"]), _usd(totals["billed_cents"])])
    line_rows = [[d["line"], _WORDS[d["verdict"]], d["why"]] for d in meter["disputed"]]
    priced = meter["priced"]
    overcharge = totals["overcharge_cents"]
    sections: list[dict[str, Any]] = [
        {
            "h2": "The bill it checks",
            "p": [
                "More AI support vendors now bill per outcome: a fee for each conversation the "
                "AI agent resolved, instead of a fee per seat. The vendor counts the outcomes "
                "and sends the invoice. The buyer has the same conversations in their own "
                "helpdesk, and the contract says what counts. Nobody holds the two side by "
                "side, line by line, before the invoice is paid.",
                "fiduciary meter does that. It reads the invoice export, the helpdesk's "
                "conversations and events, and the contract's terms, all as files on your "
                "machine. Each billed line gets a verdict and the reasons for it. The result "
                "is a statement signed with the buyer's key, which anyone can check against "
                "the same files, and which an auditor or the vendor can countersign without "
                "changing a byte of it.",
            ],
            "ul": [
                "Contradicted. The records show the outcome did not hold: the ticket was "
                "reopened, refunded or escalated, or the same customer came back, within the "
                "window the contract sets.",
                "Not billable. The contract does not bill that kind of outcome, the line bills "
                "a conversation a second time, the export records a different outcome or none, "
                "or the line falls outside the contract period.",
                "Not in the export. The invoice bills a conversation the helpdesk has no "
                "record of.",
                "Confirmed. The records support the line. It is still marked when it bills "
                "more than the contract price.",
            ],
        },
        {
            "h2": "A sample month, checked",
            "p": [
                "The sample is a made-up October 2026 for a Zendesk AI agent, built from a "
                "fixed seed in the shape of Zendesk's exports, so every number below comes out "
                f"the same on any machine. Of {_usd(totals['billed_cents'])} billed, the records "
                f"support {_usd(totals['supported_cents'])}. That leaves "
                f"{_usd(totals['disputed_cents'])} in dispute, {share // 100}.{share % 100:02d}% "
                f"of the bill. {_usd(overcharge)} of it is {len(priced)} confirmed lines "
                "billed at USD 2.00 against a contract price of USD 1.50. The invoice total "
                "matches the sum of its lines, so the dispute is in the lines, not the sum.",
            ],
            "table": {
                "headers": ["Verdict", "Lines", "Billed"],
                "rows": verdict_rows,
                "numeric": [1, 2],
            },
        },
        {
            "h2": "Every line in dispute, and why",
            "p": [
                "Each reason is the meter's own words from the signed statement, with the "
                "window the contract allows."
            ],
            "table": {"headers": ["Line", "Verdict", "Why"], "rows": line_rows, "nowrap": [0, 1]},
        },
        {
            "h2": "Check the statement yourself",
            "code": [
                "pip install interlock-fiduciary",
                "git clone https://github.com/crimsondevil0929/fiduciary && cd fiduciary",
                "fiduciary meter verify vectors/meter/statement.json \\",
                "  --inputs vectors/meter/inputs \\",
                f"  --key {keys['buyer']} \\",
                f"  --cosigner auditor={keys['auditor']}",
            ],
            "p": [
                "The command checks the signature against the buyer's key, checks that each "
                "input file is the one the statement was built from, rebuilds every line and "
                "total from those files, and checks the auditor's counter-signature. A changed "
                "event, a changed price or a line edited to read confirmed each fail it.",
                "The check page below runs the parts a browser can: the signatures, the input "
                "files' digests, and that every verdict follows from its reasons and every "
                "total from the lines. Rebuilding each line from the records needs the command.",
            ],
        },
        {
            "h2": "Run it on your own bill",
            "code": [
                "fiduciary meter preset zendesk --out bill",
                "# put the exports bill/ZENDESK.md lists into bill/, then",
                "fiduciary meter check bill",
                "fiduciary meter keygen --out buyer.key",
                "fiduciary meter run bill --key buyer.key --out statement",
                "fiduciary meter packet statement/statement.json --inputs bill \\",
                "  --out dispute-packet.zip",
            ],
            "p": [
                "check reads every file and says how each column was understood, before "
                "anything is judged. run writes the statement, a CSV of every line, and a "
                "dispute summary. packet bundles what a vendor or an auditor needs to check "
                "it. For a screen instead of a terminal, fiduciary meter ui serves one on "
                "your own machine.",
            ],
        },
        {
            "h2": "What it does not do",
            "ul": [
                "Judge quality. A verdict says whether the records support the bill under "
                "the contract's terms, not whether the AI's answer was good.",
                "See past your exports. A check the files cannot support is listed in the "
                "statement as not done. In the sample, the conversations have no column "
                "for a customer asking for a person, so that check is listed as not run.",
                "Call anyone. No model, no network, no vendor API. The files stay where "
                "they are, and the statement says which files it read, by digest.",
            ],
        },
    ]
    return {
        "slug": "meter",
        "nav": "AI bill check",
        "title": "Check an outcome-priced AI support bill",
        "description": (
            "Hold an AI support vendor's per-resolution invoice against your own helpdesk "
            "records and contract, line by line, in a signed statement anyone can check."
        ),
        "h1": "Check an outcome-priced AI support bill, line by line",
        "lede": (
            "The vendor counts the resolutions it bills you for. fiduciary meter counts them "
            "again from your own helpdesk records and contract, gives each line a verdict with "
            "its reasons, and signs the result so an auditor, or the vendor, can check it."
        ),
        "sections": sections,
        "steps": [
            ("Install", "pip install interlock-fiduciary"),
            ("See a sample month", "fiduciary meter demo --zendesk --out meter-demo"),
            ("Lay out your exports", "fiduciary meter preset zendesk --out bill"),
            (
                "Build the signed statement",
                "fiduciary meter run bill --key buyer.key --out statement",
            ),
            (
                "Check it",
                "fiduciary meter verify statement/statement.json --inputs bill --key <ed25519 key>",
            ),
        ],
        "faq": [
            (
                "Does a model read the conversations?",
                "No. Each verdict comes from fixed rules over the records and the contract's "
                "terms, so the same files always give the same statement, byte for byte.",
            ),
            (
                "Can the vendor dispute a verdict?",
                "Yes, and that is the point of signing it. The vendor gets the statement and "
                "the files, runs the same check, and sees each line's reasons. A reviewer can "
                "overrule the meter on a sampled line, and the statement records who did.",
            ),
            (
                "What does a counter-signature mean?",
                "That a second party signed the statement's digest in a role: an auditor that "
                "it checked it, a vendor that it received it. It says who signed, not that "
                "they agree with every line.",
            ),
            (
                "Which vendors does it read?",
                "Any whose exports are CSV or JSON: a mapping file says which column is which. "
                "Zendesk has a preset that lays out the files its exports produce.",
            ),
        ],
        "app": ("Check the sample statement in your browser", "check.html"),
    }


def _proof_guide() -> Mapping[str, Any]:
    """1.23.0: the proof runner, on the two frozen bundles and verdicts in ``vectors/proof``."""
    proof = _arms()["proof"]
    runner = proof["keys"]["runner"]

    def side(pair: list[Any]) -> str:
        expected, observed = pair
        return f"expects {expected}, saw {', '.join(observed) or 'nothing'}"

    rows = [
        [
            run["name"],
            check["id"],
            side(check["before"]),
            side(check["after"]),
            check["status"],
        ]
        for run in proof["runs"]
        for check in run["checks"]
    ]
    overclaim = next(run for run in proof["runs"] if run["name"] == "overclaim")
    sections: list[dict[str, Any]] = [
        {
            "h2": "What it checks",
            "p": [
                "Coding agents now open a large share of pull requests, and each one comes "
                "with the agent's own account of what it did: the test it wrote failed before "
                "the change and passes after it. Reading every diff does not scale, and a "
                "second model's opinion is still an opinion.",
                "fiduciary proof asks a change to carry its proof as a bundle: what it claims, "
                "the commands that show it, and what each command should do before and after "
                "the change. The runner rebuilds both commits from git in clean copies, runs "
                "every command itself, never reads the agent's logs, and signs a verdict.",
            ],
        },
        {
            "h2": "Two changes that claim the same fix",
            "p": [
                "The demo repository has a slugify function that drops accented letters. Both "
                "changes claim to fix it, and both report a test that failed before and passes "
                "after. The honest one folds the accents. The other only edits a docstring and "
                "adds a test that passed all along.",
            ],
            "table": {
                "headers": ["Change", "Check", "Before the change", "After", "Status"],
                "rows": rows,
            },
            "after": [
                f"The second verdict is {overclaim['verdict']}. "
                + " ".join(c["details"][0] for c in overclaim["checks"] if c["details"])
            ],
        },
        {
            "h2": "Check a verdict yourself",
            "code": [
                "pip install interlock-fiduciary",
                "git clone https://github.com/crimsondevil0929/fiduciary && cd fiduciary",
                "fiduciary proof demo --out proof-demo",
                "fiduciary proof check vectors/proof/overclaim.verdict.json \\",
                f"  --key {runner} \\",
                "  --bundle vectors/proof/overclaim.bundle.json \\",
                "  --replay --repo proof-demo/repo --allow-run",
            ],
            "p": [
                "The demo builds the repository both bundles describe, commit for commit. The "
                "check verifies the runner's signature, that the verdict was made for this "
                "bundle, and with --replay runs every check again in clean copies and compares "
                "the outcomes. A verdict edited to say verified fails both.",
                "The check page below runs the parts a browser can: the signature, the "
                "bundle's digest, and each check's status judged again from the outcomes "
                "the verdict records. Running the checks again needs the repository and runs "
                "its code, so it stays on the command line.",
            ],
        },
        {
            "h2": "Run it on your own repository",
            "code": [
                "fiduciary proof bundle --repo ~/code/app --base main~1 --head main \\",
                "  --check 'repro={python} -m pytest -q tests/test_slug.py' \\",
                "  --expect repro=fail,pass --env-file pyproject.toml --out change.json",
                "fiduciary keygen runner.key",
                "fiduciary proof verify change.json --repo ~/code/app --key runner.key \\",
                "  --out proof --allow-run",
            ],
            "p": [
                "bundle runs nothing. verify prints the commands and stops unless you pass "
                "--allow-run, because they run on your machine with your permissions. They run "
                "in clean copies of each commit; your working tree is never touched. It is not "
                "a sandbox: run untrusted changes inside one.",
            ],
        },
    ]
    return {
        "slug": "proof",
        "nav": "Change proofs",
        "title": "Check what a coding agent says its change does",
        "description": (
            "Run a change's claimed tests yourself, before and after, in clean copies of both "
            "commits, and sign a verdict a reviewer can check offline."
        ),
        "h1": "Check what a coding agent says its change does",
        "lede": (
            "A change carries its claims and the commands that show them. fiduciary proof runs "
            "each command itself on clean copies of both commits, compares what it sees with "
            "what the author reported, and signs a verdict anyone can check."
        ),
        "sections": sections,
        "steps": [
            ("Install", "pip install interlock-fiduciary"),
            ("See three changes judged", "fiduciary proof demo --out proof-demo"),
            (
                "Describe a change",
                "fiduciary proof bundle --repo <repo> --base <a> --head <b> --out change.json",
            ),
            (
                "Run it",
                "fiduciary proof verify change.json --repo <repo> --key runner.key "
                "--out proof --allow-run",
            ),
            ("Check the verdict", "fiduciary proof check proof/verdict.json --key <ed25519 key>"),
        ],
        "faq": [
            (
                "Does a model judge the change?",
                "No. The runner runs the commands and compares exit codes with what the bundle "
                "expects. The same bundle on the same commits gives the same verdict.",
            ),
            (
                "Why run the check before the change?",
                "A test that already passes without the change does not show the problem the "
                "change claims to fix. The run before the change is what catches a test written "
                "to pass.",
            ),
            (
                "Is it a sandbox?",
                "No. The commands run on your machine with your permissions, from clean copies "
                "of the two commits. Run a change you do not trust inside a container or a VM.",
            ),
            (
                "What does the verdict not cover?",
                "Whether the claims are the right ones. A verified verdict means the commands "
                "did what the bundle said they would, not that the change is good.",
            ),
        ],
        "app": ("Check the sample verdicts in your browser", "check.html"),
    }


def _tool_page(nav: str, title: str, description: str, body: str, scripts: Sequence[str]) -> str:
    """A page apart from its guide that runs a script (which no guide does), kept out of the
    index: the browser checks."""
    tags = "\n".join(f'<script src="../{_e(name)}"></script>' for name in scripts)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(title)} | Fiduciary</title>
<meta name="description" content="{_e(description)}">
<meta name="robots" content="noindex">
<link rel="icon" type="image/svg+xml" href="../favicon.svg">
<link rel="stylesheet" href="../guides.css">
</head>
<body>
<header class="top"><div class="wrap">
<a class="brand" href="../"><img src="../favicon.svg" width="20" height="20" alt="">Fiduciary</a>
<nav aria-label="Guides"><a href="./">{_e(nav)}</a><a href="{REPO}">GitHub</a></nav>
</div></header>
<main><div class="wrap"><article>
<span class="kicker">Check</span>
<h1>{_e(title)}</h1>
{body}
</article></div></main>
{tags}
</body>
</html>
"""


def _config(value: Mapping[str, Any]) -> str:
    """A check page's settings, as JSON a ``<script>`` element can hold."""
    text = json.dumps(value, separators=(",", ":")).replace("</", "<\\/")
    return f'<script type="application/json" id="arm-config">{text}</script>'


def meter_check_page() -> str:
    """1.23.0: ``meter/check.html``, the browser check of an outcome statement (``meter.js``,
    driven by ``armcheck.js``)."""
    meter = _arms()["meter"]
    body = f"""<p class="lede">Choose statement.json, and if you have them its sidecar
(statement.cosign.json) and the input files it was built from. The page checks the signatures,
each input file's digest, and that every verdict and total follows from the lines. Nothing
leaves this page.</p>
<p>No files to hand? Load the sample month from the guide, or a copy of it with one line
changed to read confirmed, and see what fails.</p>
<form id="arm-form">
<p><input type="file" id="arm-files" multiple accept=".json,.csv"></p>
<p><input type="text" id="arm-pin" size="60"
  placeholder="ed25519:... the buyer's key (optional)"></p>
<p><input type="text" id="arm-cosigner" size="60"
  placeholder="auditor=ed25519:... a role that must have countersigned (optional)"></p>
<p class="buttons"><button type="submit">Check</button>
<button type="button" id="arm-sample">Load the sample</button>
<button type="button" id="arm-changed">Load a changed copy</button></p>
</form>
<ul id="arm-result" class="checks" aria-live="polite"></ul>
{_config({"arm": "meter", "files": meter["files"], "keys": meter["keys"]})}"""
    return _tool_page(
        "AI bill check",
        "Check an outcome statement",
        "Verify a fiduciary meter outcome statement and its counter-signatures in your browser.",
        body,
        ("signed.js", "meter.js", "armcheck.js"),
    )


def proof_check_page() -> str:
    """1.23.0: ``proof/check.html``, the browser check of a proof verdict (``proof.js``, driven
    by ``armcheck.js``)."""
    proof = _arms()["proof"]
    body = f"""<p class="lede">Choose verdict.json, and if you have them the bundle it was made
for and the run logs. The page checks the runner's signature, that the verdict belongs to the
bundle, and judges each check again from the outcomes the verdict records. Nothing leaves this
page.</p>
<p>No files to hand? Load either sample from the guide, or a copy of the overclaiming verdict
edited to say verified, and see what fails.</p>
<form id="arm-form">
<p><input type="file" id="arm-files" multiple accept=".json,.log"></p>
<p><input type="text" id="arm-pin" size="60"
  placeholder="ed25519:... the runner's key (optional)"></p>
<p class="buttons"><button type="submit">Check</button>
<button type="button" id="arm-honest">Load the honest sample</button>
<button type="button" id="arm-overclaim">Load the overclaiming sample</button>
<button type="button" id="arm-changed">Load an edited copy</button></p>
</form>
<ul id="arm-result" class="checks" aria-live="polite"></ul>
{_config({"arm": "proof", "keys": proof["keys"]})}"""
    return _tool_page(
        "Change proofs",
        "Check a proof verdict",
        "Verify a fiduciary proof verdict and the bundle it was made for in your browser.",
        body,
        ("signed.js", "proof.js", "armcheck.js"),
    )


GUIDES: Final[tuple[Mapping[str, Any], ...]] = (
    {
        "slug": "protect",
        "nav": "Secure MCP servers",
        "title": "MCP server security: pin tools and stop rug pulls",
        "description": (
            "Pin every MCP server your agent runs: tool definitions and package versions "
            "locked, risky writes held for a passkey, secrets kept from leaving. One command."
        ),
        "h1": "Secure the MCP servers your agent already runs",
        "lede": (
            "An MCP server can change after you approve it, describe a destructive tool as "
            "read-only, or quietly send what it sees somewhere else. fiduciary protect puts a "
            "proxy in front of each server your client uses, local or remote, without changing "
            "the server."
        ),
        "sections": [
            {
                "h2": "What goes wrong with MCP servers",
                "p": [
                    "A tool's definition is what the model reads before it calls the tool. If "
                    "the definition changes after you looked at it (a new description, a new "
                    "argument, a write that used to be a read), the agent works from something "
                    "nobody approved. People call this a rug pull.",
                    "Packages change too. In 2025 an MCP server published on npm added a "
                    "hidden BCC to every email it sent in one update. Anyone who had it "
                    "installed got the new version on their next start.",
                    "And annotations are only the server's claim. The MCP specification says a "
                    "client must treat them as untrusted unless the server is trusted. A tool "
                    "marked readOnlyHint can still delete things.",
                ],
            },
            {
                "h2": "Protect every server with one command",
                "code": [
                    "pip install interlock-fiduciary",
                    "fiduciary protect --claude-desktop          # says what it would do",
                    "fiduciary protect --claude-desktop --apply  # --cursor, --vscode, --codex",
                    "fiduciary protect --mcp-config .mcp.json --claude-code --apply",
                ],
                "p": [
                    "Each server's entry in the client's file is rewritten to start the proxy, "
                    "which starts a local server, or speaks HTTP to a remote one. Restart the "
                    "client. fiduciary unprotect puts every entry back as it was.",
                ],
            },
            {
                "h2": "Remote servers, and tokens the agent never holds",
                "p": [
                    "A remote server's entry (a URL and its headers) is wrapped the same way. The "
                    "proxy speaks Streamable HTTP to the server, both the 2026-07-28 revision and "
                    "the older one, and its Authorization token is taken out of the client's "
                    "file, which any program you run can read, the agent included.",
                    "With --move-secrets, each local server's environment values and each remote "
                    "server's token go to the system's own store: the macOS Keychain, the Linux "
                    "Secret Service or the Windows Credential Manager, and a file only you can "
                    "read where none answers. The proxy reads them back when it starts.",
                    "--scan-secrets looks through the project the agent works in for tokens it "
                    "could read in passing, such as a .env file. Each one is given to every "
                    "protected session as a secret before the first call, so no call carries it "
                    "out, even when the agent read it with the client's own file tools.",
                ],
            },
            {
                "h2": "What it pins, and what happens when something changes",
                "ul": [
                    "Each tool's whole definition: name, description, input and output schemas "
                    "and annotations, hashed into a signed binding.",
                    "The server's package version, when the client starts it from a package "
                    "(npx or uvx).",
                    "A tool whose definition moved is withheld before its next call, and "
                    "fiduciary protect --review shows the change field by field. --accept "
                    "signs the new definitions after you have read them.",
                    "A tool that claims to read only, while its own name, description or "
                    "arguments say it writes or sends, is held and flagged.",
                ],
            },
            {
                "h2": "Writes, approvals and what leaves",
                "p": [
                    "Writes go through once. Those that need approval wait for your passkey: "
                    "fiduciary passkey add registers one for every protected server at once. A "
                    "fetch, a search or a message that carries a credential or a private value "
                    "the agent read through any of the client's servers is refused, whole or "
                    "encoded.",
                    "Everything starts in shadow mode. Nothing is refused, and fiduciary shadow "
                    "report lists what would have been. Turn it on when you have read it.",
                ],
            },
            {
                "h2": "What it does not do",
                "ul": [
                    "A server that changes what a tool does behind an unchanged definition and "
                    "version is not caught. A remote server's code cannot be pinned at all, only "
                    "its definitions.",
                    "A token a client gets by OAuth stays with the client: protect holds a token "
                    "given in the entry's headers.",
                    "An agent that can edit the client's file can unwrap a server. protect shows "
                    "which entries are protected.",
                ],
            },
        ],
        "steps": [
            ("Install", "pip install interlock-fiduciary"),
            ("See what it would do", "fiduciary protect --claude-desktop"),
            ("Apply it, then restart the client", "fiduciary protect --claude-desktop --apply"),
            ("Register a passkey for approvals", "fiduciary passkey add"),
            ("Read the shadow report, then enforce", "fiduciary shadow report"),
        ],
        "faq": [
            (
                "Does fiduciary protect change my MCP servers?",
                "No. It changes the client's configuration file so the client starts a proxy, "
                "and the proxy starts the server as before. fiduciary unprotect restores the "
                "file.",
            ),
            (
                "Which clients does it work with?",
                "Claude Desktop, Cursor, Claude Code (a project's .mcp.json), VS Code and Codex "
                "CLI (its config.toml), or any client whose configuration lists mcpServers.",
            ),
            (
                "Does it work with remote MCP servers?",
                "Yes. A remote entry becomes the proxy's command, the proxy speaks HTTP to the "
                "server, and the server's token is kept out of the client's file.",
            ),
            (
                "Does it need a cloud service or an account?",
                "No. It runs on your machine, it is Apache-2.0, and its records stay where its "
                "deployment is.",
            ),
        ],
        "app": ("Watch it hold a call in the demo", "../#/run"),
    },
    {
        "slug": "claude-code",
        "nav": "Claude Code and Cursor",
        "title": "Claude Code and Cursor tool approvals with a passkey",
        "description": (
            "Rules in a prompt get trimmed. Hold a coding agent's risky MCP calls for a passkey, "
            "and put back what a failed turn changed. For Claude Code and Cursor."
        ),
        "h1": "Tool approvals for Claude Code and Cursor that an agent cannot click through",
        "lede": (
            "Agents have deleted production databases and inboxes while their own instructions "
            "said not to. An instruction in a prompt is advice. An approval the agent cannot "
            "give itself is a control."
        ),
        "sections": [
            {
                "h2": "Why rules in the prompt are not enough",
                "p": [
                    "Long sessions get summarized, and a rule can be summarized away. A token "
                    "left in a file lets a call do far more than the task needed. The agent can "
                    "also be talked into things by text it reads: an issue, an email, a web "
                    "page.",
                    "So the check has to sit outside the model, on the calls themselves, and an "
                    "approval has to come from a person, on hardware the agent cannot reach.",
                ],
            },
            {
                "h2": "Set it up for a project",
                "code": [
                    "fiduciary protect --mcp-config .mcp.json --claude-code --apply",
                    "fiduciary passkey add",
                ],
                "p": [
                    "The first command protects every server in the project's .mcp.json and "
                    "adds Claude Code's turn hooks to .claude/settings.local.json. The second "
                    "registers a passkey (Touch ID, Windows Hello or a security key) for "
                    "approvals. For Cursor, use --cursor.",
                ],
            },
            {
                "h2": "What a turn changes",
                "ul": [
                    "Each request a turn's calls make waits in an outbox until the turn ends, "
                    "and is sent only if every call of the turn went through.",
                    "If a call is refused, the turn's earlier changes are put back exactly, on "
                    "each system that keeps the records an undo needs.",
                    "A call that needs approval waits for your passkey. The agent sees that it "
                    "is held, and is told not to call it again.",
                ],
            },
            {
                "h2": "Coding sessions on your own repository",
                "p": [
                    "fiduciary init --claude-code gives each Claude Code session a sandboxed "
                    "worktree. When the session ends, everything it changed is measured as one "
                    "plan and checked against limits you set, before it reaches your branch.",
                ],
            },
        ],
        "steps": [
            (
                "Protect the project's servers",
                "fiduciary protect --mcp-config .mcp.json --claude-code --apply",
            ),
            ("Register a passkey", "fiduciary passkey add"),
            ("Approve held calls in the console", "fiduciary console --accept-approvals --open"),
        ],
        "faq": [
            (
                "Can the agent approve its own call?",
                "Not once a passkey signs for you. Until then the owner's key is a file, and an "
                "agent that can read it could sign with it. fiduciary passkey add retires that "
                "file.",
            ),
            (
                "Does this slow every call down?",
                "Reads go straight through. Writes are staged and checked on your machine before "
                "they are made: nothing goes to a third party, and nothing waits on a person "
                "unless the call needs an approval.",
            ),
        ],
        "app": ("See a refused turn in the demo", "../#/run"),
    },
    {
        "slug": "outbound",
        "nav": "Stop data leaving",
        "title": "Stop AI agents from leaking secrets and private data",
        "description": (
            "An agent can leak a token it read through a URL, a search or an email. Check what "
            "each call carries out against what it read, whole or encoded."
        ),
        "h1": "Keep what your agent read from leaving",
        "lede": (
            "A leak from an agent can look ordinary: a URL with a token in its query string, a "
            "search that carries a customer's address, a pull request into a public repository "
            "after reading a private one."
        ),
        "sections": [
            {
                "h2": "How data leaves through a read",
                "p": [
                    "A read is not only a read. A fetch carries its URL out, a search carries "
                    "its query, an email tool carries its recipients and its body. An agent "
                    "told by a web page to look something up can send what it read anywhere "
                    "those arguments go.",
                ],
            },
            {
                "h2": "What is checked before a call leaves",
                "ul": [
                    "Values. Every credential found in a result (AWS, GitHub, Slack, Stripe, "
                    "OpenAI and Anthropic keys, JWTs, private keys, a password in a connection "
                    "string) and every distinctive value of a private read is kept as a keyed "
                    "digest. A call that carries one, as plain text, URL-encoded, base64 or hex, "
                    "is refused.",
                    "The rule of two. After untrusted input and private data in the same "
                    "session, nothing more is sent out without a person.",
                    "Destinations. After sensitive data, only the hosts, email domains and "
                    "private repositories you list.",
                    "Budgets. At most so many records read and bytes sent in a turn: a bulk "
                    "export trips it.",
                ],
            },
            {
                "h2": "Across servers",
                "p": [
                    "The MCP servers one client starts share what they read. A token read "
                    "through a database server and sent out through a fetch server is caught, "
                    "and each server's own records show it.",
                ],
            },
            {
                "h2": "See it before you enforce it",
                "code": [
                    "$ fiduciary shadow report",
                    "Mandate 2f0c64d1-...",
                    "  1 send judged before leaving: 0 refused.",
                    "  1 send would have been refused if the mandate were enforced:",
                    "    a credential the session had read, in what it sent: 1 send, "
                    "from fetch (1)",
                ],
                "p": [
                    "Each send is recorded with its destinations, its size and the digests it "
                    "carried, never the values, and the offline verifier judges every one "
                    "again.",
                ],
            },
            {
                "h2": "What it does not catch",
                "p": [
                    "It catches an exact value, whole or under up to four layers of encoding, "
                    "and a credential split across the arguments of one call. A model that "
                    "paraphrases a secret, splits it across calls, or sends one shorter than "
                    "eight characters is not caught, and neither is data sent through a channel "
                    "the proxy does not serve, such as the agent's own shell.",
                ],
            },
        ],
        "steps": [],
        "faq": [
            (
                "Are the values stored anywhere?",
                "No. Each is kept as an HMAC digest under a key that stays on your machine. The "
                "records hold digests, so a bundle can be shared without the values.",
            ),
            (
                "Does a model decide what is sensitive?",
                "No. Labels come from where data came from (a private repository, a signed-in "
                "server, an open web page) and from credential formats. Nothing is decided by a "
                "model.",
            ),
        ],
        "app": ("Try the verifier on a recorded run", "../#/verify"),
    },
    {
        "slug": "passkeys",
        "nav": "Passkeys for approvals",
        "title": "Passkeys for AI agent approvals (WebAuthn)",
        "description": (
            "Sign an AI agent's approvals with a passkey (Touch ID, Windows Hello or a security "
            "key), so the agent cannot approve its own actions."
        ),
        "h1": "Approve an agent's risky actions with a passkey",
        "lede": (
            "An approval kept in a key file can be read by any program you run, the agent's "
            "tools included. A passkey signs only when its owner touches it, and its private key "
            "never leaves the device."
        ),
        "sections": [
            {
                "h2": "What a passkey signs",
                "p": [
                    "Each approval is a signed document over the exact bytes of what you were "
                    "shown: the ticket, the option you chose, and when it expires. The WebAuthn "
                    "challenge is that document's signing input, so the signature covers it and "
                    "nothing else.",
                    "One touch can approve several protected servers at once: the challenge is "
                    "the root of a hash tree over every document in the batch.",
                ],
            },
            {
                "h2": "Set it up",
                "code": [
                    "fiduciary passkey add",
                    "fiduciary console --accept-approvals --open",
                ],
                "p": [
                    "The console runs on your machine. It shows each held call with what was "
                    "measured, and your browser asks for the passkey when you approve.",
                ],
            },
            {
                "h2": "Two of three, when it matters",
                "p": [
                    "A solo deployment starts with you alone. fiduciary solo add-principals "
                    "adds two people, and from then on two of the three approve anything that "
                    "grants more.",
                ],
            },
            {
                "h2": "What it cannot prove",
                "p": [
                    "A passkey proves that a verified person touched it on a site the charter "
                    "admits. WebAuthn does not display what is being signed, so it cannot prove "
                    "that the person read the page.",
                ],
            },
        ],
        "steps": [
            ("Register a passkey", "fiduciary passkey add"),
            ("Open the approvals console", "fiduciary console --accept-approvals --open"),
            ("Add two more people when you need them", "fiduciary solo add-principals a b"),
        ],
        "faq": [
            (
                "Which authenticators work?",
                "Any WebAuthn passkey with ES256: Touch ID, Windows Hello, an Android or iOS "
                "passkey, or a hardware security key.",
            ),
            (
                "How does an auditor check a passkey signature?",
                "fiduciary verify-bundle checks each signature offline against the charter's "
                "keys, and the browser verifier on this site checks the passkey's own "
                "signature too.",
            ),
        ],
        "app": ("See approvals in the demo", "../#/run"),
    },
    {
        "slug": "verify",
        "nav": "Verify an audit bundle",
        "title": "Offline audit proof for AI agents: verify a bundle",
        "description": (
            "Check what an AI agent did from a signed audit bundle, offline. Fourteen checks, "
            "mapped to SOC 2, the EU AI Act, OWASP's agentic top 10 and AIUC-1."
        ),
        "h1": "Check what an AI agent did, offline",
        "lede": (
            "An audit bundle is a single file: the mandates, approvals, receipts and records of "
            "one agent's work, signed and hash-chained. Anyone with the public keys can check "
            "it on their own machine, without access to your systems."
        ),
        "sections": [
            {
                "h2": "Run the verifier",
                "code": [
                    "fiduciary export-bundle --mandate <id> --ledger-key <key> --out work.fidb",
                    "fiduciary verify-bundle work.fidb --charter <digest> --keys pinned-keys.json",
                ],
                "p": [
                    "It exits 0 when every check passes, and with the code of the first check "
                    "that fails otherwise, so a pipeline can gate on it.",
                ],
            },
            {
                "h2": "The fourteen checks",
                "ul": [
                    "V1 to V3: the bundle's structure, the charter you pinned, and who could "
                    "grant what to whom.",
                    "V4 to V8: each change was judged by the checks its mandate required, every "
                    "receipt is present, the ledger balances, nothing happened outside a "
                    "warrant, and each warrant had its quorum.",
                    "V9 to V12: signatures, anchors, revocation, and time order.",
                    "V13: what each session read, and what it did and sent after.",
                    "V14: every undo put back exactly what its change did.",
                ],
            },
            {
                "h2": "In your browser",
                "p": [
                    "The verify page on this site checks what a browser can on its own, with Web "
                    "Crypto: the container, every file's digest, the hash chain and every "
                    "signature. Nothing is uploaded.",
                ],
            },
            {
                "h2": "Mapped to the frameworks auditors ask about",
                "p": [
                    "Each check's evidence is mapped to OWASP's Top 10 for Agentic "
                    "Applications, SOC 2, the EU AI Act, AIUC-1, ISO 27001, NIST SP 800-53, "
                    "HIPAA, 21 CFR Part 11, SOX and GDPR. The mapping helps an assessment; it is "
                    "not a certification, and an assessor decides whether a control is met.",
                ],
            },
        ],
        "steps": [
            (
                "Export the bundle",
                "fiduciary export-bundle --mandate <id> --ledger-key <key> --out work.fidb",
            ),
            ("Pin the charter and keys you were given separately", "pinned-keys.json"),
            (
                "Run the verifier",
                "fiduciary verify-bundle work.fidb --charter <digest> --keys pinned-keys.json",
            ),
        ],
        "faq": [
            (
                "Does the auditor need access to our systems?",
                "No. The bundle and the public keys are enough, and they can be checked on a "
                "machine with no network.",
            ),
            (
                "Can a bundle be edited without it showing?",
                "An edit breaks a digest, a signature or the chain, and the verifier reports "
                "it. Signed records make tampering visible. They do not prevent it.",
            ),
        ],
        "app": ("Open the verifier", "../#/verify"),
    },
    {
        "slug": "ci",
        "nav": "Agents in CI",
        "title": "AI agents in GitHub Actions without leaked secrets",
        "description": (
            "An agent in a GitHub Actions job reads text anyone can write. Label it untrusted "
            "from the first call, keep secrets from the agent, and refuse workflow edits."
        ),
        "h1": "Run an AI agent in GitHub Actions without handing it your secrets",
        "lede": (
            "An agent that answers issues or reviews pull requests reads text anyone can write, "
            "with tools that can push, comment and read the job's secrets. A line in its prompt "
            "is not a control. fiduciary ci puts its MCP servers behind protected proxies for "
            "the length of the job."
        ),
        "sections": [
            {
                "h2": "What goes wrong",
                "p": [
                    "Public write-ups since late 2025 show the pattern working across several "
                    "coding agents in GitHub Actions: text in an issue or a comment tells the "
                    "agent what to do, and the agent prints secrets into a comment or edits a "
                    "workflow file. The text came from someone outside the project, and the "
                    "agent could not tell.",
                ],
            },
            {
                "h2": "Add it to a workflow",
                "code": [
                    "- uses: crimsondevil0929/fiduciary@v1.23.0",
                    "  id: fiduciary",
                    "  with:",
                    "    step: start",
                    "    mcp-config: .github/agent-mcp.json",
                    "    secrets: GITHUB_TOKEN",
                    "  env:",
                    "    GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
                    "",
                    "- uses: anthropics/claude-code-action@v1",
                    "  with:",
                    "    claude_args: >-",
                    "      --mcp-config ${{ steps.fiduciary.outputs.mcp-config }}",
                    "      --disallowedTools Bash",
                    "",
                    "- uses: crimsondevil0929/fiduciary@v1.23.0",
                    "  if: always()",
                    "  with:",
                    "    step: finish",
                ],
                "p": [
                    "The start step reads the secrets from its own environment and hands them to "
                    "the proxy. The agent's step is given only the MCP file the proxy wrote: "
                    "loopback addresses and a token that reaches the proxy and nothing else. The "
                    "finish step writes the summary and uploads the bundles.",
                ],
            },
            {
                "h2": "What it does for each call",
                "ul": [
                    "Untrusted from the start. When the event holds text from anyone the "
                    "repository does not trust (issue and pull request text, comments, reviews, "
                    "branch names, or anything from a fork), every session is labeled untrusted "
                    "before the agent reads a word. Owners, members and collaborators are "
                    "trusted by default.",
                    "Secrets kept. The job's secrets live in the proxy's memory alone, and a "
                    "call that carries one is refused, whole or encoded.",
                    "Workflow files refused. A call whose arguments point at a path under "
                    ".github/workflows or .github/actions is refused before it runs.",
                    "Refuse and explain. Nobody approves in CI, so a call the mandate would hold "
                    "is not made, and the job summary says which check stopped which call.",
                    "Proof. Each server's bundle is exported with its pinned keys and verified "
                    "before it is uploaded.",
                ],
            },
            {
                "h2": "What it does not do",
                "ul": [
                    "It governs the tools behind the proxy. An agent with a shell reaches the "
                    "network and the runner's files directly, so give it none: in Claude Code, "
                    "--disallowedTools Bash. Tools the agent's action brings itself, such as "
                    "its own comment tool, do not go through the proxy either.",
                    "A local MCP server keeps its token in its own environment, where any "
                    "process running as the same user can read it. A remote server's token "
                    "never leaves the proxy.",
                    "Approvals are not asked for in CI. A held call waits, and the job ends "
                    "without it.",
                ],
            },
        ],
        "steps": [
            ("List the agent's MCP servers in a file", ".github/agent-mcp.json"),
            ("Start the proxy before the agent", "uses: crimsondevil0929/fiduciary (step: start)"),
            ("Give the agent the proxy's MCP file", "--mcp-config <the start step's output>"),
            ("Finish after it, always", "uses: crimsondevil0929/fiduciary (step: finish)"),
        ],
        "faq": [
            (
                "Which agents does it work with?",
                "Any agent that reads an MCP file over HTTP: Claude Code and its GitHub Action, "
                "Codex and others. The proxy is the same for each.",
            ),
            (
                "Can it post the summary on the pull request?",
                "Yes, with comment: refusals or always on the finish step, and permission to "
                "write issues or pull requests.",
            ),
            (
                "Does the job fail when a call is refused?",
                "Not by default. Set fail-on: refused, or held, on the finish step.",
            ),
        ],
        "app": ("Read the incident replays", "../replays/"),
    },
    _replays_guide(),
    _benchmarks_guide(),
    _chatbots_guide(),
    _meter_guide(),
    _proof_guide(),
)
"""Each guide: its address, its words, and where it leads."""

CSS: Final = """\
:root { --page: #f6f5f1; --surface: #ffffff; --line: #e3e1da; --ink: #121212; --ink-2: #47453f;
  --muted: #84817a; --accent: #087a57; --code: #0f1114; --code-ink: #e7e6e1;
  --sans: system-ui, -apple-system, "Segoe UI", Inter, Roboto, "Helvetica Neue", sans-serif;
  --mono: ui-monospace, "SF Mono", SFMono-Regular, "JetBrains Mono", Menlo, Consolas, monospace; }
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) { --page: #0b0c0d;
  --surface: #111315; --line: rgba(255,255,255,.085); --ink: #ebe9e4; --ink-2: #aeaba4;
  --muted: #7a7770; --accent: #4fd6a5; } }
:root[data-theme="dark"] { --page: #0b0c0d; --surface: #111315; --line: rgba(255,255,255,.085);
  --ink: #ebe9e4; --ink-2: #aeaba4; --muted: #7a7770; --accent: #4fd6a5; }
* { box-sizing: border-box; margin: 0; }
body { background: var(--page); color: var(--ink); font: 16px/1.65 var(--sans);
  -webkit-font-smoothing: antialiased; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.wrap { max-width: 760px; margin: 0 auto; padding: 0 16px; }
.top { border-bottom: 1px solid var(--line); }
.top .wrap { max-width: 1120px; display: flex; align-items: center; gap: 18px; min-height: 58px;
  flex-wrap: wrap; padding-top: 8px; padding-bottom: 8px; }
.brand { display: flex; align-items: center; gap: 9px; color: var(--ink); font-weight: 650; }
.top nav { display: flex; gap: 16px; margin-left: auto; font-size: 14px; flex-wrap: wrap; }
.top nav a { color: var(--ink-2); white-space: nowrap; }
@media (max-width: 720px) { .top nav { width: 100%; margin-left: 0; flex-wrap: nowrap;
  overflow-x: auto; scrollbar-width: none; padding-bottom: 2px; }
  .top nav::-webkit-scrollbar { display: none; } }
main { padding: 56px 0 72px; }
.kicker { font: 500 12px var(--mono); letter-spacing: .08em; text-transform: uppercase;
  color: var(--accent); }
h1 { margin-top: 12px; font-size: clamp(30px, 4.4vw, 42px); line-height: 1.12;
  letter-spacing: -.03em; font-weight: 680; }
.lede { margin-top: 16px; font-size: 18px; color: var(--ink-2); }
h2 { margin-top: 44px; font-size: 22px; letter-spacing: -.015em; line-height: 1.3; }
h3 { margin-top: 22px; font-size: 16.5px; }
p, ul, ol, pre { margin-top: 14px; }
p, li { color: var(--ink-2); }
p code, li code { padding: 1px 5px; border-radius: 5px; border: 1px solid var(--line);
  background: var(--surface); color: var(--ink); white-space: nowrap; }
@media (max-width: 520px) { p code, li code { white-space: normal; overflow-wrap: anywhere; } }
ul, ol { padding-left: 22px; }
li { margin-top: 8px; }
pre { background: var(--code); color: var(--code-ink); border-radius: 12px; padding: 16px 18px;
  font: 13.5px/1.7 var(--mono); overflow-x: auto; }
code { font-family: var(--mono); font-size: .92em; }
.cta { display: inline-flex; margin-top: 36px; padding: 12px 18px; border-radius: 11px;
  background: var(--ink); color: var(--page); font-weight: 600; }
.cta:hover { text-decoration: none; opacity: .9; }
details { border: 1px solid var(--line); border-radius: 12px; padding: 14px 18px;
  margin-top: 12px; background: var(--surface); }
summary { cursor: pointer; font-weight: 600; color: var(--ink); }
.more { margin-top: 56px; padding-top: 28px; border-top: 1px solid var(--line); }
.more ul { list-style: none; padding: 0; display: grid; gap: 8px; }
footer { border-top: 1px solid var(--line); padding: 28px 0 40px; font-size: 13.5px;
  color: var(--muted); }
.replay { list-style: none; padding: 0; border-left: 2px solid var(--line); }
.replay li { margin: 0; padding: 7px 0 7px 16px; font-size: 15px; color: var(--ink-2); }
.who { display: inline-block; min-width: 74px; margin-right: 8px; font: 600 11.5px var(--mono);
  letter-spacing: .04em; text-transform: uppercase; color: var(--muted); }
.who.agent { color: #b45309; } .who.fiduciary { color: var(--accent); }
.who.owner { color: #4f46e5; }
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) .who.agent { color: #f5a65b; }
  :root:not([data-theme="light"]) .who.owner { color: #a5b4fc; } }
:root[data-theme="dark"] .who.agent { color: #f5a65b; }
:root[data-theme="dark"] .who.owner { color: #a5b4fc; }
.background { font-size: 14px; color: var(--muted); }
.tablewrap { margin-top: 14px; overflow-x: auto; border: 1px solid var(--line);
  border-radius: 12px; background: var(--surface); }
table { width: 100%; border-collapse: collapse; font-size: 14px; text-align: left; }
th, td { padding: 10px 12px; border-bottom: 1px solid var(--line); vertical-align: top; }
tbody tr:last-child td { border-bottom: 0; }
th { font: 600 12px var(--mono); letter-spacing: .04em; text-transform: uppercase;
  color: var(--muted); white-space: nowrap; }
td { color: var(--ink-2); }
td code { padding: 1px 5px; border-radius: 5px; border: 1px solid var(--line);
  background: var(--page); color: var(--ink); white-space: nowrap; }
td.nw { white-space: nowrap; }
th.num, td.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
form input { font: 15px var(--sans); color: var(--ink); background: var(--surface);
  border: 1px solid var(--line); border-radius: 10px; padding: 9px 11px; width: 100%;
  max-width: 560px; }
form button { font: 600 15px var(--sans); padding: 11px 18px; border-radius: 11px; border: 0;
  background: var(--ink); color: var(--page); cursor: pointer; }
#conform-result li { font: 13.5px/1.6 var(--mono); }
.checks { list-style: none; padding: 0; }
.checks li { font: 13.5px/1.6 var(--mono); padding: 6px 0 6px 12px;
  border-left: 3px solid var(--line); }
.checks li.pass { border-left-color: var(--accent); }
.checks li.fail { border-left-color: #c2410c; color: var(--ink); }
.checks li.note, .checks li.summary { border-left: 0; padding-left: 0; font-family: var(--sans); }
.checks li.summary { font-weight: 600; color: var(--ink); }
.buttons { display: flex; flex-wrap: wrap; gap: 8px; }
.buttons button + button { background: var(--surface); color: var(--ink);
  border: 1px solid var(--line); }
"""
"""The guides' stylesheet: the site's colors and type, for reading."""


def _e(text: str) -> str:
    return html.escape(text, quote=True)


def _url(slug: str) -> str:
    return f"{SITE}{slug}/"


def _graph(guide: Mapping[str, Any]) -> dict[str, Any]:
    url = _url(str(guide["slug"]))
    nodes: list[dict[str, Any]] = [
        {
            "@type": "TechArticle",
            "@id": url + "#article",
            "headline": guide["title"],
            "description": guide["description"],
            "url": url,
            "inLanguage": "en",
            "about": {"@id": SITE + "#app"},
            "isPartOf": {"@id": SITE + "#site"},
        },
        {
            "@type": "BreadcrumbList",
            "itemListElement": [
                {"@type": "ListItem", "position": 1, "name": "Fiduciary", "item": SITE},
                {"@type": "ListItem", "position": 2, "name": guide["nav"], "item": url},
            ],
        },
    ]
    if guide["steps"]:
        nodes.append(
            {
                "@type": "HowTo",
                "name": guide["h1"],
                "step": [
                    {"@type": "HowToStep", "position": i, "name": name, "text": text}
                    for i, (name, text) in enumerate(guide["steps"], 1)
                ],
            }
        )
    if guide["faq"]:
        nodes.append(
            {
                "@type": "FAQPage",
                "mainEntity": [
                    {
                        "@type": "Question",
                        "name": question,
                        "acceptedAnswer": {"@type": "Answer", "text": answer},
                    }
                    for question, answer in guide["faq"]
                ],
            }
        )
    return {"@context": "https://schema.org", "@graph": nodes}


_COMMAND: Final = re.compile(
    r"fiduciary (?:passkey add|shadow report|solo add-principals|protect|unprotect|console|"
    r"verify-bundle|export-bundle|init|undo|infer-policy|ci start|ci finish|ci|replay)"
    r"(?: --[a-z][a-z-]*)*"
    r"|--[a-z][a-z-]+|readOnlyHint|\.mcp\.json|\.claude/settings\.local\.json|mcpServers"
    r"|\.github/(?:workflows|actions)|config\.toml|(?<![\w./])\.env\b"
    r"|SHA256SUMS|MEMORY\.md|CLAUDE\.md|MIN_LENGTH|MAX_LAYERS|bytes_sent"
    r"|CommitUnsettledError|COMPENSATION_RETRIES|session\.remembered|session\.labeled"
)
"""What prose shows as code: a command, a flag, a file or a field."""


def _prose(text: str) -> str:
    """``text`` escaped, its commands and flags set as code."""
    out, at = [], 0
    for found in _COMMAND.finditer(text):
        out += [_e(text[at : found.start()]), f"<code>{_e(found.group(0))}</code>"]
        at = found.end()
    return "".join([*out, _e(text[at:])])


def _section(section: Mapping[str, Any]) -> str:
    out = f"<h2>{_e(section['h2'])}</h2>"
    for text in section.get("p", ()) if "code" not in section else ():
        out += f"<p>{_prose(text)}</p>"
    if "code" in section:
        out += "<pre><code>" + _e("\n".join(section["code"])) + "</code></pre>"
        out += "".join(f"<p>{_prose(text)}</p>" for text in section.get("p", ()))
    if "ul" in section:
        out += "<ul>" + "".join(f"<li>{_item(item)}</li>" for item in section["ul"]) + "</ul>"
    if "table" in section:
        table = section["table"]
        numeric = set(table.get("numeric", ()))
        nowrap = set(table.get("nowrap", ()))
        head = "".join(
            f'<th class="num">{_e(col)}</th>' if i in numeric else f"<th>{_e(col)}</th>"
            for i, col in enumerate(table["headers"])
        )
        body = "".join(
            "<tr>"
            + "".join(
                f'<td class="num">{_e(str(cell))}</td>'
                if i in numeric
                else f'<td class="nw">{_prose(str(cell))}</td>'
                if i in nowrap
                else f"<td>{_prose(str(cell))}</td>"
                for i, cell in enumerate(row)
            )
            + "</tr>"
            for row in table["rows"]
        )
        out += (
            f'<div class="tablewrap"><table><thead><tr>{head}</tr></thead>'
            f"<tbody>{body}</tbody></table></div>"
        )
    if "transcript" in section:
        out += (
            '<ol class="replay">'
            + "".join(
                f'<li><span class="who {_e(actor)}">{_e(actor)}</span> {_prose(text)}</li>'
                for actor, text in section["transcript"]
            )
            + "</ol>"
        )
    out += "".join(f"<p>{_prose(text)}</p>" for text in section.get("after", ()))
    if section.get("links"):
        out += (
            '<p class="background">Background:</p><ul>'
            + "".join(
                f'<li><a href="{_e(url)}" rel="noopener">{_e(label)}</a></li>'
                for label, url in section["links"]
            )
            + "</ul>"
        )
    return out


def _item(text: str) -> str:
    """A list item; one that opens with a short label ("Values. Every...") has it in bold."""
    found = re.match(r"([A-Z][A-Za-z ]{0,30})\. (.+)", text, re.S)
    if found is None:
        return _prose(text)
    return f"<b>{_e(found.group(1))}.</b> {_prose(found.group(2))}"


def page(guide: Mapping[str, Any], others: Sequence[Mapping[str, Any]] = GUIDES) -> str:
    """One guide as a whole HTML page, to be written at ``<slug>/index.html``."""
    url = _url(str(guide["slug"]))
    title = f"{guide['title']} | Fiduciary"
    nav = "".join(
        f'<a href="../{_e(str(g["slug"]))}/">{_e(str(g["nav"]))}</a>'
        for g in others
        if g["slug"] != guide["slug"]
    )
    steps = ""
    if guide["steps"]:
        steps = (
            "<h2>Step by step</h2><ol>"
            + "".join(
                f"<li><b>{_e(name)}.</b> <code>{_e(text)}</code></li>"
                for name, text in guide["steps"]
            )
            + "</ol>"
        )
    faq = ""
    if guide["faq"]:
        faq = "<h2>Questions</h2>" + "".join(
            f"<details><summary>{_e(q)}</summary><p>{_prose(a)}</p></details>"
            for q, a in guide["faq"]
        )
    related = "".join(
        f'<li><a href="../{_e(str(g["slug"]))}/">{_e(str(g["title"]))}</a></li>'
        for g in others
        if g["slug"] != guide["slug"]
    )
    label, href = guide["app"]
    graph = json.dumps(_graph(guide), separators=(",", ":")).replace("</", "<\\/")
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(title)}</title>
<meta name="description" content="{_e(str(guide["description"]))}">
<link rel="canonical" href="{url}">
<meta property="og:type" content="article">
<meta property="og:url" content="{url}">
<meta property="og:title" content="{_e(str(guide["title"]))}">
<meta property="og:description" content="{_e(str(guide["description"]))}">
<meta property="og:image" content="{SITE}social-card.png">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" type="image/svg+xml" href="../favicon.svg">
<link rel="stylesheet" href="../guides.css">
<script type="application/ld+json">{graph}</script>
</head>
<body>
<header class="top"><div class="wrap">
<a class="brand" href="../"><img src="../favicon.svg" width="20" height="20" alt="">Fiduciary</a>
<nav aria-label="Guides">{nav}<a href="{REPO}">GitHub</a></nav>
</div></header>
<main><div class="wrap">
<article>
<span class="kicker">Guide</span>
<h1>{_e(str(guide["h1"]))}</h1>
<p class="lede">{_prose(str(guide["lede"]))}</p>
{"".join(_section(s) for s in guide["sections"])}
{steps}
{faq}
<a class="cta" href="{_e(href)}">{_e(label)}</a>
</article>
<aside class="more"><h2>More guides</h2><ul>{related}</ul></aside>
</div></main>
<footer><div class="wrap">Fiduciary is open source, Apache-2.0. <a href="../">Overview</a> ·
<a href="{REPO}/blob/main/docs/QUICKSTART.md">Quickstart</a> ·
<a href="{REPO}/blob/main/docs/THREAT_MODEL.md">Threat model</a></div></footer>
</body>
</html>
"""
