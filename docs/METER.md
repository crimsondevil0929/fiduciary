# The outcome meter: `fiduciary meter`

Some AI support tools now bill per outcome instead of per seat. Today the vendor that sends the
bill is also the one counting the outcomes. This meter counts them for the buyer:

1. It reads the buyer's own records: the helpdesk export, what happened afterwards, the
   vendor's invoice and the contract's terms.
2. For each billed line, it decides whether those records support the charge.
3. It writes a signed statement that anyone holding the same files can rebuild and compare.

**Status:** part of `interlock-fiduciary` since 1.23.0. It began as a standalone prototype,
`fiduciary-meter` 0.5.2, and moved in unchanged in what it decides: a statement the prototype
made rebuilds byte for byte here (`vectors/meter/`).
- It has only been run on synthetic records.
- It calls no model and makes no network request.
- It shares Fiduciary's signatures (`fiduciary.signed`) and nothing else: no agent proxy, no
  store, no Interlock.

The site has a guide with a checked sample month, and a page that verifies a statement in
your browser: <https://crimsondevil0929.github.io/fiduciary/meter/>.

## Try it

```
pip install interlock-fiduciary
fiduciary meter demo --out meter-demo
```

The demo writes synthetic records (every id starts `SYN-`), judges them, signs the statement
and checks it. On the default seed it prints:

```
Statement for "Synthetic example: support AI order form", 2026-10-01 up to 2026-11-01:
  327 billed lines, USD 325.23
  confirmed        141 lines      USD 139.59
  assumed          120 lines      USD 119.80
  contradicted      35 lines       USD 34.65
  not billable      28 lines       USD 28.22
  not in export      3 lines        USD 2.97
  disputed: USD 66.84 (20.55% of the bill)
```

These numbers describe problems planted in made-up data. They say nothing about any real
vendor.

### A Zendesk bill, start to finish

```
fiduciary meter preset zendesk --out bill --month 2026-10 --price 1.50
# add the exports bill/ZENDESK.md lists: invoice.csv, conversations.csv, and
# events.csv and invoice_total.json if you have them
fiduciary meter check bill
fiduciary meter keygen --out buyer.key
fiduciary meter run bill --key buyer.key --out statement
fiduciary meter keygen --out auditor.key
fiduciary meter countersign statement/statement.json --key auditor.key --role auditor
fiduciary meter packet statement/statement.json --inputs bill --out dispute-packet.zip
fiduciary meter verify statement/statement.json --inputs bill
```

- **`preset zendesk`** writes a `mapping.json`, a `contract.json` template and a short guide,
  `ZENDESK.md`.
  - It follows what Zendesk's help center documents. The invoice is the resolution usage
    export: a ticket ID, tier, timestamp and cost per resolution.
  - Only Verified resolutions are billed.
  - The price and windows it writes are placeholders to replace with your contract's terms.
- **The mapping lists the likely header names.** Zendesk does not document the exact headers,
  so the mapping lists likely names for each column, and `check` says which one matched or
  which are missing.
- **`fiduciary meter demo --zendesk`** runs the same path on synthetic Zendesk-shaped records.

### The same, in a browser

```
fiduciary meter ui --open
```

`fiduciary meter ui` serves a local page for the whole workflow: choose the files or start from a
preset, see how each file was read (the same report as `fiduciary meter check`), pick columns from
dropdowns filled with your file's headers, edit the contract terms and the invoice total, run
the meter, read the disputed lines, and download the dispute packet and the statement.

- **Loopback only, and only its own address.** It listens on `127.0.0.1` and answers only
  requests whose `Host` is its own, so no other site can reach it through DNS rebinding.
- **A token in the address.** The address it prints holds a random token made for this run;
  any other path is not found.
- **Writes from the page alone.** A request another site sends is refused, and every write
  must come from the page's own origin with its own header, which a cross-origin page cannot
  send.
- **Size limits.** A file over the limit (`--max-upload-mb`, 50 by default) is refused with
  `413` before it is read.
- **Nothing from elsewhere.** The page loads nothing from any other address
  (`Content-Security-Policy: default-src 'self'`), and the server calls no model and nothing
  on the network.
- **Gone when it stops.** Uploaded files, the session's signing key and every output live in
  one temporary folder, deleted when it stops, by Ctrl+C, `kill` or a closed terminal.
  `--key` signs with your own key instead.

## What goes in

A folder with these files. Each table can be CSV or JSON (`invoice.json` instead of
`invoice.csv`: an array of records, or an object holding one). Column names, values, date
formats and amounts can be your own; `mapping.json` translates them.

| File | Needed | One row per | Columns |
|---|---|---|---|
| `contract.json` | yes | | the terms (below) |
| `conversations.csv` | yes | conversation | `conversation_id`, `customer_id`, `opened_at`, `outcome`, `outcome_at`, `confirmed`, `human_requested` |
| `events.csv` | no | follow-up event | `event_id`, `conversation_id` (may be blank), `customer_id`, `type`, `at` |
| `invoice.csv` | yes | billed line | `line_id`, `conversation_id`, `outcome`, `billed_at`, `amount_cents` |
| `reviews.csv` | no | reviewed line | `line_id`, `verdict`, `reviewer`, `note` |
| `mapping.json` | no | | see [Your own exports](#your-own-exports) |
| `invoice_total.json` | no | | `{"total": "1234.50", "currency": "USD", "source": "..."}`: the invoice's stated total |

- **Optional columns:** `confirmed` and `human_requested` in conversations, and
  `conversation_id` in events. A missing one is unknown, never read as "no", and the
  statement says which checks it could not run.
- **Outcome types:** the contract's own (`outcomes` in `contract.json`), or by default
  `resolution`, `procedure_handoff`, `qualification` and `disqualification`. `none` means no
  outcome.
- **Event types:** `reopened`, `new_contact`, `refund`, `escalation`, `chargeback`.
- **Times:** ISO 8601 with a time zone, such as `2026-10-05T10:05:00Z`, unless `mapping.json`
  says otherwise.
- **Money:** whole cents, unless `mapping.json` says the amounts are decimal.
- **Strict reading:** a run that finds rows it can't read writes nothing, and lists every bad
  row with the file, the line and the reason.

### Your own exports

Start with `fiduciary meter check FOLDER`. It reads the folder, judges nothing, and prints how each
file was read: which of your columns became which of the meter's, the dates each table
covers and the total billed. If anything can't be read, it lists every problem and exits 1.

A `mapping.json` for a helpdesk that writes local times and an invoice in dollars:

```json
{
  "columns": {
    "invoice": {"line_id": "Invoice Line", "conversation_id": "Ticket",
                "outcome": "Outcome", "billed_at": "Billed", "amount_cents": "Amount"}
  },
  "values": {"outcome": {"Resolved": "resolution"}},
  "dates": {"format": "%d.%m.%Y %H:%M", "timezone": "Europe/Berlin"},
  "amounts": {"unit": "decimal", "decimals": 2},
  "csv": {"delimiter": ",", "invoice": {"delimiter": ";"}}
}
```

- **`columns`:** for each table, the meter's column name and the column in your file, or a
  list of names to try in order. Columns you don't list keep the meter's name; extra columns
  in your file are ignored. `line_id` and `conversation_id` may read the same column.
- **`values`:** your words for outcome types, event types, `confirmed` and
  `human_requested` (for example `{"confirmed": {"good": "yes", "bad": "no"}}`).
- **`invoice.line_ids`:** `"column"` (the default), or `"per_conversation"` for an invoice
  with one row per charged conversation and no line id. A line then takes its conversation's
  id, and a second charge for the same conversation takes `#2`, which the `duplicate` rule
  catches.
- **`invoice.skip_zero_amount`:** `true` leaves rows that bill nothing out of the lines; the
  statement counts them.
- **`dates.format`:** a `strptime` format, for every date in every table. Leave it out for
  ISO 8601.
- **`dates.timezone`:** the zone of times written without one: `UTC`, an offset such as
  `-05:00`, or a zone name such as `America/New_York`. A local time the clocks skipped, or
  passed twice, is refused rather than guessed: export those with their offset.
- **`amounts`:** `"cents"` (the default) or `"decimal"`, with `decimals` from 0 to 4 (2 by
  default). The amount still goes in the `amount_cents` column; a decimal amount is turned
  into exact cents.
- **`csv.delimiter`:** comma, semicolon, tab or bar, for every table, or per table.

What is refused, each with its own message:
- a missing column (naming the closest one your file has);
- a header that names a column twice;
- a row with more or fewer fields than the header;
- a row that repeats the header, as two exports pasted into one file do;
- a file that is not UTF-8;
- a table given as both CSV and JSON;
- a date in the wrong format or outside 2000 to 2100;
- an outcome before its conversation opened;
- an amount with a currency sign, a separator, a minus sign or too many decimal places;
- a JSON field that holds a list or an object.

**The contract terms** (`contract.json`):
- the period;
- the currency;
- the outcome types it names (`outcomes`, optional);
- a price per outcome type;
- which types are billable;
- which types count as assumed when never confirmed (`assumable`, optional);
- whose bill it is (`vendor`, optional, such as `zendesk`);
- whether assumed resolutions are billable;
- whether only one outcome per conversation is billable;
- three windows in hours: reopen, repeat contact, and refunds, escalations and chargebacks;
- whether a conversation where the customer asked for a person is billable;
- a review sample rate and seed.

`fiduciary meter demo` writes a full example.

## The rules

Every rule is deterministic. A line's verdict is the most serious one its findings reach.

| Rule | Verdict | What it checks |
|---|---|---|
| `unmatched` | not in export | The invoice bills a conversation your export does not have |
| `outside-period` | not billable | Billed before the period starts or on or after it ends |
| `duplicate` | not billable | A later charge for a conversation already billed, when the contract allows one |
| `no-outcome` | not billable | Your export records no AI outcome for the conversation |
| `excluded-type` | not billable | The billed type is not one the contract bills |
| `human-requested` | not billable | The customer asked for a person and the contract does not bill those |
| `assumed` | assumed, or not billable | A resolution the customer never confirmed; billable only if the contract says so |
| `reopened` | contradicted | Reopened after the outcome, inside the reopen window |
| `repeat-contact` | contradicted | The same customer came back (a new conversation or a `new_contact` event) inside the window |
| `refund-after`, `escalation-after`, `chargeback-after` | contradicted | That event followed the outcome inside the window. One with no conversation id counts against its customer's latest outcome before it, and no other |
| `price` | note | Charged above the contract price; the difference counts as disputed money |
| `type-mismatch` | note, or not billable | Billed as one type while your export records another; not billable when the recorded type is one the contract does not bill |
| `same-time` | note | A reopen, return or contradicting event carries the outcome's own time, so the export cannot say which came first; named for a person to check, not counted |

- **Reviewers.** A reviewer may overrule `confirmed`, `assumed` and `contradicted`, for
  instance when a reopen was about something else. They may not overrule a contract term or a
  missing record.
- **The sample.** It is drawn from the contract's seed and each line's id, so anyone can
  recompute it.

## What comes out

`fiduciary meter run FOLDER --key KEY --out OUT` writes:

- `statement.json`: the signed statement. Its format is in
  [`METER_STATEMENT.md`](METER_STATEMENT.md).
- `statement.md`: the bill on one page, the reasons, and the lines to raise with the vendor.
- `lines.csv`: every line, its verdict, its reasons and the event ids behind them.
- `sample.csv`: the lines picked for a reviewer. Fill in `verdict` and `reviewer`, save it as
  `reviews.csv` in the input folder, and run again.
- `disputes.md`, `disputes.csv` and `disputes.json`: the dispute summary, drawn only from the
  signed statement.
  - Disputed lines are grouped by verdict, then by the reason that decided each one: the
    outcome did not hold, not billable, not in your records, or charged above the price.
  - Each line counts once, so the groups add up to the statement's disputed total.
  - Flags that change no amount are listed apart, and so is anything the inputs could not
    show.
  - `disputes.csv` has one row per disputed line, with its evidence ids and its other
    reasons.
- **CSV files are safe to open in a spreadsheet.** A cell from an export that starts with `=`,
  `+`, `-` or `@`, such as an id written as a formula, gets a leading `'` so a spreadsheet shows
  it as text and never runs it. Numbers are left alone, `statement.json` keeps every value
  exactly, and a `reviews.csv` that comes back with the mark still finds its line.

`fiduciary meter disputes STATEMENT --out OUT` writes the same three files from a statement someone
sent you. It checks the signature first, and with `--inputs FOLDER` it also rebuilds every
verdict.

### The dispute packet

`fiduciary meter packet STATEMENT --inputs FOLDER --out packet.zip` checks the statement, and any
counter-signatures beside it, before it writes anything. The zip holds:
- a one-page cover (`cover.md` and print-ready `cover.html`);
- `disputes.csv`, trimmed to what a vendor needs: ids, billed time, amount, disputed amount,
  reason and evidence ids;
- `statement.json`, and `statement.cosign.json` when there is one;
- `verify.txt`, the exact command that rebuilds every figure;
- `terms.md`, the contract terms applied;
- for a Zendesk contract, `zendesk-tickets.txt`: the ticket IDs to raise with Zendesk
  Customer Support, by reason;
- `SHA256SUMS`.

What it leaves out, and what stays fixed:
- **No customer records.** The input files hold them, so they stay out, and so do reviewers'
  notes, which may quote a customer. Nothing the meter does not read, such as a subject or a
  name column, can reach the packet.
- **The same bytes every time.** The same statement always gives the same zip: a fixed file
  order, a fixed timestamp and no compression.
- **Not legal advice.** The cover says so.

### Counter-signatures

`fiduciary meter countersign STATEMENT --key KEY --role auditor|vendor|buyer` signs the statement's
digest in a sidecar, `statement.cosign.json`, without changing the statement.
- **Who signs.** An auditor, a neutral verification service or the vendor can stand behind
  the same statement this way.
- **Keys you already have.** `--key` also reads the hex seed files interlock and fiduciary
  write, so an approver key registered there countersigns here under the same key id.
- **What verify does.** `fiduciary meter verify` names every co-signer and role.
- **Requiring a signer.** `--cosigner ROLE=KEY` requires one, and names the key it found when
  it is another.
- **Editing the statement** breaks every counter-signature at once.

The format is in [`METER_STATEMENT.md`](METER_STATEMENT.md).

### What a statement could not check

An optional table or column you leave out is never read as "nothing happened". The statement
lists, under `coverage`, every check its inputs could not support, and both Markdown pages say
so:

| Left out | Not checked | Checked in part |
|---|---|---|
| the events table | reopens; refunds, escalations and chargebacks after an outcome | repeat contact (seen only as new conversations) |
| `conversation_id` in events | reopens | refunds, escalations and chargebacks (each counted against its customer's latest outcome) |
| `human_requested` in conversations | lines where the customer asked for a person (when the contract does not bill those) | |
| `confirmed` in conversations | assumed outcomes (when the contract names `assumable` types) | |

An events or reviews table with a header and no rows counts as given: it says nothing
happened. `fiduciary meter check` says which case a folder is in before anything is built.

## Checking a statement

```
fiduciary meter verify OUT/statement.json --inputs FOLDER --key ed25519:<the issuer's key>
```

It passes only if all three hold:
1. the signature is good, made by that key;
2. every input file has the SHA-256 the statement records;
3. rebuilding every verdict from those files gives the same lines and totals.

When a `statement.cosign.json` sits beside the statement, every counter-signature in it must
check out too.

## What it does not do

- **It cannot tell you whether your records are true.** The signature shows who issued the
  statement and that nothing changed since. It does not show the export was complete.
- **It does not judge the quality of an answer.** It only checks what later records show.
- **Its Zendesk preset rests on documentation, not a real export.** The header names are
  likely ones, and `fiduciary meter check` says which matched. There is no Intercom preset yet:
  Intercom's export pages do not say whether Fin's outcome per conversation can be exported.
- **It reads no PDFs.** Invoices must come as line-level CSV or JSON.
- **Its defaults are not advice.** The windows and rates in the demo contract are examples.
  Yours come from your contract.

[`METER_CHECKLIST.md`](METER_CHECKLIST.md) lists what a buyer can ask for in a
contract, so that a meter like this has something to hold the bill to.

## Tests

The meter's tests are in `tests/meter/`; `tests/test_arm_vectors.py` holds it to the files the
prototype made, and `tests/test_site_arms.py` holds the browser's check to the Python one.
The tests include a cross-check. The synthetic generator records, by its own bookkeeping, the
verdict each line should get, and the rules must match it on every line for three seeds.
