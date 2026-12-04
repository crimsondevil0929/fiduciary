"""``fiduciary meter`` (1.23.0): build, check and explain outcome statements.

Commands:

- ``fiduciary meter keygen --out KEY``: make a signing key, the file ``fiduciary keygen`` writes.
- ``fiduciary meter preset zendesk --out FOLDER``: write a vendor's mapping, a contract template and
  a short guide into a folder, to start from the vendor's own exports (0.4.0).
- ``fiduciary meter check FOLDER``: read a folder of exports and say how each file was read: which
  of your columns became which of the meter's, how dates and amounts were read, and every
  row that cannot be read. Nothing is judged or signed.
- ``fiduciary meter run FOLDER --key KEY --out OUT``: judge an invoice and write a signed statement,
  a readable report, a spreadsheet of lines, a review sample and the dispute summary.
  ``--billed-total`` holds the export to the invoice's stated total (0.4.0).
- ``fiduciary meter disputes STATEMENT --out OUT``: write the dispute summary of a statement whose
  signature checks out; with ``--inputs``, only after every verdict rebuilds the same.
- ``fiduciary meter countersign STATEMENT --key KEY --role ROLE``: sign a statement's digest as an
  auditor, vendor or buyer, in a sidecar beside it (0.4.0).
- ``fiduciary meter verify STATEMENT --inputs FOLDER``: check a statement's signature, its input
  files and every verdict, and any counter-signatures beside it.
- ``fiduciary meter packet STATEMENT --inputs FOLDER --out FILE.zip``: check the statement, then
  write the dispute packet to forward (0.4.0).
- ``fiduciary meter demo --out OUT``: do all of it on synthetic records; ``--zendesk`` uses
  synthetic records in the shape of Zendesk's exports.
- ``fiduciary meter ui``: a local page for all of it, on loopback only, with a session address that
  holds a random token; its files are deleted when it stops (0.5.0).

No command calls a model or the network.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fiduciary import signed
from fiduciary.meter import (
    cosign,
    disputes,
    explain,
    packet,
    presets,
    report,
    statement,
    synth,
)
from fiduciary.meter.records import (
    InputError,
    load,
)
from fiduciary.meter.rules import money
from fiduciary.meter.statement import percent
from fiduciary.meter.tables import MAX_PROBLEMS, parse_amount, price_formats


def _empty_folder(path: Path) -> None:
    if path.exists() and any(path.iterdir()):
        raise SystemExit(f"fiduciary meter: {path} is not empty; choose a new folder")
    path.mkdir(parents=True, exist_ok=True)


def _moment(text: str | None, option: str) -> datetime:
    if text is None:
        return datetime.now(UTC)
    moment = datetime.fromisoformat(text)
    if moment.tzinfo is None:
        raise SystemExit(
            f"fiduciary meter: {option} needs a time zone, such as 2026-11-01T00:00:00Z"
        )
    return moment


def _summary(document: Mapping[str, Any]) -> list[str]:
    contract = document["contract"]
    totals = document["totals"]
    currency = contract["currency"]
    rows = totals["by_verdict"]
    names = {
        "confirmed": "confirmed",
        "assumed": "assumed",
        "contradicted": "contradicted",
        "not_billable": "not billable",
        "unmatched": "not in export",
    }
    out = [
        f'Statement for "{contract["name"]}", '
        f"{contract['period']['start'][:10]} up to {contract['period']['end'][:10]}:",
        f"  {totals['lines']:,} billed lines, {money(totals['billed_cents'], currency)}",
    ]
    for verdict, name in names.items():
        row = rows[verdict]
        out.append(f"  {name:<14}{row['lines']:>6,} lines  {money(row['cents'], currency):>14}")
    out.append(
        f"  disputed: {money(totals['disputed_cents'], currency)} "
        f"({percent(totals['disputed_share_bp'])} of the bill)"
    )
    near = sum(
        1
        for one in document["lines"]
        if one["verdict"] == "unmatched"
        and any(found["rule"] == "unmatched" and found["evidence"] for found in one["findings"])
    )
    if near:
        lines = "1 line" if near == 1 else f"{near:,} lines"
        out.append(
            f"  check first: {lines} not in your export may name a conversation your export "
            "writes differently, such as 10001.0 for 10001. Make the ids match and run again "
            "before raising them."
        )
    total = document.get("invoice_total")
    if total:
        if total["matches"]:
            out.append(
                f"  invoice total {money(total['stated_cents'], currency)}: the export matches"
            )
        else:
            out.append(
                f"  invoice total {money(total['stated_cents'], currency)}, but the export adds "
                f"up to {money(total['export_cents'], currency)}"
            )
    return out


def _write_outputs(out: Path, document: dict[str, Any]) -> None:
    statement.write(out / "statement.json", document)
    (out / "statement.md").write_text(report.markdown(document), encoding="utf-8")
    (out / "lines.csv").write_text(report.lines_csv(document), encoding="utf-8")
    (out / "sample.csv").write_text(report.sample_csv(document), encoding="utf-8")
    disputes.write(out, document)


def _cosigned(
    document: Mapping[str, Any],
    sidecar_file: Path | None,
    expected: Mapping[str, str],
) -> tuple[dict[str, Any] | None, list[cosign.Cosigner], list[str]]:
    """The sidecar beside a statement, the good counter-signatures in it, and its problems."""
    if sidecar_file is None or not sidecar_file.is_file():
        missing = [f"countersignatures: no {role} counter-signature" for role in expected]
        if missing and sidecar_file is not None:
            missing.insert(0, f"countersignatures: {sidecar_file} is not there")
        return None, [], missing
    sidecar = cosign.read(sidecar_file)
    good, problems = cosign.verify(sidecar, document, expected)
    return sidecar, good, problems


def _sidecar(statement_path: Path, given: Path | None) -> Path | None:
    if given is not None:
        return given
    found = cosign.sidecar_path(statement_path)
    return found if found.is_file() else None


def _verify(
    statement_path: Path,
    inputs: Path,
    key: str | None,
    sidecar_file: Path | None = None,
    expected: Mapping[str, str] | None = None,
) -> int:
    document = statement.read(statement_path)
    result = statement.check(document, inputs, key)
    _, cosigners, cosign_problems = _cosigned(document, sidecar_file, expected or {})
    problems = [*result.problems, *cosign_problems]
    if not problems:
        print(f"Verified {statement_path}:")
        print(f"  signature good, made by {result.key}")
        print("  input files match the ones the statement names")
        print("  every line and total rebuilds the same from those files")
        for signer in cosigners:
            print(f"  countersigned by {signer.key} as {signer.role} on {signer.signed_at[:10]}")
        return 0
    print(f"Not verified: {statement_path}")
    for problem in problems:
        print(f"  {problem}")
    for signer in cosigners:
        print(f"  (good: countersigned by {signer.key} as {signer.role})")
    return 1


def _problems(folder: Path, exc: InputError) -> None:
    count = len(exc.problems)
    noun = "problem" if count == 1 else "problems"
    print(f"{folder}: {count} {noun} in the inputs.", file=sys.stderr)
    for problem in exc.problems[:MAX_PROBLEMS]:
        print(f"  {problem}", file=sys.stderr)
    if count > MAX_PROBLEMS:
        print(f"  ... and {count - MAX_PROBLEMS} more", file=sys.stderr)


HELP = (
    "check an AI vendor's per-outcome invoice against your own records, and sign a statement "
    "anyone can rebuild"
)
DESCRIPTION = (
    "An independent meter for AI that bills per outcome. It reads the buyer's exports, judges "
    "every billed line by fixed rules and writes a signed statement. No model and no network."
)


def add(commands: Any) -> None:
    """``fiduciary meter``, added to the package's command line."""
    meter = commands.add_parser("meter", help=HELP, description=DESCRIPTION)
    _commands(meter.add_subparsers(dest="meter_command", required=True, metavar="COMMAND"))
    meter.set_defaults(handler=handle)


def main(argv: Sequence[str] | None = None) -> int:
    """``fiduciary meter`` on its own: the same commands, for a test or a script."""
    parser = argparse.ArgumentParser(prog="fiduciary meter", description=DESCRIPTION)
    _commands(parser.add_subparsers(dest="meter_command", required=True, metavar="COMMAND"))
    return handle(parser.parse_args(argv))


def _commands(commands: Any) -> None:

    keygen = commands.add_parser("keygen", help="make a signing key")
    keygen.add_argument("--out", type=Path, required=True, help="where to write the key")

    preset = commands.add_parser("preset", help="start a folder from a vendor's exports")
    preset.add_argument("name", choices=presets.PRESETS)
    preset.add_argument("--out", type=Path, required=True, help="the folder to write into")
    preset.add_argument("--month", help="the billing month, YYYY-MM (default: last month)")
    preset.add_argument(
        "--price", default="1.50", help="the contract's price per billed outcome (placeholder 1.50)"
    )
    preset.add_argument("--currency", default="USD", help="three capital letters (default USD)")

    check = commands.add_parser("check", help="read a folder of exports and report how")
    check.add_argument("folder", type=Path)

    run = commands.add_parser("run", help="judge an invoice and write a signed statement")
    run.add_argument("folder", type=Path, help="the folder holding contract.json and the CSVs")
    run.add_argument("--key", type=Path, required=True, help="the signing key")
    run.add_argument("--out", type=Path, required=True, help="a new folder for the outputs")
    run.add_argument("--issued-at", help="the statement's date, ISO 8601 (default: now)")
    run.add_argument(
        "--billed-total",
        help="the invoice's stated total, such as 1234.50, if no invoice_total.json",
    )

    summarize = commands.add_parser("disputes", help="write the dispute summary of a statement")
    summarize.add_argument("statement", type=Path)
    summarize.add_argument("--out", type=Path, required=True, help="a new folder")
    summarize.add_argument("--inputs", type=Path, help="rebuild every verdict from these first")
    summarize.add_argument("--key", help="require this signer, written ed25519:<64 hex>")

    sign = commands.add_parser("countersign", help="countersign a statement as a second party")
    sign.add_argument("statement", type=Path)
    sign.add_argument("--key", type=Path, required=True, help="your signing key")
    sign.add_argument("--role", required=True, choices=cosign.ROLES)
    sign.add_argument("--out", type=Path, help="the sidecar (default: beside the statement)")
    sign.add_argument("--signed-at", help="when, ISO 8601 (default: now)")

    def checks(command: argparse.ArgumentParser) -> None:
        command.add_argument("statement", type=Path)
        command.add_argument("--inputs", type=Path, required=True, help="the input folder")
        command.add_argument("--key", help="require this signer, written ed25519:<64 hex>")
        command.add_argument("--cosign", type=Path, help="the sidecar (default: beside it)")
        command.add_argument(
            "--cosigner",
            action="append",
            default=[],
            metavar="ROLE=KEY",
            help="require a counter-signature by this key in this role",
        )

    verify = commands.add_parser("verify", help="check a statement against its input files")
    checks(verify)

    bundle = commands.add_parser("packet", help="write the dispute packet of a statement")
    checks(bundle)
    bundle.add_argument("--out", type=Path, required=True, help="the zip file to write")

    page = commands.add_parser("ui", help="open a local page for the whole workflow")
    page.add_argument("--port", type=int, default=0, help="the loopback port (default: any free)")
    page.add_argument(
        "--key", type=Path, help="sign with this key (default: one made for the session)"
    )
    page.add_argument("--max-upload-mb", type=int, default=50, help="the largest file, in MB")
    page.add_argument("--open", action="store_true", help="open the page in your browser")

    demo = commands.add_parser("demo", help="run the meter on synthetic records")
    demo.add_argument("--out", type=Path, required=True, help="a new folder for the demo")
    demo.add_argument("--seed", type=int, default=2026, help="the synthetic data's seed")
    demo.add_argument("--zendesk", action="store_true", help="records shaped like Zendesk's")


def handle(args: argparse.Namespace) -> int:
    """Run the ``fiduciary meter`` command ``args`` holds."""
    try:
        if args.meter_command == "keygen":
            key = signed.new_key(args.out)
            print(f"Wrote {args.out} (readable only by you).")
            print(f"Public key: {signed.key_spec(key)}")
            return 0

        if args.meter_command == "preset":
            price = parse_amount(args.price, "--price", "price", price_formats(args.currency))
            try:
                paths = presets.write(
                    args.name,
                    args.out,
                    month=args.month or presets.previous_month(),
                    price_cents=price,
                    currency=args.currency,
                )
            except ValueError as exc:
                raise SystemExit(f"fiduciary meter: {exc}") from exc
            print(f"Wrote {', '.join(p.name for p in paths)} into {args.out}.")
            print(
                f"Set price_cents in contract.json to your contract's price (now "
                f"{money(price, args.currency)}, a placeholder), and the windows to your terms."
            )
            print(
                f"Then add the exports ZENDESK.md lists and run: fiduciary meter check {args.out}"
            )
            return 0

        if args.meter_command == "check":
            try:
                inputs = load(args.folder)
            except InputError as exc:
                print("\n".join(explain.header_lines(args.folder)))
                _problems(args.folder, exc)
                return 1
            print("\n".join(explain.report_lines(inputs)))
            return 0

        if args.meter_command == "run":
            key = signed.read_key(args.key)
            try:
                inputs = load(args.folder, args.billed_total)
            except InputError as exc:
                _problems(args.folder, exc)
                print(
                    "Nothing was written. fiduciary meter check lists the same problems.",
                    file=sys.stderr,
                )
                return 2
            _empty_folder(args.out)
            document = statement.build(inputs, key, _moment(args.issued_at, "--issued-at"))
            _write_outputs(args.out, document)
            print("\n".join(_summary(document)))
            shifted = explain.zone_warning(inputs)
            if shifted:
                print(f"  {shifted[0].lower()}{shifted[1:]}")
            print(
                f"Wrote {args.out}/statement.json, statement.md, lines.csv, sample.csv and "
                "disputes.md, .csv and .json."
            )
            return 0

        if args.meter_command == "disputes":
            document = statement.read(args.statement)
            if args.inputs is not None:
                checked = statement.check(document, args.inputs, args.key)
                problems = checked.problems
            else:
                problems = []
                try:
                    signed.verify(document, statement.TYPE, args.key)
                except signed.SignatureError as exc:
                    problems = [f"signature: {exc}"]
            if problems:
                print(f"fiduciary meter: {args.statement} does not check out:", file=sys.stderr)
                for problem in problems:
                    print(f"  {problem}", file=sys.stderr)
                return 1
            _empty_folder(args.out)
            written = disputes.write(args.out, document)
            found = disputes.summary(document)
            totals = found["totals"]
            currency = found["contract"]["currency"]
            print(
                f"{totals['disputed_lines']:,} disputed lines, "
                f"{money(totals['disputed_cents'], currency)} "
                f"({percent(totals['disputed_share_bp'])} of the bill)."
            )
            if args.inputs is None:
                print("Signature checked. Add --inputs to rebuild every verdict first.")
            print(f"Wrote {', '.join(written)} into {args.out}.")
            return 0

        if args.meter_command == "countersign":
            document = statement.read(args.statement)
            try:
                signed.verify(document, statement.TYPE)
            except signed.SignatureError as exc:
                print(f"fiduciary meter: {args.statement}: signature: {exc}", file=sys.stderr)
                return 1
            target = args.out or cosign.sidecar_path(args.statement)
            existing = cosign.read(target) if target.is_file() else None
            key = signed.read_key(args.key)
            entry = cosign.countersign(
                document, key, args.role, _moment(args.signed_at, "--signed-at")
            )
            try:
                sidecar = cosign.add(existing, document, entry)
            except cosign.CosignError as exc:
                print(f"fiduciary meter: {exc}", file=sys.stderr)
                return 1
            cosign.write(target, sidecar)
            count = len(sidecar["countersignatures"])
            print(f"Countersigned {args.statement} as {args.role} with {signed.key_spec(key)}.")
            print(f"Wrote {target} ({count} {'signature' if count == 1 else 'signatures'}).")
            return 0

        if args.meter_command in ("verify", "packet"):
            expected = cosign.parse_expected(args.cosigner)
            sidecar_file = _sidecar(args.statement, args.cosign)
            if args.meter_command == "verify":
                return _verify(args.statement, args.inputs, args.key, sidecar_file, expected)
            if args.out.exists():
                print(f"fiduciary meter: {args.out} exists; choose a new file", file=sys.stderr)
                return 2
            document = statement.read(args.statement)
            checked = statement.check(document, args.inputs, args.key)
            beside, cosigners, cosign_problems = _cosigned(document, sidecar_file, expected)
            problems = [*checked.problems, *cosign_problems]
            if problems:
                print(f"Not verified, so no packet: {args.statement}", file=sys.stderr)
                for problem in problems:
                    print(f"  {problem}", file=sys.stderr)
                return 1
            packed = packet.contents(
                document, load(args.inputs, _recorded(document)), beside, cosigners
            )
            args.out.write_bytes(packet.to_zip(packed))
            print(f"Verified {args.statement}, then wrote {args.out}:")
            for name in sorted(packed):
                print(f"  {packet.FOLDER}/{name}")
            return 0

        if args.meter_command == "ui":
            import webbrowser

            from fiduciary.meter.ui import server

            if not 1 <= args.max_upload_mb <= 1024:
                raise SystemExit(
                    "fiduciary meter: --max-upload-mb is a whole number from 1 to 1024"
                )
            server.serve(
                args.port,
                signed.read_key(args.key) if args.key else None,
                args.max_upload_mb * 1024 * 1024,
                webbrowser.open if args.open else None,
            )
            return 0

        if args.meter_command == "demo":
            _empty_folder(args.out)
            inputs_dir = args.out / "inputs"
            inputs_dir.mkdir()
            maker = synth.generate_zendesk if args.zendesk else synth.generate
            files, _expected = maker(args.seed)
            for name, text in files.items():
                (inputs_dir / name).write_text(text, encoding="utf-8")
            key = signed.new_key(args.out / "demo.key")
            document = statement.build(load(inputs_dir), key, datetime.now(UTC))
            _write_outputs(args.out, document)
            print(f"Synthetic records (no real customer data) written to {inputs_dir}.")
            print("\n".join(_summary(document)))
            print(f"Report: {args.out / 'statement.md'}")
            print()
            return _verify(args.out / "statement.json", inputs_dir, signed.key_spec(key))
    except cosign.CosignError as exc:
        print(f"fiduciary meter: {exc}", file=sys.stderr)
        return 2
    except (InputError, signed.FormatError, FileExistsError, OSError) as exc:
        print(f"fiduciary meter: {exc}", file=sys.stderr)
        return 2
    return 2


def _recorded(document: Mapping[str, Any]) -> int | None:
    """The invoice total a statement recorded from ``--billed-total``, to load it again."""
    total = document.get("invoice_total")
    if isinstance(total, dict) and total.get("source") == "run option":
        cents = total.get("stated_cents")
        return cents if isinstance(cents, int) else None
    return None


if __name__ == "__main__":
    raise SystemExit(main())
