"""Fiduciary Meter (1.23.0): an independent meter for AI that bills per outcome.

It reads the buyer's own records (a helpdesk export, follow-up events, the vendor's invoice
and the contract), decides for each billed line whether those records support it, and writes a
signed statement that anyone holding the same files can rebuild and compare. No model and no
network is involved: the same files always give the same statement. ``fiduciary meter`` is its
command line, ``docs/METER.md`` its guide and ``docs/METER_STATEMENT.md`` its format::

    from fiduciary import meter, signed

    inputs = meter.load(folder)                     # the exports, read strictly
    statement = meter.build_statement(inputs, signed.read_key(key_file), issued_at)
    found = meter.check_statement(statement, folder, expected_key="ed25519:...")
    assert found.passed, found.problems

A statement is a FIDU1 document of type ``outcome-statement``; a second party's signature of
it is a ``countersignature`` (:mod:`fiduciary.meter.cosign`). Both are signed through
:mod:`fiduciary.signed`, with the canonical bytes and signing input of every FIDU1 document.
"""

from fiduciary.meter.cosign import ROLES, Cosigner, CosignError
from fiduciary.meter.cosign import countersign as countersign
from fiduciary.meter.cosign import verify as verify_countersignatures
from fiduciary.meter.records import InputError, Inputs, load
from fiduciary.meter.rules import RULES, VERDICTS, Finding, Result, reconcile
from fiduciary.meter.statement import ENGINE, Check, totals
from fiduciary.meter.statement import build as build_statement
from fiduciary.meter.statement import check as check_statement
from fiduciary.meter.statement import read as read_statement
from fiduciary.meter.statement import write as write_statement

__all__ = [
    "ENGINE",
    "ROLES",
    "RULES",
    "VERDICTS",
    "Check",
    "CosignError",
    "Cosigner",
    "Finding",
    "InputError",
    "Inputs",
    "Result",
    "build_statement",
    "check_statement",
    "countersign",
    "load",
    "read_statement",
    "reconcile",
    "totals",
    "verify_countersignatures",
    "write_statement",
]
