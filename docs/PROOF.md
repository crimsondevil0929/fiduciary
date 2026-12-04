# Change proofs: `fiduciary proof`

AI agents now open a large share of pull requests, and someone still has to decide whether each
one works. Reading every diff doesn't scale, and a second model's opinion is still an opinion.

`fiduciary proof` asks a change to carry its proof:
- what it claims;
- the commands that show it;
- what each command should do before and after the change.

The runner then works from scratch and never trusts the agent's own logs:
1. It rebuilds both sides of the change from git, in clean copies.
2. It runs every command itself.
3. It signs a verdict a reviewer or an auditor can check.

**Status:** part of `interlock-fiduciary` since 1.23.0. It began as a standalone prototype,
`fiduciary-proof` 0.3.0, and moved in unchanged in what it decides: its bundle format keeps
the schema id `fidproof/bundle/v1`, and the prototype's verdicts replay here
(`vectors/proof/`). It calls no model, and it shares Fiduciary's signatures
(`fiduciary.signed`) and nothing else.

The site has a guide with both sample verdicts, and a page that checks a verdict in your
browser: <https://crimsondevil0929.github.io/fiduciary/proof/>.

## Try it

```
pip install interlock-fiduciary
fiduciary proof demo --out proof-demo
```

The demo builds a small repository whose `slugify` function drops accented letters. Three
changes claim to fix it:

| Change | What it really does | Verdict |
|---|---|---|
| `honest` | Folds accents to plain letters; adds a test that fails before and passes after | verified |
| `overclaim` | Changes a docstring; adds a test that passed all along; reports that it failed before | contradicted: "The check passes without the change, so it does not show the problem the change claims to fix." |
| `broken` | Handles only "é"; adds the right test; reports that it passes | contradicted: "The check fails with the change applied." |

### On your own repository

```
fiduciary proof bundle --repo ~/code/app --base main~1 --head main \
  --check 'suite={python} -m pytest -q' --env-file pyproject.toml --out change.json
fiduciary proof keygen --out runner.key
fiduciary proof verify change.json --repo ~/code/app --key runner.key --out proof --allow-run

fiduciary proof range --repo ~/code/app --range v1.4.0..main \
  --check 'suite={python} -m pytest -q' --key runner.key --out range-proof --allow-run
```

`bundle` runs nothing. `verify` and `range` print the commands and stop unless you pass
`--allow-run`: those commands run on your machine, from clean copies of each commit. Your
working tree is never touched.

## How a check is run

- **Two clean copies.**
  - The "after" copy is the head commit, exported with `git archive`, so nothing in your working
    tree leaks in.
  - The "before" copy is the base commit with the head's `test_paths` laid over it, so a new
    test meets the old code.
  - Your repository is not modified.
- **The reproduction.** A check expected to `fail` before and `pass` after is the
  reproduction. If it passes before, it does not show the problem, and the claim is
  contradicted.
- **The environment.** The bundle names its environment files, such as `pyproject.toml` or a
  lock file, with a digest. If the head commit's files differ, the verdict is contradicted.
- **The author's report.** The bundle can report what the author saw. Any difference from the
  re-run is a contradiction.
- **Repeats.** `--repeat N` runs each command N times. If the runs disagree, the check is
  flaky.
- **How commands run.**
  - Each command runs as an argument list, with no shell.
  - Each runs in its own copy, with a small fixed environment and a timeout.
  - Output goes to log files whose SHA-256 the verdict records.

## Commands

```
fiduciary proof keygen --out KEY
fiduciary proof bundle --repo REPO --base REV --head REV --check ID=COMMAND [--expect ID=BEFORE,AFTER]
                [--timeout ID=SECONDS] [--test-path P] [--env-file F] [--claim TEXT] --out FILE
fiduciary proof verify BUNDLE --repo REPO --key KEY --out OUT --allow-run [--repeat N]
fiduciary proof range --repo REPO --range BASE..HEAD --check ID=COMMAND --key KEY --out OUT --allow-run
fiduciary proof check OUT/verdict.json [--key ed25519:<hex>] [--bundle BUNDLE]
               [--replay --repo REPO --allow-run]
```

- **`bundle`** writes a bundle for a change in your own repository and runs nothing. A
  command is split as a shell would split it, then run without a shell; `{python}` stands for
  the runner's Python. Expectations default to `skip,pass`: the check must pass with the
  change. For a bug fix, `--expect repro=fail,pass` says the test must fail without it.
- **`range`** checks each commit from `BASE` (not included) to `HEAD` against its parent,
  along first parents, and writes a bundle, a signed verdict and logs for each. It exits 0
  only when every commit is verified.
- **`--allow-run`** is required by every command that runs a bundle's commands on a
  repository you name: `verify`, `range` and `check --replay`. Without it they print the
  commands they would run, and stop. The demo needs none: it runs only its own repository.
- **Safety checks before anything runs:**
  - The repository must be a git repository.
  - Each revision must name a commit, and one that starts with `-` is refused.
  - The base must be an ancestor of the head.
  - A range may hold at most 50 commits (`--max-commits`).
  - A tree may hold at most 500 MB (`--max-tree-mb`).
  - Warnings name what a clean export leaves out: submodules, Git LFS content, and
    uncommitted work.
  - The repository is only read; both sides are exported with `git archive`.
- **Summaries (0.3.0).** Every `verify` and every commit of a `range` writes `summary.md`
  and `summary.json` beside the signed verdict:
  - the claims, grouped as verified, contradicted or not verified;
  - each check with what was expected and seen before and after the change;
  - every command run, passed or failed, with its exit code and log file, quoted so it can
    be pasted back into a shell;
  - the warnings from the safety checks, marked as not part of the verdict;
  - the command that replays it.

  A `range` also writes a summary at the top of its folder: one row per commit, its failing
  checks, and the first commit that is not verified. Summaries are not signed; each names
  the verdict it came from by digest.
- **`verify`** exits 0 only when the verdict is `verified`.
- **`check`** confirms three things, depending on the options:
  1. the signature, always;
  2. that the verdict was made for this bundle, with `--bundle`;
  3. that running the bundle again gives the same outcomes and verdict, with `--replay`.

  Replay matters because a signature alone shows only who signed. A false verdict signed with a
  fresh key passes a signature check and fails a replay.

The bundle and verdict formats are in [`PROOF_FORMAT.md`](PROOF_FORMAT.md).

## What it does not do

- **It is not a sandbox.** The commands in a bundle run on your machine with your permissions,
  and can reach the network. Run bundles only for code you would run in CI anyway. A container
  runner is the obvious next step.
- **It proves what the checks show, nothing more.** A weak test makes a weak proof. The runner
  catches a reproduction that passes without the change. It cannot tell whether the tests
  cover what matters. Mutation checks would be the next addition.
- **It does not verify who the author is.** `author` is recorded as given.
- **Its output is not yet in-toto.** The verdict is a FIDU1 document. An in-toto attestation
  form for auditors is planned, not built.

## Tests

Proof's tests are in `tests/proof/`; `tests/test_arm_vectors.py` replays the prototype's
verdicts, and `tests/test_site_arms.py` holds the browser's check to the Python one. The meter
and proof now share one signing module, `fiduciary.signed`, tested in `tests/test_signed.py`.
