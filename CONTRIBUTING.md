# Contributing to atomos

Thanks for considering a contribution. This document covers everything
that applies project-wide; for the specifics of writing a new module,
read [docs/contributing-modules.md](docs/contributing-modules.md) too —
it has a worked example, the composition mechanism, and the testing
philosophy that auto-derived tests are built on.

## Project philosophy in one paragraph

Atomos turns a YAML file describing the **state** the running system
should be in into a single bootable UKI. The YAML is declarative,
auto-injected with sane defaults, and validated up front. Modules are
typed Go packages — never shell scripts — that compose into each
other. Every module ships its own derived tests; `atomos build --test`
is the gating loop. Read the **Design philosophy** section of the
[README](README.md#design-philosophy) for the full version.

## Getting set up

```sh
git clone <repository-url> atomos
cd atomos
make build   # cross-compiles helpers, embeds them, builds atomos
make test    # in-process unit suite (under a second)
```

For the QEMU integration tests (`make test-qemu`) you also need
`qemu-system-x86_64` and OVMF firmware. The test harness skips
gracefully when either is missing, so day-to-day development does not
require them.

## Coding standards

- **Idiomatic Go**, period. The team-maintained version is whatever
  `go.mod` pins (currently 1.25). Use the standard library before
  reaching for a dependency.
- **Files match `gofmt` output.** `make lint` always runs `go vet`
  and `gofmt`, and additionally runs `goimports` and `golangci-lint`
  when those are installed (it prints their install commands when
  they are not). The lint config (`.golangci.yml`) lists every
  linter that runs and why; don't disable one without saying why in
  the commit message.
- **Errors wrap context.** Wrap with `fmt.Errorf("<package>: <op>: %w", err)`
  so the originating layer is identifiable. The error chain reaches
  the user verbatim through the engine — make it actionable.
- **No unused exports.** If a function or type is only used inside a
  package, keep it unexported. `unused` (in golangci) catches the
  obvious cases.
- **No dead code.** Delete it; we have git history. Avoid `// removed`
  / `// kept for backward compatibility` comments where the comment
  is the only thing keeping the symbol alive.
- **Comments answer "why".** The code already says what it does.
  Comments are for hidden constraints, the surprising consequence,
  the workaround for a specific bug. Multi-paragraph docstrings are
  rarely warranted; one focused sentence usually is.

## Testing expectations

Atomos is test-heavy by design. Every internal package has a
`_test.go` next to it; every module has a config-validation test, a
`Run` test against the mock executor, and a `Tests()` test where
applicable.

When you contribute:

- **Unit tests are mandatory** for new logic. They run on every
  commit, must finish in well under a second, and must use mocks
  (`internal/modulekit/mockctx`, in-process fakes) rather than real
  processes.
- **Auto-derived tests are mandatory for modules.** Implement
  `TestProducer` so `atomos build --test` exercises your module's
  effect. The hierarchy (file → system query → functional probe) is
  in [docs/contributing-modules.md](docs/contributing-modules.md#writing-tests-for-a-module);
  aim for the highest level you can soundly reach.
- **Test the concept, not the mechanic.** A test that reads back the
  file your module just wrote proves the file system works, not that
  the user's intent was applied. If a module sets a hostname, the
  test must confirm the system *identifies* as that hostname (level
  3, e.g. running `hostname`); merely asserting `/etc/hostname`
  contains the right bytes (level 1) is not enough on its own.
  Document any deliberate stop short of the highest reachable level
  in the module's `Tests()` source so the next maintainer knows it
  was a choice, not an oversight.
- **Composer modules must be deterministic.** Same config in, same
  sub-steps out, every time. Cache invalidation depends on it.
- **Integration tests** (the QEMU sweep) live in `test/qemu/`. They
  are gated by `//go:build qemu` and skipped if the dependencies are
  not installed. Add a fixture entry in `combined_test.go` when you
  introduce a new module; nothing else is needed because `Tests()`
  is picked up automatically.
- Tests must be **deterministic** and **isolated** (use `t.TempDir()`
  for any filesystem state).

## Documentation expectations

- **New modules need docs.** Add `docs/modules/<id>.md` and link it
  from `docs/modules/README.md`. Use the existing pages as the
  template: short summary, full schema table, one minimal + one
  realistic example, the auto-derived test list, see-also links.
- **The "Auto-derived tests" section is mandatory** in every module
  doc and must lead with one sentence stating the *concept* the
  tests verify, then list each assertion with its level annotation
  (`level 1` / `level 2` / `level 3` / `level 4`, per the hierarchy
  in [docs/contributing-modules.md](docs/contributing-modules.md#writing-tests-for-a-module)).
  Where you stop short of the highest level the module could in
  principle reach, name the reason in the section so a reader does
  not mistake a deliberate choice for an oversight.
- **Doc must match code.** If you change a parameter, change the doc
  in the same commit. Out-of-date docs are worse than missing docs.
- **README is for the project, not the modules.** Per-module
  reference content lives in `docs/modules/`. The README links there.

## Contribution workflow

1. **Branch** from `main`.
2. **Make small, focused commits.** Each one should compile and pass
   `make test` on its own.
3. **`make lint && make test`** before pushing. CI runs the same.
4. If your change is module-related, **`make test-qemu`** locally if
   you have QEMU + OVMF. CI verifies it on every PR.
5. **Write commit messages** following the format below.
6. **Open a pull request.** Describe what changed, why, and how you
   tested it. Link any relevant issue.

## Commit message style

The atomos commit log reads as a project journal. We keep it
plain-English and free of issue-tracker prefixes or auto-tooling
formats (no Conventional Commits, no `[FEAT]` / `[FIX]` brackets, no
emoji, no co-author trailers added by AI tools).

### Subject line

- Imperative mood, capitalised first letter, no trailing period —
  the subject reads as the change applied: `Add cache prune
  subcommand`, not `Added` / `Adds` / `cache: pruning support`.
- ≤ 70 characters (we soft-cap at 70 because GitHub truncates
  longer subjects in the PR list view; only exceed if a shorter
  version would actually be unclear).
- Identify the affected area when there are several reasonable
  candidates. Free-form prose works (`Cache subcommands: orphan
  reporting, CLI tests, lint fallbacks`); a `package: subject`
  prefix works (`engine: drop nil-Context call in plain logger`);
  pick whichever scans more clearly per commit. Do not mix the two
  styles within one commit.
- One unit of work per commit. If you find yourself writing "and"
  twice in a subject, split the commit.

### Body

- Optional for trivial commits (a typo fix, a one-line dead-code
  removal). For anything that touches behaviour, write a body.
- Wrap at ~72 characters. Blank line between subject and body.
- Explain **why**, not what — the diff already shows the what. If
  the change exists because of a specific incident, lock file
  collision, upstream bug, or design rule, name it.
- Bullet lists are welcome when several distinct changes belong in
  one commit; keep each bullet imperative and self-contained.

### Examples from the log

| Subject | Why this is fine |
|---|---|
| `Replace nil Context with context.Background() (staticcheck SA1012)` | Names the mechanical change AND the rule that flagged it, so the commit is self-documenting. |
| `Drop unused modulekit exports (CopyFile, IDs, ResetForTesting); make test helpers unexported` | Two related cleanups in one diff — the semicolon clause names both so a future reader understands the bundling. |
| `Idiomatic-Go and perf cleanups` | Bare subject; the body lists each item as a bullet. Acceptable because every bullet is one self-contained refactor and splitting them six ways would have hidden the common motivation. |

### What we will not accept

- `WIP`, `fix stuff`, `address review`, `more` and similar
  non-descriptive subjects.
- Auto-generated co-author trailers (e.g. `Co-Authored-By: Claude …`).
  Strip them before committing — see your AI tool's settings.
- Commits whose body says "this commit does X" — it does not need to
  reference itself; just say what X is and why.

## Code quality bar

What we look for in review:

- **The change does one thing.** Mixing a refactor with a feature
  makes both harder to review and harder to revert.
- **The diff makes the code simpler.** If the new state has more
  abstractions / more files / more options than before, the PR
  description has to justify the added surface.
- **No unnecessary configurability.** A flag earns its place; "we
  might want this someday" is not enough. The
  [systemd-service](docs/modules/systemd-service.md) hardening
  baseline exists *without* a toggle for a reason — see the design
  philosophy on this point.
- **Tests cover the intent.** Not just lines; the behaviour the user
  actually depends on. The hierarchy in
  [contributing-modules](docs/contributing-modules.md#writing-tests-for-a-module)
  is the standard.
- **Errors are actionable.** A user reading the error in a CI log
  should know what to do next.

## License

By contributing you agree your contribution is licensed under the
project's GPLv3 license (see [LICENSE](LICENSE)). Be especially
mindful when copying snippets from elsewhere — if their license is
incompatible, the code cannot be merged.
