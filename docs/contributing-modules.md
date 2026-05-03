# Adding a Module

This guide walks through what is required to add a new built-in
module to atomos. The structure is intentionally repetitive across
modules so contributors (human or agent) can copy an existing one and
edit until tests pass.

## File layout

A module lives in its own package under `internal/modules/<id>/`:

```
internal/modules/<id>/
  <id>.go         # Module + Config + Run + (optionally) AuxInputs + Tests
  <id>_test.go    # unit tests using mockctx
```

The package name should match the directory (lowercase, no dashes).
The module's YAML id (used after `module:` in user YAML) is conventionally
lower-kebab-case (`apt-install`, `systemd-units`); kebab-style ids are not
valid Go package names so the package name and the id often differ
(`aptinstall` vs `apt-install`).

## What to implement

Every module satisfies `modulekit.Module`:

```go
type Module interface {
    ID() string                                   // YAML "module:" id
    NewConfig() Config                            // fresh typed config
    Run(ctx Context, cfg Config) error            // mutate the rootfs
}
```

`Config` is module-specific and must implement `Validate() error`.

### Optional interfaces

Modules opt into extra capabilities by also implementing one or more
of:

```go
// Cache: when a module reads host files outside the YAML "with:"
// block, AuxInputs hashes them so cache keys change when those files
// change.
type AuxInputter interface {
    AuxInputs(cfg Config) ([]InputDigest, error)
}

// Tests: auto-derive runtime assertions from the user's config.
type TestProducer interface {
    Tests(cfg Config) []testkit.Test
}

// Composition: build the module's effect by emitting sub-steps that
// the engine plans and runs in addition to this one.
type Composer interface {
    Compose(stepID string, cfg Config) ([]ComposedStep, error)
}
```

`TestProducer` is the most important optional interface. **If your
module has any runtime-observable invariant — a file at a known path,
a process that should be running, a package that should be installed
— implement it.** Atomos' test story is built on auto-inference:
users should never have to write a manual assertion for something a
module's config already specifies.

`Composer` is how high-level modules are built; see the dedicated
section [Composition](#composition) below.

## A minimal worked example

Suppose we are adding a `motd` module that writes `/etc/motd` from a
host-side file. Step by step:

### 1. Source

`internal/modules/motd/motd.go`:

```go
// Package motd installs the message-of-the-day banner from a
// host-side file.
package motd

import (
    "errors"
    "fmt"

    "atomos/internal/modulekit"
    "atomos/internal/modulekit/helpers"
    "atomos/internal/testkit"
)

const ID = "motd"

type Config struct {
    Src string `json:"src"` // host path to the motd body
}

func (c *Config) Validate() error {
    if c.Src == "" {
        return errors.New("motd: src required")
    }
    return nil
}

type Module struct{}

func (Module) ID() string                     { return ID }
func (Module) NewConfig() modulekit.Config    { return &Config{} }

func (Module) Run(ctx modulekit.Context, cfg modulekit.Config) error {
    c := cfg.(*Config)
    body, err := helpers.RenderTemplate(c.Src, ctx.Vars())
    if err != nil {
        return fmt.Errorf("motd: render %s: %w", c.Src, err)
    }
    return helpers.WriteIfChanged(ctx.Rootfs(), "etc/motd", body, 0o644)
}

// AuxInputs hashes the source file so cache invalidation tracks edits.
func (Module) AuxInputs(cfg modulekit.Config) ([]modulekit.InputDigest, error) {
    c := cfg.(*Config)
    d, err := helpers.FileDigest(c.Src)
    if err != nil {
        return nil, fmt.Errorf("motd: digest %s: %w", c.Src, err)
    }
    return []modulekit.InputDigest{{Name: c.Src + "→/etc/motd", Digest: d}}, nil
}

// Tests asserts the rendered body landed at /etc/motd.
func (Module) Tests(cfg modulekit.Config) []testkit.Test {
    c := cfg.(*Config)
    body, err := helpers.RenderTemplate(c.Src, nil)
    if err != nil {
        // Defer host-side error to a test failure rather than a
        // panic during plan walk.
        return []testkit.Test{failingTest{name: "motd:/etc/motd", err: err}}
    }
    return []testkit.Test{
        testkit.File{
            TestName: "motd:/etc/motd",
            Path:     "/etc/motd",
            Equals:   body,
        },
    }
}

type failingTest struct {
    name string
    err  error
}

func (f failingTest) Name() string                { return f.name }
func (f failingTest) Run(testkit.Client) error    { return f.err }

func init() { modulekit.Register(Module{}) }
```

### 2. Unit tests

`internal/modules/motd/motd_test.go`:

```go
package motd

import (
    "os"
    "path/filepath"
    "testing"

    "atomos/internal/modulekit/mockctx"

    "github.com/stretchr/testify/require"
)

func TestValidate_RejectsEmptySrc(t *testing.T) {
    require.Error(t, (&Config{}).Validate())
}

func TestRun_WritesEtcMotd(t *testing.T) {
    src := filepath.Join(t.TempDir(), "motd.txt")
    require.NoError(t, os.WriteFile(src, []byte("welcome\n"), 0o644))

    c := mockctx.New(t)
    require.NoError(t, Module{}.Run(c, &Config{Src: src}))

    body, err := c.Rfs.ReadFile("etc/motd")
    require.NoError(t, err)
    require.Equal(t, "welcome\n", string(body))
}

func TestAuxInputs_HashesSrc(t *testing.T) {
    src := filepath.Join(t.TempDir(), "motd.txt")
    require.NoError(t, os.WriteFile(src, []byte("v1"), 0o644))
    digests, err := Module{}.AuxInputs(&Config{Src: src})
    require.NoError(t, err)
    require.Len(t, digests, 1)
}
```

### 3. Register

Add a line in `internal/modules/all/all.go`:

```go
_ "atomos/internal/modules/motd"
```

### 4. Per-module docs

Create `docs/modules/motd.md` following the structure of the existing
ones (summary, parameter table, example, auto-derived tests, see-also)
and add a row to `docs/modules/README.md`.

### 5. End-to-end smoke test

The combined-image QEMU test (`test/qemu/combined_test.go`) builds one
image with every state-bearing module's canonical config. If your
module is intended to be used in production, append a step for it in
`combinedYAML(...)`. The test runner will then automatically pick up
your `Tests()` output and run it via the daemon — no per-module
shell wrapper or hand-written assertion needed.

## Conventions

- **Idempotency.** Run must be safe to call repeatedly with the same
  config. Most helpers (`WriteIfChanged`, `EnsureLine`,
  `AptEnsureInstalled`) are idempotent; rely on them.
- **Soundness in `Tests()`.** Every returned assertion must hold true
  whenever Run completed successfully against the same config. Don't
  return checks that depend on facts outside the user's YAML (for
  those, the [tests](modules/tests.md) module is the answer).
- **Stable test names.** Use the form `<module-id>:<facet>` so the
  result listing groups naturally and `--skip` targets are
  predictable. Include enough detail to disambiguate (e.g.
  `apt-install:dpkg-s/<pkg>`, `users:groups/<user>/<group>`).
- **Errors are descriptive.** Wrap with `fmt.Errorf("%s: ...: %w", ID, err)`
  so the engine's per-step error mention identifies the module by id.
- **No host-side state.** A module's `Run` may read host files (with
  `AuxInputs` recording their hashes), but must never write outside
  the rootfs.

## Composition

Composition is how high-level modules are built. The user writes one
declarative step; the planner expands it into the lower-level steps
that actually do the work. This is the same pattern AWS / Azure /
Terraform use: a "managed service" that is implemented as several
primitives stitched together with sane, secure defaults.

### How it works

A module that implements `modulekit.Composer.Compose(stepID, cfg)`
returns a list of `ComposedStep`. At plan time, the engine inserts
those sub-steps into the plan immediately after the parent step.
Sub-steps go through exactly the same code path as a hand-written
YAML step: their module is resolved, their config is validated, their
`AuxInputs` is consulted, their cache key is derived. Sub-steps may
themselves be `Composer`s, in which case the planner recurses.

Crucially, the parent step is **not removed** when its composer
expands. It stays in the plan as a marker so its own `Tests()`
participate in the test run alongside the sub-steps' `Tests()`. A
typical composer's `Run()` is therefore a no-op — the rootfs work
happens in the composed sub-steps; the parent module's job is to
generate their config and ship its own high-level assertions.

### Test inheritance

This falls out of plan expansion automatically:

```
yaml step:  module: systemd-service ⟶ Tests = high-level assertions
   compose: module: systemd-units    ⟶ Tests = file content + is-enabled
      compose: …                     ⟶ … and so on, recursively
```

When `atomos build --test` runs, the test runner walks the **expanded**
plan and collects every level's `Tests()`. The user wrote one step;
they get N layers of assertions for free. A module that builds on
`systemd-service` therefore inherits hardening + enabled-state +
file-content checks without writing them.

### Worked example: `systemd-service`

```go
func (Module) Compose(stepID string, cfg modulekit.Config) ([]modulekit.ComposedStep, error) {
    c := cfg.(*Config)
    body := generateUnitBody(c) // pure Go, deterministic
    return []modulekit.ComposedStep{{
        ID:     "unit",
        Module: "systemd-units",
        With: map[string]any{
            "units": []map[string]any{{
                "name":     unitName(stepID, c),
                "contents": body,
                "enable":   c.enabled(),
            }},
        },
    }}, nil
}
```

A user writing:

```yaml
- id: my-app
  module: systemd-service
  with:
    description: My App
    execStart: /usr/local/bin/my-app
    user: appuser
```

gets two planned steps:

| step id | module | what it does |
|---|---|---|
| `my-app` | `systemd-service` | no-op `Run`, `Tests()` asserts the generated body has the hardening directives |
| `my-app.unit` | `systemd-units` | writes `/etc/systemd/system/my-app.service` with the generated body, runs `systemctl enable`, `Tests()` asserts file content + `is-enabled` |

Five auto-derived test entries the user never wrote.

### Design rules for composer modules

- **Run is a no-op (or near-no-op).** Anything you would have done in
  Run, push into a sub-step instead. The single exception is a
  composer that needs to generate a host-side artefact at plan time
  to feed into a sub-step (rare; we have not needed it yet).
- **`Compose` is deterministic.** Same config in, same sub-steps out,
  every time. The cache key derivation depends on this: if `Compose`
  produced different sub-step configs across runs of the same YAML,
  cache keys would flap.
- **Sub-step IDs are stable per parent.** The planner produces full
  ids as `<parent>.<sub.ID>`. Pick `sub.ID`s that name the
  responsibility (`unit`, `script`, `user`), not an index, so the
  resulting plan reads well in logs.
- **Re-use existing modules where possible.** `systemd-service`
  composes onto `systemd-units` rather than re-implementing
  `systemctl enable`. A future `web-app` module would compose
  `apt-install` + `users` + `systemd-service` + a TLS module — every
  one of those modules is already tested and hardened.
- **Sub-steps you generate are first-class plan members.** Their
  `Tests()` runs, their cache keys participate in invalidation,
  their `Run` failures fail the build with their own step id.
  Treat the sub-step's module as a peer, not an internal helper.

### When NOT to compose

If your module does ONE primitive thing — write a config file, run
one command, set one symlink — it does not need to compose. The
existing low-level modules (`hostname`, `timezone`, `keyboard`,
`file-copy`, `users`, `apt-install`, `systemd-units`) are leaves of
the composition tree, not nodes. They are the building blocks
composers reach for.

Add a composer when the user-facing concept is at a higher level
than any single existing module covers. "Run this command on a
schedule" is a higher-level concept than `systemd-units` exposes;
it deserves the `systemd-timer` composer. "Install this Debian
package" is at the level of `apt-install` — no composer needed.

## Writing tests for a module

Atomos has one test pipeline. `atomos build --test` and the project's
own QEMU smoke test (`test/qemu/combined_test.go`) both call
`internal/testharness.Run`, which goes through `engine.BuildAll` and
then iterates every module's `TestProducer.Tests(cfg)` via
`internal/testrunner`. There is no separate "internal" test framework
to keep in sync — the assertions you write in `Tests()` are exactly
what users see when they invoke `--test` against their YAML. This
section is about how to write GOOD assertions there.

### The principle: validate the desired state, not the mechanic

The module's `Run` writes a config file, sets a symlink, runs an apt
command. Those are mechanics — what the module *does*. The test
should confirm the system is in the state the user asked for, not
that the mechanic ran. A module is only valuable if the system
actually behaves the way the YAML described.

A test that reads back the file the module just wrote is a tautology:
the file says what the module wrote because the module wrote it.
Useful as a sanity check, not sufficient as a guarantee.

The reachable assertion levels, in order from weakest to strongest:

| Level | What it proves | Example |
|---|---|---|
| 1. File exists / contains string | The mechanic ran | `/etc/hostname` equals `alpha\n` |
| 2. System reflects the change in its own state DB | The OS picked it up | `getent passwd alpha` lists the user |
| 3. A program that uses the setting reports it correctly | The setting is actually in effect | `bash -lc 'echo $LANG'` returns `de_DE.UTF-8` |
| 4. A program that depends on the setting BEHAVES correctly | The whole stack works | `curl http://localhost/` returns the deployed page |

Aim for the highest level you can reach soundly. Cover lower levels
too where they catch a different failure mode (e.g. file-content
checks reveal renderer bugs that level-2+ checks would not).

### Examples from the built-in modules

- **`hostname`** writes `/etc/hostname` (level 1) and asserts
  `127.0.1.1 <name>` is in `/etc/hosts` (level 1). It also runs the
  live `hostname` command (level 3) so a typo anywhere in the
  pipeline that prevents systemd from picking up the hostname is
  caught.
- **`locale`** writes `/etc/default/locale` (level 1) and runs
  `bash -lc 'echo $LANG'` (level 3). The level-3 check is the one
  that exposed the original "is locale really configured?" question
  early in the project — the file alone would have lied.
- **`apt-install`** runs `dpkg -s <pkg>` (level 2). The package
  database IS dpkg's source of truth, and querying it reveals
  download/install failures that a presence check on `/var/lib/dpkg`
  would miss.
- **`users`** queries `getent passwd` and `getent shadow` (level 2);
  it does NOT spawn `su` or attempt a login (level 3) because that
  needs a tty and would slow every test run.
- **`timezone`** writes `/etc/timezone` and `/etc/localtime` (level 1
  + level 1). It does NOT auto-assert on `date +%Z` (level 3) because
  the expected abbreviation is config-specific (CET/CEST for Berlin,
  EST/EDT for New_York, single letters for some). The reasoning is
  in the module's `Tests()` source.
- **`keyboard`** asserts the XKB fields are written to
  `/etc/default/keyboard` (level 1) and that `keyboard-setup.service`
  did not end in a failed state (level 2-ish, via systemctl). A real
  level-3 check would need an X server in the test image, which is
  not in scope.
- **`systemd-units`** asserts the installed unit file's content
  (level 1) and `systemctl is-enabled` (level 2). The runner does
  NOT assert `is-active` because a unit installed with `enable: true`
  may legitimately wait for a target it doesn't reach during the
  test boot. Add a manual `module: tests` step when "must be
  running" is the actual intent.

### When a level-1 file check is the right answer

Three cases:

1. **The file IS the canonical state.** `/etc/timezone` is read by
   tools that don't go through any abstraction — querying its content
   is querying the timezone setting.
2. **The level-3 check would need infrastructure the test image
   does not have.** Examples: a DBus-only query (`localectl`,
   `timedatectl`) needing `dbus-broker`; a graphical setting needing
   a display server. Document the omission in the module's `Tests()`
   source so the next maintainer knows it was deliberate.
3. **The setting only takes effect after a reboot or specific
   trigger that the test boot does not exercise.** Same: assert what
   you can; document what you can't.

### Multiple assertions per module are encouraged

A `Tests()` returning five small predicates is more useful than one
returning a single mega-check. Each one has a stable name and
appears as its own subtest, so a regression points directly at the
broken facet. Look at `internal/modules/hostname/hostname.go` —
four assertions cover the file, both `/etc/hosts` lines, and the
live `hostname` command. A failure in any one localises the bug
immediately.

### The manual escape hatch

When the assertion is image-specific and not derivable from any
module's config (e.g., "the deployed nginx serves the right page"),
that goes in a `module: tests` step in the user's YAML — see
[modules/tests.md](modules/tests.md). The `tests` module is for the
exotic 1%; everything else belongs in a built-in module's `Tests()`.

## CLI surface: build vs build --test

There is exactly one command that builds an image: `atomos build`. A
test run is the same command with `--test`, which swaps the production
output for a test variant (with the in-VM daemon injected) and
follows the build with the auto-inferred test runner. This is a
deliberate design choice:

- `--refresh`, `--no-cache`, `--plain`, `--verbose`, `--cache-dir`,
  and `--log-level` apply identically with or without `--test` —
  there is no second flag set to keep in sync.
- The shared `buildFlags` helper in `cmd/atomos/buildflags.go` is the
  single place those flags are declared. Future build-related
  subcommands (if we ever add one) reuse it instead of redeclaring.
- Test-only flags (`--skip`, `--keep-artifacts`) error out clearly
  when used without `--test`.

If you find yourself adding a flag that affects the build pipeline,
add it to `buildFlags` rather than to a single subcommand so behaviour
stays consistent across modes.

## Testing checklist

Before opening a PR with a new module:

- [ ] `go test ./internal/modules/<id>/` passes.
- [ ] `go test ./...` passes.
- [ ] If `qemu` and OVMF are available locally:
      `go test -tags qemu ./test/qemu/` passes after adding your
      module to the combined image.
- [ ] `atomos build <some-yaml-using-the-module> --test` passes.
- [ ] `docs/modules/<id>.md` is added and listed in
      `docs/modules/README.md`.
