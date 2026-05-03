# atomos

Build bootable, embedded operating system images from a YAML config — one EFI
file out, every step cached like Docker, no shell scripts.

## What atomos is

`atomos` turns a short YAML file into a single Unified Kernel Image (UKI): one
`.efi` binary that contains a Linux kernel, an initramfs holding the entire
root filesystem, the kernel command line, and OS metadata. UEFI firmware loads
and runs that file directly — no GRUB, no second-stage bootloader, no separate
kernel/initrd files to manage.

The image is produced by a content-addressed pipeline:

1. Pull the official Debian rootfs from an OCI registry.
2. Run an ordered list of modules (compiled-in Go packages) that customise the
   rootfs — install packages, copy files, set timezone, declare a hostname,
   add fstab entries for labeled btrfs volumes, and so on.
3. Compress the finished rootfs into a read-only Squashfs image (zstd by
   default).
4. Build a small init initramfs containing atomos' own `atomos-init`
   binary, the kernel modules required for `squashfs` + `overlay` + `loop`,
   and the squashfs blob from step 3.
5. Assemble the UKI by appending PE sections to the systemd
   `linuxx64.efi.stub` that ships in the rootfs.

At boot, `atomos-init` mounts the embedded squashfs read-only, lays a
tmpfs overlay over it (default 80 % of system RAM), runs a
busybox-style `switch_root`, and execs `/sbin/init`. The system runs
out of RAM but only the working set of the squashfs is decompressed at
any time; writes go to the small overlay tmpfs. A 700 MiB rootfs costs
roughly 250–400 MiB of RAM at runtime instead of 700 MiB as an
extracted cpio initramfs.

Every step in this pipeline is cached by content digest. Re-running a build
that changed nothing is sub-second; changing one step invalidates only that
step's layer and everything after it.

## Design philosophy

The YAML describes the **state** the running system should be in, not the
procedure to get there. Atomos is opinionated about what that means in
practice:

- **No shell, no manual files, no templated config files in the user's
  hands.** Where current tools have you write `apt-get install …`, copy
  systemd unit files in, and hope the post-install hooks did the right
  thing, atomos exposes typed Go modules that take a small set of
  declarative options and generate the correct, secure config behind the
  scenes. The YAML is "I want a service running this command as user
  `app`", not "here's a 60-line .service file, please put it at this
  path and chmod it 0644".
- **Modules are pre-baked building blocks, like cloud-provider services.**
  AWS exposes "RDS" and "Lambda"; you do not write SQL DDL or binary
  loaders. Atomos exposes [`systemd-service`](docs/modules/systemd-service.md),
  [`systemd-timer`](docs/modules/systemd-timer.md), `users`,
  `apt-install`, … each one is a small, well-tested, secure-by-default
  primitive. New modules are added when a new pattern is common enough
  to deserve one — not by users hand-rolling .ini files.
- **Secure by default; the security defaults are not toggleable.** Every
  systemd-service unit atomos generates carries `NoNewPrivileges`,
  `PrivateTmp`, `ProtectSystem=strict`, `ProtectHome`, the
  `ProtectKernel*` set, and the `Restrict*` set automatically. These are
  systemd's recommended baseline; they do not break ~99% of normal
  services. Services that legitimately need any of these relaxed drop
  to the low-level [`systemd-units`](docs/modules/systemd-units.md)
  module — the escape hatch exists, but it is not the default path.
- **Modules compose.** A module should do *one thing*; bigger
  capabilities are built by stacking modules. `systemd-service` does
  not write unit files itself — it generates a unit body and composes
  onto `systemd-units`, which knows how to install + enable. A future
  `web-app` module would compose `apt-install` + `users` +
  `systemd-service` + a TLS module. The composition mechanism is a
  first-class part of `modulekit`; see
  [docs/contributing-modules.md](docs/contributing-modules.md#composition).
- **Tests inherit through composition.** When module A composes onto B
  which composes onto C, the test runner asks every level for its
  auto-derived assertions and runs them all. A module can ship its own
  tests *and* automatically benefit from the assertions every module
  it builds on already wrote. Coverage compounds; it does not have to
  be re-implemented at each layer.

These principles are why `atomos build --test` is the gating loop. The
YAML describes desired state; auto-derived tests verify that state was
actually achieved on a freshly booted image. A module is only worth
shipping if its `Tests()` can prove its end of the deal.

## What atomos solves

Most embedded-Debian build tooling falls into two camps. Either it is a stack
of shell scripts that wrap `mmdebstrap` and `cpio` and `ukify` (slow,
hard to test, hard to extend), or it is a containers-and-orchestration story
that does not produce a bootable single-file image. `atomos` exists to give a
small project a third option:

- **One Go binary, almost no host packages.** No `mmdebstrap`, no
  `systemd-nspawn`, no `cpio`, no `ukify`, no `objcopy`, no
  `mkinitcpio` / `dracut`. The cpio writer, zstd compressor, OCI
  client, and PE/UKI writer are all linked into the binary. The
  initramfs is our own — see [Architecture](#architecture). The one
  remaining shell-out is to `mksquashfs` from `squashfs-tools`, since
  there is no mature pure-Go Squashfs writer.
- **Rootless builds.** A user namespace mapped via `unshare --map-root-user`
  plus the user's `/etc/subuid` range so dpkg postinst chowns to non-root
  succeed without `fakeroot` gymnastics. Same model as `mmdebstrap
  --mode=unshare`, with the multi-uid mapping that mmdebstrap also uses.
- **Docker-style caching.** Re-running after editing one step is fast.
  Failed builds resume from the last successful step.
- **Modules in Go, not shell. Composable.** A module is a typed Go
  package that imports `internal/modulekit`. It receives a structured
  config from YAML, a scoped logger, an executor, and a
  path-traversal-safe rootfs handle. High-level modules
  (`systemd-service`, `systemd-timer`) are built by composing onto
  lower-level ones (`systemd-units`); the composition mechanism is a
  first-class part of the engine and tests inherit through it. See
  [docs/contributing-modules.md](docs/contributing-modules.md#composition).
- **`atomos build --test` is the gating loop.** The same YAML that
  produces a production image also produces a test variant: the
  build pipeline injects a small in-VM daemon (`atomos-testd`),
  boots the resulting UKI under QEMU + OVMF, and runs every module's
  auto-derived assertions over a virtio-serial RPC channel. Pass
  before you ship.

`atomos` does **not** install bootloaders, partition disks, or write to the
target machine. It produces the `.efi` file. How that file ends up on the
target is left to a separate concern (a USB live medium, an installer, an
update channel — out of scope for v1).

## Architecture

Three pieces of binary that live in the source tree:

- **`atomos`** (`cmd/atomos`) — the CLI. Drives the build pipeline,
  the cache, the YAML loader, the test orchestrator. The other two
  binaries are `//go:embed`-ed into it.
- **`atomos-init`** (`cmd/atomos-init`) — our own initramfs `/init`
  binary. The output stage assembles a small cpio.zst initramfs
  containing this binary, the squashfs/overlay/loop kernel modules,
  and the squashfs blob; the kernel hands control to it as PID 1.
  At boot it loads the modules with `finit_module(2)`, mounts the
  squashfs read-only, mounts a tmpfs upper layer (sized via
  `atomos.upper_size=`, default 80% of RAM), stacks an overlayfs,
  performs a busybox-style `switch_root`, and execs `/sbin/init`.
  No initramfs-tools / dracut / mkinitcpio anywhere in the pipeline.
- **`atomos-testd`** (`cmd/atomos-testd`) — the in-VM RPC daemon used
  ONLY in `--test` mode. The `--test` build pipeline drops it into
  the rootfs and ships it as a systemd service. On boot it opens a
  virtio-serial port and answers a typed JSON-RPC (`read_file`,
  `read_link`, `stat`, `exec`, `shutdown`) so the host-side test
  runner can assert against the live system without a network or
  ssh.

Production images contain neither `atomos-testd` nor the virtio-serial
plumbing — those exist exclusively for the test-mode variant.

## Quick install

Build from source. Requires Go ≥ 1.25.

```
git clone <repository-url> atomos
cd atomos
make build
sudo install -m 0755 atomos /usr/local/bin/atomos
```

`make build` cross-compiles two helper binaries first (`atomos-init`
the boot-time `/init`, `atomos-testd` the in-VM test daemon) and
embeds them into the main `atomos` binary so `atomos` is
self-contained with no runtime dependencies on either helper.

Or run without installing:

```
./atomos build examples/minimal.atomos.yaml
./atomos build examples/minimal.atomos.yaml --test    # boot + assert
```

## Hello world

```yaml
# hello.atomos.yaml
schema: 1
name: hello
```

That's it. Defaults handle the rest: Debian stable from OCI, the
canonical kernel + systemd + UKI-stub package set, sane locale /
timezone / keyboard / hostname (all auto-injected), output to
`./artifacts/hello.efi`, cache under `~/.cache/atomos`. The CLI
prints a one-line summary of every default it filled in.

```
atomos build hello.atomos.yaml
ls artifacts/
# hello.efi  hello.efi.sha256  build.manifest.json
```

A more realistic config that actually does something — installs a
package, defines a service that runs on boot, and a timer that
nightly-triggers it — is still under 30 lines:

```yaml
schema: 1
name: nightly-bench

steps:
  - id: utils
    module: apt-install
    with: {packages: [hyperfine]}

  - id: bench-svc
    module: systemd-service
    with:
      description: Nightly benchmark
      type: oneshot
      execStart: /usr/bin/hyperfine --runs 5 'sleep 0.1'

  - id: bench-timer
    module: systemd-timer
    with:
      unit: bench-svc.service
      onCalendar: daily
      persistent: true
```

Build, then test:

```
atomos build nightly-bench.atomos.yaml --test
```

The `--test` flag builds a test variant of the same image, boots it
under QEMU, and runs every module's auto-derived assertions: the
package is installed, the service unit's body has the security
hardening directives, the timer is enabled and scheduled. Pass before
running `atomos build nightly-bench.atomos.yaml` for the production
image.

The first build downloads the Debian OCI image and runs every step.
Subsequent builds are sub-second when nothing changed.

## CLI commands

| Command | Purpose |
|---|---|
| `atomos build <config.yaml>` | Run the pipeline. Writes `<output.dir>/<name>.efi` and updates `atomos.lock`. |
| `atomos build <config.yaml> --refresh` | Re-resolve `bootstrap.image` tag → digest before building. Drops the lockfile pin. |
| `atomos build <config.yaml> --no-cache` | Ignore cache hits and re-execute every step from scratch. Existing cache layers at the same key are replaced (or, on btrfs without `user_subvol_rm_allowed`, renamed out of the way as `<digest>.orphan-<nanos>` for later sweeping). |
| `atomos build <config.yaml> --plain` | Force the structured-log UI instead of the default spinner UI. |
| `atomos build <config.yaml> -v / --verbose` | Stream every command's stdout/stderr to the console verbatim, prefixed by `[step-id]`. Implies `--plain` and `--log-level=debug`. |
| `atomos build <config.yaml> --test` | Instead of writing the production UKI, build a test variant (with the in-VM daemon injected), boot under QEMU, run every module's auto-derived assertions. All other build flags (`--refresh`, `--no-cache`, `--plain`, `--verbose`) work identically with or without `--test`. Exit non-zero on any failure. See [docs/modules/](docs/modules/README.md) for what each module asserts. |
| `atomos build … --test --skip <name>` | Exclude one or more test names. Repeatable. Unknown names are an error. Only valid alongside `--test`. |
| `atomos build … --test --keep-artifacts` | Keep the augmented YAML and built test UKI on disk for debugging. Only valid alongside `--test`. |
| `atomos validate <config.yaml>` | Validate config and every module's `with:` schema. No build, no network. |
| `atomos cache info` | Print cache dir, selected backend (tar/btrfs), total size, layer count, and (btrfs only) the orphan-subvolume count. |
| `atomos cache prune` | Garbage-collect cached layers no longer reachable from any recent build manifest. On btrfs, additionally reaps any pending orphan subvolumes and reports the count. |
| `atomos --version` | Print the version constant baked into the binary. |
| `atomos version` | Same as above plus Go runtime and target platform. |

Global flags: `--log-level={debug,info,warn,error}`, `--cache-dir=<path>`, `--no-color`.

`atomos build` chooses its UI automatically: a styled spinner-and-checkmark
display when stdout is a TTY, or one structured-log line per event when it
is not (CI, log files, pipes). Pass `--plain` to force the latter even from
an interactive shell, or `--log-level=debug` to surface every detail
(implies plain).

## YAML reference

The per-module schemas live in [docs/modules/](docs/modules/README.md);
read those for the full set of fields each module accepts. The
top-level shape:

- `schema: 1` — schema version.
- `name: <string>` — output basename, produces `<name>.efi`.
- `bootstrap.source: oci`, `bootstrap.image: debian:stable` — the only source
  in v1.
- `cache.dir: <path>` — defaults to `~/.cache/atomos`.
- `cache.backend: auto` — picks btrfs subvolumes if available, tar fallback
  otherwise.
- `output.dir: <path>` — defaults to `./artifacts`.
- `output.uki.cmdline: [...]` — kernel command line baked into the UKI.
  Default is `[rw]`. The writable overlay tmpfs is sized at boot via
  `atomos.upper_size=` (default `80%`); pass any tmpfs `size=` value to
  override (e.g. `atomos.upper_size=4G`).
- `output.squashfs.compression: zstd` (default), `level: 15` (default),
  `blockSize: 262144` (256 KiB, default), `excludes: [...]` — knobs for
  the squashfs phase. atomos always excludes `/proc /sys /dev /run /tmp
  /var/cache/apt/archives /var/lib/apt/lists /var/log/apt`; entries
  listed here are appended.
- `output.initramfs.compression: zstd`, `level: 9` — knobs for the
  cpio.zst initramfs phase.
- `steps:` — ordered list of `{id, module, with}`. The engine
  auto-injects `kernel-install`, `hostname`, `timezone`, `keyboard`,
  and `locale` when the YAML does not list them, so a config with
  just `name:` still produces a working bootable image. Of those,
  `kernel-install` and `hostname` are *required* in any valid plan
  (the auto-injector produces them for you when missing). The CLI
  prints a one-line summary of every default that was filled in.

## Built-in modules

| Module | Auto | Purpose |
|---|---|---|
| [`kernel-install`](docs/modules/kernel-install.md) | yes | install kernel, systemd, UKI stub, microcode/firmware |
| [`hostname`](docs/modules/hostname.md) | yes | write `/etc/hostname` and `/etc/hosts` |
| [`timezone`](docs/modules/timezone.md) | yes | set system timezone |
| [`keyboard`](docs/modules/keyboard.md) | yes | set keyboard layout (XKB) |
| [`locale`](docs/modules/locale.md) | yes | generate locales and set the default |
| [`apt-install`](docs/modules/apt-install.md) | no | install arbitrary `.deb` packages |
| [`file-copy`](docs/modules/file-copy.md) | no | copy host files into the rootfs |
| [`btrfsmount`](docs/modules/btrfsmount.md) | no | mount a btrfs subvolume at boot |
| [`users`](docs/modules/users.md) | no | manage groups, users, and the root password |
| [`systemd-service`](docs/modules/systemd-service.md) | no | run a command as a hardened systemd service (composes onto `systemd-units`) |
| [`systemd-timer`](docs/modules/systemd-timer.md) | no | schedule a timer that triggers a service (composes onto `systemd-units`) |
| [`systemd-units`](docs/modules/systemd-units.md) | no | low-level: install / enable / disable / mask unit files. Used by the `systemd-*` composers above |
| [`tests`](docs/modules/tests.md) | no | user-authored runtime assertions for `atomos build --test` |

Modules in the **Auto** column are auto-injected by the engine if the user
omits them, so a config with just `name:` still produces a working bootable
image. The CLI logs a one-line summary of every default that was applied so
you can see what fell back to which value.

Each module's full schema, examples, and the auto-derived test
endpoints it exposes are documented under [docs/modules/](docs/modules/README.md).
Adding a third-party module is described in
[docs/contributing-modules.md](docs/contributing-modules.md).

## Testing

The test suite has two layers: fast in-process unit tests that run on every
commit, and a `qemu`-tagged integration suite that builds + boots a real
image. The integration suite is exactly the code path `atomos build --test`
runs — there is no third "internal" framework.

### Unit tests (fast, run on every commit)

```
make test
# or
go test -short ./...
```

Every internal package has a `_test.go` file colocated with its code. Tests
are written against the public interface of the package and use mocks
(`internal/modulekit/mockctx` for the executor / rootfs / context surface)
rather than spawning processes, so the suite finishes in well under a second.

Build pipeline:

| Package | What its tests verify |
|---|---|
| `internal/config` | YAML parse + validation; required-modules enforcement; schema versioning; lockfile round-trip; auto-injected defaults |
| `internal/engine` | Cache key derivation (stable for canonical-equal `with`, changes on any input); planner chains parents correctly; **Composer expansion + cache-key threading through sub-steps**; rejection of unknown modules |
| `internal/manifest` | Build manifest JSON round-trip |
| `internal/oci` | Tar extractor (file + symlink + dir + traversal rejection); reference parsing |
| `internal/cache` | `Digest` parse / format / equality |
| `internal/cache/tarstore` | Layer commit, restore, garbage collection on real tmp dirs |
| `internal/cache/btrfsstore` | Negative-path test for non-btrfs hosts; round-trip skipped when btrfs is unavailable |
| `internal/modulekit` | Registry register/get/duplicates/sort; path-traversal-safe rootfs (write/read/symlink/chmod with negative tests for `..` escape and absolute paths) |
| `internal/modulekit/helpers` | `WriteIfChanged`, `EnsureLine`, `RenderTemplate` (Go `text/template`, missing-key is an error), `FileDigest` / `HashString`, apt + dpkg argv assembly against a recording mock executor |
| `internal/executor` | Argv assembly with and without `fakeroot`; `/etc/subuid` parsing for multi-uid mappings; nil-writer fallbacks |
| `internal/squashfs` | mksquashfs argv (compression, level, block size, excludes); subprocess wrapper |
| `internal/initramfs` | cpio newc round-trip; init symlink discovery; zstd end-to-end |
| `internal/uki` | PE32+ parse + section append against a hand-built fixture; rejection when the stub has no header padding; section name overflow; null-termination of textual sections; kernel-version discovery |
| `internal/atomosinit`, `internal/atomostestd` | Embedded helper binaries are present; `Available()` is true after `make build` |
| `internal/progress` | Plain + Pretty UI lifecycle methods, output buffering, log-handler bridging, line forwarding (apt error-prefix detection); error-on-failure dump; test-mode banner & TestSummary |
| `internal/modules/*` | Each of the 12 modules has its own test file covering `Validate`, `Run` (against mock executor), idempotency where relevant, and the `Tests()` outputs themselves. `systemd-service` and `systemd-timer` additionally satisfy `modulekit.Composer` and round-trip their generated `with:` blocks through JSON to prove the planner can consume them. |

Test infrastructure:

| Package | What its tests verify |
|---|---|
| `internal/testkit` | Predicate primitives (`File`, `Link`, `Command`); regex / contains / equals matchers; mode + type stat checks |
| `internal/testrunner` | Plan walk; `--skip` filter; reporter callbacks fire in the right order; pre-validation of unknown skip names; result formatting |
| `internal/testharness` | YAML augmentation (testd injection, output-dir override, deterministic add of two sub-steps); round-trip through the loader |
| `internal/testdproto` | Wire format types — implicit through the client/daemon round-trip tests |
| `test/qemu/testclient` | RPC client (transport errors vs guest-side errors, base64 stdin/stdout, exec options, banner read on Dial) — exercised against an in-process fake daemon, no QEMU needed |

### QEMU integration tests (the load-bearing acceptance tests)

```
make test-all
# or, more focused:
go test -tags=qemu -timeout=10m ./test/qemu/...
```

There are two integration tests, both `//go:build qemu`-gated and both
auto-skipped if `qemu-system-x86_64` or OVMF is missing.

**`test/qemu/boot_test.go` — kernel boot smoke test.** Builds a minimal
image via `engine.BuildAll`, hands the UKI to QEMU + OVMF directly with
`-kernel`, and asserts that the serial console shows `systemd[1]:`, the
configured hostname, and a clean `Reached target poweroff.target`. This
test is the floor: if the kernel does not boot, nothing else is worth
running.

**`test/qemu/combined_test.go` — module assertion sweep.** This is
where the per-module behaviour is verified end-to-end. It writes a
fixture YAML that exercises every module's canonical configuration,
calls `internal/testharness.Run` (the same code path
`atomos build --test` uses — there is no separate "internal" test
framework), and reports each module's auto-derived assertion as a
named subtest:

```
=== RUN   TestCombinedImage/timezone:/etc/timezone
=== RUN   TestCombinedImage/timezone:/etc/localtime
=== RUN   TestCombinedImage/locale:/etc/default/locale
=== RUN   TestCombinedImage/hostname:running
=== RUN   TestCombinedImage/users:passwd/tester
…
```

Adding a new module to this test is one entry in `combinedYAML(...)`;
its `TestProducer.Tests()` is picked up automatically, so contributors
do not write per-module test wiring by hand. The principle behind what
each `Tests()` should assert is in
[docs/contributing-modules.md](docs/contributing-modules.md#writing-tests-for-a-module).

Typical timings on a developer laptop with KVM:

- First run (cold cache, full OCI pull + apt install): ~50 seconds for
  the kernel boot test, ~90 seconds for the combined sweep
- Subsequent runs (cache hit): ~7 seconds for kernel boot, ~18 seconds
  for the combined sweep

### Coverage

```
make coverage
# go test -short -count=1 -coverprofile=cover.out -covermode=atomic ./internal/...
# prints summary
```

Pure-Go logic is heavily covered. The executor and the btrfs cache
driver are honest about their numbers: the executor's interesting
behaviour is in the kernel (namespace + chroot + exec), and the btrfs
driver shells out to `btrfs(8)`. Both are exercised end to end by the
QEMU integration tests.

### Test isolation

Every test that touches the filesystem uses `t.TempDir()`. Cache state
between tests is isolated via the same mechanism, except the QEMU
integration tests which deliberately reuse `~/.cache/atomos` so the
OCI image is not pulled on every invocation. `atomos build --test`
runs always use a per-run scratch directory under `/tmp` for the
augmented YAML and the test UKI; nothing leaks into the user's
configured `output.dir`.

## Caching and reproducibility

- Cache layout: `<cache-dir>/blobs/sha256/<digest>.tar.zst` (tar driver) or
  `<cache-dir>/subvols/<digest>` (btrfs driver). Auto-detected.
- Each step's cache key is `SHA256(parent || atomos_version || module_id ||
  canonical_yaml(with) || aux_inputs)`. Modules that read host-side files
  (e.g. `file-copy`) hash file content; the YAML alone is not enough.
- The build `name` is mixed into layer 0's key, so renaming a build (e.g.
  from `client-base` to `server-base`) gets a completely fresh chain
  even if every step is otherwise identical. Two builds with different
  names share nothing in the cache.
- The first successful build writes `atomos.lock` next to the YAML, pinning
  the resolved OCI digest. Subsequent builds reuse the pin until you pass
  `--refresh`.
- Failed builds preserve the failing step's working rootfs at
  `<cache-dir>/scratch/<step-id>-<short-key>/` for inspection. `cache prune`
  cleans these up.
- `atomos build --no-cache` re-runs every step in the plan even when its
  key is in the cache. The pre-existing layer is freed first (deleted on
  the tar backend; deleted-or-renamed on the btrfs backend depending on
  whether the mount allows unprivileged subvolume removal). Use it to
  pick up changes to upstream packages or to verify a build is
  reproducible from scratch.

## Dependencies

`atomos` checks for every required host command at the top of
`atomos build` and refuses to start when one is missing, with an
error listing the failures and the apt package that provides them
on Debian. The tables below document the same set so you can
provision a host before running the binary.

### Host commands invoked at build time

These are required for **every** build; `atomos build` exits with a
preflight error when any of them is missing on `PATH`.

| Command | Used by | Debian package |
|---|---|---|
| `unshare` | rootless build sandbox (user/mount/pid namespaces) | `util-linux` (default) |
| `newuidmap` | multi-uid mapping for dpkg postinst chowns | `uidmap` |
| `newgidmap` | multi-gid mapping (companion to newuidmap) | `uidmap` |
| `mksquashfs` | compress the rootfs into the read-only squashfs image | `squashfs-tools` |

Install on Debian / Ubuntu in one shot:

```sh
sudo apt install util-linux uidmap squashfs-tools
```

### Host commands optionally invoked

| Command | When | Debian package | Fallback |
|---|---|---|---|
| `btrfs` | only when the cache directory lives on btrfs | `btrfs-progs` | tar cache backend (transparent fallback) |
| `qemu-system-x86_64` | only `atomos build --test` | `qemu-system-x86` | none — `--test` errors if missing |
| OVMF firmware | only `atomos build --test` | `ovmf` | none — `--test` errors if missing |
| KVM (`/dev/kvm`) | recommended for `--test`, optional otherwise | provided by `qemu-kvm` package | TCG software emulation (~3× slower) |

### Linux kernel features

| Feature | Mandatory | Notes |
|---|---|---|
| `unprivileged_userns_clone=1` | **yes** | Default on Debian, Fedora, Arch; Ubuntu may need `sysctl kernel.unprivileged_userns_clone=1`. |
| btrfs kernel module | optional | Only needed for the btrfs cache backend. |

### First build only

The first build pulls the Debian rootfs from `index.docker.io` so an
internet connection is required once. Subsequent builds reuse the
local cache and run offline.

### Go module dependencies

Atomos prefers the standard library (per `CONTRIBUTING.md`) and pulls
in only what cannot be reasonably replicated. The full dependency
graph is reproducible from `go.mod` / `go.sum`; the table below
covers the **direct** requires and explains why each is in.

| Module | Version | Where used | Why we need it |
|---|---|---|---|
| [`github.com/spf13/cobra`](https://pkg.go.dev/github.com/spf13/cobra) | v1.10.2 | `cmd/atomos/*.go` | The CLI structure (`atomos build`, `cache info`, `validate`, …). Cobra is the de-facto Go CLI framework; rolling our own argv parser would not pay back the maintenance cost. |
| [`sigs.k8s.io/yaml`](https://pkg.go.dev/sigs.k8s.io/yaml) | v1.6.0 | `internal/config`, `internal/testharness` | Decodes the `*.atomos.yaml` build config and lockfiles. We use the kubernetes-flavoured wrapper because it round-trips through JSON tags, so the same struct definitions feed the YAML loader, the cache-key canonical JSON, and the build manifest. |
| [`github.com/google/go-containerregistry`](https://pkg.go.dev/github.com/google/go-containerregistry) | v0.21.5 | `internal/oci` | Resolves the Debian base image manifest (`crane`, `name`, `remote`) and exports a flattened tar of its filesystem. Replaces a shell out to `skopeo` + `umoci` and avoids any external runtime requirement for the bootstrap layer. |
| [`github.com/cavaliergopher/cpio`](https://pkg.go.dev/github.com/cavaliergopher/cpio) | v1.0.1 | `internal/initramfs` | Writes the cpio newc archive that becomes the boot initramfs (containing `atomos-init`, the kernel modules, and the squashfs blob). The kernel only understands cpio for early-boot, and the standard library does not include a cpio writer. |
| [`github.com/klauspost/compress`](https://pkg.go.dev/github.com/klauspost/compress) | v1.18.5 | `internal/initramfs`, `internal/cache/tarstore` | Pure-Go zstd encoder/decoder. Used to produce `*.cpio.zst` initramfs images and to compress tar-cache layer blobs. Avoids cgo (which would break the static binary build) and outperforms `compress/gzip` on the workloads we ship. |
| [`github.com/pterm/pterm`](https://pkg.go.dev/github.com/pterm/pterm) | v0.12.83 | `internal/progress/pretty.go` | Renders the live "Pretty" UI (per-step spinner that mutates in place, coloured run summary, test report). The plain log mode runs without it; pterm is only on the interactive code path. |
| [`golang.org/x/sys`](https://pkg.go.dev/golang.org/x/sys) | v0.43.0 | `cmd/atomos-init` | Linux syscall wrappers needed by `atomos-init` (`pivot_root`, `finit_module`, `mount` flag constants) that are not in the standard library. |
| [`github.com/stretchr/testify`](https://pkg.go.dev/github.com/stretchr/testify) | v1.11.1 | `*_test.go` (test-only) | Assertion helpers (`require`) used by every unit test. Test-only — not compiled into the released binary. |

Indirect dependencies (transitive) come from the modules above —
mostly from `go-containerregistry` (image-spec, opencontainers
helpers, docker credential lookups) and `pterm` (terminal handling
sub-packages). They are pinned in `go.sum`; running `go mod tidy`
keeps the indirect set minimal.

To audit them yourself:

```sh
go mod graph                   # full dependency graph
go list -m -mod=mod all        # every module reachable from this build
go mod why github.com/<m>      # the import path that pulls a given module in
```

### Development commands

These are needed only when working on atomos itself (not when
running the produced binary).

| Command | Used by | How to install |
|---|---|---|
| `go` ≥ 1.25 | `make build`, `make test`, `make lint` | Debian: `golang-go`; or the upstream tarball at <https://go.dev/dl> |
| `make` | drives every build target | Debian: `build-essential` |
| `git` | clone the source | Debian: `git` |
| `gofmt` (ships with Go) | enforced formatting check in `make lint` | (with the Go toolchain) |
| `goimports` (optional) | enforced import-grouping check in `make lint` when installed | `go install golang.org/x/tools/cmd/goimports@latest` |
| `golangci-lint` (optional) | extra static checks (errcheck, staticcheck, gosec, …) in `make lint` when installed | `go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest` |
| `qemu-system-x86_64` + `ovmf` | `make test-qemu` | Debian: `qemu-system-x86 ovmf` |

`make lint` always runs `go vet` and `gofmt`. If `goimports` or
`golangci-lint` are present they run too; if not, the target prints
the install command and continues. CI is configured with the full
set; local runs without the optional tools still catch the
formatting and vet floor.

Common workflow:

```sh
make build       # produce ./atomos with embedded helpers
make test        # in-process unit suite (well under a second)
make test-qemu   # full QEMU integration run (~20 s with cached layers)
make lint        # vet + gofmt (+ goimports / golangci-lint if installed)
make help        # list every target with a short description
```

### Installing

`make install` puts the binary and docs in `$DESTDIR$PREFIX`
(default `/usr/local`):

```sh
sudo make install                        # → /usr/local/bin/atomos
sudo make install PREFIX=/usr            # → /usr/bin/atomos
make install DESTDIR=/tmp/staging        # → /tmp/staging/usr/local/bin/atomos (for packaging)
```

`make tarball` produces a redistributable tarball whose paths are
relative to `/`. Extract it directly over an FHS-compliant
filesystem (Debian, Ubuntu, Fedora, Arch — anything with
`/usr/local/bin`):

```sh
make tarball                             # writes ./atomos.tar.gz
sudo tar -C / -xzf atomos.tar.gz         # installs into /usr/local
```

`make uninstall` (with the same `PREFIX` / `DESTDIR` you used to
install) removes everything `make install` placed.

### Inside the produced rootfs (installed automatically by `kernel-install`)

The build pipeline puts these into the image — they are not host
requirements, they are image contents. The default `kernel-install`
package set is:

- `linux-image-amd64` (the kernel itself).
- `firmware-linux`, `amd64-microcode`, `intel-microcode` (firmware
  blobs and CPU microcode; pulled when
  `kernel-install.with.enableNonFreeFirmware` is true, which is the
  default).
- `systemd`, `systemd-sysv` (PID 1 and SysV init compatibility).
- `systemd-boot-efi` (provides
  `/usr/lib/systemd/boot/efi/linuxx64.efi.stub`, the systemd UKI stub
  that atomos appends PE sections to at UKI assembly time).
- `fakeroot` (used inside the chroot when postinst scripts chown to
  non-root).
- `kmod` (userspace `modprobe` / `insmod` companions to atomos-init's
  `finit_module(2)` calls).
- `zstd` (general compression tool; available at runtime if anything
  in the image needs it).

Anything additional listed in `kernel-install.with.packages` overrides
the default set entirely, and any later `apt-install` steps add to
whatever the kernel-install step produced.

`atomos test`-only image variants additionally contain
`atomos-testd` at `/usr/local/bin/atomos-testd` plus a systemd unit
that runs it; production builds (`atomos build` without `--test`) do
not.

## Status

Pre-1.0. Schema version `1`. Breaking changes will bump the schema and be
called out in release notes. Released under GPLv3 (see below).

## License

`atomos` is licensed under the GNU General Public License, version 3.
See [LICENSE](LICENSE) for the full text.

By contributing you agree your contribution is licensed under the
same terms; see [CONTRIBUTING.md](CONTRIBUTING.md).
