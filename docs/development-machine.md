# The development machine: atomos on one computer

atomos is built and tested on one computer. No hosted CI and no
build farm stands between a change and its verdict: the pipeline is a
program of the workspace's own ([decision
0200](decisions/0200-the-ci-in-rust.md)), and the development machine of
[CONTRIBUTING §10](../CONTRIBUTING.md#three-stages) runs stages 1 and 2 --
every check a finished change is held to before it reaches `develop` --
and boots no virtual machine. This page is a contributor's first day: what
the machine needs, the setup, a change's workflow from an edit to stage
2, and how long each step takes, as [the figures](#the-figures) at its end
state them from the measurement that measured them, on the machine they
name.

## Related

- [Building atomos](building.md) -- the machine, the toolchain, the host's
  setup and the release's programs, in detail
- [The CI](ci.md) -- how a run is planned, shares the machine and is
  trusted, and [the first answer](ci.md#the-first-answer)
- [The host's tools](host-tools.md) -- everything the setup installs, and
  why
- [CONTRIBUTING.md](../CONTRIBUTING.md) -- the rules a change is held to,
  each with the check that holds it

## The machine

- **The system:** Debian 13 on amd64, on a processor of the level every
  program of the workspace is compiled for, as [Building
  atomos](building.md#1-the-machine) says it.
- **Cores and memory:** [the figures](#the-figures) give the memory each
  step held at its most, on the cores they name. The stages size their
  jobs from the cores a run may use and the memory its control group
  allows ([the CI](ci.md#from-a-request-to-a-run)). The first answer
  runs its test programs by the cores alone, not yet by the memory: a
  first answer of a change to a crate most of the workspace depends on
  needs more memory than every other step, more than the bound they ran
  under, and on a machine with too little a process of it is killed and
  the answer says nothing. The note under [the figures](#the-figures)
  says how much it needs, until roadmap M0.557 sizes the first answer by
  the memory as well. More cores make each step faster.
- **Disk:** the checkout and its `target/` directory, whose size after
  each step the figures give, and the sysroot's store in the person's
  cache; the toolchain and cargo's own home besides. Each further checkout
  -- a worktree for a second change -- builds into a `target/` of its own
  and takes as much again.
- **Root, once.** `cargo xtask setup` asks for it through `sudo`, and only
  for what needs it: Debian's packages and Vale; `uidmap` and a range of
  subordinate IDs, which the build sandbox maps ([decision
  0055](decisions/0055-packages-extracted-and-installed-by-dpkg.md)); and
  the person's access to `/dev/udmabuf`, which the compositor's tests make
  their buffers of ([decision 0113](decisions/0113-the-graphics-exception-crate.md)),
  and to vhost-net, which links the machines of stage 3. Nothing of stages
  1 and 2 runs as root.
- **KVM** for what boots a machine alone: stage 3, `atomos test`, and a
  change's own QEMU tests, run one at a time by name before the change is
  handed over (CONTRIBUTING §10, "Where each runs"). Stages 1 and 2 boot
  none.

## The first day

With the machine prepared and the repository cloned as [Building
atomos](building.md#1-the-machine) says -- Git, a C toolchain, rustup and
OpenSSL's headers, from Debian -- in the checkout:

```sh
git switch develop
git switch -c feat/my-change
cargo xtask setup
cargo xtask schedule install
cargo xtask schedule run advisory-snapshot --checkout .
git config core.hooksPath .githooks
```

- **The branch.** Work is done on a branch cut from `develop` (CONTRIBUTING
  §9), and the stages judge a change from where its branch parts from the
  local `develop`: a fresh clone holds `develop` as the remote's branch
  alone until it is switched to, and a run on a checkout without it has no
  base and says so. `cargo xtask base` names the base a run compares with.
- **The setup.** The first `cargo` in the checkout installs the release of
  Rust that `rust-toolchain.toml` pins. `cargo xtask setup` then installs
  what the machine lacks of [the one list](host-tools.md), fetches the
  crates both locks name, for stage 1 resolves them without the network,
  writes the merge drivers of a fold into the repository's configuration, and lays
  the sysroot, the libraries atomos builds itself and links against
  ([the sysroot](build/sysroot.md)), built from source the first time:
  the figures' first row is all of it, the CI's driver compiled first.
  Without the sysroot the workspace does not compile, and `cargo xtask
  doctor` only says what is missing.
- **The snapshots.** Stages 1 and 2 judge the dependencies against a local
  copy of the RustSec advisory database, never the network, and refuse a
  stale one: `cargo xtask schedule install` installs the user timers that
  refresh it ([the scheduled jobs](ci.md#scheduled-jobs)), and `cargo
  xtask schedule run advisory-snapshot --checkout .` takes it the first
  time, with the index entries of the crates the checkout's adopted code
  follows, which the timers then keep.
- **The hook** reads every commit's message as stage 1 reads it.

## The workflow of a change

A change goes the same way on a person's machine and on a build VM
(CONTRIBUTING §10, "A change's first answer"), each step judging what the
one before it does not; the first answer and stage 2 take longer the more
crates depend on the change, and of a crate most of them depend on they
take hours ([the figures](#the-figures)):

1. **Edit**, and check the crate edited: the compiler's types and borrows,
   `cargo check -p <crate>`.
2. **The first answer**: the crates the change affects, checked, and their
   tests run the nearest to the change first, ending at the first red with
   the command that repeats it.
3. **Stage 1**, before every commit: the commit's form -- its message, the
   format, the repository's rules, the dependencies, a secrets scan, the
   documentation's structure -- with nothing of the product compiled.
4. **Stage 2**, once the change is finished: stage 1 again, the build
   without a warning, Clippy, the contracts, the tests of every crate the
   change affects, the coverage of its lines, the documentation built and
   every fuzz target's corpus replayed. A change reaches `develop` only on
   a stage 2 that passed.

```sh
cargo check -p atomos-yaml      # the crate edited
cargo xtask test --first        # its crates, checked and tested, the nearest first
cargo xtask validate            # stage 1
cargo xtask test                # stage 2
```

The figures measure each step on a change to `atomos-yaml`, on which most
of the workspace's crates depend: the first answer and stage 2 test all of
them, and the figures measured no change to a crate fewer depend on. Other work of
the build VM measured on shared its processors, as the measurement says
how much: on a machine of one's own, each step takes as long or less.

<!-- @generated by `cargo xtask build generated development-machine` from the section of figures of docs/measurements/0527-one-ordinary-machine.md, from here to the end; never edited by hand. -->

## The figures

From [measurement 0527](measurements/0527-one-ordinary-machine.md), taken on 2026-12-29.

Each step ran on 8 logical cores -- 4 cores of two threads each -- of a
build VM, under a bound of its memory with no swap: 16 GiB, and 32 GiB for
the first answer and stage 2, after the first answer was stopped twice at
16 GiB, its processes killed at the bound. The VM's other work shared the
8 cores, 7 % to 52 % of their time, the most during the first answer:
each time is as long as a machine of one's own takes, or longer.
In a person's first day's order; a change to `atomos-yaml` from the
crate's check on:

| Step | Command | Wall time | Processor time | Memory held, at most | `target/` after it |
| --- | --- | --- | --- | --- | --- |
| The setup, the sysroot built | `cargo xtask setup` | 5.0 min | 24 min | 3.1 GiB | 6.9 GB |
| A check of everything, from nothing | `cargo check --workspace --all-targets --locked` | 3.8 min | 22 min | 2.4 GiB | 15.0 GB |
| Every test program built, from nothing | `cargo test --workspace --no-run --locked` | 14 min | 99 min | 5.3 GiB | 82.5 GB |
| Stage 1 | `cargo xtask ci` | 1.0 min | 2.6 min | 7.2 GiB | -- |
| A crate's check after an edit | `cargo check -p atomos-yaml --locked` | 1.4 s | 1.4 s | 0.2 GiB | -- |
| A crate's tests after an edit | `cargo test -p atomos-yaml --locked` | 34 s | 2.2 min | 1.0 GiB | -- |
| The first answer | `cargo xtask first-answer` | 97 min | 196 min | 17.6 GiB | 83.7 GB |
| Stage 2 | `cargo xtask ci --tier feature` | over 4 h | over 9 h | 20.9 GiB | 354 GB |

The memory held is the step's anonymous memory at its most, sampled every
2 s -- of a step shorter than that, its largest process's resident size --
never the page cache, which the bound took back as it filled. The
`target/` directory grows from row to row.

A first answer of a change to a crate most of the workspace depends on,
as `atomos-yaml`, needs more than 16 GiB: it held 17.6 GiB, and under a
bound of 16 GiB a process of it was killed and the answer said nothing,
twice. Until roadmap M0.557 sizes the first answer by the memory its
control group leaves, such a change wants a machine of 32 GiB; no
smaller change was measured.

Stage 2's row is a run whose edit, a number, Clippy refused, every other
job of it run on; it was ended at the step's bound of 4 hours, after the
tests of the 295 crates affected had taken 2 h 47 min, with its
coverage started 68 minutes before and one minute of the processor into
it. Its processor time is its jobs' until then, as the driver's own
summary gives it, and its `target/` -- the test programs' 152 GB, the
build's 109 GB, the coverage's 87 GB -- is as large as it was then. A
second such run agreed with it.
