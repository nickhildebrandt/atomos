# 0156 -- The simplification audit's first measured cuts: clap's colour, `secrecy`, the installer stub and the JUnit oracle

**Date:** 2026-12-20 · **Status:** amended; accepted (the coordinator's, under the
owner's standing "always get every optimisation out", 2026-12-20; E1 the
owner's, by voice, 2026-12-20: dropped) · **Paragraphs:** §3, §4, §5, §6b,
§7 · roadmap M0.90 to M0.94 · **Amends:** [0012](0012-the-vault-format.md)
(`secrecy`), [0028](0028-one-way-of-speaking.md) (`atomos-tui`'s secret) and
[Q-054](../QUESTIONS.md#settled) (the installer's crate), and since
2026-12-27 [0242](0242-atomos-s-own-secret-service.md) (each secret of the
store sealed on its own) · the
simplification audit of 2026-12-20
(`atomos-coordination/research/simplification-audit.md`, findings E1, E8
D3/D8, X10/I5 and C9) · **Amended by:** archreview-r1 (2026-12-22, the
coordinator's call: the box moved to the leaf crate `atomos-secret`, with
the one credential reader); the secretmemory block (2026-12-27, the
owner's D-20261224-1434-23: the box's bytes in secret memory, the leaf on
`atomos-syscall-process`); the secretopen block (2026-12-28, the
coordinator's split of coretech-r21 D2-32: a credential opened through no
link and judged by its descriptor, one reader of a key of a fixed length,
`atomos-secret` on `atomos-syscall-process`); the coordinator's ruling of
2026-12-30 (netlink's buffer wipes a request that carries a key alone,
[measurement 0551](../measurements/0551-own-netlink-messages-against-the-crates.md))

## Context

The simplification audit of 2026-12-20 read every dependency, host tool,
test mechanism and shipped program of `develop` for what could be simpler,
faster or without a dependency, and measured what it could. Five of its
findings were decided at once; each keeps what the thing was for and drops a
second way of doing it:

- **D3.** `clap` was taken with its default features. Its `color` feature
  gives the `atomos` program a second colour policy -- anstream's, which
  reads `NO_COLOR`, `CLICOLOR` and `CLICOLOR_FORCE` -- beside atomos-output's,
  which reads `NO_COLOR` and `TERM=dumb` (§6b: one way of showing), and six
  crates (anstream, anstyle-parse, anstyle-query, colorchoice, utf8parse,
  is_terminal_polyfill).
- **D8.** `secrecy` (204 lines, one maintainer, last released 2024-10) was
  re-exported by `atomos-cryptography` and imported directly by seven more
  manifests: two paths to one type, and a crate whose whole substance is a
  `Box`, a `Drop` that calls `zeroize` and a `Debug` that prints nothing.
- **X10/I5.** `atomos-installer` was a 45-line program that said
  "atomos-installer is not built yet" and failed. It was built, its
  `--version` checked through an exception of its own in the pipeline, and no
  image or package placed it. The installer is atomos Setup, profile `@1` of
  every image's UKI (roadmap M8.24, the owner's of 2026-12-18), and the
  command line's `atomos install` and `atomos installer write`.
- **C9.** The JUnit report `atomos test` writes was held, in an oracle, to
  Python's ElementTree. The plain tests check its substrings and its
  escaping, not that the whole document is XML a CI reads; the oracle does
  prove that, so it stays -- but which reader proves it was arbitrary.
- **E1/I1.** `atomos-init` linked as glibc's static-pie would leave no
  `PT_INTERP` and carry no loader, C library or libgcc_s into the
  initramfs: measured 1,325,776 bytes against 493,560 plus 2,403,744, 1.57 MB
  (54 %) less in every UKI.

## Decision

1. **clap without `color`, workspace-wide** (M0.90). The workspace's
   requirement turns its defaults off and names the features the grammar
   uses: `std`, `help`, `usage`, `error-context` and `suggestions`; the
   members add `derive`. `--help` and a usage error are plain text, and
   atomos-output alone decides whether a terminal is coloured.
   *Held by* the deps stage's `check_one_colour_policy`, which asks
   `cargo tree` for `clap_builder`'s features in the graph of the programs a
   release ships (ci/release-flags.sh's one list) and fails on `color`. A
   test build may unify the feature back -- libtest-mimic, the desktop
   harness, asks for clap's defaults -- and that is accepted: a test's output
   is no terminal, and the graph held is the one that ships. clap's API
   offers no way to say "never" without the feature itself
   (`Command::color` and `Command::styles` are behind it), so the feature's
   absence is the policy.
2. **`secrecy` folded into `atomos-cryptography`** (M0.91).
   `atomos_cryptography::secret::SecretBox<S>` is atomos's own: the secret on
   the heap, so that it is never moved and copied by value; wiped by
   `zeroize`'s volatile writes when it goes; read only through
   `expose_secret` and written in place through `expose_secret_mut`, which
   are inherent methods -- no trait to import, and every read found by its
   word; made inside its box by `init_with_mut`; `Debug` saying the type and
   `withheld`; no `Display`, and no `Clone` but for `SecretString`, a text a
   caller hands on. A `String` becomes a `SecretString` in its own buffer
   only where the buffer holds it exactly; one with room to spare is copied
   into a box of the text's size and wiped whole, since shrinking it may
   move the bytes and free the old place unwiped -- a leak `secrecy` 0.10.3
   left open. `Key`, `Bytes` and `SecretString` are its aliases. Every
   crate takes it from that one path, and nothing re-exports it at the
   crate's root. `zeroize` stays: it holds the volatile writes, and
   `Zeroizing` for a buffer that never leaves a function.
   `atomos-tui`, which asks a person for a secret, now depends on
   `atomos-cryptography` for the box -- and through it on `atomos-journal`
   and OpenSSL (CONTRIBUTING §5 says so, and the pipeline's table of edges
   permits it).
3. **The installer stub removed** (M0.92), with its test, its row in the
   table of crate edges, its exception in the version check and its row in
   `docs/test-kinds.md`. Q-054's reason stands -- a program with a person in
   front of it is not in the crate of the file format it writes -- and
   applies to atomos Setup when M8.24 builds it, in a crate of its own named
   then. The workspace has sixty-one crates.
4. **The JUnit oracle on libxml2's `xmllint`** (M0.93), the reference parser
   the Clocks' oracle group already needs: `--noout` holds the report to be
   well-formed, and `--xpath` asks what a CI's reader asks -- the suite's
   counts, each case's outcome by its class and name, and the last case's
   message given back as it was written, through every escape. A breaker
   (an ampersand left unescaped) fails it. `libxml2-utils` is installed by
   `ci/host-setup.sh`; python3 leaves this test.
5. **E1 dropped** (M0.94). The owner kept CONTRIBUTING §3's rule of
   2026-10-18 -- every C library linked dynamically against Debian's,
   `atomos-init`'s initramfs carrying the image's own loader and C library
   -- on 2026-12-20. Nothing of it was built.

## Alternatives

- **D3, colour kept and told to follow atomos-output** -- `Command::color`
  set from atomos-output's decision. One policy in effect, but anstream and
  its five crates still in the program, and two places that decide. Not
  taken: the simpler program says nothing coloured that the help does not
  need.
- **D8, keeping `secrecy`'s traits** (`ExposeSecret`, `ExposeSecretMut`).
  The same names, a smaller diff; but a trait imported in sixty files for
  one implementation is ceremony, and inherent methods read the same at the
  call. Not taken.
- **D8, `atomos-tui` handing back a `Zeroizing<String>`** to keep it off
  `atomos-cryptography`. A second secret type in a public interface, against
  the point of the fold. Not taken.
- **C9, dropping the oracle** (the CI strand's first proposal). The plain
  tests do not prove the document is well-formed XML; the oracle does.
  Not taken.
- **C9, `xmllint --noout` alone** (the audit's wording). It proves the
  form, not that a reader finds the counts and outcomes ElementTree was
  asked for; `--xpath` keeps the oracle as strong as it was. Taken with it.

## What it costs

- `--help` and clap's usage errors lose their colour on a terminal.
- Code that read a secret wrote `secrecy::ExposeSecret::expose_secret(&x)`
  or imported the trait; it writes `x.expose_secret()`.
- An oracle host needs `libxml2-utils` (installed by `ci/host-setup.sh`).
- `atomos-tui` reaches OpenSSL through `atomos-cryptography`. Every program
  that asks a person through it -- `atomos` -- links OpenSSL already.

## Records corrected with it

The owner's wish of 2026-12-20, "atomos should need no musl at all", holds
in code since [0069](0069-a-debian-package-for-debian-13.md): no target,
configuration, script or lock entry names it. Records that still described
musl as current were corrected in place: decisions 0032 (`zbus`), 0038 (how
`atomos-dyndns` is built), 0039 (what the image's programs were, and the
static `atomos-init` it ruled out, asked again as E1), 0045 (the host
binary, superseded by 0069) and the decisions' index, and measurement 0012's
two statements of what is compiled. Measurement transcripts that name the
musl target -- the commands a measurement ran then -- stay as they ran.

## Amended 2026-12-22: the box in a leaf crate of its own

*The coordinator's call of 2026-12-22 on the architecture review's first
round (archreview-r1, findings S1 to S5), recorded here.* Item 2 put the
one secret type in `atomos-cryptography`. Read across the workspace a day
later, that place had three costs: every crate that holds a secret reached
OpenSSL and `atomos-journal` for a `Box` and a `Drop` (`atomos-tui`,
PID 1's neighbours through `atomos-syscall`'s PAM answer, the login
daemon); crates that wanted no OpenSSL kept `zeroize::Zeroizing` in their
public types instead -- a second secret type, which item 2 ruled out; and
the systemd credential a service is handed was read six ways, three of
them (DynDNS, the location service, the feeds) into a plain `String`.

1. **`atomos-secret`, a leaf** on nothing of this project and on no
   OpenSSL -- `zeroize` and `thiserror` alone -- holds `SecretBox` as item
   2 describes it, unchanged, with `Key`, `Bytes`, `SecretString` and
   `KEY`. `atomos-cryptography` keeps `secret::equal`, the constant-time
   comparison, which is OpenSSL's, and re-exports nothing of the leaf
   (CONTRIBUTING §5d rule 11). `atomos-tui` no longer depends on
   `atomos-cryptography`.
2. **One credential reader**, `atomos_secret::credential`: `directory()`
   reads `CREDENTIALS_DIRECTORY`; `bytes` and `text` read one credential by
   its name -- a name with no path in it, a regular file no longer than
   systemd's own limit (1 MiB), read whole into one buffer made once at its
   bound -- into a `Bytes` or a `SecretString`, and say which of absent,
   unreadable, no regular file, oversized or no text it was, never its
   content. The keyring
   (the hypervisor's passphrase), DynDNS, the feeds, the location service,
   the node agent and the updater read through it, and their own readers
   are gone.
3. **No growth leaks.** A `Vec` or `String` that grows moves its bytes and
   frees the old place unwiped. A buffer a secret is read or built into is
   made once at its bound (`atomos_secret::whole` reads a stream so, and
   the keyring's three readers and the engine's sandbox hand-over use it),
   or made by a concatenation of its exact length.
4. **One secret type by construction.** `zeroize` is a dependency of
   `atomos-secret` alone: `deny.toml` names it the one wrapper, and the
   `deps` stage refuses another crate that depends on it, so none can hold
   a secret in `Zeroizing`. A buffer is wiped in place through
   `atomos_secret::Zeroize`, the trait re-exported, and a buffer local to a
   function is a `SecretBox` too. No scan looks for `Zeroizing`: the
   owner's rule of 2026-12-21 against checks for an absence holds where
   construction exists. The one rule read from the code is a security
   invariant, "no secret printed" (CONTRIBUTING §5d rule 48): no derived
   `Debug` over a field named as a secret in a plain type, with its
   breakers. `ci/error-chains.py` derives the crates a secret passes
   through from the manifests -- every crate that is or depends on
   `atomos-secret` or `atomos-vault`, or reads `CREDENTIALS_DIRECTORY` by
   hand -- in place of a list of four (rule 39).
5. **`EarlyKey::bytes` is `expose_secret`**, the one word a read of a
   secret is found by.

*What it changes, and what it leaves.* A credential read as text loses
one line's end (`\n` or `\r\n`), no more: DynDNS stripped every trailing
newline before, so a secret handed over with two now keeps one. A
credential that is no regular file is refused before it is opened. A
secret a request carries in its address -- the feeds' abuse.ch key in a
path, the location service's key in a query (held as a `SecretString`
itself) -- and an `Authorization` header are copied by `ureq` into its own
buffers, which are not wiped; so is a response body read into a `Vec`
that grows, the OCI token's among them. PostgreSQL's cancel key is held by
`atomos_pgwire::startup::CancelKey`, which prints only its length but is
not wiped and compares with `==`; the pooler copies it into `Bytes`, and
the cancel request that compares it (M5.139) is to hold it in `Bytes` and
compare by `secret::equal`. The PPPoE client's `Packet` keeps its own
wiping `Vec`, a zero-copy packet printed by protocol and length.

*Alternatives.* Keeping the box in `atomos-cryptography` and moving `equal`
out instead: the comparison is OpenSSL's `CRYPTO_memcmp`, which is
cryptography, and the box is not. A feature of `atomos-cryptography` that
leaves OpenSSL out: Cargo unifies features across a build, so a crate
built beside one that asks for OpenSSL would link it anyway (0074's own
argument). A `zeroize`-only rule with `Zeroizing` allowed in public types:
two secret types again.

## Amendment of 2026-12-27: the box's bytes in secret memory

*The owner's decision D-20261224-1434-23 (nick-bericht Q9, X9 (3)): secrets
lie in memory the kernel itself cannot read, put in one place every plan
uses; the architecture review's round 56 (archreview-r56) and the
coordinator's answers of 2026-12-26 on how.* Item 1 of the amendment of
2026-12-22 made `atomos-secret` a leaf "on nothing of this project". It is
one now on `atomos-syscall-process` alone, whose `memory` module is the one
place a secret's memory is made:

1. **Secret memory.** Every form of `SecretBox` -- `Key`, `Bytes`,
   `SecretString` and an array -- and `atomos_secret::Buffer`, the growing
   buffer a secret is read or built into, keeps its bytes in memory made by
   `memfd_secret(2)`: pages the kernel takes out of its own map of all
   memory, which no other process reads -- not root's tools, and not the
   kernel's own ways into a process's memory (`/proc/<pid>/mem`, `ptrace`,
   `process_vm_readv`) -- never swapped and never in a core dump.
   `atomos-secret` stays `#![forbid(unsafe_code)]`; the call, the mapping
   and the slices of it are `atomos-syscall-process`'s, under its SC-17 and
   SC-18 and the one census of the two syscall crates (CONTRIBUTING §3).
2. **Why `atomos-syscall-process` and not `atomos-syscall`.** The brief
   named the syscall crate. `atomos-syscall` depends on `atomos-secret`
   (PAM's answer is a `SecretString`), so the call there would be a cycle;
   and `atomos-syscall` beneath `atomos-secret` would put it, and libpam
   with it, under every crate that holds a secret -- 22 of them by `cargo
   tree`. `atomos-syscall-process` is the one crate beneath both, the one
   that already holds the calls `atomos-syscall`'s own functions hand on
   (decision 0200's amendment of 2026-12-24), a leaf on `libc`, `bitflags`
   and `thiserror` alone. Through `atomos-secret` 18 crates now reach it
   that did not before; 16 of them reached its three dependencies already,
   and `atomos-polkit-agent-model` and `atomos-pooler` gain `libc` and
   `bitflags` with it. None reaches `atomos-syscall` or libpam through it
   (`cargo metadata`, the graph's normal and build edges with and without
   the new one, 2026-12-27).
3. **Shared, guarded regions; no fall back.** Short secrets share a region
   of one page, cut by a count that only rises, so that no two share a
   byte, and cut again from its start once no secret cut of it lives (the
   block's review, measurement 0446: a long-lived program's short-lived
   secrets lay no region each); a secret longer than a quarter of a page has a region of its own,
   in whole pages. Each region lies between two pages nothing may touch,
   is withheld from a forked child, and its pages are made when it is
   laid, so that the memory-lock limit is met there, as a named error
   (`atomos_syscall_process::memory::Error::Unlocked`), never as a signal
   at a later touch. From Linux 6.12.113 (mainline 97d34aa65c29, "mm/
   secretmem: properly account locked pages", with a929921d18a3) the
   kernel counts a page as it is first touched and answers one past the
   limit with `VM_FAULT_SIGBUS`: from the program's own write that is
   `SIGBUS`, the process killed. So each page is made by the kernel
   writing its first byte -- `getrandom(2)` through `syscall(2)`, as
   glibc 2.41's `getrandom` writes from the vDSO, in the program --, and a
   fault in the kernel's own write to a program's memory is fixed up to
   `EFAULT` with no signal (arch/x86/mm/fault.c, `do_sigbus` through
   `kernelmode_fixup_or_oops`). `MADV_POPULATE_WRITE` cannot do it: it
   reaches pages through the kernel's page pinning, which refuses secret
   memory (mm/gup.c), and answers `EINVAL`. A test runs a program under a
   memory-lock limit of nought and sees `Unlocked`, never a signal. A
   program the kernel offers no secret memory -- a kernel before 5.14,
   one started with `secretmem.enable=0`, a filter that refuses the call
   -- ends saying so (`Unoffered`), as one refused its memory-lock limit
   does: a secret is never kept in ordinary memory instead. Every unit
   atomos writes allows the call (`SystemCallFilter=@system-service
   memfd_secret`), which systemd puts in no set.
4. **Secret memory for a key and the secret in use, never a whole
   store.** The Secret Service's store keeps each secret sealed on its own
   under the store's key, in ordinary memory and in the file alike, its
   key in secret memory, and opens one into secret memory for as long as
   an answer takes; the file's seal holds them together, so none is
   dropped, swapped or brought back from another file. A store at its
   bounds -- 10,000 items -- takes a few pages of secret memory, and no
   app that fills it locks the person out (the coordinator's ruling of
   2026-12-27).
5. **Item 3 now by construction.** `Buffer` grows into new secret memory,
   the old wiped as it is left, so a secret read or built into it leaves no
   copy behind whatever its length; it becomes a `Bytes` without a copy.
6. **The call in every unit's baseline.** archreview-r56 had each
   program that holds a secret add `memfd_secret` to its own filter. It is
   in the baseline instead (the coordinator's ruling of 2026-12-27, on the
   block's review): the call gives a program memory of its own alone,
   bounded by its memory-lock limit, and reaches nothing of another's;
   nearly every program links the secret type through a shared crate --
   `atomos-syscall`'s PAM answer among them -- and a refused call would end
   it. A program that holds no secret makes no such call, as the memory is
   made at its first secret (`atomos-secret`'s test
   `a_program_that_holds_no_secret_makes_no_secret_memory`).

*What it costs.* A program that holds a secret holds one page of secret
memory, 4 KiB, and a page more for each secret longer than a kilobyte,
counted against `RLIMIT_MEMLOCK` -- 8 MiB under systemd's default, 2,048
regions. From Linux 6.12.113 (mainline 97d34aa65c29) the count is the
user's, over every process of theirs, as each page is made, with no
exception for `CAP_IPC_LOCK`; before it, the process's, when the region
is mapped. A kernel with secret memory in use offers no hibernation
(`hibernation_available`); atomos's kernels are locked down
(`lockdown=integrity`), which offers none already, so no atomos machine
loses one, and the person sees what they saw before: no hibernation
offered anywhere -- `/sys/power/state` names no `disk`, logind answers
`CanHibernate` with `na`, and the desktop shows no such choice (the
roadmap's "Hibernation | not possible"). A build needs secret memory on
its host -- the CLI and every sandbox part of a build, whose commands are
read into it: secret memory is on by default from Linux 6.5, and from
5.14 only with `secretmem.enable=1` (Debian 12's 6.1, RHEL 9's 5.14 and
Ubuntu 22.04's 5.15 have it off), and a container's system call filter
may refuse the call. The build host's floor, Linux 6.6 (Q-308), lies
above 6.5; `atomos_engine::host::checked` refuses a host below the floor,
one that offers no secret memory, and one whose memory-lock limit is below
systemd's default of 8 MiB, by name and with what to change, before a
build's first step (the coordinator's ruling of 2026-12-27). Measurement
[0446](../measurements/0446-what-secret-memory-costs-a-program.md) put a
region at about 50 µs laid and given back, 3.4 regions to a program that
opens a vault, and no change a whole run of 148 such programs could see;
each region newly laid splits a large page of the kernel's own map of all
memory, for as long as the machine runs, which is why secrets share
one.

*Alternatives.* The call in `atomos-syscall`, as the brief said: the cycle
and the 22 crates above. `mlock(2)` on ordinary memory: it keeps a page
from swap, not from the kernel's own map, root's reads or a hibernation
image. A page per secret: a waste the shared region avoids. A fall back
to ordinary memory where the kernel offers none: a secret kept where the
decision says it is not, unseen.

## What is left

- **C11** -- one `oracle::needs()` per test instead of the oracle group
  table in `ci/run-all.sh` -- touches that table throughout, and waits for
  the move of `ci/run-all.sh` to `ci/legacy.sh` (lane ci1).

## Amendment of 2026-12-22: the colour policy as a ban

`check_one_colour_policy` is a construction since roadmap M0.83
(decision 0200): `ci/deny-shipped.toml` bans `clap_builder`'s `color`
feature, and the `deps` stage's shipped job runs `cargo deny
--exclude-dev` with it over each program the Debian package ships, read
from `atomos-cli`'s assets, so that a test edge's unification is not
counted.

## Amendment of 2026-12-28: a credential opened, then judged

*The coordinator's split of coretech-r21's finding D2-32 out of
03-releasesigner (coretech-r41, batch 1, 2026-12-28 04:42), built by the
secretopen block.* Item 2 of the amendment of 2026-12-22 had a credential
that is no regular file "refused before it is opened": the reader looked
at the name (`stat(2)`, following a link) and then opened it, so that
between the two the name could become a link or another file, and a link
at the name was followed. The release signer read its key by hand for that
reason, with the same look before its open.

1. **Opened as it is, judged by its descriptor.** Every credential is
   opened by `openat(2)` with `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY |
   O_CLOEXEC` (`atomos_syscall_process::file::READ_UNFOLLOWED`): a link
   at the name is refused by the open itself, whenever it was put there
   (`ELOOP`, `credential::Error::Linked`); a named pipe opens without
   waiting for a writer; a terminal never becomes the service's. What the
   file is -- regular, how long, whose, open to whom -- is asked of the
   open descriptor (`fstat(2)`), the one file that is then read; a socket
   or a device without its driver, which the kernel does not open
   (`ENXIO`), is no regular file either. Nothing looks at the name before
   the open.
2. **One reader of a key of a fixed length.** `credential::key::<N>` reads
   a credential, or a file a program keeps its key in, of exactly `N`
   bytes straight into its box -- no copy outside it -- and refuses a file
   that is not regular, has any bit for others (`Exposed`), a bit of its
   group's its caller's `Access` does not allow (`Shared`: systemd's copy
   for a unit of another user is read through an access control list
   whose mask the group's read bit shows), is another account's than the
   `Access` names (`Owned`), or holds another number of bytes (`Length`;
   one that holds more than its descriptor said is `Grown`, the word
   `bytes` and `text` now say that with too, where `Oversized` is kept for
   a credential longer than systemd's bound). The editor's journal key
   (`atomos-config`, `edit::key`) reads through it, the running user's
   and open to nobody else: where it was held to the mode `0600` exactly,
   it is held to no bit of its group's or of others', so that a key at
   `0400` is read and what opens it to anyone else is refused as before.
   The release signer's `opened` moves onto it with 03-releasesigner.
3. **On `atomos-syscall-process`.** The open's flags are the C
   library's numbers, which this project names in the crates beneath
   `atomos-syscall` alone (decision 0125); `atomos-secret` takes `openat`
   and the flags from `atomos-syscall-process`, which depends on nothing
   of this project, so every crate still reaches `atomos-secret`, PID 1's
   among them, and `atomos-syscall` may still hold a secret in it. The same edge
   the secretmemory block adds for secret memory.

*Alternatives.* `openat2(2)` with `RESOLVE_NO_SYMLINKS` beneath the
credentials directory (`OpenHow::READ_BENEATH`) would refuse a link
anywhere beneath it, but the credentials directory holds no
subdirectories, and a unit with `RestrictSUIDSGID=` gets `ENOSYS` for
`openat2` (archreview-r64, R64-7; `atomos-modules`' `systemd/person.rs`
lifts it for the two units that walk by `openat2`), and that directive is
in the baseline every unit of atomos's is held to (`atomos-config`'s
hardening expectations). An `O_PATH` open, judged before a second open
through `/proc/self/fd`, would keep even a device's driver from being
opened; it needs `/proc` in every unit and a second open, for a file only
the unit's manager can lay in a directory that is the unit's alone.
`libc`'s constants in `atomos-secret`: a second place the C library's
numbers are named.

## Amendment of 2026-12-30: netlink wipes a request that carries a key

*The coordinator's ruling of 2026-12-30 on measurement 0551.* Item 3 of
the amendment of 2026-12-22 asks that a buffer a secret is built into
leaves no copy of it behind. `atomos-netlink`'s `Buffer` kept that for
every request: each one moved into a larger buffer and wiped the one it
left as it grew, and was wiped whole when it went. The secrets a request
carries are keys -- a WireGuard device's private key, a peer's preshared
key -- and no route, rule, link or address request carries one.

1. **A request wipes from its first key on.** A buffer is marked once an
   attribute is written into it through the secret type, and from then on
   it wipes what it leaves as it grows, growth included, and all of itself
   when it goes; a buffer whose bytes are copied into another marks that
   one, so the request a key is framed into is marked too. A request that
   carries no key grows and goes as any vector does.
2. **The secret type is the one way to write a key.** A key is written by
   a keyed writer alone (`attributes::Writer<Keyed>`): its `secret` takes
   `atomos_secret::Key` and marks the buffer. A plain writer has no
   `secret`, its `put` takes bytes, and it cannot nest a keyed writer's
   bytes, so a key handed to it does not compile (the breakers, three
   `compile_fail` examples). A keyed writer's bytes go into its command
   alone (`generic::Command::keyed`), and no marked buffer is ever a
   caller's to hand on as a plain vector. Nobody can write a key and
   forget to mark it.

*Why.* The wipe protects keys, not routes and rules: wiping a request that
holds no secret protects nothing. The wipe made the Network Manager's plan
three times slower than the crates it replaced (measurement 0551, 0.57 s
against 0.2 s), and no program of atomos's may be slower than what it
replaces. The time went to `zeroize`'s `memset` of each buffer's whole
capacity, as glibc's AVX-512 `memset`, at every growth and every drop.
Wiping for keys alone, the plan takes 0.13 s. No protection is lost: a key reaches a request only
through the secret type, which marks the request before it holds the key.

