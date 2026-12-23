# 0093 — A machine's journal verified off the machine, by its own journalctl

**Date:** 2026-12-15 · **Status:** superseded in part; accepted;
**verification by journalctl superseded by
[0095](0095-journal-verification-in-rust.md)** (the owner, 2026-12-16):
atomos verifies every file itself and runs no program, so the exception, the
laid root, the cache's root at the lock list and the key on journalctl's
command line are gone. The command, the escrow held to the console's
SHA-256, the strict verdict per file, the active files listed with their
span and the exits stand -- until **2026-12-22**, when the owner switched
journald's sealing off (Q-439 as amended): the escrow, its SHA-256 on the
console, `--from` and `--escrow-sha256`, the verdicts and the codes 0 and 4
are gone with it; `atomos journal verify` names the machine alone, says
its journal cannot be verified, and exits with 3 (see the amendment at the
end). · **Paragraphs:** §3, §4, §13, §14, §15.14 · **Superseded in part
by:** [0095](0095-journal-verification-in-rust.md); Q-439 as amended (the
owner, 2026-12-22: journald's sealing switched off)

> **Reopened 2026-12-23** (Nick, voice, 07:20, D-20261223-0720-4): whether
> the newest systemd's own sealing seals the journal well enough is tested
> first (the block systemd263); atomos's own sealer is built only if it
> does not, and then in the most elegant form. Where this record says that
> atomos seals the journal itself (roadmap M4.123), that holds only on
> that condition.

## Context

A machine seals its journal with Forward Secure Sealing (decision 0083), and
the key that checks the seals is escrowed to the administrators, never kept
on the machine. The check runs off the machine, then: an administrator holds
the escrow to the SHA-256 the machine's console said, opens it with their
key and verifies every file. `atomos journal verify` (M4.46) is that check
from the command line.

Two rules stood in its way. Forward Secure Sealing's verifier is systemd's
code; writing one into atomos would be cryptography of its own (§4). And
running `journalctl` on the administrator's computer is an external command
(§3), whose version is whatever that computer has -- and the journal file
format, and its seal, change between systemd versions (systemd 255 corrected
how seals are checked, IACR ePrint 2023/867).

## Decision

**The fourteenth exception (§15.14): `atomos journal verify` may run
journalctl and nothing else, in the build sandbox, from a root laid from the
project's lock list, with no network and a fixed environment.**

- **The machine's journalctl.** The root is Debian's essential and required
  packages, `systemd` and `libgcrypt20` -- which systemd loads only when a
  seal is checked -- each the version and checksum the project's lock list
  pins for the machine. A package the lock list does not pin for it refuses
  the root before anything is laid. It is laid by the package module, as
  every root is (§15.5), and held to what it was laid of.
- **One supply chain.** The archive at the lock list's state, its indexes
  and the catalogue of every package are what a build takes them from:
  `atomos_engine::supply`, factored out of the build, serves both.
- **Laid anew every time; one way, no kept root.** Every verification lays
  the root from the pinned `.deb` files. Each is handed to the laying only
  where its SHA-256 is one the lock list pins for the machine
  (`lock::Admitted`), and held to that SHA-256 as it is handed over
  (`pool`), whether it came from Debian's archive, from the build machine's
  package pool, or from a pool carried from another computer. Nothing laid
  is ever kept in the store or taken from it.
- **What is trusted, exactly.** The project's lock list -- the archive's
  state and the SHA-256 of every package it pins for the machine -- and
  nothing in the cache. A package taken from the cache is held to its
  pinned SHA-256 like one fetched. The archive's remembered answer and the
  index tables read from the cache are not authenticated there: they choose
  *which* of the pinned packages are laid and where each is found, and
  cannot bring in a package the lock list does not pin, since every package
  chosen is held to the pins before anything is laid and the root to what
  it was laid of after. A cache that lies can make the laying fail; it
  cannot make another journalctl run.
- **Kept reachable, so that it can be carried.** What the laying used of the
  cache -- the packages, the index tables and the archive's answer -- is
  registered as a root of the cache (decision 0091) anchored at the
  project's lock list, the project's own, replacing the root the last
  verification registered there. The cache keeps it for as long as the lock
  list holds what it holds; `atomos cache show` names it by the lock list's
  path. The verification holds a lease on the cache while it runs, anchored
  the same way. An air-gapped computer verifies with a cache carried to it
  from one that verified at that lock list's state; `--cache-size` is gone
  from the command, which collects nothing.
- **The key, held as the secret it is.** The verification key stays a
  `SecretBox` until `journalctl --verify` is started with it
  (`sealing::Invocation`): exposed into words that are wiped when they go,
  handed to the sandbox's parts on their standard input -- no part of the
  sandbox has a word of any command on its command line -- and printed
  nowhere. **The residual exposure, stated openly:** journalctl 257 takes
  the key only as an argument (`--verify-key=`), so for as long as one
  `journalctl --verify` runs -- under a second a file -- the key is in that
  process's `/proc/<pid>/cmdline`, which every account on the computer can
  read unless `/proc` hides other users' processes. A PID or user namespace
  does not hide it from the host's `/proc`. **The mitigation:** verify on a
  single-user computer, or one whose `/proc` is mounted with
  `hidepid=invisible` (`hidepid=2`).
- **Heard, and not undergone.** The sandbox hears journalctl's standard
  output and error together and how it exited (`Hearing::heard_whole`),
  since `journalctl --verify` says its verdict on its standard error and
  fails with an exit code; in `LC_ALL=C` and `TZ=UTC` and nothing else, at
  `/usr/bin/journalctl`, never through `PATH`. What it changes of the root
  is thrown away -- neither the image nor the tree the next program finds
  keeps it -- so a file shaped to exploit journalctl's parser cannot
  replace the journalctl that judges the files after it.
- **Strict, per file.** A file passes only where its header says journald
  put it away (`State: ARCHIVED`) and sealed it continuously from its first
  entry (`SEALED_CONTINUOUS`), and `journalctl --verify` passed it with
  success, sealed to its last entry (`final 0 entries not sealed`). A file
  put away holding no entry (`No sealing yet, no entries in file.`) is said
  as empty: it passes, and proves nothing.
- **The state of a file is outside its seal.** The FSS HMAC covers the
  header's identifying fields, not its `state` byte: whoever was root on the
  machine can set a file put away to say `ONLINE` or `OFFLINE`. So a file
  not put away is excused from verification only under the name journald
  gives the file it writes now -- `system.journal`, `user-<uid>.journal`, no
  `@` and no trailing `~` (`sealing::active_stream`) -- and one directory
  holds one file of a name, so a stream has one active file at most. Every
  other file that is not put away fails (`Unverified::NotArchived`). The
  active files do not fail the run: each is listed in the summary with the
  time its header says it spans, as not verified, and `journalctl --rotate`
  on the machine puts it away.
- **What the command exits with.** 1 where a file failed its seal or could
  not be verified, and where no file was verified at all; 0 otherwise. The
  summary tells a file that failed its seal from one that could not be
  verified (journalctl that could not be run, a file that could not be
  read), each counted on a row of its own; one that could not be verified
  does not stop the others being verified. **M3.42** (one exit enum) maps a
  broken seal to 4, a project that is wrong, and leaves 1 to what could
  not be done.

## Alternatives

| | What it would have cost |
| --- | --- |
| **A verifier written in Rust** | Forward Secure Sealing's checking written here: cryptography of atomos's own (§4), against a format systemd changes |
| **The computer's own journalctl** | Whichever version that computer has -- none, on most that are not Debian's -- verifying a file another version wrote |
| **Verification on the machine** | The verification key on the machine every time: an intruder there takes it and seals again whatever they changed (decision 0083) |
| **The laid root kept in the store** (the first version of this block) | A second way to the root beside laying it, and a store's content trusted: a root taken from a carried store was held only to the versions its dpkg status names, and nothing bound `/usr/bin/journalctl` in it to the pinned packages -- a store that lied could have run a `journalctl` that passes every file |
| **The root's digest recorded beside the lock list** | A second trusted record to keep in step with the lock list, for a saving the measurement does not ask for: laying the root anew takes seconds |
| **The key in a file journalctl reads** | journalctl 257 has no such option; a wrapper that reads a file and starts journalctl puts the key on journalctl's command line all the same |
| **Active files failing the run** | Every copy of a running machine's journal fails until someone rotates it; the coordinator's choice is to list them openly with their span instead |

## Consequences

**Each verification lays the root anew.** Measured with the real archive
fixture and on the QEMU test's machine: the laying itself takes a few
seconds (the summary's *Its root* row and the progress log say how long);
the archive is asked for its answer each time, and the packages come from
the cache's pool after the first time.

**An air-gapped computer needs the cache carried after a verification at
the lock list's state.** The packages and the index tables are kept by the
root at the lock list; the archive's answer is kept as the *last* one the
cache heard, so a build on the online computer at a later state of the
archive replaces it, and the air-gapped verification then needs
snapshot.debian.org. Carry the cache right after a verification. A supply
taken from the lock list's own release files alone, which name every index
by its hash, would end that dependence; it is a change to the shared supply
chain, left for its own block.

**A renamed file is excused.** Whoever was root on the machine can rename a
file put away to an active name no stream uses (`user-99999.journal`) and
set its state; it is then listed as not verified, with its span, and does
not fail the run. The span says it: an active file whose span reaches back
before the files put away is evidence in itself. A copy taken after
`journalctl --rotate` has no active file, and nothing is excused.

**Every file is copied into the root.** One at a time, so a journal of many
files needs the memory of its largest file, not of all of them, and each is
verified in a sandbox run of its own: two sandbox entries per file.

**Cost of dropping it:** the exception, the command and the contract check
`check_journal_verification`; the sandbox's hearing and the environment
module would have no other user.

## The exception, as §15 asks it to be recorded

- **Occasion:** M4.46, the administrators' verification of a sealed journal
  off the machine (Q-439, decision 0083).
- **Scope:** `crates/atomos-cli/src/journal.rs` alone may hear a program in
  the build sandbox, once, as `atomos_vault::sealing::judged` asks it --
  `/usr/bin/journalctl --header` and `--verify` -- in
  `sealing::ENVIRONMENT`, from the root `environment::laid` lays at the lock
  list's pins; enforced by `check_journal_verification`.
- **Risk:** journalctl parses files whoever was root on the machine shaped,
  as root of a user namespace with no network; what it changes is not kept.
  The key is on journalctl's command line while it runs, as the decision's
  item on the key says.
- **Alternative:** a verifier of atomos's own (§4), rejected under
  Alternatives.
- **Granted** 2026-12-15 by the coordinator on the question M4.46 raised;
  the owner's confirmation is pending, as §15 asks for it.

## Amendments

### 2026-12-22: the escrow and the verification gone with journald's sealing

journald seals nothing on any machine until atomos's own sealer is built
(the owner, by voice, 2026-12-22; Q-439 as amended; roadmap M4.123), and
[0095](0095-journal-verification-in-rust.md)'s amendment records why. What
this decision built around a sealed journal has nothing left to act on:
the escrow of the verification key to the administrators
(`verification-key.vault`, `atomos-keyring escrow`), its SHA-256 on the
console and the record of it, the copy read with `--from`, and every
verdict on a file. A machine's journal is not tamper-evident in the
meantime -- whoever becomes root on it can change or remove an entry
without a trace -- and every command says so of a machine that keeps its
journal on a pool (`unbuilt-journal-sealing`). What a machine shipped to
its project's receiver (decision 0122) stays as it was there. No secret is
escrowed any more; atomos's sealer is to need none, its checkpoints
verified by the device's public keys (the ownsealer report, variant
(b')). The command `atomos journal verify [CONFIG]` stays, as the place
the sealer's verification will answer, and exits with 3 until then: no
verdict either way, the code `atomos scan` gives where it holds none
(decision 0075).
