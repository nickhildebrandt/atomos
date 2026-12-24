# 0026 — The accounts Debian makes, carried rather than looked up

**Date:** 2026-10-07 ·
**Status:** accepted (Q-090) ·
**Paragraphs:** §3, §6, §12c

## Context

The check step refused `owner: www-data`, because nothing in the
configuration creates it — and every Debian image has it. It accepted any group
a person joins, and a misspelt one failed the build after the packages were
installed. Both are the same gap: the check step did not know which accounts
an image will have. The owner's answer (Q-090): an embedded, curated list is
its source of truth — base-passwd whole, with ids, and the accounts packages
create, by name, comprehensively — and never the build machine's files.

## Decision

**Two lists in `crates/atomos-config/data`, read by
[`atomos_config::accounts`](../../crates/atomos-config/src/accounts.rs)**
([the accounts Debian makes](../build/accounts.md)):

- **base-passwd's `passwd.master` and `group.master`, copied whole.** They change
  about once a decade; an oracle holds the copy against the build machine's
  base-passwd, as the tzdata tables are held.
- **`package-accounts.tab`: every account and group a package of the release
  creates, with the packages**, written by `package-accounts.py` from the
  archive's own files — every package that depends on `adduser`, `passwd` or a
  `sysusers` implementation, and every one shipping a `sysusers.d` file, read
  for what its maintainer scripts and `sysusers.d` files create. 711 packages
  and 548 names for trixie. Comprehensive by method rather than by hand, so
  that the next release is a command rather than a research project.

**The check step** accepts an owner, a file's group, or a group a person joins
when the configuration's own accounts bring it or either list has it, and
refuses any other name with the nearest ones; it refuses a person named like a
base-passwd account, with its id. A package's account passes without asking
whether the package is installed, which nothing without the archive can know.
**The build** resolves every name in the image, and refuses an account that is
not there with the package that would have created it.

**The script is Python, and in the repository.** It is a research tool that
runs once a release, beside the data it writes — not on a build path, and not
in a test — and Python is what the `ci` checks already need. Shell is read
rather than parsed: a command's last operand, simple assignments substituted,
fifteen scripts that take a name from debconf or a file named by hand. A name
no rule reads stops it, so a new pattern is noticed.

> **Amended 2026-12-24** (recordsconform): the reason that the `ci` checks
> already need Python holds no longer as a reason. By
> [decision 0200](0200-the-ci-in-rust.md) the CI is a Rust program of the
> workspace, `cargo xtask ci`, whose slices replace its Python one by one
> (the programs left under `ci/` are on that way out). The script is
> still Python (`crates/atomos-config/data/package-accounts.py`), run by
> hand; roadmap M0.173 makes each generator run by hand a
> `cargo xtask generate` task or holds it by a test, the script among them.

## Alternatives

**Ask the archive at the check step** — `validate` would need the network,
which Q-078 and Q-083 keep it from. **The build machine's `/etc/passwd`** —
somebody else's machine, ruled out by the owner. **Only base-passwd, the rest
deferred to the build** — `docker`, `postgres` and `ssl-cert` would be refused
by the check step although the build would have them.

## Consequences

A package that creates an account without declaring what it runs, or names it
only in debconf without a default, is not on the list, and the check step
refuses its name — the remedy names a numeric id for a file, and the list is
what has to be written again. An image of another release than the list's is
built with a warning saying so, and the release oracle says to run the script.
