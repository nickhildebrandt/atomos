# 0026 — The accounts Debian makes, carried rather than looked up

**Date:** 2026-10-07 ·
**Status:** amended; accepted (Q-090); amended 2026-12-24 (roadmap M15.108: the tables are what every image's accounts are held to, both ways, below) ·
**Paragraphs:** §3, §6, §12c ·
**Amended by:** [0300](0300-the-exit-from-debian.md) (2026-12-24, roadmap
M24.3: an image laid from the base line's recipes takes its fixed accounts
from the line's sysusers.d(5) table)

> **Amended 2026-12-24** (roadmap M24.3, under [decision
> 0300](0300-the-exit-from-debian.md)): an image laid from the base line's
> recipes has no base-passwd and no package that creates an account. Its
> fixed accounts are one table, the line's sysusers.d(5) file
> `crates/atomos-recipe/data/accounts.conf`, laid as
> `/usr/lib/sysusers.d/basic.conf`, beside the sysusers.d(5) files its
> recipes install; its `/etc/passwd`, `/etc/group`, `/etc/shadow` and
> `/etc/gshadow` are what `systemd-sysusers --root` writes from them
> ([the recipes](../build/recipes.md), "The base laid from the recipes").
> The two lists below stay what the check step and the build read for
> images built from Debian's packages, until M24.29 removes that path.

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

### Amended 2026-12-24: the image held to the tables

Roadmap M15.108, decision 0264 as amended the same day. The tables are no
longer a list of names that *may* exist: every build holds the finished
image's accounts and groups to them, both ways, before anything is packed.
A name one of whose makers the image installs must be in it, and a name in
it must be base-passwd's, one of a package the image installs, declared, or
one of atomos's own. So a row that names a package which makes the name
only under a condition, or a package's script that makes a name no row
gives, stops every build that installs the package, with the name -- and
the list is what is written again (above). Memberships are not in the
tables: a Debian account's are its package's until the script reads them.
