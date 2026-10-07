# The accounts Debian makes

A configuration names accounts it does not declare: a copied file belongs to
`www-data`, a person joins `audio`, a file belongs to `postgres` because the
configuration installs PostgreSQL. The check step has to know which names an
image will have without building it, and without asking the build machine —
which is somebody else's Debian, or no Debian at all (Q-090). So atomos carries
two lists of its own, in
[`crates/atomos-config/data`](../../crates/atomos-config/data/):

| List | What it holds | Where it comes from |
| --- | --- | --- |
| `base-passwd/passwd.master`, `group.master` | The accounts and groups every Debian image starts with, **with their ids**: `www-data` is 33, `_apt` 42, `audio` 29 | base-passwd's own two files, copied whole |
| `package-accounts.tab` | The accounts and groups packages create when they are installed — `postgres`, `redis`, `_chrony`, `docker` — **by name**, with the packages that create each | Written by `package-accounts.py` from the archive's own files |

The second list has no ids, because a package's account has none until it is
installed: one is taken from 100 to 999 then, and it differs between machines.
The build resolves the name in the image.

## What the check step does with them

- A file's `owner` or `group`, and every group a person joins, has to be a name
  the configuration's own accounts bring, or one on either list. Any other is
  refused with the names nearest it — `postgress`: `postgres` is a user Debian
  has — before anything is fetched.
- A person declared under a name base-passwd uses is refused, with the id
  base-passwd gives it: the account module would find the name taken.
- A name a package creates passes. Whether the package is installed — perhaps as
  somebody else's dependency — is not something a check without the archive can
  know. The build finds out in the image, and when the account is not there it
  refuses with the package that would have made it: `postgresql-common` creates
  it when it is installed, and nothing installed it.

## How the packages' list is made

`python3 package-accounts.py trixie > package-accounts.tab`, with the network,
about 120 MB of downloads and a minute. It reads only what the archive
publishes:

1. Every package that depends or pre-depends on what creates accounts —
   `adduser`, `passwd`, the `sysusers` implementations — from the package
   indexes. A maintainer script has to declare what it runs.
2. Every package that ships a `sysusers.d` file, from the `Contents` indexes.
3. Each one's maintainer scripts, from the control part of its `.deb` — fetched
   with a range request, not the whole package — and its `sysusers.d` files.

Shell is read rather than parsed: a command's last operand is the name, simple
assignments in the same scripts are substituted, and the few scripts that take
their account's name from debconf or a configuration file are named in the
script by hand, each with the default it falls back to. A name no rule reads
stops the script, so a new pattern is noticed rather than dropped. For trixie:
711 packages read, 548 names that are not base-passwd's.

A package that creates an account without declaring what it runs is not found;
nor is one whose account's name only debconf knows. The build's own refusal is
what holds for those.

## When the release changes

- An oracle in the `mechanism` stage holds the base-passwd copies against the
  build machine's own, and the packages' list against the release the build
  machine is: a list of an older release says to run the script again.
- A build whose image is another release than the list says so as a warning:
  an account a package of the new release creates may be refused by the check
  step, and one it no longer creates let through to the build.
