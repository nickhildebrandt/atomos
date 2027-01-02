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
| `package-accounts.tab` | The accounts and groups packages create when they are installed — `postgres`, `redis`, `unbound`, `docker` — **by name**, with the packages that create each | Written by `package-accounts.py` from the archive's own files |

The second list has no ids, because a package's account has none until it is
installed: one is taken from 100 to 999 then, and it differs between machines.
The build resolves the name in the image.

## What the check step does with them

- A file's `owner` or `group`, and every group a person joins, has to be a name
  the configuration's own accounts bring, a group of the project's own a role
  names that a person joins, which the `users` module makes, or one on either
  list. Any other is refused with the names nearest it — `postgress`:
  `postgres` is a user Debian has — before anything is fetched.
- A person declared under a name base-passwd uses is refused, with the id
  base-passwd gives it: the account module would find the name taken.
- A name a package creates passes. Whether the package is installed — perhaps as
  somebody else's dependency — is not something a check without the archive can
  know. The build finds out in the image, and when the account is not there it
  refuses with the package that would have made it: `postgresql-common` creates
  it when it is installed, and nothing installed it.

## What the build holds the image to

Before anything is packed, the build holds the finished image's
`/etc/passwd` and `/etc/group` to what its composition derives
([decision 0264](../decisions/0264-one-composition-model-for-everything-an-image-ships.md),
roadmap M15.108), in both directions: every account and group in them is one
it derives, and every one it derives is in them.

- **The base's**, by how it was laid, as the build's own record of it says
  (`atomos_modulekit::base::Laid`, noted by the step that lays the base and
  kept with the step's result in the cache), never as the image's content
  suggests. A build no step of which laid a base is refused: nothing says
  what it fixes. A base laid from Debian's packages fixes
  base-passwd's, by its table. A base laid from the line's recipes fixes
  what its recipes' sysusers.d(5) files declare ([the
  recipes](recipes.md), "The base laid from the recipes"): a name they do
  not declare is refused, one they declare and the image lacks is missing,
  naming the recipe that declares it, and one with another id is refused
  naming the file that gives the id. Each recipe is a package atomos
  builds, `component:local:<name>@<version>`, spelled in the line's own
  grammar, and each name the package of the recipe that declares it.
- **Debian's**: base-passwd's, and each name the packages' list gives a
  package the image installs -- on either base, so that a package laid from
  Debian on a base laid from the recipes keeps its names. A name one of whose
  makers is installed is there; one none of whose makers is installed is not
  -- a package whose scripts made a name its row does not give, or a list of
  an older release, stops the build here rather than shipping an account
  nobody looked at.
- **The configuration's**: each account `users` declares, with the group of
  its own name, and each group of the project's own a role names that `users`
  makes where a person joins it; and each membership `users.groups` declares
  is there, and no other. And what the project's own services are given
  (`atomos_config::accounts::of_services`): each service's account, with
  the group of its own name, and each group alone atomos gives the devices
  they are granted, `atomos-gpio` and `atomos-microphone` -- declared by the
  file's `services` as `users` declares accounts, and made by the
  [`services`](../modules/services.md) module from that declaration alone.
- **atomos's own**: the service accounts its modules make, each listed once
  with the module that makes it (`atomos_config::accounts::ATOMOS`, and the
  hub's numbered receiving accounts), with the group of its own name, where
  that module ran in the build.

Each name is one line of its file, whatever a second line says: the C
library answers the first, and a tool the last, so a second `ada` with uid 0
is a second root under a name the configuration declares. The base's
names keep the ids that fix them -- base-passwd's table, `root` 0 and
`sudo` 27, or the recipes' declarations, `kvm` 18 and `systemd-resolve` 127
-- and no other name holds one of those ids. A line that is no entry of its file is
refused by its number, since the C library reads past it.

A declared account under a name Debian's list gives a package the image
installs, or one the base laid from the recipes fixes, is refused there too:
the module needs that account, and declares no second one
(C-COMPOSITION-8).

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
