# aosh

## Summary

The atomos Shell, `aosh`, on every image, whatever its configuration: the
standard interactive shell of every machine atomos builds (D-20261223-0301,
roadmap M24.47), so that an administrator at the console or over SSH finds
one command line, the same on a router, a kiosk, a server and a desktop.
This module runs on every machine and names the program; it plans no step
and writes no file.

What it leaves to others:

- **The program and its trees are laid by the build**, where atomos's one
  table of programs places them: the program at `/usr/bin/aosh`, which every
  account may run, the language's data -- its functions, completions and
  themes, and the language's own `config.fish` -- at `/usr/share/aosh`, and
  the system's configuration at `/etc/aosh`. The engine lays every program a
  module runs, and the trees it carries below their places, as it lays every
  program of atomos's own.
- **Who logs in with the Shell is the [account](account.md) module's**, and
  so is the list of login shells, `/etc/shells` (D-20261230-0857-12): this
  module names no account.
- **The libraries the program links** -- PCRE2's 32-bit library, for the
  language's regular expressions -- are decided by 03-aoshu4b
  (D-20261231-0550): until then the module asks for no package.

The Shell reads the system's configuration from `/etc/aosh` and the
language's data from `/usr/share/aosh` (REQ-SHELL-291). It names the vendor
directories of functions, completions and configuration snippets by the
absolute entries of `XDG_DATA_DIRS` alone, a relative or empty entry naming
none, and by `/usr/local/share/aosh` and `/usr/share/aosh` where no entry is
absolute or the variable is empty (REQ-SHELL-498).

## Parameters

None, and there will not be one
([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)):
every image carries the Shell. A person's own configuration is in their home,
in `aosh` below `$XDG_CONFIG_HOME` (REQ-SHELL-294), not in the machine's.

## Prerequisites

None. The module calls no other: the program is laid by the build from the
table of programs, and the accounts are the [account](account.md) module's.

## Declared ports

None: the Shell listens on nothing.

## Hardening

The program is held with mode `0755`, root's, which every account may run;
every file of its trees is root's and `0644`, everybody's to read and root's
alone to change, as a package's data and configuration are. The Shell
reads none of fish's places -- `/etc/fish`, `/usr/share/fish`,
`/usr/local/share/fish`, nor a person's `~/.config/fish` -- so that a file
left there by another program configures nothing (REQ-SHELL-295); and a
relative or empty entry of `XDG_DATA_DIRS` names no vendor directory, so
that the directory a person stands in loads no function (REQ-SHELL-498).

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `aosh:version` | L3 | `/usr/bin/aosh --version` says a line beginning `aosh <version> (`, atomos's version | The program is there, starts and says the release it is, as every program of atomos says it (REQ-SHELL-191). Broken by coreutils' `true` bound over the program, which says its own version |
| `aosh:language` | L3 | `aosh -c 'echo $__fish_data_dir; status list-files config.fish'` says `/usr/share/aosh` and `config.fish`, a line each | The Shell names the language's data directory where the build laid it, and reads the files there (REQ-SHELL-291, REQ-SHELL-403, REQ-SHELL-126). Broken by the tree moved aside: the Shell lists no file and warns that it cannot read `config.fish` (REQ-SHELL-296) |
| `aosh:own_places` | L3 | `test`, in the Shell, that its configuration's place is `/etc/aosh` and its data's `/usr/share/aosh`, and its `string match` finding no place below a directory of fish's among those it looks for functions and completions in | The system's configuration place and the function and completion paths are the Shell's own, none of fish's (REQ-SHELL-295 for those alone; REQ-SHELL-403, REQ-SHELL-147). A person's places, and the history and universal variables, are held by the Shell's own tests, not by a claim of the machine. The claim asks where the Shell reads, not whether a place of fish's is on the machine: a Debian package the configuration installs may lay one, which the Shell never reads. Broken by the language's `config.fish` bound over with a copy that adds `/usr/share/fish/functions` to where the Shell looks for functions |

The three are made about every image, from no field ("from aosh (default)").
The regular expressions of the language are claimed once the library they
link is on the image (03-aoshu4b).

The module's own tests (`crates/atomos-modules/tests/aosh.rs`) are L1: every
configuration there is to derive from holds the Shell among the programs its
build lays, by this module alone, which writes nothing, needs no module and
asks for no package.

## Pitfalls

**There is no block to turn it off**, and writing one is an unknown field:

```yaml refused syntax
# gw01.atomos.yaml
aosh: false
```

**The library the Shell links waits for 03-aoshu4b.** The build lays every
program a module runs held to the image's own libraries, or stops naming the
one missing ([decision 0039](../decisions/0039-linked-against-debian.md)).
This module installs none, so until 03-aoshu4b gives every image PCRE2's
32-bit library, a build whose packages bring none stops at the Shell; the
Shell's line lands after that block.

## Example

Every image, including the smallest:

```yaml
# gw01.atomos.yaml
```

## See also

- [account](account.md) -- who logs in with the Shell, and the list of login
  shells
- [what every image has](../build/what-every-image-has.md)
- [The Shell's specification](../specification/shell.md)
