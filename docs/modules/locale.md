# locale

## Summary

What language the machine speaks. `/etc/locale.conf` is the one place the
locale is written, because it is what systemd reads and therefore what every
service inherits. Debian has a second place, `/etc/default/locale`, which the
PAM stacks Debian ships read at a session's start (`login`'s, polkit's) — so
the module makes it a **link to the first**: one file, two names. For any
locale other than `C.UTF-8` it also writes `/etc/locale.gen`, the declaration
that the image should have that locale compiled, and installs the `locales`
package, whose maintainer script compiles what that file lists. And on every
image it writes the **command line's locale**: a command-line session speaks
English whatever this field says (below).

**Whose language** ([decision 0413](../decisions/0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md)): this module
writes the machine's language, which services, the login screen, the
kiosk and persons without a language of their own speak. A person's own
language and region are the person's (`language:` and `region:` on a
person, or Identity's), handed by the login daemon to that person's
desktop session -- built by 04-personlanguage, not by this module. Once
0282's layout is built (M3.180) the machine's language is the
installation's choice among the project's `languages` and `regions`, every
one of them compiled into the image.

**The command line's locale** (0413 point 6; the owner's
D-20261227-1936-3, its formats by D-20261229-2100-4): a command-line
session -- an SSH login, `run0`'s session, the shell the Console starts --
runs with `LANG=C.UTF-8` and no `LC_*` and no `LANGUAGE`, of the
machine's or of a person's: every program in it, the C library's own
errors and bash among them, speaks English, and writes dates, numbers and
money as English does, in UTF-8. It is set once, where each session
arises, after every other writer of its environment:

- **An SSH login and `run0`'s session**, by PAM: the last line of their
  session stacks, `session required pam_env.so readenv=0 user_readenv=0
  conffile=/etc/security/command-line-locale.conf`, after pam_systemd
  (which sets `LANG` from a person's record) and after what the session
  was handed -- `run0`'s, the service manager's environment, the machine's
  `/etc/locale.conf` in it. The file sets `LANG` and takes every other
  locale variable away. pam_env takes a variable away only where the
  session holds it, and fails the session where it does not (`PAM_ABORT`,
  Linux-PAM 1.7.0, measured on Debian 13), so each is set first and then
  taken away. This module writes the file and `run0`'s stack,
  `/etc/pam.d/systemd-run0` -- Debian ships none, and `run0`'s sessions
  took `other`'s includes, which the stack keeps; the [ssh](ssh.md) module
  writes sshd's, Debian's line for line but for its read of
  `/etc/default/locale`, which served nothing once the command line's
  locale came after it.
- **The Console's shell**, by its host: the shell's unit gets
  `LANG=C.UTF-8` in its `Environment=` and every other locale variable in
  its `UnsetEnvironment=`, which systemd applies last.

A program a person starts from the Console's shell is in that locale too;
its window in the person's language is the launcher's start, 0413 point
6, built by 04-personlanguage. **Until then that window is English**
(written 2026-12-31, the review of commandlinelocale, finding 1): a program
that is not yet running when the shell starts it opens its first window in
the shell's `C.UTF-8`. On a machine whose language is German, before this
change, it took the service manager's `LANG` and opened German. That is a
step back, accepted until 04-personlanguage's start, a condition of 1.0
(the coordinator's ruling of 2027-01-01; nothing interim is built). Its
claim covers both cases: the person's own language, and the machine's for
a person without one.

`run0`'s and sshd's stacks are written only over what atomos knows. The
ssh module refuses the build where the package's `/etc/pam.d/sshd` is not
Debian's text it is made from, or where a stack stands in
`/usr/lib/pam.d/sshd`. This module refuses it where a package ships
`run0`'s own stack in `/etc/pam.d` or `/usr/lib/pam.d`. Either would
otherwise lose the package's lines unseen (the review of
commandlinelocale, finding 3). Debian ships none, but atomos's own base
line does: its systemd recipe
(`crates/atomos-base-line/data/recipes/systemd.yaml`) lays upstream's
`/usr/lib/pam.d/systemd-run0` into layer zero (decision 0300, M24.3). The
first image whose root is laid from the recipes meets that refusal on
every machine, whatever its locale, until upstream's lines are taken into
atomos's stack before its last line. 06-firstimageboot was told so on
2026-12-31.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `locale` | string | none: a choice | yes | `language_TERRITORY.UTF-8` — `de_DE.UTF-8`, `en_GB.UTF-8` — or `C.UTF-8`, with an optional modifier last, as glibc writes it: `sr_RS.UTF-8@latin`. The codeset is required and must be UTF-8, spelt so — `utf8` is refused with its right spelling, since `C.utf8` is not the `C.UTF-8` every image carries compiled and would install a package to compile it again; the part before it is letters, digits and `_`. `C.UTF-8` is recommended, the same messages and formats on every machine and in every log; a person's language where a desktop session is configured ([decision 0100](../decisions/0100-no-implicit-choices.md)). |

What it writes, for `locale: de_DE.UTF-8`:

| Path | Contents | Read by |
| --- | --- | --- |
| `/etc/locale.conf` | `LANG=de_DE.UTF-8`, below the system-file header | systemd, and so every service |
| `/etc/default/locale` | A relative link, `../locale.conf` | the PAM stacks Debian ships, `login`'s and polkit's |
| `/etc/security/command-line-locale.conf` | `LANG OVERRIDE=C.UTF-8`, then each of `LANGUAGE`, `LC_ALL` and the twelve categories set and taken away, below the system-file header -- on every image, whatever the locale | pam_env, the last session line of sshd's and `run0`'s stacks |
| `/etc/pam.d/systemd-run0` | Debian's `common-auth`, `common-account` and `common-session`, then the command line's locale -- on every image | PAM, for `run0`'s sessions |
| `/etc/locale.gen` | `de_DE.UTF-8 UTF-8` | `locale-gen`, run by the `locales` package when it is installed — the locale and its charset separately, which is the format it wants. The package rewrites the file in its own layout afterwards, which the module declares as expected |

`C.UTF-8` gets no `locale.gen`: every image carries it compiled already. It
is not built into the C library -- glibc added it in 2.35 as a locale that
"must be installed" -- but laid as files in `/usr/lib/locale/C.utf8`: on a
Debian image by Debian's `libc-bin`, on the base line's by glibc's own
recipe, whose pass in the toolchain compiles it with the library's own
`localedef` ([the toolchain](../build/toolchain.md#the-passes); roadmap
M24.94). Debian's list of the locales `locale-gen` can build names it too,
so listing it in `locale.gen` would compile a second copy into the archive
and cost the `locales` package for nothing.

## Prerequisites

[`system-file`](system-file.md), through which the files and the link are made,
and [`apt`](apt.md), through which `locales` is installed for any locale other
than `C.UTF-8` — after the configuration's own [`packages`](packages.md), as
every module that installs something of its own is.

## Declared ports

None.

## Hardening

Nothing to harden. Two files are deliberately **not** two files: a machine with
both as separate files has a locale for its services and another for its
people, and one of them is the one somebody forgets to change
([§11c](../../CONTRIBUTING.md#11c-the-home-zone-one-place-per-thing)). The link
is relative and one component up, so it is the same file under both names
however the tree is mounted.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `system:locale/file` | L1 | `/etc/locale.conf` contains `LANG=<locale>` | That the file says it |
| `system:locale/single` | L1 | `/etc/default/locale` is a link ending in `locale.conf` | That there is one place and not two |
| `system:locale/live` | L3 | `sh -c 'echo $LANG'` prints the locale | The setting reached a process on the running machine |
| `system:locale/compiled` | L2 | `locale -a` lists it, under the C library's spelling (`de_DE.utf8`) | The C library has the locale, rather than falling back from it to C |
| `system:locale/command_line/environment` | L3 | `locale` in `run0`'s session says `LANG=C.UTF-8` and every other variable that chooses a locale unset; broken by the machine's locale put into `LC_MESSAGES` after the file | The command line's locale is the last writer of a command-line session's environment |
| `system:locale/command_line/messages` | L3 | Where the machine's language is not English: `ls /nonexistent` in `run0`'s session fails, and says coreutils' and the C library's error in English on its standard error; broken as the environment's | A foreign program's messages are English where the machine has its own words |
| `system:locale/command_line/numbers` | L3 | Where the machine's language is not English: `/usr/bin/printf '[%.1f]' 3.5` in `run0`'s session says `[3.5]`; broken by the machine's locale put into `LC_NUMERIC` | Numbers are written as English writes them |
| `system:locale/command_line/dates` | L3 | Where the machine's language is not English: `date -u -d @0 '+[%A %B]'` in `run0`'s session says `[Thursday January]`; broken by the machine's locale put into `LC_TIME` | The names of days and months are English too |

A German machine's scenario (`crates/atomos-cli/tests/qemu/command_line.rs`)
asks the same of a person's SSH login and root's, of `run0`'s session as
root and as a person, and of bash's last word on a terminal, with the
claims' breakers run by root; the German desktop session's
(`a_german_desktop_session_s_toolkit_speaks_german`) asks it of the
Console's shell, while a unit of the person's session answers in German.

The module's own tests (`crates/atomos-modules/tests/settings.rs`) are L1:
`locale.conf` says `LANG=…`, `/etc/default/locale` is the link `../locale.conf`,
a locale that has to be compiled is declared in `locale.gen` as
`<locale> UTF-8` and brings the `locales` package, and `C.UTF-8` brings neither;
the command line's file and `run0`'s stack are the same whatever the locale;
and a stack of `run0`'s own that a package ships, in `/etc/pam.d` or
`/usr/lib/pam.d`, refuses the build, while atomos's own already there does
not.

**The program that reads it** ([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)):
`the_c_library_compiles_and_reads_the_locale_the_files_name` compiles what
`/etc/locale.gen` lists with the C library's own `localedef`, from the build
machine's locale sources, and asks `locale` under the `LANG` that
`/etc/locale.conf` sets for the currency: `€` for `de_DE.UTF-8`, `R$` for
`pt_BR.UTF-8`. The `mechanism` stage runs it.

## Pitfalls

**A modifier goes last.** glibc spells a locale with a modifier
`sr_RS.UTF-8@latin`; in the other order it names a locale nobody has, and
everything quietly falls back to C — the build machine's own glibc did exactly
that when it was tried. The check step refuses that order and spells the right
one:

```yaml refused locale
# gw01.atomos.yaml
locale: sr_RS@latin.UTF-8
```

**A locale other than `C.UTF-8` is a package.** Compiling it is `locale-gen`'s
work, which this module may not run itself (Q-031); the `locales` package runs
it from its maintainer script when the package module installs it. So such a
locale costs the `locales` package and the compiled archive in the image, and a
build needs the sandbox for it.

**UTF-8 or nothing.** A codeset is required and it has to be UTF-8:

```yaml refused locale
# gw01.atomos.yaml
locale: de_DE.ISO-8859-1
```

```yaml refused locale
# gw01.atomos.yaml
locale: de_DE
```

**Copying `/etc/locale.conf` in with `files`** is refused: two writers for one
file.

**The radio's country is its site's, not the locale's.** A language is a
person's, not where a radio is: the site's `country` decides it, or else its
timezone where one country alone keeps it, and a radio at a site that neither
settles is refused until the site writes its `country` (Q-518,
[which country the radio is in](../schema/README.md#which-country-the-radio-is-in)).

## Example

The minimum, a machine's file that says nothing: `C.UTF-8`, and no
`locale.gen`.

```yaml
# gw01.atomos.yaml
```

A machine for German speakers:

```yaml
# gw01.atomos.yaml
keyboard: de
locale: de_DE.UTF-8
```

## See also

- [keyboard](keyboard.md) — the same arrangement, one file under two names, for the keys
- [timezone](timezone.md), [hostname](hostname.md) — the rest of the machine's identity fields
- [system-file](system-file.md) — through which the files and the link are made
- [Q-031](../QUESTIONS.md) — where running a program during the build was settled
