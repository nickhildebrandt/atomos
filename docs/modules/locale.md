# locale

## Summary

What language the machine speaks. `/etc/locale.conf` is the one place the
locale is written, because it is what systemd reads and therefore what every
service inherits. Debian has a second place, `/etc/default/locale`, which PAM
reads when somebody logs in — so the module makes it a **link to the first**:
one file, two names. For any locale other than `C.UTF-8` it also writes
`/etc/locale.gen`, the declaration that the image should have that locale
compiled, and installs the `locales` package, whose maintainer script compiles
what that file lists.

**Whose language** ([decision 0413](../decisions/0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md)): this module
writes the machine's language, which services, the login screen, the
kiosk and persons without a language of their own speak. A person's own
language and region are the person's (`language:` and `region:` on a
person, or Identity's), handed by the login daemon to that person's
sessions, the desktop's and the command line's alike -- built by
04-personlanguage, not by this module. A command-line session's messages
are English whatever this file says, its dates, numbers and sorting the
person's (0413 points 2 and 6). This file serves a person without a
language and region of their own: PAM's read of `/etc/default/locale` at
an SSH login, described above, comes before pam_systemd, which then sets
the person's own values from their record, and the session's messages
category is set to `C.UTF-8` after both; 04-commandlinelocale moves that
read and sets the messages category. Until it is built, Debian's sshd
stack reads the file after pam_systemd, so an SSH login takes the
machine's locale whole. Once 0282's layout is built (M3.180) the machine's language
is the installation's choice among the project's `languages` and
`regions`, every one of them compiled into the image.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `locale` | string | none: a choice | yes | `language_TERRITORY.UTF-8` — `de_DE.UTF-8`, `en_GB.UTF-8` — or `C.UTF-8`, with an optional modifier last, as glibc writes it: `sr_RS.UTF-8@latin`. The codeset is required and must be UTF-8, spelt so — `utf8` is refused with its right spelling, since `C.utf8` is not the `C.UTF-8` every image carries compiled and would install a package to compile it again; the part before it is letters, digits and `_`. `C.UTF-8` is recommended, the same messages and formats on every machine and in every log; a person's language where a desktop session is configured ([decision 0100](../decisions/0100-no-implicit-choices.md)). |

What it writes, for `locale: de_DE.UTF-8`:

| Path | Contents | Read by |
| --- | --- | --- |
| `/etc/locale.conf` | `LANG=de_DE.UTF-8`, below the system-file header | systemd, and so every service |
| `/etc/default/locale` | A relative link, `../locale.conf` | PAM, at login |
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

The module's own tests (`crates/atomos-modules/tests/settings.rs`) are L1:
`locale.conf` says `LANG=…`, `/etc/default/locale` is the link `../locale.conf`,
a locale that has to be compiled is declared in `locale.gen` as
`<locale> UTF-8` and brings the `locales` package, and `C.UTF-8` brings neither.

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
