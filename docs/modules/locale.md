# locale

## Summary

What language the machine speaks. `/etc/locale.conf` is the one place the
locale is written, because it is what systemd reads and therefore what every
service inherits. Debian has a second place, `/etc/default/locale`, which PAM
reads when somebody logs in — so the module makes it a **link to the first**:
one file, two names. For any locale other than `C.UTF-8` it also writes
`/etc/locale.gen`, the declaration that the image should have that locale
compiled.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `system.locale` | string | `C.UTF-8` | no | `language_TERRITORY.UTF-8` — `de_DE.UTF-8`, `en_GB.UTF-8` — or `C.UTF-8`. The codeset is required and must be UTF-8; the part before it is letters, digits, `_` and `@` |

What it writes, for `locale: de_DE.UTF-8`:

| Path | Contents | Read by |
| --- | --- | --- |
| `/etc/locale.conf` | `LANG=de_DE.UTF-8`, below the system-file header | systemd, and so every service |
| `/etc/default/locale` | A relative link, `../locale.conf` | PAM, at login |
| `/etc/locale.gen` | `de_DE.UTF-8 UTF-8` | `locale-gen` — the locale and its charset separately, which is the format it wants |

`C.UTF-8` gets no `locale.gen`. It is built into the C library and has nothing
to generate, and asking for it there would be asking for a locale that is not
in the list of ones that can be built.

## Prerequisites

[`system-file`](system-file.md), through which the files and the link are made.
Nothing is installed.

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
| `system:locale/live` | L3 | `sh -c 'echo $LANG'` prints the locale | The setting reached a process on the running machine. It asks the environment, not the C library: it says nothing about whether the locale is compiled |

The module's own tests (`crates/atomos-modules/tests/settings.rs`) are L1:
`locale.conf` says `LANG=…`, `/etc/default/locale` is the link `../locale.conf`,
a locale that has to be compiled is declared in `locale.gen` as
`<locale> UTF-8`, and `C.UTF-8` is not declared there at all.

## Pitfalls

**Declared is not compiled.** `/etc/locale.gen` says which locale the image
should have; compiling it is `locale-gen`'s work, and that is a program this
module does not run. Nothing in the standard library installs `locales` or runs
`locale-gen` today. So for any locale other than `C.UTF-8`, `LANG` names a
locale the C library may not have — and `system:locale/live` still holds,
because it reads the variable rather than the locale.

**UTF-8 or nothing.** A codeset is required and it has to be UTF-8:

```yaml refused
schema: 2
name: gw
system:
  locale: de_DE.ISO-8859-1
```

```yaml refused
schema: 2
name: gw
system:
  locale: de_DE
```

**Copying `/etc/locale.conf` in with `files`** is refused: two writers for one
file.

**The locale may decide the radio's country.** When neither `system.country`
nor the timezone names a single country, the territory of the locale does:
`de_CH.UTF-8` with the default `UTC` is Switzerland
([which country the radio is in](../schema/README.md#which-country-the-radio-is-in)).

## Example

The minimum: `C.UTF-8`, and no `locale.gen`.

```yaml
schema: 2
name: gw
```

A machine for German speakers:

```yaml
schema: 2
name: office_gateway
system:
  hostname: gw01
  timezone: Europe/Berlin
  keyboard: de
  locale: de_DE.UTF-8
```

## See also

- [keyboard](keyboard.md) — the same arrangement, one file under two names, for the keys
- [timezone](timezone.md), [hostname](hostname.md) — the rest of the `system` block
- [system-file](system-file.md) — through which the files and the link are made
- [Q-031](../QUESTIONS.md) — where running a program during the build was settled
