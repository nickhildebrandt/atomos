# locale

Generates UTF-8 locales and sets the system default. The module
writes `/etc/locale.gen` and `/etc/default/locale`, then runs
`locale-gen` to compile the requested locales into glibc's binary
format.

## Parameters

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `generate` | `[]string` | — | Required. One entry per locale, in `locale.gen` form: `"de_DE.UTF-8 UTF-8"`. |
| `default` | `string` | — | Required. Goes into `/etc/default/locale` as `LANG=<value>`. |

## Example

```yaml
- id: lang
  module: locale
  with:
    generate:
      - "en_US.UTF-8 UTF-8"
      - "de_DE.UTF-8 UTF-8"
    default: en_US.UTF-8
```

The module auto-injects with `["en_US.UTF-8 UTF-8"]` and
`default: en_US.UTF-8` when the YAML omits it.

## Auto-derived tests

**What is verified:** the requested locales are actually generated
into glibc's binary store and the default takes effect when a shell
queries it — not just that the source files were written.

- `locale:/etc/default/locale` (level 1) — file contains `LANG=<default>`.
- `locale:locale-a/<name>` (level 2, one per generated entry) —
  `locale -a` output contains a line matching `<name>`
  case-insensitively. `locale -a` reads glibc's compiled archive,
  so this catches a `locale-gen` failure that the file check would
  miss. (libc renders `de_DE.UTF-8` as `de_DE.utf8`; the assertion
  accepts both forms.)

## See also

- [keyboard](keyboard.md) — separate concern; locale governs
  language and character classification, keyboard governs key bindings.
- [timezone](timezone.md) — locale `LC_TIME` interacts with the
  timezone for date / time formatting.
