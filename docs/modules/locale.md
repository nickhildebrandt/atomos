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

- `locale:/etc/default/locale` — file contains `LANG=<default>`.
- `locale:locale-a/<name>` (one per generated entry) — `locale -a`
  output contains a line matching `<name>` case-insensitively
  (libc renders `de_DE.UTF-8` as `de_DE.utf8` so the assertion
  matches the prefix only, accepting both forms).

## See also

- [keyboard](keyboard.md) — separate concern; locale governs
  language and character classification, keyboard governs key bindings.
- [timezone](timezone.md) — locale `LC_TIME` interacts with the
  timezone for date / time formatting.
