# timezone

Sets the system timezone by writing `/etc/timezone`, replacing
`/etc/localtime` with a symlink to the appropriate zoneinfo file, and
running `dpkg-reconfigure tzdata` so post-install hooks bake the
change into the rootfs.

The module pulls in `tzdata` if it is not already installed.

## Parameters

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `timezone` | `string` | — | Required. Zone name like `Europe/Berlin`, `America/New_York`, `UTC`. Must not be a path or contain `..`. |

## Example

```yaml
- id: tz
  module: timezone
  with: {timezone: Europe/Berlin}
```

The module auto-injects with `timezone: Etc/UTC` when the YAML omits
it.

## Auto-derived tests

**What is verified:** the system's timezone setting is `<zone>` —
covered at level 1 only because `/etc/timezone` and the
`/etc/localtime` symlink ARE the canonical state in Debian
(everything from `date` to libc reads them directly). A level-3
`date +%Z` check is opt-in via `module: tests`, see below.

- `timezone:/etc/timezone` (level 1) — file equals `<zone>\n`.
- `timezone:/etc/localtime` (level 1) — symlink target equals
  `/usr/share/zoneinfo/<zone>`.

Atomos does **not** auto-assert on `date +%Z` output: the expected
abbreviation is config-specific (`CET`/`CEST` for Berlin, `EST`/`EDT`
for New_York, single-letter codes for some zones) and would require a
per-zone table to remain sound. For "the live timezone abbreviation
matches expectation", use a manual [tests](tests.md) check:

```yaml
- module: tests
  with:
    checks:
      - name: tz is CET or CEST
        check: command
        argv: [date, +%Z]
        stdoutMatches: '^(CET|CEST)$'
```
