# hostname

Sets the system hostname by writing `/etc/hostname` and ensuring the
matching `127.0.0.1 localhost` and `127.0.1.1 <name>` entries exist in
`/etc/hosts`. This mirrors what Debian's installer produces.

The hostname module is auto-injected into every plan when the YAML
does not list one explicitly; the auto-injected entry derives a safe
hostname from the build's `name` field
(see `config.SanitizeHostname`).

## Parameters

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `hostname` | `string` | — | Required. RFC 1123 short hostname (1–63 chars; lowercase letters, digits, hyphens; no leading or trailing hyphen). |

## Example

```yaml
- id: host
  module: hostname
  with: {hostname: edge-gateway-01}
```

## Auto-derived tests

- `hostname:/etc/hostname` — file equals `<name>\n`.
- `hostname:/etc/hosts/loopback` — `/etc/hosts` contains `127.0.0.1\tlocalhost`.
- `hostname:/etc/hosts/alias` — `/etc/hosts` contains `127.0.1.1\t<name>`.
- `hostname:running` — running `hostname` command outputs `<name>`.

## See also

- `internal/config/step_defaults.go` — auto-injection logic; explains
  how `name: My Build` becomes `my-build` as the default hostname.
