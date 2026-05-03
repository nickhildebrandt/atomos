# users

Manages local groups, user accounts, and the root password inside the
rootfs. The module is idempotent: groups and users that already exist
at the requested settings are left untouched, partial matches (e.g.
user exists but lacks a group membership) are corrected, and missing
accounts are created.

The module shells out to the standard `groupadd`, `useradd`,
`usermod`, and `chpasswd` tools inside the chroot — they are part of
the `passwd` package which is included in every Debian base image, so
no extra apt install is required.

## Parameters

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `groups` | `[]Group` | `[]` | Local groups to ensure. |
| `users` | `[]User` | `[]` | User accounts to ensure. |
| `rootPassword` | `string` | `""` | When set, sets root's password via `chpasswd`. |

At least one of these three must be non-empty.

### Group

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | `string` | — | Required. |
| `gid` | `int` | (system-picked) | Pin a numeric GID. |
| `system` | `bool` | `false` | Create a system group. |

### User

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | `string` | — | Required. May not be `root` (use `rootPassword` instead). |
| `password` | `string` | `""` | Plaintext or pre-hashed (`$id$salt$hash`). |
| `uid` | `int` | (system-picked) | Pin a numeric UID. |
| `groups` | `[]string` | `[]` | Supplementary groups (merged via `usermod -aG`). |
| `home` | `string` | `/home/<name>` | Override home directory. |
| `shell` | `string` | `/bin/bash` | Override login shell. |
| `noCreateHome` | `bool` | `false` | Do not create the home directory. |
| `system` | `bool` | `false` | Create a system account (no home by default). |

## Example

```yaml
- id: accounts
  module: users
  with:
    rootPassword: $6$saltA$LUWbuWYKj4NL9R...   # /etc/shadow-style
    groups:
      - {name: docker, gid: 999}
    users:
      - name: nick
        uid: 1000
        groups: [sudo, docker]
        password: secret123
        shell: /bin/zsh
```

Plaintext passwords are hashed by `chpasswd` using the system's
default scheme. Pre-hashed entries (lines beginning with `$<id>$...`
and containing at least three `$` separators) are forwarded with
`chpasswd -e` so the verbatim hash lands in `/etc/shadow`.

## Auto-derived tests

For each group:

- `users:group/<name>` — `getent group <name>` succeeds; if `gid` is
  pinned, the output contains `:<gid>:`.

For each user:

- `users:passwd/<name>` — `getent passwd <name>` succeeds; if `uid`
  is pinned, the output contains `:<uid>:`.
- `users:shell/<name>` — `getent passwd <name>` output contains the
  configured shell (or `/bin/bash` if unset).
- `users:groups/<name>/<group>` — `id -nG <name>` lists the group.
- `users:password/<name>` (only when `password` is set) — `getent
  shadow <name>` reports a non-empty hash field (rejects `!`, `*`,
  empty).

For root:

- `users:password/root` (only when `rootPassword` is set) — same
  shadow-hash assertion against `getent shadow root`.

## See also

- [systemd-units](systemd-units.md) — for service accounts created
  by package postinst scripts; the systemd-units enable/disable
  workflow is the right place for "this daemon's user must exist
  with a particular shell" assertions.
