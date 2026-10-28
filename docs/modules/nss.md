# nss

## Summary

The accounts systemd makes up, found by name, on every image (Q-232). A
service that names no account of its own runs as one systemd makes up for it
while it runs — `DynamicUser=` — and without systemd's module of the name
service switch nothing on the machine can say its name: PostgreSQL, which
asks it to know who an [app](apps.md) reaching it by peer is, and `ps` and the
journal, which show a number where a name was. This module installs Debian's
`libnss-systemd`, which writes itself into `/etc/nsswitch.conf` when it is
installed, on every image, as one step.

A module of its own rather than a step of [`account`](account.md)'s: that one
is called by every module that makes an account, and each of them would then
reach the package module and be built as one that installs.

## Parameters

None, and there will not be one
([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)): an
account nothing can name is one nothing can say who it is.

## Prerequisites

[`apt`](apt.md): the package is installed through the package module like
every other ([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)).

## Declared ports

None: the name service switch is a library every program loads, and asks
systemd over a Unix socket.

## Hardening

The package is Debian's, as shipped
([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)), and its
script writes `systemd` into the `passwd`, `group` and `shadow` lines of
`/etc/nsswitch.conf` behind `files`: an account in `/etc/passwd` is found
there first, and one systemd made up only where the file has none of its name.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `nss:installed` | L2 | `dpkg-query` says `libnss-systemd` is installed | The package is there. Broken by marking it removed in dpkg's status |
| `nss:asked` | L2 | The `passwd:` line of `/etc/nsswitch.conf` names `systemd` | The machine asks it. Broken by taking the word out of the line, and the file put back as it was |

Both are made about every image, from no field ("from nss (default)"). That a
made-up account is found by name on the running machine is asked where there
is one: an app with database access names its own,
[`apps:named/<app>`](apps.md#tests).

## Pitfalls

**There is no block to turn it off**, and writing one is an unknown field:

```yaml refused syntax
# gw01.atomos.yaml
nss: false
```

## Example

Every image, including the smallest:

```yaml
# gw01.atomos.yaml
```

## See also

- [apps](apps.md), [postgres](postgres.md) — what asks a made-up account's name
- [account](account.md) — the accounts atomos writes itself
- [what every image has](../build/what-every-image-has.md)
