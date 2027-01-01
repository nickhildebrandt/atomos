# nss

## Summary

Every account found by asking systemd, on every image (Q-232,
[decision 0317](../decisions/0317-programs-ask-systemd-s-user-database.md)). A
service that names no account of its own runs as one systemd makes up for it
while it runs — `DynamicUser=` — and without systemd's module of the name
service switch nothing on the machine can say its name: `ps` and the journal show a
number where a name was, and a server that asks who a program reaching it
by its socket is gets no answer. This module installs Debian's
`libnss-systemd`, which writes itself into `/etc/nsswitch.conf` when it is
installed, on every image, as one step.

In the same step it installs `systemd-userdbd`, systemd's user database's
multiplexer, and enables its socket, `/run/systemd/userdb/io.systemd.Multiplexer`,
before `sockets.target`: every account's record -- the accounts of
`/etc/passwd` and `/etc/group` and the ones systemd makes up alike -- in
JSON, as systemd's `userdbctl` asks for it. Every atomos program that names
an account asks there, through `atomos-user-database`, and none reads
`/etc/passwd` itself: the System Monitor naming a process's user, the login
daemon listing who can log in, the polkit agent naming who may answer, the
network manager finding its agents' service accounts, the forecast service
finding whom it keeps forecasts for, and the test daemon naming a file's
owner.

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
systemd over a Unix socket; the multiplexer answers on a Unix socket alone.

## Hardening

The package is Debian's, as shipped
([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)), and its
script writes `systemd` into the `passwd`, `group` and `shadow` lines of
`/etc/nsswitch.conf` behind `files`: an account in `/etc/passwd` is found
there first, and one systemd made up only where the file has none of its name.

`systemd-userdbd`'s unit is systemd's, as shipped: no network
(`IPAddressDeny=any`), the file system read-only (`ProtectSystem=strict`),
homes out of reach, and two capabilities, `CAP_DAC_READ_SEARCH` and
`CAP_SYS_RESOURCE`; `systemd-analyze security` gives it an exposure of 2.3,
held as every `systemd-*` unit run as shipped is by the hardening claims,
not by a ceiling of its own.
Measured on a booted image, it takes about 5 MiB of memory with its
workers (its cgroup: 5.2 MiB, 5.5 MiB at its peak, four tasks) and answers
on one socket, `/run/systemd/userdb/io.systemd.Multiplexer`, started by it.
Every image has it, router and gateway alike (decision 0317 point 6).
Debian's script enables its socket, which the build takes
back from every package; this module enables it itself, so the image names
who enabled it. The package ships a fragment of `sshd`'s configuration
that would have `sshd` ask the database for keys as root, linked into
`/etc/ssh/sshd_config.d` as it is installed and again by
`systemd-tmpfiles` at every boot. `sshd` reads that directory before the
[`ssh`](ssh.md) module's policy, so the [`apt`](apt.md) module's settings
of `dpkg` leave the fragment, its link and the line of `systemd-tmpfiles`
out of the image (the image audit refuses any file in that directory),
and `ssh:policy` holds the running server to `authorizedkeyscommand
none`: the account's one file of keys stays the one -- today's form,
which the one `AuthorizedKeysCommand` of a person's own user record
replaces with this check (block 47-identityunix, the coordinator's
ruling of 2026-12-30 on simpler-r30). The line is checked,
not written: OpenSSH keeps a written `AuthorizedKeysCommand none` as a
command and says an error at every key it is offered.

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `nss:installed` | L2 | The image's list (`/usr/lib/atomos/packages`) names `libnss-systemd` | The package is there. Broken by taking it off the list |
| `nss:asked` | L2 | The `passwd:` line of `/etc/nsswitch.conf` names `systemd` | The machine asks it. Broken by taking the word out of the line, and the file put back as it was |
| `nss:multiplexer` | L3 | root's record, asked of the multiplexer's socket by systemd's own client (`varlinkctl call ... io.systemd.UserDatabase.GetUserRecord`), within five seconds | The database every atomos program asks answers. Not broken on a running machine: stopped, every program that names an account would lose it with it |
| `nss:multiplexer_capabilities` | L3 | `systemctl show --property=CapabilityBoundingSet systemd-userdbd.service` is `cap_dac_read_search cap_sys_resource` | The daemon may hold those two of root's capabilities and no other. Not broken, as above |

All four are made about every image, from no field ("from nss (default)").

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

- [account](account.md) — the accounts atomos writes itself
- [decision 0317](../decisions/0317-programs-ask-systemd-s-user-database.md) — why atomos's programs ask the database
- [what every image has](../build/what-every-image-has.md)
