# ssh

## Summary

Remote access, off unless the configuration has an `ssh` block. When it does,
this module installs `openssh-server`, writes one fragment of settings —
`/etc/ssh/sshd_config.d/10-atomos.conf` — that lets in exactly the accounts the
block names, by key and by nothing else, and takes out the host keys the package
made while the image was being built, so that every machine makes its own.

Two steps: the server — installed, its host keys taken out, the unit that makes
a machine's own keys on its first boot — and the fragment that says who may log
in. The second is what an operator edits, and on its own it is a step the plan
puts at the end, so letting somebody else in does not install the server again
([Q-106](../build/plan.md#the-order-is-worked-out)).

The block says **who** may log in and **from where**. Everything else — keys
only, no root, no legacy algorithms, nothing forwarded — is decided here and is
not a field, because a field for any of it would be a field for turning it off
([§12](../../CONTRIBUTING.md#12-the-hardening-maxim)).

Access is never inferred from keys on an account. A user is let in because
`ssh.users` names them, and for no other reason: that is the difference between
a system where access is declared and one where it accumulates.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `ssh` | map | absent | no | Absent means SSH is off: no package, no fragment, no step, and port 22 closed on every network |
| `ssh.reachable_from` | list of network names | — | yes, at least one | The networks port 22 is opened on. Each must be declared under `networks`, and none may be the `public` one. Read by [`firewall`](firewall.md), which writes the opening; this module does not open anything itself |
| `ssh.users` | list | — | yes | The accounts allowed in |
| `ssh.users.name` | string | — | yes | An account declared under `users`, listed once. It becomes `AllowUsers <name>` |
| `ssh.users.keys` | `declared` \| `generate` | — | yes | Where the account's key comes from. `declared`: the public keys written under that account's `users.ssh_keys`, of which there must be at least one. `generate`: an ed25519 pair is made at build time; the public half goes into the account's `authorized_keys` and the private half into the build's key directory, `<configuration>.keys/`, at 0600, and never into the image ([decision 0013](../decisions/0013-generated-key-material.md)). The account must then declare no `ssh_keys` |

`users.ssh_keys` is the account's own field, written by [`users`](users.md),
and it is only ever a key for this module: keys on an account the `ssh` block
does not name are refused.

What is decided here and cannot be set:

| Setting | Values |
| --- | --- |
| Keys, and only keys — from one file, the one `users` writes | `PubkeyAuthentication yes`, `AuthenticationMethods publickey`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitEmptyPasswords no`, `AuthorizedKeysFile .ssh/authorized_keys` — not also `authorized_keys2`, which OpenSSH reads by default and a copy could fill with keys nobody declared |
| Not as root, ever | `PermitRootLogin no` — and there is no key on root's account either; both are said rather than one relied on |
| Nothing carried but the session | `AllowTcpForwarding no`, `AllowAgentForwarding no`, `AllowStreamLocalForwarding no`, `GatewayPorts no`, `PermitTunnel no`, `X11Forwarding no` |
| The client's environment stays the client's | `PermitUserEnvironment no` |
| Modern algorithms, written out | `KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org`; `Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com`; `MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com`; `PubkeyAcceptedAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-256`, and `PubkeyAuthOptions touch-required`, so a security key signs only when it is touched. Written out rather than left to the distribution, because "whatever this build of OpenSSH defaults to" is not something anybody can check |
| A connection that is not a session yet costs something | `MaxAuthTries 3`, `LoginGraceTime 20`, `MaxSessions 4` |
| A client that has gone is let go | `ClientAliveInterval 300`, `ClientAliveCountMax 2` |
| The port | 22. A non-standard port is obscurity, and the firewall already decides who may reach it |
| SFTP | On. It could only be turned off by deleting the program behind it, and nothing a package ships is deleted ([Q-057](../QUESTIONS.md#settled)) |

**Where the fragment goes.** Into `sshd_config.d`, never on top of
`sshd_config`, which the next package upgrade would fight over. `sshd` takes the
first value it is given for a keyword, and Debian's own file includes the
directory on its first line, so what this writes wins without anything being
overwritten.

## Prerequisites

- **Runs after** [`system-file`](system-file.md),
  [`systemd-unit`](systemd-unit.md), [`apt`](apt.md), [`packages`](packages.md),
  [`account`](account.md) and [`users`](users.md): after the accounts, because the
  accounts are what this lets in, and after the packages so that two package
  runs in one build happen in an order somebody can predict.
- **Every named account exists.** The check step refuses a name no account
  creates, and names the accounts that do exist.
- **Every named network exists.** The check step refuses a network that is not
  declared, and lists the ones that are.
- **A generated key was generated.** A build that produced no key for an
  account set to `keys: generate` stops at planning, naming the account and the
  material (`ssh-<name>`) it expected: otherwise the account would be let in
  with nothing to get in with. `atomos validate` plans without making a key, and
  is not refused for it.

## Declared ports

| Port | Opened on | Limit, per client |
| --- | --- | --- |
| 22/tcp | The interface of each network in `ssh.reachable_from`, and nowhere else | 30 new connections a minute, by source address |

[`firewall`](firewall.md) writes the rule — a ruleset has one writer — from
`ssh.reachable_from`, with the reason beside it:

```
iifname "private" tcp dport 22 accept	# ssh, which this file asked for
```

Without an `ssh` block there is no such rule. Naming the network marked
`public: true` is refused rather than honoured: whether anything outside reaches
this machine is one decision for the whole machine, not one a service list makes
on the side ([Q-018](../QUESTIONS.md#settled)).

Thirty a minute leaves a person with a careless terminal untouched and makes a
password-guessing run pointless as well as slow — it cannot succeed anyway,
since there are no passwords.

## Hardening

Everything in the table above, and three things the package would otherwise
leave behind:

- **No host key made at build time.** The package's maintainer script makes host
  keys inside the build sandbox, so every image built from one configuration
  would carry the same ones; one stolen disk and every other machine's traffic
  is readable. Every `/etc/ssh/ssh_host_*` file is removed from the image.
  These are files a script *generated*, not files the package ships, so
  [§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians) is not touched.
- **The machine makes its own.** Debian's `sshd-keygen.service` is enabled in
  `ssh.service.wants`, so the keys exist before anything answers with them. Its
  unit asks `ConditionFirstBoot`, which is a question about the machine; the
  question here is about the keys. A drop-in written by
  [`systemd-unit`](systemd-unit.md)'s `condition`,
  `/etc/systemd/system/sshd-keygen.service.d/10-atomos.conf`, resets the
  unit's conditions — an empty one resets all of them, not the one named — and
  asks the packaged unit's other two again (`ConditionPathIsReadWrite=/etc/ssh`,
  `ConditionPathIsSymbolicLink=!/etc/ssh`), with
  `ConditionPathExists=!/etc/ssh/ssh_host_ed25519_key` in place of the first
  boot. It was found by booting an image whose `sshd` said
  `no hostkeys available -- exiting`, five times.
- **No account by accident.** `AllowUsers` names each granted account; an
  account with keys and no grant cannot be written in the first place.

What it does not do, deliberately: SFTP stays on (above), and the port is not
configurable. `ssh.service` and `sshd-keygen.service` are Debian's units and
stay as shipped; the one drop-in changes a condition, and no drop-in adds the
unit baseline that [`systemd-unit`](systemd-unit.md) builds into the units this
project writes.

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/ssh.rs` runs the planner and the
modules against an in-memory image, with a stand-in sandbox that leaves behind
what `openssh-server` leaves: host keys made in the sandbox, the SFTP program
and Debian's `sshd_config`. A sandbox that installed nothing would prove nothing
about either.

| Assertion | Why it is there |
| --- | --- |
| Without the block: no fragment, `openssh-server` never asked for, no `ssh` step | Off unless asked for; keys on an account are not a request |
| With it: the package is asked for and `ssh.service` is linked into `multi-user.target.wants` | Asked for, so installed and started |
| Every line of keys only, no root, no forwarding, `PermitUserEnvironment no` | Each is a decision, and each is checked by name |
| The algorithm lines are written, and nothing with `hmac-sha1` or `cbc` | Not left to the distribution |
| `AllowUsers nick`, and `archivist` — an account that exists and was not granted — nowhere | A key is not a permission |
| No `etc/ssh/ssh_host_*` left in the image | The one thing a host key may never be is shared |
| `ssh.service.wants/sshd-keygen.service` exists, and the drop-in resets the conditions, asks the packaged unit's other two again, and `ConditionPathExists=!/etc/ssh/ssh_host_ed25519_key` | The machine makes its own keys, on any boot that has none |
| `/usr/lib/openssh/sftp-server` and `/etc/ssh/sshd_config` are still there | A file a package installed is not this project's to delete |
| `/etc/nftables.conf` has `iifname "private" tcp dport 22 accept` with its reason, and no `dport 22` without the block | The port is the block's statement, though the firewall writes it |
| A generated public key is the line in `/home/nick/.ssh/authorized_keys`, and two different keys give two different plans | The account gets the key this build made, and the cache cannot serve the previous one |
| A build with no key for a `generate` account fails, naming `nick` and `ssh-nick`; validating plans without one | A machine locked against its own operator is a defect, not a configuration |
| The server is installed by a step of its own, which lets nobody in | Who may log in is the other step's, so that changing it does not install the server again (Q-106) |

**The key itself (L2).** `crates/atomos-engine/tests/keys_oracle.rs` hands a
generated key to `ssh-keygen` and requires OpenSSH to read it, and requires a
key OpenSSH made to be one the build reuses
([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)).
It runs in the `mechanism` stage, where `ssh-keygen` is known to be present.

**Derived claims**, embedded in the image
([§7](../../CONTRIBUTING.md#expectations-derived-from-the-configuration)). This
is the case the derivation was written around, and it is mostly negative. The
level is the one the code assigns:

| Claim | Level | What is asked |
| --- | --- | --- |
| `ssh:reachable/<network>` | L4 | Port 22 reachable from each network the block names |
| `ssh:unreachable/<network>` | L4 | Port 22 **not** reachable from every other declared network |
| `ssh:closed/<network>` | L4 | Without a block: port 22 not reachable from any declared network |
| `ssh:allowed/<account>` | L2 | sshd's own reading for that account (`sshd -T`) has exactly `allowusers <account>` — not a line for a longer name that begins with it |
| `ssh:denied/<account>` | L2 | For every account the block does not name: `sshd -T -C user=<account>` does not print `allowusers <account>` |
| `ssh:generated_key/<account>` | L1 | For `keys: generate`: the account's `authorized_keys` holds an `ssh-ed25519` key |
| `hardening:no_private_keys` | L2 | No private key material anywhere in the image. Asked of every image, not only of one with a generated key; on the running machine it excuses `/etc/ssh/ssh_host_*`, which the machine made for itself |

**Where they stand today.** The QEMU acceptance test
(`crates/atomos-cli/tests/qemu.rs`) boots
[the office gateway](../../examples/office-gateway.atomos.yaml) and requires
`generating new host keys` and `Started ssh.service` on the console — keys made
on the machine, and a server that started with them. The port claims are
answered from a network, not from inside the machine; the daemon in the image
reports them as asked elsewhere, and the harness boots with no network card.

sshd itself is asked about the fragment, by
`sshd_reads_the_file_this_build_writes_for_it`
([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)):
`sshd -t` checks it with a host key made for the occasion, and `sshd -T` says
what it would then do for `nick` — `allowusers nick`, no password, no root. The
`mechanism` stage runs it where `sshd` is installed and reports a named skip
where it is not.

## Pitfalls

**The host key changes at every boot, for now.** Where the machine's own keys
are kept is the runtime vault, and until its runtime half exists every boot
makes a new set — so a client that connected yesterday warns that the host key
changed. Why that is preferred over a key made at build time, and what a
machine with no vault does, is
[the first boot](../planning/the-first-boot.md#the-fallback-a-machine-with-no-runtime-vault).

**Ed25519, on a security key or not, and RSA.** `PubkeyAcceptedAlgorithms`
allows `ssh-ed25519` and `sk-ssh-ed25519@openssh.com` (each with its
certificate) and RSA with SHA-2, and the check refuses any other key type — ECDSA
on the NIST curves, `sk-ecdsa-sha2-nistp256@openssh.com` — rather than writing a
key the server would then refuse at login. A security key (`ssh-keygen -t
ed25519-sk`) is the strongest of them: the private key never leaves the token,
and with `PubkeyAuthOptions touch-required` every login needs it touched, which
no line in `authorized_keys` can turn off (Q-087). An `ssh-rsa` key still works,
signed with SHA-2.

```yaml refused users.ssh_keys
name: gw
networks:
  - name: office
    role: consumer
    address: dhcp
users:
  - name: nick
    ssh_keys:
      - ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY= nick@laptop
ssh:
  reachable_from: [office]
  users:
    - name: nick
      keys: declared
```

**Three attempts.** `MaxAuthTries 3` counts every key a client offers. An agent
holding several keys can be disconnected before it reaches the right one;
`ssh -o IdentitiesOnly=yes -i <key>` offers only that one.

**Nothing is forwarded.** `ssh -L`, `-R`, `-D`, `-A` and X11 do not work, and
there is no field to change it. A forwarded port is a way into a network for
something that was only allowed a shell.

**An empty `users` list is refused.** It would not mean "nobody": the names
become `AllowUsers`, and with none the fragment has no such line, so `sshd`
would restrict no account by name. Name at least one account, or remove the
block.

```yaml refused ssh.users
name: gw
networks:
  - name: office
    role: consumer
    address: dhcp
ssh:
  reachable_from: [office]
  users: []
```

**Keep the key directory.** With `keys: generate`, `<configuration>.keys/` holds
the only copy of the private key. A second build uses what it finds there, so
clients keep trusting the machine, and nothing in it is ever overwritten.

**The fragment is generated.** Copying a file of your own to
`/etc/ssh/sshd_config.d/10-atomos.conf` with `files` is refused: one path, one
writer.

**Access is granted in the block, not by having a key.** Keys on an account the
block does not name are refused — the file would look as if it granted access
and would not.

```yaml refused users.ssh_keys
name: gw
networks:
  - name: office
    role: consumer
    address: dhcp
users:
  - name: nick
    ssh_keys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@workstation
```

**One key source per account.** `generate` beside a declared key would leave two
ways in, only one of which the file describes; `declared` with no keys would let
the account in with nothing to get in with. Both are refused.

```yaml refused ssh.users.keys
name: gw
networks:
  - name: office
    role: consumer
    address: dhcp
users:
  - name: nick
    ssh_keys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@workstation
ssh:
  reachable_from: [office]
  users:
    - name: nick
      keys: generate
```

**Not from the public network.** Naming the network marked `public: true` is
refused until the global exposure decision exists.

```yaml refused ssh.reachable_from
name: exposed
networks:
  - name: external
    role: consumer
    address: dhcp
    public: true
users:
  - name: nick
    ssh_keys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@workstation
ssh:
  reachable_from: [external]
  users:
    - name: nick
      keys: declared
```

## Example

One account, its declared key, reachable from the one network the machine is on:

```yaml
name: workstation
networks:
  - name: office
    role: consumer
    address: dhcp
users:
  - name: nick
    ssh_keys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@workstation
ssh:
  reachable_from: [office]
  users:
    - name: nick
      keys: declared
```

A gateway reachable from the two networks it runs and from nowhere else, with a
person who brings a key, a deployment account whose key the build makes, and an
account that exists and is not let in:

```yaml
name: office_gateway
system:
  hostname: gw01
domain: office.example.com

networks:
  - name: private
    role: provider
    vlan: 10
    address: 192.168.10.1/24
    dhcp:
      range: 192.168.10.100-192.168.10.200

  - name: admin
    role: provider
    vlan: 99
    address: 10.99.0.1/24

  - name: external
    role: consumer
    address: dhcp
    public: true

dns:
  upstream: [9.9.9.9, 149.112.112.112]

users:
  - name: nick
    groups: [sudo]
    ssh_keys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@workstation
  - name: deploy
  - name: archivist

ssh:
  reachable_from: [private, admin]
  users:
    - name: nick
      keys: declared
    - name: deploy
      keys: generate

firewall:
  routes:
    - from: private
      to: external
```

The fragment ends with `AllowUsers nick` and `AllowUsers deploy`. The ruleset
opens 22/tcp on `private` and `admin`, and the derived claims say it is closed
from `external` and that `archivist` is not let in. The first build writes
`deploy`'s private key into `office_gateway.atomos.keys/` if the file is called
`office_gateway.atomos.yaml`, and every later build uses it again.

## See also

- [`users`](users.md) — the accounts, and where a declared or generated key ends
  up
- [`firewall`](firewall.md) — who writes the opening, and the limit on it
- [`networks`](networks.md) — the networks `reachable_from` names
- [The schema: SSH, because it is the case everything else follows](../schema/README.md#ssh-because-it-is-the-case-everything-else-follows)
- [The first boot](../planning/the-first-boot.md) — where the host keys are meant
  to live
- [Decision 0013](../decisions/0013-generated-key-material.md) — what a build
  hands the operator besides the image
