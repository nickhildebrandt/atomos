# ssh

## Summary

Remote access for the accounts an `ssh` block names: the one way in by SSH
that is built, so a machine without the block lets nobody in.

**Off unless the project configures it** (the owner, 2026-12-25,
D-20261225-0413-2), at home as anywhere: a machine whose configuration has
no `ssh` block lets nobody in by SSH, and atomos advises on safe settings
rather than switching it on. This replaces the default of 2026-12-16 -- the
administrators' shell on wherever a machine provides services or serves
networks ([roadmap M18.11](../planning/roadmap.md)) -- which was never
built. The machine's state is to be read from afar by no SSH account: by
the attested report over atomos's own mutual TLS
([Q-473](../QUESTIONS.md#settled), [M17.17](../planning/roadmap.md), not
built yet), which the right `diagnostics` is to admit an administrator to
([decision 0096](../decisions/0096-the-administrators-rights.md), amended
2026-12-23).

When the block is there,
this module installs `openssh-server`, writes `sshd`'s configuration whole —
`/etc/ssh/sshd_config` — so that it lets in exactly the accounts the
block names, by an Ed25519 key and by nothing else, and has every machine make its own
host key -- the ones the package made while the image was being built are
taken out by the package facility, whoever asked for the package
([apt](apt.md#what-a-package-makes-for-one-machine)): one,
Ed25519, made once and kept for the machine's life ([the host key's
lifecycle](#the-host-keys-lifecycle)). A machine with a pool keeps it in the
device vault ([decision 0033](../decisions/0033-the-runtime-vault.md));
one whose vault keeps none seals it to its TPM, on the ESP it booted from
([decision 0065](../decisions/0065-the-signed-pcr-policy.md)).

Two steps: the server — installed, its host keys taken out, the unit that makes
a machine's own key on its first boot and what keeps it -- the vault, or the
TPM -- and gives it to the agent `sshd` signs through -- and the configuration that says who
may log in. The second is what an operator edits, and on its own it is a step the plan
puts at the end, so letting somebody else in does not install the server again
([Q-106](../build/plan.md#the-order-is-worked-out)).

The block says **who** may log in and **from where**. Everything else — keys
only, root by key alone where it is named, no legacy algorithms, nothing
forwarded — is decided here and is
not a field, because a field for any of it would be a field for turning it off
([§12](../../CONTRIBUTING.md#12-the-hardening-maxim)).

Access is never inferred from keys on an account. A user is let in because
`ssh.users` names them, and for no other reason: that is the difference between
a system where access is declared and one where it accumulates.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `ssh` | map | absent | no | Absent means SSH is off: no package, no configuration, no step, and port 22 closed on every network -- where the backup's endpoint or `packages` brings the package all the same, a step closes its own server's configuration, and nothing starts it |
| `ssh.reachable_from` | list of network names | — | yes, at least one | The networks port 22 is opened on. Each must be declared under `networks`, and none may be one the internet reaches into (`internet: exposed`). On one the internet is behind and does not reach into (`internet: outbound`), port 22 is accepted from the network's own subnet and IPv6 link-local alone, and the network says its `range` where the machine takes its address by DHCP (Q-330). Read by [`firewall`](firewall.md), which writes the opening; this module does not open anything itself |
| `ssh.users` | list | — | yes | The accounts allowed in |
| `ssh.users.user` | string | — | yes | An account declared under `users`, listed once — or `root`, every image's, which has no entry there (Q-178). It becomes `AllowUsers <name>` |
| `ssh.users.keys` | list: public keys, and `generate` | — | yes, at least one | What the account logs in with (Q-250). A public key as a `.pub` file holds it -- an Ed25519 key, `ssh-ed25519`, or a FIDO2 security key's, `sk-ssh-ed25519@openssh.com`, and no other type ([below](#pitfalls)) -- one line each in the account's file of keys, `/etc/atomos/ssh/<account>`; `generate`, an ed25519 pair made at build time, its public half into that file and its private half into the machine's key directory, `atomos.project.keys/<machine>/`, at 0600, and never into the image ([decision 0013](../decisions/0013-generated-key-material.md)). Root takes either, as every account does |

The keys are written here and nowhere else: what lets an account in is said
where it is let in, so no key can sit on an account nothing serves.

What is decided here and cannot be set:

| Setting | Values |
| --- | --- |
| Keys, and only keys — from one file, the one `users` writes | `PubkeyAuthentication yes`, `AuthenticationMethods publickey`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitEmptyPasswords no`, `AuthorizedKeysFile /etc/atomos/ssh/%u` — a file of root's in the image for each account, never the account's home: a key in a home is one the person, a program running as them or a filesystem mounted over the home could add, and OpenSSH's default reads two there, the second `authorized_keys2`, which nothing here writes and a copy could fill with keys nobody declared; a `files:` copy to `~/.ssh/authorized_keys*` is refused at the check step, naming `ssh.users` ([decision 0229](../decisions/0229-ssh-keys-are-declared-and-outside-the-home.md)) |
| No other door, by name | `GSSAPIAuthentication no`, `HostbasedAuthentication no`, `IgnoreRhosts yes`; `UsePAM yes`, so that PAM's account and session halves still run for a key's login |
| Root by key alone, and only where the block names it (Q-178) | `PermitRootLogin prohibit-password` where `ssh.users` names `root`, whose keys -- the one the build makes it, `keys: [generate]`, a public key of the operator's own, or both (Q-250) -- go into `/etc/atomos/ssh/root`, and which warns ([`root-over-ssh`](../warnings/root-over-ssh.md)); `PermitRootLogin no` where it does not — and then there is no key on root's account either; both are said rather than one relied on |
| Nothing carried but the session | `DisableForwarding yes`, and each kind of forwarding off by its own name too: `AllowTcpForwarding no`, `AllowAgentForwarding no`, `AllowStreamLocalForwarding no`, `GatewayPorts no`, `PermitTunnel no`, `X11Forwarding no` |
| The client's environment stays the client's | `PermitUserEnvironment no` |
| The cryptography register's algorithms, written out | Each list the register's SSH rows (`atomos_cryptography::policy::SSH`; [below](#the-algorithms-of-the-register)): `KexAlgorithms mlkem768x25519-sha256` — the highest key exchange the image's OpenSSH offers, and nothing else; `Ciphers aes256-gcm@openssh.com`; `MACs hmac-sha2-512-etm@openssh.com`; `HostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com,ssh-ed25519`, the one host key there is and its certificate; `RekeyLimit 1G 1h`; `PubkeyAcceptedAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com` -- a person signs in with Ed25519 alone, on a security key or not, never RSA (the owner, 2026-12-24 01:20) -- and `PubkeyAuthOptions touch-required`, so a security key signs only when it is touched; `CASignatureAlgorithms ssh-ed25519`, a certificate's authority signing with Ed25519 alone. Written out rather than left to the distribution, because "whatever this build of OpenSSH defaults to" is not something anybody can check |
| A connection that is not a session yet costs something | `MaxAuthTries 3`, `LoginGraceTime 20`, `MaxSessions 4`, `MaxStartups 10:30:60`, `PerSourcePenalties yes` |
| Who logged in with which key | `LogLevel VERBOSE`: the key's fingerprint in the journal, at every login |
| A client that has gone is let go | `ClientAliveInterval 300`, `ClientAliveCountMax 2` |
| What a client is told before anything is agreed | `DebianBanner no`: the identification every client is sent names the software alone, `SSH-2.0-OpenSSH_<version>`, and not Debian with its package's revision, which Debian's `sshd` adds after it by default (roadmap M18.55). What remains is the protocol's: clients choose their workarounds by the software and its version (RFC 4253, section 4.2), and OpenSSH has no setting for it. The claim `ssh:identified/<network>` reads the line on the wire from each network SSH answers on |
| The port | `Port 22`, written into its configuration though it is sshd's own default too, from the one number the firewall opens for SSH (`atomos_config::openings::SSH_PORT`), so that the port sshd listens on and the one the firewall opens are one figure. A non-standard port is obscurity, and the firewall already decides who may reach it |
| SFTP | On, `sshd`'s own, which never starts a program through the account's shell: `Subsystem sftp internal-sftp -p none` in the main part -- every request refused, `-p` listing the requests allowed and `none` naming none -- and `Subsystem sftp internal-sftp`, whole, in a `Match User` block of the accounts `ssh.users` names, which replaces it, so that every other account is refused every request ([Q-057](../QUESTIONS.md#settled), as amended 2026-12-24). Never a `Match` block's `Subsystem` alone: where the main part defines none, OpenSSH 10.0p2 takes `sshd -T` and every session the block matches down (SIGSEGV, measured 2026-12-24 on a build VM) |
| The message of the day | `PrintMotd no`: PAM's session half prints it (`pam_motd`, in Debian's stack for `sshd`), once |

### Where the settings go

`/etc/ssh/sshd_config`, written whole -- a configuration file §12a makes
ours to rewrite, and an image is rebuilt rather than upgraded, so no
package upgrade fights over it. A fragment beside Debian's file cannot do
what this file must: Debian's defines the SFTP subsystem as its
`sftp-server` started through the account's shell (`<shell> -c
/usr/lib/openssh/sftp-server`), so that a person whose login shell is no
shell could not move a file, and a `Subsystem` is defined once -- no
fragment takes it back. What Debian's file said beside it is said here or
replaced: `KbdInteractiveAuthentication no` and `UsePAM yes` by the policy,
`X11Forwarding` the other way, `PrintMotd no` as it was; its `AcceptEnv LANG
LC_* COLORTERM NO_COLOR` is not taken over -- the environment a client
brings is the client's (`PermitUserEnvironment no` says it of the rest),
and a machine's language is its configuration's (`locale`).

`/etc/pam.d/sshd`, sshd's PAM stack, written whole as well: Debian's, its
lines in their order, but for its read of the machine's
`/etc/default/locale` (`pam_env.so envfile=/etc/default/locale`). An SSH
login speaks English whatever the machine's or a person's language, its
messages and its formats ([decision 0413](../decisions/0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md) point 6): the last line
that writes the session's environment, after pam_systemd and Debian's
pam_env, reads the command line's locale, `LANG=C.UTF-8` and no other
locale variable, which the [locale](locale.md) module writes. sshd adds
none after it: no `SetEnv`, none of the client's, no file of the
account's. The machine's file read before it would set only what that
line takes back, so it is left out: the line is the last writer of every
locale variable, and nothing writes one after it. The module makes its
stack from Debian's text of openssh-server 1:10.0p1-7+deb13u4, which it
keeps, and refuses the build where the package left another at
`/etc/pam.d/sshd` or put one at `/usr/lib/pam.d/sshd`. Written whole over a
stack a Debian update changed, it would drop the update's lines unseen.

Its first line still includes `/etc/ssh/sshd_config.d/*.conf` -- Debian's
and Fedora's line, which upstream OpenSSH's file has not -- for one reason:
it is the way in of the claims' breakers. What a breaker says there on a
running machine is read before the policy, as `sshd` keeps the first value
it reads of a keyword, and `sshd -T` -- what every claim below asks -- says
whether what it read is the policy. Nothing atomos ships writes there,
`files:` may not, and the finished image's audit holds it empty -- a
package's file there refuses the image, the package named (REQ-SEC-22; the
coordinator's ruling of 2026-12-24 on the block rsaout, which kept the line
over writing the breakers into the main file). Its `Match` blocks come
last, as a `Match` block ends only at the next or at the file's end: SFTP,
whole, for the accounts `ssh.users` names.

A machine with no `ssh` block that gets `openssh-server` all the same --
from its backup's endpoint, whose `sshd` runs on settings of its own,
`/etc/atomos/backup/sshd_config` ([backup](backup.md)), or from its
`packages` -- gets this file too, closed: nothing starts OpenSSH's own
server there (the package's units are left disabled), and its file says
`DenyUsers *` in place of Debian's. A package that merely depends on
`openssh-server` is not seen at planning; its image's audit refuses
Debian's file by name ([the makeshift
rule](../../CONTRIBUTING.md#nothing-makeshift-ships)).

## Prerequisites

- **Declares** [`system-file`](system-file.md),
  [`systemd-unit`](systemd-unit.md) and [`apt`](apt.md), the conventions it
  writes through. Where its steps run among the others is worked out from what
  each reads and writes (Q-106): the step that lets the accounts in comes after
  the accounts are made, and the server is a step of its own the plan puts
  where it fits.
- **Every named account exists.** The check step refuses a name no account
  creates, and names the accounts that do exist.
- **Every named network exists.** The check step refuses a network that is not
  declared, and lists the ones that are.
- **A generated key was generated.** A build that produced no key for an
  account set to `keys: [generate]` stops at planning, naming the account and the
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
`internet: exposed` is refused rather than honoured: whether anything outside reaches
this machine is one decision for the whole machine, not one a service list makes
on the side ([Q-018](../QUESTIONS.md#settled)).

Thirty a minute leaves a person with a careless terminal untouched and makes a
password-guessing run pointless as well as slow — it cannot succeed anyway,
since there are no passwords. The firewall counts a connection once its
handshake completed, so that nothing sent in an address's name spends its
ceiling, and below the SYN proxy's threshold one past it is refused with a
reset its client sees at once. Above it the ceiling remembers nobody on the
administrators' way in (A-8 (a)): a handshake the proxy answered past it is
dropped alone. An address many people share -- an office's, a carrier's
-- still meets a person's ceiling here: one sized for it waits with a bound
of `sshd`'s per address, `PerSourceMaxStartups`, asked of the owner
(question sshd-1, [decision
0465](../decisions/0465-a-ceiling-per-address-is-sized-for-an-address-many-share.md)),
not set.

## Hardening

Everything in the table above, and three things the package would otherwise
leave behind:

- **No host key made at build time.** The package's maintainer script makes host
  keys inside the build sandbox, so every image built from one configuration
  would carry the same ones; one stolen disk and every other machine's traffic
  is readable. Every `/etc/ssh/ssh_host_*` file is removed from the image --
  not by this module, but by the package facility after every install, by its
  catalogue of what a package makes for one machine
  ([apt](apt.md#what-a-package-makes-for-one-machine)), so that the keys go
  however `openssh-server` came in. These are files a script *generated*, not
  files the package ships, so
  [§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians) is not touched.
- **The machine makes its own.** Debian's `sshd-keygen.service` is enabled in
  `ssh.service.wants`, so the key exists before anything answers with it. Its
  unit asks `ConditionFirstBoot`, which is a question about the machine; the
  question here is about the key. A drop-in written by
  [`systemd-unit`](systemd-unit.md)'s `condition`,
  `/etc/systemd/system/sshd-keygen.service.d/10-atomos.conf`, resets the
  unit's conditions — an empty one resets all of them, not the one named — and
  asks `ConditionPathExists=!/run/atomos-ssh-host-key/ssh_host_ed25519_key`
  in place of the first boot. The packaged unit's other two ask whether
  `/etc/ssh` may be written, which a start never writes: the key is made
  under `/run` (below). It was found by booting an image whose `sshd` said
  `no hostkeys available -- exiting`, five times.
- **Made under `/run`, never in `/etc/ssh`.** A start writes nothing of the
  image's beside what the state model declares
  ([decision 0094](../decisions/0094-one-state-model.md), STD-STRUCT-27,
  `state:written_where_declared`): every unit that makes, opens or seals
  the key writes it in `/run/atomos-ssh-host-key`, root's alone (`0700`),
  which systemd makes as it starts each (`RuntimeDirectory=`) and keeps
  until the machine stops (`RuntimeDirectoryPreserve=yes`).
- **One key, Ed25519.** Debian's unit runs `ssh-keygen -A`, which makes RSA and
  ECDSA keys beside it; whatever a machine makes is as strong as it can be
  (Q-128). A second drop-in, `20-atomos-ed25519.conf`, replaces the command
  with `ssh-keygen -q -t ed25519 -N "" -f
  /run/atomos-ssh-host-key/ssh_host_ed25519_key`, and
  the configuration names the one key with `HostKey`, so that `sshd` looks for no
  other. The same drop-in renames the unit to say what keeps the key —
  `Make this machine's SSH host key, which its vault keeps`, or `…, which its
  TPM keeps` — which systemd says on the console and in the journal at every
  boot that makes one.
- **Kept, where the machine has a pool** and its vault opens at boot (Q-128).
  The keyring marks every entry the device vault holds, at
  `/run/atomos-keyring/kept/<entry>`, before it says it is ready; the key is made
  only where `ssh_host_ed25519_key` is not marked, once the vault opened
  (`atomos-vault-opened.service`, by the unit module's rule for a unit that
  hands the keyring something to keep: never on a start whose vault did not
  open, which would make a key it cannot keep), and the
  same unit then runs `atomos-keyring keep ssh_host_ed25519_key
  /run/atomos-ssh-host-key/ssh_host_ed25519_key` (`ExecStartPost=`): the keyring keeps it,
  written to the pool before it answers, and the file and its public half are
  taken away. The key is never pointed at on a disk: the
  [host key agent](#the-host-key-agent) takes it from the keyring itself at
  its unit's first start of a boot, and keeps it across its own restarts
  (below). Which unit takes and which keeps is the table
  `/etc/atomos/credentials.d/ssh` (`0600`): `take` lets the agent's own
  program ask, as systemd asks for a unit's credential, and nothing else is
  either.
- **Sealed to the TPM, where no vault keeps it** -- a machine with no pool:
  [the host key's
  lifecycle](#the-host-keys-lifecycle) below.
- **Held by an agent, never in `sshd`'s memory**, on every machine: the
  [host key agent](#the-host-key-agent) below.
- **The unit that makes the key is confined.** Debian's runs as root with
  nothing taken away; a third drop-in, `90-atomos-hardening.conf`, lays the
  baseline every unit of atomos's carries over it, as over the daemons
  ([Q-091](../QUESTIONS.md#settled)): no capability, nothing written but
  the key's directory under `/run`, no socket but a local one. `systemd-analyze security` scores
  Debian's unit 9.4 and the confined one 1.6.
- **No account by accident.** `AllowUsers` names each granted account; an
  account with keys and no grant cannot be written in the first place.
- **A shortage of memory keeps the way in.** The kernel's out-of-memory
  killer never ends the host key's agent, which is on the protected list
  (`oom_score_adj` -1000, [decision 0354](../decisions/0354-oomd-one-rule-on-every-device-and-a-protected-list.md)
  as amended 2026-12-30, [the protected list](../boot/exhaustion-attacks.md#the-protected-list)):
  an agent ended once its keyring has ended could not start again, and
  `ssh.service`, which requires it, refused every login (speed-r8).
  `ssh.service` itself stays at any process's weight, 0, said in
  `95-atomos-out-of-memory.conf` whatever its layer would weigh it at:
  `sshd` takes its listener out of the killer's reach itself and hands each
  connection the weight it started with, so that a person's shell, and all
  it runs, is the killer's to take -- at -1000 a person could drive the
  machine into having nothing left to kill, the kernel's panic. The same
  drop-in keeps the server running where the killer ended one
  connection's process (`OOMPolicy=continue`), where systemd's own `stop`
  ended the listener with it. Claimed by `ssh:connection_weighed` and
  `ssh:outlives_a_killed_connection`, each asked by `atomos-testd
  unit-weighs` with no shell.

What it does not do, deliberately: SFTP stays on (above), and the port is not
configurable. `ssh.service` and `sshd-keygen.service` are Debian's units and
stay as shipped; the drop-ins change a condition, the command that makes the
key and what `sshd` starts after, and the keygen's is confined; none confines
`sshd`, which is the parent of every login session, and a confinement would
confine every session too. Every drop-in is written by
[`systemd-unit`](systemd-unit.md), which renders all unit text (§5a).

## Guesses, records and a neighbour's silent connections

What the main part's limits on a connection that has not logged in hold,
asked as BSI TR-03148-P's tester asks a router (roadmap M3.383), each on a
running server:

- **Guessing is penalised** (REQ-LOGIN-178, TR-03148-P's TP.D.11.1). Every
  failed authentication costs its address `authfail` seconds of penalty
  (`PerSourcePenalties`, OpenSSH's defaults said out loud: 5 seconds,
  refused above 15, at most 600, a `/32` an address); once more than the
  minimum is outstanding, `sshd` says `activating ipv4 penalty` and refuses
  the address's next connection before it is a session, whatever key it
  offers -- an administrator's own too, until the penalty has run out.
- **Every attempt is on record** (REQ-LOGIN-179, TP.D.28.1). `LogLevel
  VERBOSE` writes a refused key's `Failed publickey for <account> from
  <address> port <port> ssh2: ED25519 SHA256:...` and an admitted one's
  `Accepted publickey ...`, each in the journal with its time; at `INFO`
  OpenSSH writes the admitted key's fingerprint and not the refused one's
  (auth.c raises a failure to `INFO` only from half of `MaxAuthTries` on).
  The client's hardware address is not recorded.
- **A neighbour's silent connections** (acts-r7's measurement, below).

### What a neighbour's silent connections leave

`LoginGraceTime 20` and `MaxStartups 10:30:60`: from ten connections that
have not logged in `sshd` refuses three in ten new ones, a share that grows
to all of them at sixty. The per-source penalties count by address, and a
connection that says nothing until the grace time ends it costs its address
10 seconds (`grace-exceeded`), less than the minimum: a neighbour with many
addresses, each holding one silent connection at a time, is never refused
for a penalty -- an address's ten seconds have run out before the grace
time of its next connection ends. By arithmetic, sixty connections each
held twenty seconds are three new ones a second.

Measured against Debian's `sshd` on these settings, in a network of the
test's own, by the oracle
`a_neighbour_s_silent_connections_from_many_addresses_make_sshd_refuse_an_administrator`
of `crates/atomos-modules/tests/ssh/startups.rs`: a neighbour with a /24's
addresses, each holding one silent connection at a time, and an
administrator connecting once a second from an address of their own,
judged once the first grace time has passed; the runs of 2026-12-30 and
2026-12-31 whose figures were kept. The oracle runs four of the loads
below and holds what its column says; the other three were measured once
each, on 2026-12-30, by a copy of it with only its loads changed, and are
held by nothing:

| Load | Runs | The neighbour held at once | The administrator's 30 connections refused | The neighbour's own refused | What the oracle holds |
| --- | --- | --- | --- | --- | --- |
| 3 a second, `MaxStartups 10:30:60` | 5 | 31 to 41 | 16 to 22 | about half | some refused; fewer than 60 held |
| 6 a second | 1 | 48 | 24 | two in three | -- (measured once) |
| 10 a second | 5 | 56 to 60 | 21 to 26 | three in four | some refused; at least 54 held |
| 15 a second | 1 | 60 | 28 | five in six | -- (measured once) |
| 20 a second | 1 | 60 | 27 | six in seven | -- (measured once) |
| 30 a second | 7 | 60 | 25 to 27 | nine in ten | some refused; all 60 held |
| 3 a second, `MaxStartups` unchecked | 6 | 69 to 70 | none | none | none refused (its breaker) |

So the arithmetic's three a second refuse an administrator about every
other time, while the early drop, which refuses the neighbour's own
connections as it refuses anybody's, keeps the neighbour short of the full
sixty. About ten a second is where it comes to hold them: ten held 56 to
60, and thirty all sixty in every run; from six a second on, four in five
of an administrator's connections are refused. Every address of the
neighbour's was penalised for its grace time alone (`deferred penalty of 10
seconds for penalty: exceeded LoginGraceTime`), and none was refused for
it. `sshd` says a refusal of its `MaxStartups` only now and then (ten lines
for ninety refusals, four for 1,377), so its log is no count of them. No
setting is changed for it: a larger `MaxStartups` gives the neighbour more
processes, a shorter grace time takes from an administrator who touches a
security key (`touch-required`), and neither was measured to keep an
administrator's way in.

What holds the rest is not `sshd`'s: the firewall's count of new SSH
connections by sender, 30 a minute and a burst of 5 from an address
([firewall](firewall.md); roadmap M4.303 counts a sender by what its address
proved, after the handshake), so that three a second take six addresses and
thirty take sixty; and the administrators' own way in over the WireGuard
network, which no neighbour's connection reaches.

## The host key's lifecycle

A server proves who it is by signing each key exchange with its host key
(RFC 4253, §8), and a client trusts the key it saw first and warns when it
changes (RFC 4251, §4.1). That warning is SSH's one defence against a server
that only claims to be the machine, and a key that changed at every boot would
teach a machine's administrators to accept a changed key. So every machine
has one host key for its life, and no machine has one that is anybody else's:

| | Where the vault keeps it (a pool, a vault opened at boot) | Where it does not |
| --- | --- | --- |
| Made | On the first boot, by Debian's unit, Ed25519 alone, in `/run/atomos-ssh-host-key` -- never in the image's `/etc/ssh`, and never at build time, which would give every machine of one configuration the same key | The same, only at the installation's first start -- the ESP keeps no sealed key and [the installation's mark](#a-key-is-made-once) -- and served only once it is sealed |
| Kept | In the device vault, on the pool: handed to the keyring, which takes it from where it was made ([decision 0033](../decisions/0033-the-runtime-vault.md)) | Sealed to the TPM, on the ESP the machine booted from, as `EFI/ATOMOS/ssh/host.tpm`, in a directory of its own below the one that holds its machine ID: `atomos-ssh-host-key-seal.service` runs `systemd-creds encrypt --with-key=tpm2-with-public-key --tpm2-public-key-pcrs=11 --tpm2-pcrs=7+12` ([decision 0065](../decisions/0065-the-signed-pcr-policy.md)) |
| Opened at every boot | By the keyring, which marks it held, so that none is made | By `atomos-ssh-host-key-open.service`, before `sysinit.target` -- the one moment the image's signed PCR policy opens what is sealed to it -- into `/run/atomos-ssh-host-key`, so that Debian's unit finds a key and makes none: the copy `atomos-init` handed on, only where the key is sealed exactly as atomos seals it |
| Given to the agent | By systemd, which asks the keyring at every start of the agent | By systemd, from `/run/atomos-ssh-host-key`, at every start of the agent |

**Why the ESP and the TPM.** Every atomos machine boots from a disk with an
ESP and has a TPM ([decision 0063](../decisions/0063-one-machine-type.md)), so
every machine has somewhere that outlasts a boot. The ESP is FAT and open to
whoever holds the disk, which is why the key lies there sealed, never in
plaintext ([the first boot](../planning/the-first-boot.md)): sealed to the
TPM's storage key, it opens on no other TPM; to PCR 7, under no other Secure
Boot state; to PCR 12 as noughts, not after a boot that configured the kernel
from outside its image; and to the image's signed policy for PCR 11, only
while the machine runs an image signed for it, and only before
`sysinit.target` -- the same policy every secret a machine seals is sealed to,
so that an update needs no sealing again. `/efi`, where `atomos-init` mounts
that ESP for the machine, is root's alone.

**How each unit decides.**

- The opening unit runs where `atomos-init` handed the sealed key on
  (`ConditionPathExists=/run/atomos-init/ssh-host-key.tpm`, below), as root,
  with the TPM alone of the devices, no
  socket, no capability and the key's directory under `/run` alone to
  write. It starts after
  systemd's units that reach the TPM early -- the storage root key's, the
  machine ID's and the root file system's measurement into PCR 15
  (`systemd-tpm2-setup-early`, `systemd-tpm2-setup`, `systemd-pcrmachine`,
  `systemd-pcrfs-root`): a PCR measured while `systemd-creds` holds its
  policy session open fails the session (`TPM_RC_PCR_CHANGED`, 0x128), which
  it starts again only so often -- 30 times in systemd 257. Before the
  ordering a booted machine's opening took six sessions, PCR 15 measured in
  the middle of it; after it, three or four on the emulated TPM, with no
  measurement systemd records, a cause not yet found. The QEMU test prints
  the number at every boot. It opens the key under a name of its own and
  moves it in place, so that a key half written is never taken for one. One
  that does not open fails, said on the console with `systemd-creds`'
  reason. No key is made in its place, and none sealed over it: Debian's
  unit and the sealing unit run only where `atomos-init` found no sealed
  key on the ESP and [the installation's mark](#a-key-is-made-once) that one
  is to be made (`ConditionPathExists=/run/atomos-init/ssh-host-key-to-make`),
  which PID 1 laid before systemd started and no unit's state decides, and
  never in atomos Setup (`ConditionKernelCommandLine=!systemd.unit=atomos-setup.target`),
  whose start makes and seals no key. So a start
  whose opening failed offers no SSH -- the host key agent, without a key,
  fails, and `ssh.service`, a check of the boot's, does not start, as
  `sshd` finds no host key: an ordinary start is not rolled back for it,
  and a start on trial is not passed -- and the sealed key stays the
  machine's: the next start that opens it serves it again (roadmap
  M4.278). Once the unit stopped, `atomos-init host-key-opened` asks
  whether the key is in place, and where it is not, says in the journal
  and on the console, as an error, [the finding](#a-key-that-does-not-open):
  why, the kept key's public half, that this start offers no SSH, and the
  one next step. An opening systemd 257 counts done while `systemd-creds`
  still opens, which it may for a command of a unit with
  `PrivatePIDs=yes` (M24.79), costs that start its SSH -- about one in
  13,000 -- and the next start serves the key again, until the key born
  in the TPM takes this path away (M4.281).
- The sealing unit runs where Debian's unit made a key at this boot, which
  leaves the public half beside it -- an opened key has none
  (`ConditionPathExists=/run/atomos-ssh-host-key/ssh_host_ed25519_key.pub`), and where
  `atomos-init` found no sealed key on the ESP and the installation's mark,
  above. The host key agent
  starts after it and needs it (`After=`, `Requires=`): a key made at a
  start is served only once it is sealed, so a start cut while it seals
  served nothing, and the next start makes a key no client saw before --
  no identity anybody saw is lost; a start whose sealing is refused serves
  none. Three commands,
  none of them a shell's: `atomos-init sealing-allowed` reads PCR 12 from the
  kernel and refuses where it is not noughts, as decision 0065 says;
  `systemd-creds encrypt` seals the key into the unit's own runtime
  directory, `/run/atomos-ssh-host-key-seal`, which systemd makes as the
  unit starts and takes away as it stops -- under a name of its own and
  renamed into place, so a credential there is whole and this start's; and
  `atomos-init keep-the-sealed-host-key` puts it on the ESP, one process
  (`atomos_init::sealing`, M4.279). That process proves what it acts on
  before it acts: the credential there, sealed exactly as `atomos-init`
  holds a key to before it hands it on at the next start -- a credential
  not there yet is refused and said --; no sealed key handed on at this
  start and none on the ESP; the installation's mark there; a start that is no version's on trial, nor
  one whose state is not known -- the boot loader's
  variable, the ESP or a counted boot's command line that does not read in
  the unit, which shows it no `/proc/cmdline` (`ProcSubset=pid`), so that
  only an uncounted start, an installation's first, seals
  (`atomos_init::esp::trial::Running`, the reader the trial's generator
  asks too) -- a version on trial, whose try may be rolled back, never
  changes what the machine is; atomos Setup's start, which the unit cannot
  tell, is held out by the unit's condition alone, above; and PCR 12
  noughts still -- a PCR is only
  ever extended. Each command of the unit
  is the first process of a PID namespace of its own, and systemd 257 may
  count one done while it still runs and start the next beside it: what
  follows the sealing never rests on it having ended. Then, in one order:
  the key's record put beside its place, `EFI/ATOMOS/ssh/host.rec` -- its
  public half, PCR 7 as it was sealed to it, and the TPM's storage root
  key as `systemd-tpm2-setup` left its public area, none of them secret --
  then the new key put at `EFI/ATOMOS/ssh/host.tpm` by the one replacement
  (written beside it, synced, renamed, synced again under its name -- FAT
  writes a renamed file's size and first cluster into its new entry only
  when the file is written back, which the power cut of the QEMU test below
  found as an empty key and record -- and the directory synced: FAT renames
  nothing atomically, and a rename cut short must find the new key
  written), which refuses a file in its place, whoever wrote it, so that
  no start ever puts a key over one; the installation's mark taken away,
  and the directory synced, so that no start makes a key on this ESP
  again; and the public half taken away. A stop's `SIGKILL` or a power cut
  after any step leaves no sealed key and the mark -- and the next start
  makes one, none having been served -- or the new one beside its record:
  switching a machine off never changes an identity anybody saw. Cut
  between the key put and the mark taken away, both are there: the next
  start opens the key, and PID 1 takes the mark away then, saying so. Root as well, the TPM its one
  device, the key's directory under `/run` and the sealed key's own directory,
  `/efi/EFI/ATOMOS/ssh`, its two places to write -- never the machine ID or
  the pools' records beside that directory.
- That directory is made, where the ESP has none, by a unit that runs
  `mkdir` and nothing else, `atomos-ssh-host-key-directory.service`, which
  the sealing unit requires: the one of the three that may write the ESP's
  atomos directory, and it reaches no device. Every disk atomos installs
  has that directory already, as the installation's mark lies in it.
  `systemd-analyze security` scores each of the three 1.3.
- Both reach the TPM through systemd, which opens the TPM Software Stack's
  libraries only when it needs them (`dlopen`), and Debian's `systemd` only
  suggests them. So where the vault keeps no host key the step that installs
  the server needs them beside it, as typed needs (`systemd::tpm_stack`:
  systemd's feature `tpm` and the device's TCTI, `libtss2-tcti-device.so.0`),
  and installs what meets them in an image laid from Debian's packages --
  `libtss2-esys-3.0.2-0t64`, `libtss2-rc0t64`, `libtss2-mu-4.0.1-0t64` and
  `libtss2-tcti-device0t64`, the systemd module's `TPM_STACK`
  (`systemd::using_the_tpm`). Without them `systemd-creds` sees no TPM
  where there is one ("AES-128-CFB missing?"), and the PCR barriers of
  decision 0065 say "No complete TPM2 support detected" and measure
  nothing.
- Root with no capability opens no file by its mode alone, and
  `/dev/tpmrm0` is the group `tss`'s (0660, `tpm-udev`): both units are
  members of it (`SupplementaryGroups=tss`), as the minimum version's units
  are, rather than given `CAP_DAC_OVERRIDE`, which passes every file's mode.
- With them comes decision 0065's barrier, as the first units that open a
  sealed secret: a drop-in on `systemd-pcrphase-sysinit.service`, which ends
  the moment by measuring `sysinit` into PCR 11 -- `FailureAction=halt`, for
  a `sysinit` that could not be measured leaves the moment open while the
  network comes up, and `Before=network-pre.target` -- and on a desktop,
  whose kernel line keeps the consoles off the screen,
  `OnFailure=atomos-consoles-halted.service`, so that they are back on it, the
  reason on them, before the machine stops
  ([decision 0269](../decisions/0269-the-start-flow-a-compositor-per-session-joined-by-one-handover-frame.md) point 3; the server's step carries where a halt says
  why, the [unit module](systemd-unit.md)'s `Halted`). The stack, its device's
  group and the barrier are one unit of use, `systemd::sealing`: the barrier
  is refused a step that does not install the stack, for without it the
  barrier measures nothing and says so nowhere -- which is what every later
  unit that opens a sealed secret takes too: the vault's, where its TPM opens
  it ([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)). On a machine without a
  TPM it measures nothing and succeeds (`--graceful`); the claim
  `ssh:sealed_moment_closed` says whether systemd took the barrier as written
  and whether the moment ended.

**What is held to the sealing before it is opened.** The ESP is not signed:
whoever holds the disk for a moment writes it. And `systemd-creds decrypt`
takes how a credential is sealed from the credential's own header. Told
`--with-key=tpm2-with-public-key`, another public key and the PCRs, systemd
257.13 opened a credential sealed with a host secret all the same; one sealed
with its null key it refuses only where a TPM is present and Secure Boot is
on, and opens anywhere else. A credential planted in the key's place would
make the machine answer with a host key its planter knows. So `atomos-init`
-- PID 1, which mounts that ESP for the machine and hands systemd the image's
PCR public key -- reads the credential's headers, which are not encrypted,
before systemd starts (`atomos_init::sealed_key`, by the form of
`atomos_init_interface::sealed_key`). It hands a copy on, as
`/run/atomos-init/ssh-host-key.tpm`, only where the key is sealed exactly as
the sealing unit seals it:

- systemd's `tpm2-with-public-key`;
- PCR 7+12 bound by their SHA-256 values;
- the signed policy for PCR 11 alone;
- the public key, byte for byte, the image's.

The opening unit opens that copy, never the ESP's file. Anything else -- a
`null`, `host`, `tpm2` or `host+tpm2-with-public-key` credential, other PCRs,
another key, a file cut short, no base64, more than 64 KiB -- is refused.
The console says why, as [the finding](#a-key-that-does-not-open) of a key
that does not open (`atomos-init: the SSH host key sealed on the ESP did not
open at this start, and is kept: PID 1 refused it before it was opened, as it
is sealed with systemd's null key, which anyone may seal with. ...`), and
`/run/atomos-init/ssh-host-key-refused` keeps the reason for the claim
`ssh:host_key_sealed`, which fails saying it. Nothing opens the refused key,
and nothing is made in its place: a file planted there, or one damaged, is
what an attack and a fault look like, and the start offers no SSH rather
than another identity. The reader is fuzzed (`check_sealed_key`) and held
to credentials systemd 257.13 sealed itself, every way it seals one
(`crates/atomos-testkit/data/credentials/`).

What no reading of a header stops: a credential sealed exactly so by someone
who can seal to this machine's TPM opens as the machine's own does. That is
anyone who ran code on the machine with its TPM, or who knows the public half
of its storage key. A TPM seal keeps the key secret; it does not prove who
sealed it. Proving the host key's origin takes something the planter cannot
make: the [host certificate](#the-host-certificate) the project's authority
signs for the key an administrator vouched for, which clients trust in place
of the key itself -- a planted key has none.

**What a changed machine does.** Another TPM -- a board replaced, a TPM
cleared -- another Secure Boot state, or an image that no longer carries the
machine's policy opens nothing: the opening unit fails on the console, the
machine makes no key in its place and offers no SSH on that start, says
[the finding](#a-key-that-does-not-open), and `ssh:host_key_sealed` fails,
saying the key did not open and is kept. The sealed key stays on the ESP as
it was, so a start that opens it again -- the TPM or the Secure Boot state
back -- answers with the machine's identity; nothing replaces it without a
person (roadmap M4.278, M4.276). A credential `atomos-init` refused is no
key the machine can open: nothing is handed on, nothing made in its place,
and the finding says why.

### A key that does not open

A sealed key that does not open is one finding, said in the journal and on the
console at the error's priority (`atomos_init::host_identity`): by
`atomos-init` once the opening unit stopped, as the catalogue's message
`ssh-host-key-unopened` (`journalctl -x` explains it; the [journal's
messages](../warnings/journal/README.md)); or, where PID 1 refused the file,
by PID 1 itself in the same words, in the kernel's log before the journal
runs -- a line with no message ID, as nothing PID 1 says has one.

```
atomos-init: the SSH host key sealed on the ESP did not open at this start, and is kept: PCR 7 holds 5a..., not 3d... as when it was sealed: Secure Boot's state changed -- its keys, db or dbx. This start offers no SSH, and no key is made in its place. The kept key is ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOrnEqcB0Fh1ZbyCjU3e9d0RCV8TRJr3BnEWCHGp3Ty. Where Secure Boot was switched off or its keys were changed by hand, bring that state back and start the machine again. Where db, dbx or the firmware was updated, the key opens under no state to come: never roll dbx back, which lets revoked boot programs in again; the machine makes no other key by itself: installing it anew, the owner's act, is what makes one, sealed at its first start and admitted to the project (atomos ssh admit).
```

Its cause is PID 1's refusal where it refused the file; otherwise the first
of the rest that holds, read from what the kernel and systemd show and from
the record beside the key -- what cannot be read or compared shows no
change -- which PID 1 reads at every
start (it hands what the record says on as
`/run/atomos-init/ssh-host-key-recorded`):

| Cause | Read from | The next step it names |
| --- | --- | --- |
| PID 1 refused the file as damaged, or sealed otherwise than atomos seals | `atomos_init::sealed_key`'s refusal | Where a copy of the sealed key the machine wrote is kept, put it back and start again; where none is, install anew |
| PID 1 refused the file as sealed to another PCR policy than the image's, or the image holds none | `atomos_init::sealed_key`'s refusal | Start the version that sealed it, from the boot menu; where none is left, install anew |
| PID 1 could not read the ESP | `atomos_init::sealed_key`'s refusal | Look at the disk the machine starts from, and start again |
| The machine shows no TPM | PCR 12 not there | Switch the TPM on in the firmware, and start again; where the TPM is gone, install anew |
| Another TPM, or this one cleared | The storage root key's public area against the record's | Where the TPM was only taken out, put it back, or its board, and start again; where it was cleared or is gone, install anew |
| Another Secure Boot state: its keys, db or dbx | PCR 7 against the record's | Where Secure Boot was switched off or its keys changed by hand, bring that state back and start again; where db, dbx or the firmware was updated, install anew -- never roll dbx back |
| A boot configured from outside its image | PCR 12 not noughts | Start without a command line, add-on or credential from outside the image |
| None of those, or nothing to compare: an opening cut short (M24.79), or a refusal of the TPM's they do not show | -- | Start again once; where the finding comes back, install anew -- the opening unit's journal holds `systemd-creds`' words |

The next step follows from the cause, and a start again is named only where
the next start can open the key: never where the cause stays at every start.
The cause is read from what the machine shows, not from the TPM's answer:
`systemd-creds decrypt`, the opener, ends with status 1 whatever the TPM
refused and carries no response code out, so `TPM_RC_POLICY_FAIL` on PCR
7's term, a policy PCR 11's signature does not meet and an object that does
not load under this TPM are told apart by PCR 7, the policy key and the
storage root key against the record. The one function from the TPM's own
refusal to its cause is 06-setupseals'.

A dictionary attack's lockout is no cause here: the key is sealed with no
PIN, so its opening uses no authorization value, which is all a lockout
refuses (TPM 2.0 Part 1, "Dictionary Attack Protection"). The record is no
proof: the ESP is not signed, and a record written there by another hand
says what that hand wrote -- it informs the finding and decides nothing;
whether the key opens is the TPM's alone. Where no record is beside the key,
or it does not read, the finding says that no record says which key is
kept, and PID 1 says why on the console. The kept key is said by its public
half, as a client is shown it and `atomos ssh admit --key` takes it, not by
its fingerprint: PID 1 and the sealing link no cryptography library
(decision 0039), and whoever compares it works the fingerprint out --
`ssh-keygen -lf` over the line, as a client does.

Where the state the key was sealed in is gone for good -- a db or dbx
update kept, a TPM cleared, a board that does not come back -- the machine
offers no SSH at every start until a person takes a new key for the machine,
and the step names installing it anew. The person's act that takes a new key
without that is 06-setupacts'; making and sealing a key belong to the
installation (D-20261227-1526-11), which atomos Setup does not do yet
(05-setupbundle). Rolling dbx back is never a step: it lets in again the
boot programs dbx revoked.

### A key is made once

A machine's SSH identity never changes by itself (the owner, 2026-12-30;
roadmap M4.276): no start makes a new host key where one was ever kept,
whatever fails -- the TPM missing, cleared or locked, Secure Boot's keys, db
or dbx changed, the ESP or the record damaged, the power cut at any step.
So a key is made at one start alone, an installation's first. Every disk
atomos installs -- the image a build writes for a machine, the disk an
installer lays out, `atomos install --beside` on a shared ESP; never a
medium -- carries the installation's mark
on its ESP, `EFI/ATOMOS/ssh/host.new` (`atomos_image::disk::HOST_KEY_TO_MAKE`,
in the eight-and-three name FAT reads in whichever case). PID 1 leaves
`/run/atomos-init/ssh-host-key-to-make` -- what Debian's unit and the
sealing unit ask for -- only where the ESP keeps no sealed key and the mark
is there; the sealing takes the mark away once the key is put, and PID 1
takes it away at a start that finds it beside a sealed key, where a sealing
was cut between the two (`atomos_init::sealed_key`). A start that finds
neither a sealed key nor the mark makes nothing and offers no SSH: the
machine had a key, or its ESP lost both. It says so on the console at the
error's priority, with the key the record beside its place names where one
reads there, and the way back:

```
atomos-init: no sealed SSH host key is on the ESP, and no installation's mark says one is to be made at this start: no key is made, as one made would be another identity, and this start offers no SSH. The record beside its place names ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOrnEqcB0Fh1ZbyCjU3e9d0RCV8TRJr3BnEWCHGp3Ty, which the machine had. Where a copy of the sealed key this machine wrote at EFI/ATOMOS/ssh/host.tpm on its ESP is kept, put it back and start the machine again: a start that opens it serves it again; atomos keeps none. Where none is kept, the machine makes no other key by itself: installing it anew, the owner's act, is what makes one, sealed at its first start and admitted to the project (atomos ssh admit).
```

`ssh:host_key_sealed` fails with it, saying `atomos-init` found no mark. The
line is said only by an image that seals a key; one whose vault keeps it, or
that serves no SSH, has none on the ESP to miss.

**The way back without a new identity** is the machine's own sealed key put
back: it opens only under the TPM and the state it was sealed to, so a copy
is no secret. Where nothing holds a copy, installing anew is the one way,
and that is a new identity, admitted again. A copy kept for every machine in
the project's one vault is not built: nothing copies the sealed key off a
machine, and no verb puts it back. The block 06-hostkeyhandback carries the
copy of the sealed key into the project's vault, and the block
05-recovervault carries bringing it back onto a machine (D-20261230-0055).
Until both land, the machine's key comes back only from a copy an
administrator took of the ESP.

**A server whose key does not open has no other way in today.** No account
logs in on a console, the serial line among them (D-20261226-1715), and SSH
is the way its administrators reach a machine from afar (Q-383): a machine
whose key does not open, or is gone, is reached by nobody until a person
stands at it -- to
put the TPM, the Secure Boot state or the key back, or to install it anew.
That is the price of never serving another identity, said plainly here
rather than paid by a client that trusts a key nobody vouched for.

**A key made is said, with its public half.** The installation's first start
says the key it made and sealed on the console and in the journal as the
catalogue's `ssh-host-key-sealed`, naming its public half, which a client is
shown on its first connection and `atomos ssh admit` takes. Where that start
finds a record of another key beside the mark -- its sealing cut before, the
key that record names never served; or someone who held the disk took the
machine's key away and put the mark back -- it seals its key all the same
and says it as a warning, `ssh-host-key-made-anew`, naming the key the
record named, or that the record does not read, and the new one: nothing is
made silently (D-20261227-1526-11). Making and sealing the key at Setup's
own installation are 05-setupbundle's.

**Two images that take turns on one ESP.** A machine's images sign their PCR
policy with the machine's own key (`pcr-policy.key` in its keys directory,
[decision 0065](../decisions/0065-the-signed-pcr-policy.md)), and
`atomos-init` hands a sealed key on only where it is sealed to the image's.
Take a second system on the same disk, started by a one-shot boot, whose
image is signed with another policy key -- another machine's, of this
project or another, or one made anew. It is refused the key the first
sealed, as sealed to another public key, makes none in its place, offers no
SSH and says [the finding](#a-key-that-does-not-open), whose next step is
to start the version that sealed the key. The sealed key stays on the ESP
as it was: the first system, started again, opens it and serves it, and no
identity is lost. One reason more that a disk holds one installation
([the laptop's desktop](../planning/the-laptop-desktop.md#the-desktop-and-the-release-runner-on-one-machine)).

**A change of db or dbx leaves the machine without SSH, today.** PCR 7
measures the Secure Boot databases, and the key is sealed to its value: an
update that appends to dbx (M4.32), or a new db key, makes the next boot
open nothing -- on every machine whose vault keeps no host key, at once --
and every start after offers no SSH and says the finding with its cause,
Secure Boot's state, and its step, installing anew, until a person acts
(M4.276), never another identity. Sealing it again to the predicted PCR 7 before the
update's reboot is M8.20's, as it is for the vault and the early key; until
it is built, an administrator does not update db or dbx of a machine
reached by SSH alone. A machine without a TPM, which atomos does not
support, makes a key at every boot until one is sealed -- the mark stays --
and serves none of them: the sealing unit fails at every boot saying `this machine has
no TPM to seal its SSH host key to`, the machine offers no SSH, and the
claim `ssh:host_key_sealed` fails. One that had a sealed key opens nothing,
offers no SSH and says the finding. The sealed key it had is left as it
was: the TPM back, the machine answers with it again.

**What the plaintext costs.** Where the TPM keeps the key,
`/run/atomos-ssh-host-key` holds it, in memory, for the whole boot, as [the host key
agent](#the-host-key-agent) needs it at every start; that is the copy the
paragraph "What it does not buy" names.

## The host certificate

The machine's key proves the machine is the one that holds it; the project's
SSH host authority proves the key is the machine's
([decision 0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md)).
An OpenSSH host certificate (`PROTOCOL.certkeys`) is the authority's
signature over the host key and the names the host is reached by, and a
client that trusts the authority -- one `@cert-authority` line in
`known_hosts` -- takes every host it certified, for those names, without
asking, and refuses a key it did not certify where it is told to refuse
(`StrictHostKeyChecking yes`).

```text
 the machine, first boot               the administrator's computer
 ───────────────────────               ────────────────────────────
 makes its host key (above)   ──────▶  atomos ssh admit gw01 --key … --fingerprint SHA256:…
 console: ssh-keygen -lf …              (the fingerprint read on the console)
                                         │ host_keys: in the project file, signed
                                         ▼
                                       atomos build gw01
                                         │ opens ssh_host_authority from the vault
                                         │ issues the certificate for gw01's names
                                         ▼
 the next image: HostCertificate ◀──── the image carries the certificate, the
 sshd shows it                          authority's public half and the revocation list
```

- **The authority** is an Ed25519 key the first build of a machine SSH
  answers on makes in the project's vault, `ssh_host_authority`, and never
  leaves it: the build that issues opens it where the administrator's key
  opens the vault. Its public half lies beside the project's keys,
  `ssh-host-authority.pub`.
- **The key is recorded once**, by `atomos ssh admit <machine> --key <key>
  --fingerprint <SHA256:...>`: the key as the machine's `.pub` says it --
  `ssh-ed25519 <base64>`, the two words after the host on the line
  `ssh-keyscan -t ed25519` prints -- and its fingerprint as the machine's own console
  says it, `ssh-keygen -lf
  /run/atomos-ssh-host-key-agent/ssh_host_ed25519_key.pub`. A fingerprint
  that is not the key's is refused, and so is a key the project revoked. The
  project file says it in `host_keys`, a single machine's or a router pair
  member's -- never a class's, whose devices share one image.
- **Every build certifies it**, for the machine's names -- where the
  project has a domain, its name below it and below each subdomain of a
  network it is on, and never the bare name, which any project may give a
  machine; where it has none, its bare name -- from an hour before it is
  issued for 365 days, and again in its last 60, or where the key, the
  names or the authority changed; it keeps the last certificate in the
  machine's keys directory, `ssh-host-certificate.pub`, and uses it while it
  holds. Only a build an owner's key opens the vault for issues: one where
  no administrator's key is -- an automatic update -- ships the certificate
  kept, and says how long it holds once it is within 60 days of its end
  ([`ssh-host-certificate-ending`](../warnings/ssh-host-certificate-ending.md)),
  as `atomos validate` does. The image carries
  it at `/etc/atomos/ssh-host-certificate.pub`, and the configuration names it
  after the key: `HostCertificate`. `sshd` matches it to the key the agent
  holds; a certificate of another key it passes over, showing the bare key.
- **Revoked keys** -- `atomos ssh revoke <machine>` moves the key to
  `revoked_host_keys`, and `atomos ssh admit` moves there the key it
  replaces -- are in every image's key revocation list,
  `/etc/atomos/ssh-revoked-hosts.krl` (`PROTOCOL.krl`, each key by its
  blob, which revokes every certificate of it), which the machine's SSH
  client is told: `RevokedHostKeys` in `/etc/ssh/ssh_config`
  ([the machine's own client](#the-machines-own-client)). A list that
  cannot be read refuses every host key.
- **The machines trust each other** by `/etc/ssh/ssh_known_hosts`:
  `@cert-authority` for every name below the project's domain -- or, without
  one, each single machine's and pair member's name -- and, through a
  rotation's transition, a second line for the authority it replaced; and
  `ssh_config` says `StrictHostKeyChecking yes` for the same names --
  and Ed25519 alone for them: `HostKeyAlgorithms
  ssh-ed25519-cert-v01@openssh.com,ssh-ed25519`, `CASignatureAlgorithms
  ssh-ed25519` and `PubkeyAcceptedAlgorithms` the persons' list, the lines
  `atomos ssh trust` writes too (`SSH_CLIENT_POLICY`) -- so
  that a machine's client refuses a key the authority did not certify
  rather than offer to trust it. The same block asks for the
  cryptography register's key exchange, cipher and MAC alone
  (`SSH_CLIENT_TRANSPORT`, [below](#the-algorithms-of-the-register)),
  which `atomos ssh trust` does not write: an OpenSSH older than 9.9 on an
  administrator's computer refuses its whole configuration over a name it
  does not know.
- **An administrator's computer** is told the same by `atomos ssh trust`,
  in `~/.ssh` (or `--ssh-directory`): the `@cert-authority` lines and a
  `@revoked` line for each key revoked in `known_hosts`, each marked
  `atomos:<project>` and replaced as a whole at the next run; the keys
  revoked in `atomos-<project>.revoked`; and `atomos-<project>.conf` --
  `Host` of the project's names, `StrictHostKeyChecking yes`, Ed25519's
  host keys, authorities' signatures and keys alone (`HostKeyAlgorithms`,
  `CASignatureAlgorithms`, `PubkeyAcceptedAlgorithms`, REQ-SEC-15),
  `RevokedHostKeys` naming that list -- included first in `config`, under a
  `# atomos:<project>` line, where OpenSSH's first value wins over any
  later `Host *`. Nothing else of either file is touched. A project whose
  names another project's authority trusted there takes too -- by
  OpenSSH's pattern rules, so `*.example` takes what `*.office.example`
  does -- is refused, both named: either authority would vouch for the
  other's machine.

**Rotated.** `atomos key rotate ssh-host-authority` keeps the old
public half as `ssh-host-authority.previous.pub`, which every machine
built and every client `atomos ssh trust` writes for trusts beside the new
one: a machine not built again yet still shows a certificate its peers
take. Its next build issues one of the new authority; `atomos key retire
ssh-host-authority` ends the transition once every machine carries one. Where the authority's
key left with somebody, `--at-once` trusts the old one no longer from the
next build on -- and every removal of an administrator, appointment that
takes `full` away and replacement of the recovery key says to rotate it so.

**Re-keyed.** A machine whose key changed -- another TPM, another Secure
Boot state -- shows its old certificate, which `sshd` passes over, and a
client that trusts the authority alone refuses it. Read the new key's
fingerprint on the console, `atomos ssh admit` it, build: the new image
certifies it, and every client takes it by the line it has. The admission
revokes the old key: a key replaced went with a board, a disk or a TPM
that left, and its certificate would otherwise hold for the rest of its
year.

**What it does not do.** A machine's first boot has no certificate yet:
its key is made there, and the next image after `atomos ssh admit` carries
one. The key recorded from the push's report (decision 0098) or handed back
by atomos Setup (M8.24) is not built yet; until then the key is admitted
by the fingerprint the console shows, an interim amendment of Q-485's
fresh TPM quote ([decision 0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md)).
A class's devices are not certified: they share one image, and their
per-device certificate through atomos Setup, kept outside it, is a row of
its own. A project of classes alone, without a domain, names no machine a
certificate is for, and trusts no authority.

## The administrators' rights

An administrator's rights on this machine
([decision 0096](../decisions/0096-the-administrators-rights.md)) make no
account here and no key in any account's file: `sshd` lets in exactly the
accounts `ssh.users` names, whatever the project's administrators hold and
wherever. The right `diagnostics` is to admit an administrator to the
machine's attested report read from afar over atomos's own mutual TLS
(Q-473, roadmap M17.17, not built yet), never to a login: one way to read a
machine's state, and no program of this module's at the machine for it.

## The host key agent

**The principle.** A server proves who it is by signing each key exchange
with its host key (RFC 4253, §8; RFC 8709 for Ed25519). The signature needs
the private half; the server's program does not. OpenSSH separates the two
with `HostKeyAgent` (`sshd_config(5)`): `sshd` is told the public half
alone, and asks an `ssh-agent` to sign, in the agent protocol OpenSSH
writes down in its `PROTOCOL.agent` (`SSH_AGENTC_SIGN_REQUEST`). atomos runs that agent as a unit of its
own on every machine, so that the one program a whole network may talk to
before it logs in never holds the key it proves itself with in its memory.
What that narrows is the disclosure of `sshd`'s memory; a file root reads
holds the key all the same (below: what it does not buy).

```text
   client ──TCP 22──▶ sshd (root, unconfined: it starts every session)
                        │  HostKey   /run/atomos-ssh-host-key-agent/ssh_host_ed25519_key
                        │            (the public half beside it, .pub; no private half)
                        │  per connection: sshd-session, the monitor
                        │    ├─ sshd-auth (user sshd, chroot, seccomp): reads the
                        │    │  client, asks the monitor to sign
                        │    └─ monitor ──AF_UNIX──▶ /run/atomos-ssh-host-key-agent/socket
                        │                              │ sign(exchange hash)
                        ▼                              ▼
             ssh.service: no credential     atomos-ssh-host-key-agent.service
                                            ssh-agent, a user of the moment;
                                            no network, no capability, no device
                                            holds the key
                                              ├─ with a pool: taken from the keyring
                                              │  at the boot's first start, then from
                                              │  the unit's descriptor store
                                              └─ without: its credential, /run,
                                                 opened from the TPM's seal, or made
```

**How it runs.**

- `atomos-ssh-host-key-agent.service` runs `ssh-agent -P "" -a
  /run/atomos-ssh-host-key-agent/socket` as a user of the moment
  (`DynamicUser=yes`): it owns nothing that outlasts it, and the key never
  touches a disk it writes. `-P ""` lets it load no library for anyone.
  It starts with `TZ=UTC0`: it says no local time, but it logs through
  glibc's `syslog`, which stamps a message in local time and reads a zone
  to do so. `UTC0` is UTC in POSIX's form, offset zero, which glibc reads
  from the words themselves once it finds no zone file of that name:
  the agent reads no zone file, neither the machine's own, which its
  profile does not name, nor another (`TZ=UTC` would read
  `/usr/share/zoneinfo/UTC`).
- Without a pool it is `Type=forking`: `ssh-agent` binds its socket before
  it forks, so the unit is up once the program systemd started has ended,
  and a client finds the socket there. Then `ssh-add` adds the key from the
  unit's credential directory, and `ssh-keygen -y` writes its public half
  beside the name `sshd` is told; the unit counts as started once both have
  run.
- **With a pool, the key outlives the keyring** (decision 0152 §7 as amended
  2026-12-31; the coordinator's ruling on speed-r15 D-1 (a)). The unit's main
  process is `atomos-keyring host-key` (`Type=notify`). At the unit's first
  start of a boot it takes the key from the keyring's socket itself, as the
  table's `take` lets it, writes the public half beside the name `sshd` is
  told, and hands systemd a record -- the boot's identifier and the key's
  seed, in a file of secret memory (`memfd_secret`, decision 0156) -- to
  keep in the unit's descriptor store (`FileDescriptorStoreMax=1`, told by
  the main process alone, `NotifyAccess=main`). At every later start of the
  boot -- the agent killed, or the main process -- systemd hands the record
  back and the key is served from it, the keyring not asked: a keyring
  that has ended takes no login with it. A record of another boot counts as
  none; one that cannot be read, or whose key is not the public half the
  first start wrote (kept across restarts, `RuntimeDirectoryPreserve=restart`),
  is refused, said (`keyring-host-key-not-held`), and no key is served.
  Ready once it listens at `/run/atomos-ssh-host-key-agent/adding`, the unit
  then starts `ssh-agent` itself (`ExecStartPost=`), and then `atomos-keyring
  host-key-added`, which asks the main process to add the key over the
  agent protocol and ends once it is in: the unit, and `sshd` after it, is up
  only then. The main process keeps a connection to the agent and ends with
  it, and systemd starts the unit again. No credential of systemd's, no
  shell, no `ssh-add`: systemd's credential step would ask the keyring at
  every restart, and failed there once it had ended (measured, speed-r15).
  Of `/run` the unit sees one of its own: its directory, the notify socket
  and the keyring's socket that gives secrets, left out where it is gone.
  systemd keeps the store while the unit is neither inactive nor failed,
  or a job is queued for it, or it is to be started again
  (`FileDescriptorStorePreserve=` left at systemd's `restart`, so that no
  record outlives a stop by hand in PID 1): a stop by hand lets it go. A
  start by hand -- `systemctl restart` among them -- asks the vault's
  conditions again, unlike the restarts systemd makes itself after an
  end, and is skipped where the keyring has ended, the unit then inactive
  and its store let go -- start the machine again then. Only the restarts
  systemd makes itself after an end serve the key from the store whether
  the keyring runs or not. The server, which requires the agent, is
  started again with it; it starts only where the agent's public half is
  there (`ConditionPathExists=` in `ssh.service.d/10-atomos.conf`), which
  the agent writes once the keyring gave it the key -- only where the
  keyring holds the device vault open at this start -- and which outlives
  the keyring. A condition on the keyring's own directory, gone with it,
  skipped the server once the agent was killed after the keyring (measured,
  2026-12-31).
- Its sandbox is the baseline and a network namespace of its own, `AF_UNIX`
  its one family, no capability, a `/dev` of the pseudo devices alone,
  `MemoryMax=64M`, `TasksMax=8`. `systemd-analyze security` scores it 0.8.
- None of its memory is swapped out: `MemorySwapMax=0` and
  `MemoryZSwapMax=0`. `ssh-agent` locks no page in memory itself, and a
  page swapped out would leave the key on the swap device -- every image's
  is `/dev/zram0` ([memory](memory.md)), a block device root reads.
- It may hold 65536 files open (`LimitNOFILE=65536`): each connection
  `sshd` serves keeps one connection to it for its whole life (below), and
  systemd's own 1024 would leave about the thousandth unsigned.
- The socket is the agent's, `0600`, in a directory systemd makes for it and
  takes away when it stops. `ssh-agent` itself answers only root and its own
  user, which narrows nothing among root's processes: any root process that
  may pass by a file's permissions reaches it -- `sshd`, and any other root
  process not confined, Debian's own units among them -- and may ask it to
  sign, or empty it (`ssh-add -D`), which stops SSH from signing until the
  agent starts again. A unit of root's confined by atomos keeps no such
  capability and opens no socket, and does not reach it. Only a mandatory
  access control profile, or confining those units, would narrow this
  further; neither is taken.
- `ssh.service` requires it and starts after it (a drop-in beside Debian's
  unit). It is restarted however it ended, and a stop asked for -- which
  `ssh-agent` ends with status 2 -- is no failure (`SuccessExitStatus=2`).
- `sshd` is told `HostKey /run/atomos-ssh-host-key-agent/ssh_host_ed25519_key`,
  a name whose private half does not exist, and `HostKeyAgent` the socket.
  `sshd` reads a key's private half first; one that is not there it passes over
  without a word and takes the `.pub` beside it, where a `HostKey` naming the
  `.pub` file itself would be read as a private key and said as a failure to
  load at every start.

**What `sshd` does with it** (OpenSSH 10.0, read in its source and run with
an agent): the listener connects to the agent once as it starts, to know it is
there, and passes the public key on. Each connection's monitor,
`sshd-session`, connects to the agent as the connection begins and keeps that
connection for its whole life: it signs the first key exchange, for the
unprivileged `sshd-auth` that reads the client and never holds a key, and
every new exchange of keys after the login (`RekeyLimit 1G 1h`), for the
process that has become the user.

**Why, and what it buys.** The build's audit refuses a unit of root's that is
given a credential by the keyring and may open an `AF_UNIX` socket (§12b): the
keyring takes a process of root's in a unit for systemd setting the unit's
credentials up, so such a unit's own program could ask for them again. `sshd`
is root and needs `AF_UNIX` -- for the journal, logind and the name service --
so it may not be given the key; with the agent it is given nothing, and the
rule holds with no exception. Beyond the rule: no flaw that reads `sshd`'s
memory -- of a monitor, of a process that has become the user, of a core it
dumps -- finds the key in it, because it was never there.

**What it does not buy, said openly.** What the agent narrows is the
disclosure of `sshd`'s *memory* -- an over-read, a core, a process that has
become the user -- not the disclosure of *files*. `sshd` is root,
unconfined, and may pass by every permission, so a flaw in it that reads a
file of its choosing, or runs code, reaches the key by doors the agent does
not close:

- **The agent's credential directory**,
  `/run/credentials/atomos-ssh-host-key-agent.service/`, on a machine
  without a pool: systemd keeps the credential there, in memory, for as
  long as the agent runs, and root reads it. With a pool there is none
  (`ssh:host_key_kept` says so): the key is in the agent's memory, the main
  process's, and the record in the unit's descriptor store, a file of
  secret memory, which no `read(2)` reads and no other process maps but one
  handed its descriptor -- systemd, and whoever takes a descriptor from
  systemd's or the main process's table (`pidfd_getfd(2)`, root's with
  `CAP_SYS_PTRACE`).
- **`/run/atomos-ssh-host-key/ssh_host_ed25519_key` on a machine whose vault keeps no key**,
  for the whole boot -- opened there from its seal on the ESP, or made there.
  The agent reads its credential afresh at every start, so the
  key has to lie where systemd finds it for as long as the agent may be
  restarted. Where the vault keeps the key, that place is the keyring and
  `/run/atomos-ssh-host-key` holds none (`ssh:host_key_kept`); without one there is no
  device vault to keep it in (Q-114), the TPM's seal opens only before
  `sysinit.target` (decision 0065), and every other place that outlasts a
  restart of the agent -- systemd's credential store under `/run`, the
  agent's own directory kept across restarts, a credential encrypted to the
  machine (`systemd-creds`), the kernel's keyring, systemd's store of a
  unit's descriptors -- is a file root reads as well, or is decrypted into
  the credential directory above at every start all the same. So the copy
  stays: moving it would change its name, not who reads it.
- **The agent's memory**, through `ptrace` (`kernel.yama.ptrace_scope`,
  `2` -- or `1` where a desktop session is configured, under which a
  process traces only what it started, and PID 1 starts the agent in the
  machine's user namespace, Q-577 -- leaves that to root:
  [an account holds the capability only in namespaces of its own](hardening.md#who-may-trace-a-process)),
  and **the keyring itself**, from the agent's
  cgroup.
- **The agent itself**: as long as it runs, root in `sshd` may ask it to
  sign whatever it likes (above).

Root in `sshd` stays root. Confining `sshd` is the answer to that, and is
not taken (above).

**What it costs.**

- One more unit, and one socket connection a connection: `ssh-agent` serves
  as many as its descriptors allow, 65526 at `LimitNOFILE=65536` -- it keeps
  ten for itself, and past the rest it accepts no more until one ends
  (OpenSSH 10.0p2's `ssh-agent.c`, read).
- A restart of the agent restarts `ssh.service` with it, both where it is
  restarted by hand (`systemctl restart`) and where systemd restarts it after
  it ended (`Restart=always`): `Requires=` carries a restart over, and
  systemd 257 restarts a unit after it ended as a start that carries it over
  as well (`RestartMode=normal`, its default). Booted and measured
  (`the_host_key_agent_restarted_or_ended_takes_sshd_with_it_and_signs_again`):
  the agent killed, and the agent restarted by hand, each left both units
  started anew and active, and a new connection signed with the same key.
  The listener's restart is harmless, and needed by nothing -- every
  connection opens its own way to the agent. Debian's `KillMode=process`
  leaves the open sessions running; each ends at its next exchange of keys
  -- within an hour, or a gibibyte -- because its monitor keeps the agent
  connection it opened and does not open another: OpenSSH's `agent sign:
  communication with agent failed`. That is inherent: a restarted agent is
  a new process, and a socket systemd held for it would not carry the old
  connections over either. Stopping the agent stops `sshd` with it, which
  `Requires=` says; an agent whose key cannot be loaded fails at every
  start until systemd's limit on starts, and `ssh.service` is refused as a
  dependency that failed.
- Without the agent, nothing is signed: a client is shown no host key, and
  `sshd` says `Could not connect to agent` (or, for an agent that holds no
  key, `agent refused operation`) and `internal error: monitor received no
  hostkeys`.

## The algorithms of the register

Every list of algorithms SSH speaks on an atomos machine is the
cryptography register's ([decision 0074](../decisions/0074-the-cryptography-crate.md);
its rows `SshKeyAgreement`, `SshCiphersAndMacs` and `SshSignatures`,
[roadmap M4.24](../planning/roadmap.md)), read from its one profile,
`atomos_cryptography::policy::SSH`, and written nowhere else: `sshd_config`,
the [backup](backup.md)'s endpoint and the backup's client, and the
machine's own client towards the project's machines take each list from
there, and `ssh:policy` holds the running server to it. The prober's
[SSH auditor](../boot/testd.md#an-ssh-server-audited), which depends on
none of the build's crates, holds a server's offer to a copy of its own,
which a test holds to the profile.

| What | The list | Why |
| --- | --- | --- |
| Key exchange | `mlkem768x25519-sha256` | ML-KEM-768 with X25519 (FIPS 203), which a quantum computer cannot read back later: the highest the image's OpenSSH 10.0p2 offers -- its `ssh -Q kex` lists no exchange of ML-KEM-1024 -- asked for everywhere (the owner, D-20261227-1555-8, amending Q-411): between atomos's machines the highest alone, towards every other peer the middle level beside it -- with OpenSSH 10.0 the two are one. Nothing else: no NTRU Prime (Q-411), no classical exchange. Once the image's OpenSSH offers `mlkem1024nistp384-sha384` (ML-KEM-1024 with P-384), it is the one key exchange between atomos's machines and the first towards every other peer: the mechanism stage's oracle reads the image's `ssh -Q kex` and fails the day it lists it |
| Cipher | `aes256-gcm@openssh.com` | AES-256 in GCM, which authenticates what it seals and which every processor atomos runs on does in hardware (BSI TR-02102-4) |
| MAC | `hmac-sha2-512-etm@openssh.com` | Never used beside the AEAD cipher; the BSI's encrypt-then-MAC, for a peer that would look for one |
| Host keys | `ssh-ed25519-cert-v01@openssh.com,ssh-ed25519` | The machine's one host key (Q-128) and its certificate ([decision 0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md)); the backup's endpoint, whose key is no host certificate's, `ssh-ed25519` alone |
| Persons' keys | `ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com` | Ed25519, on a FIDO2 security key or not (the owner, 2026-12-24 01:20; Q-087) |
| Authorities | `ssh-ed25519` | A certificate's authority signs with Ed25519 alone |

**The oldest client that connects is OpenSSH 9.9** (2024), the first to
offer `mlkem768x25519-sha256`. An older one -- Debian 12's 9.2, Ubuntu
24.04's 9.6 -- is refused before any key is asked for, in OpenSSH's own
words: `no matching key exchange method found. Their offer:
mlkem768x25519-sha256,...`. Its remedy is a newer client; nothing on the
machine lowers the bar (Q-411: current operating systems alone).

Who asks for these lists as a client, and who does not yet:

- **The backup's client** reaches the endpoints of the project's own
  machines and hubs, and asks for the register's lists alone.
- **The machine's own `ssh`, towards the project's machines**: its `Host`
  block in `/etc/ssh/ssh_config` asks for the register's key exchange,
  cipher and MAC alone (`SSH_CLIENT_TRANSPORT`); a server of the project's
  names that offers none of them is refused before any key is asked for.
- **The machine's own `ssh`, towards every other server**: the register's
  key exchange alone, its cipher and MAC -- the middle level the owner
  supports towards the outside is a key exchange's, and with OpenSSH 10.0
  the highest and the middle are one (D-20261227-1555-8) -- and a classical
  exchange only towards a server a declared exception over SSH names
  (D-20261227-2253-12): [the machine's own client](#the-machines-own-client).

## The machine's own client

In every image the module writes `/etc/ssh/ssh_config` whole, as it
writes `sshd_config`, in the one step `Write OpenSSH's client
configuration whole` -- harmless where no client is, and found by
whatever brings OpenSSH's client later, a package's dependency among
them, as the build's `dpkg --force-confold` keeps it. Wherever the
configuration says the image carries the client -- the `ssh` block's
server, which depends on it, the [backup](backup.md)'s, or `packages`
naming `openssh-client` or `openssh-server` -- `ssh:client` claims it as
OpenSSH reads it. It includes nothing:
Debian's file begins with `Include /etc/ssh/ssh_config.d/*.conf`, which
upstream OpenSSH's has not, and what atomos's client is told must not hang
on a distribution's line -- under a recipe's OpenSSH the revoked keys would
be accepted and the project's uncertified machines offered for trust
(D-20261229-0227). What a package lays in `ssh_config.d` -- systemd's
`20-systemd-ssh-proxy.conf`, which turns host-key checking off for its own
names -- is read by nobody.

OpenSSH keeps the first value it reads of a setting, so the file is
written in that order:

| Part | What it says | Why |
| --- | --- | --- |
| Before any `Host` | `HashKnownHosts yes` | A disclosed home -- a disk read, a backup let out -- lists no server its person reaches: what `known_hosts` learns is a hash of each name |
| | `RevokedHostKeys /etc/atomos/ssh-revoked-hosts.krl`, where the machine trusts the project's authority | Every key the project revoked is refused, whoever asks for it (decision 0268) |
| `Host` the project's names, first | `StrictHostKeyChecking yes`, Ed25519 and its certificate alone, the register's key exchange, cipher and MAC | A machine of the project is taken by its certificate alone, never asked about; first, so that no exception names one of them -- a server excepted over SSH that the project's names take gets no block of its own, which OpenSSH would never read |
| `Host` each server a declared exception over SSH names | `KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group16-sha512`, `Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr`, `MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com` | The classical exchanges, and the other ciphers and MACs BSI TR-02102-4 (Tables 3 and 4) recommends, after the register's, so that a server that has the register's agrees them (D-20261227-2253-12); CTR only beside a MAC over what it sealed, no `umac-64`, no `hmac-sha1` |
| `Host *` | `KexAlgorithms mlkem768x25519-sha256`, `Ciphers aes256-gcm@openssh.com`, `MACs hmac-sha2-512-etm@openssh.com` | The register's lists: no classical exchange, no `hmac-sha1`, no `umac-64`, where OpenSSH's own client offers twelve exchanges, six ciphers and ten MACs |
| | `RequiredRSASize 2048` | A host key of a foreign server is a signature someone else made, verified with every algorithm in common use from the foreign signatures' floor (D-20261224-1413-3); OpenSSH's own floor is 1024 bits |
| | `PubkeyAcceptedAlgorithms` the persons' list | A person signs in elsewhere with Ed25519 alone, as at an atomos machine |
| | `StrictHostKeyChecking ask` | OpenSSH's own: BSI TR-02102-4 section 3.6 asks that the key be checked, not how a first contact is decided |

`HostKeyAlgorithms` is left to OpenSSH for a server outside the project:
its own list is the foreign signatures' -- Ed25519, ECDSA on P-256, P-384
and P-521, RSA over SHA-2, each also certified -- which the policy names
(`SSH_FOREIGN_HOST_KEYS`) and `ssh:client` holds the client to. A list
written out makes OpenSSH stop preferring the kind of key it already knows
for a server: a server known by its ECDSA key that shows its Ed25519 one is
then refused, `Host key verification failed` (measured, OpenSSH 10.0p2).
Debian's `SendEnv LANG LC_*` and `GSSAPIAuthentication yes` are not taken
over: a server is not told the person's language, and no atomos machine
signs in by Kerberos.

**A server without a post-quantum key exchange** -- OpenSSH before 9.9,
and most other SSH servers today -- is refused before any key is asked
for, in OpenSSH's own words:

```text
Unable to negotiate with 192.0.2.7 port 22: no matching key exchange method found. Their offer: curve25519-sha256,ecdh-sha2-nistp256,...
```

Ask its operator for `mlkem768x25519-sha256` (OpenSSH 9.9 offers it).
Where that cannot be had yet, the project names that server alone in a
declared exception over SSH -- the same form a TLS server is excepted in,
its address's `ssh://` saying the protocol (or `protocol: ssh`) -- and
acknowledges it, for a year at the most
([`older-cryptography-excepted`](../warnings/older-cryptography-excepted.md)):

```yaml
# atomos.project.yaml
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 8
machines:
  - name: laptop
    instances: one
cryptographic_exceptions:
  - server: ssh://legacy.example.net
    allows: classical_key_agreement
```

An exception for a server's HTTPS never opens its SSH, nor the other way:
`validate` refuses a server's exception whose address has no scheme and
which says no `protocol`, and its finding over SSH is one of its own, by the
subject `ssh://legacy.example.net`.

Every machine of the project then asks that server, by the name the
person types -- as it is written there, in small letters: OpenSSH matches
`LEGACY.example.net` to no such block -- for the classical exchanges, and
AES-128-GCM or AES in CTR mode beside HMAC-SHA-256, after the register's;
and no other server. A server that has the register's key exchange but
not `aes256-gcm@openssh.com` needs the exception all the same. No group
exchange:
OpenSSH's client asks for a modulus of 2048 bits at the least, below the
3000 of BSI TR-02102-4 (section 3.3, remark 1), and no setting raises it;
no group 14 and nothing over SHA-1 (RFC 9142 section 5). A name the
person's own `~/.ssh/config` gives another `HostName` is matched by what
was typed, not by that.

What the file decides is every account's default: OpenSSH reads a
person's own `~/.ssh/config` and `-o` first, and a person who writes a
classical exchange there has decided it for their own connections -- or,
for a machine of the project's, `StrictHostKeyChecking` or another
`HostKeyAlgorithms`: what is written there wins over the project's `Host`
block too, and so does another `RevokedHostKeys`: OpenSSH keeps one list,
the first it reads.

## Cut to atomos

**Checked:** 2026-10-17

What was read:

- OpenSSH's own [`sshd_config(5)`](https://manpages.debian.org/trixie/openssh-server/sshd_config.5.en.html)
  as Debian 13 ships it (OpenSSH 10.0p2);
- the [CIS Debian Linux 13 Benchmark](https://www.cisecurity.org/benchmark/debian_linux)
  1.0.0, section 5.1, read through the controls of
  [ansible-lockdown's DEBIAN13-CIS](https://github.com/ansible-lockdown/DEBIAN13-CIS)
  as of 2026-10-14;
- [ssh-audit](https://github.com/jtesta/ssh-audit)'s built-in policy *Hardened
  Debian 13*, version 1, and its scan of the running server;
- the BSI's [TR-02102-4](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-4.html),
  version 2026-01, for SSH.

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | Key exchange by `mlkem768x25519-sha256` alone (2026-12-28) | Nobody can record a session now and read it with a quantum computer later; the highest the image's OpenSSH offers, asked for everywhere (D-20261227-1555-8; Q-411: no NTRU Prime). OpenSSH 9.9 (2024) is the oldest client that agrees it |
| Security | `aes256-gcm` alone (2026-12-28) | The BSI's AEAD cipher with a 256-bit key, the register's; CIS 5.1.6 takes ChaCha20-Poly1305 away for a client without the strict key exchange that answers the Terrapin attack |
| Security | `DisableForwarding`, `GSSAPIAuthentication no`, `HostbasedAuthentication no`, `IgnoreRhosts yes`, `UsePAM yes`, written out | CIS 5.1.8 to 5.1.11 and 5.1.23, and each a line the oracle has `sshd -T` say back |
| Security | A person's key Ed25519 alone, on a FIDO2 security key or not, and `CASignatureAlgorithms ssh-ed25519` (2026-12-24) | The owner's decision of 2026-12-24 01:20: atomos takes only the new, and whoever has an RSA key makes a new one; P-256 went the day before (Q-087). The check step refuses any other key first, at its line, as a key `sshd` refuses on the machine is a login that fails with nothing at build time saying why |
| Security | `RekeyLimit 1G 1h` | New session keys after a gibibyte or an hour (TR-02102-4, 3.3.1) |
| Security | `LogLevel VERBOSE` | The fingerprint of the key each login used, in the journal (CIS 5.1.15) |
| Security | `Compression no` | zlib in the server is more code a client can feed; ssh-audit's last warning |
| Security | The host key held by an agent of its own, `HostKeyAgent` (2026-12-14) | `sshd` never holds the private half in its memory; no credential for a unit of root's that may reach the keyring (§12b); [the host key agent](#the-host-key-agent) |
| Stability | `MaxStartups 10:30:60`, `PerSourcePenalties yes`, `MaxAuthTries 3`, `LoginGraceTime 20`, `MaxSessions 4` | A flood of connections that never log in is refused before it costs the machine its logins (CIS 5.1.14, 5.1.17 to 5.1.19); an address that keeps failing is refused for a while |
| Speed | ML-KEM's hybrid as the key exchange | 6 ms a login over the X25519 exchange it replaces; NTRU Prime, which an older client had, 40 ms |
| Speed | AES-GCM | 3.4 times as fast as ChaCha20-Poly1305 on a processor with AES instructions, which every one atomos runs on has |

Not taken, each with its reason:

- **AES in CTR mode**, which ssh-audit's policy and the BSI allow: it needs a
  MAC beside it, which GCM does not, and no client that has GCM lacks it.
- **RSA host keys**, which ssh-audit suggests: the machine has one host key,
  Ed25519 (Q-128).
- **RSA keys of persons**, which were taken from 3072 bits on
  (`RequiredRSASize 3072`, the BSI's TR-02102-1) until 2026-12-24: the
  owner took them away. Keys held in a TPM, a Secure Enclave, Windows
  Hello or a PIV card are mostly P-256 or RSA, so none of them signs in; a
  FIDO2 security key's Ed25519 key does.
- **A banner** (CIS 5.1.5): it protects nothing a key does not, and tells
  whoever connects what to expect.
- **File modes of `0600`** for the configuration (CIS 5.1.1): it holds no
  secret — who may log in is in `/etc/passwd`, for everyone to read too.
- **Confining `ssh.service`**, which `systemd-analyze security` scores 9.6:
  `sshd` is the parent of every login, and a confinement of it is a
  confinement of every session.
- **The BSI's NIST curves**: the host key is Ed25519 (Q-128), and the key
  exchange the hybrids with X25519, which ssh-audit and CIS ask for; the BSI
  intends to recommend hybrids with ML-KEM once their RFC is out.

The claim `ssh:policy` asks the running `sshd` how it read every line of the
policy (`atomos_config::expectations::SSH_POLICY`, the one table the module
writes `sshd_config` from) -- which key exchanges, ciphers and MACs it offers,
keys alone, no forwarding, SFTP refused unless a person's `Match` lifts it,
the limits on connections that have not logged in -- and holds each to the line the table says `sshd -T` reports (STD-SEC-57);
the mechanism stage's oracle holds those lines to Debian's own `sshd`; `ssh:audited/<network>` has
the prober's SSH auditor ask the same from every network SSH answers on
([an SSH server, audited](../boot/testd.md#an-ssh-server-audited)). What it
costs:
[measurement 0037](../measurements/0037-ssh.md).

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/ssh.rs`, with what `sshd`
and its login are told in `tests/ssh/says.rs`, runs the planner and the
modules against an in-memory image, with a stand-in sandbox that leaves behind
what `openssh-server` leaves: host keys made in the sandbox, the SFTP program
and Debian's `sshd_config`. A sandbox that installed nothing would prove nothing
about either.

| Assertion | Why it is there |
| --- | --- |
| Without the block: no configuration, `openssh-server` never asked for, no `ssh` step; with `packages: [openssh-server]` and no block, the package's `sshd_config` replaced by one that says `DenyUsers *`, and `ssh.service` not started | No account is let in that the block does not name; keys on an account are not a request (the derived default waits for M18.11) |
| With it: the package is asked for and `ssh.service` is linked into `multi-user.target.wants` | Asked for, so installed and started |
| Every line of keys only, no root, no forwarding, `PermitUserEnvironment no` | Each is a decision, and each is checked by name |
| Root named in the block: `PermitRootLogin prohibit-password`, `AllowUsers root`, and its keys -- the build's, the operator's own, or both (Q-250) -- in `/etc/atomos/ssh/root`, `0640`, root's; without it, `PermitRootLogin no` and no key there | Root by key alone, and only where the block says so (Q-178) |
| The algorithm lines are written, and nothing with `hmac-sha1` or `cbc` | Not left to the distribution |
| `PubkeyAcceptedAlgorithms`, `HostKeyAlgorithms` and `CASignatureAlgorithms` each Ed25519's alone, in `sshd_config` and in the machine's client's `Host` block of the project's names (REQ-SEC-15) | A person signs in with Ed25519 alone (the owner, 2026-12-24) |
| `AllowUsers nick`, and `archivist` — an account that exists and was not granted — nowhere | A key is not a permission |
| An owner and an administrator holding `diagnostics` at the machine's site: the module's steps are the server's and the login's (and the trust's, with an authority), each writing its declared places and no program; the configuration its golden copy, `AllowUsers nick` alone and the persons' SFTP the one `Match` block; for any rights held anywhere and any site, `AllowUsers` exactly `ssh.users` and the accounts those of the machine without administrators (a property) | A right is no login at the machine (decision 0096, amended 2026-12-23) |
| No `etc/ssh/ssh_host_*` left in the image | The one thing a host key may never be is shared |
| `ssh.service.wants/sshd-keygen.service` exists, and the drop-in resets the conditions, asks `ConditionPathExists=!/run/atomos-ssh-host-key/ssh_host_ed25519_key` in place of the packaged unit's other two, which ask whether `/etc/ssh` may be written | The machine makes its own keys, on any boot that has none |
| Where no vault keeps it -- no pool: the agent's credential read from `/run/atomos-ssh-host-key/ssh_host_ed25519_key`, after the keygen; no keeper, no table, nothing asked of the keyring, and the unit says the TPM keeps the key. `atomos-ssh-host-key-open.service` early, before `sysinit.target` and the keygen, after `tpm2.target` and systemd's early TPM units, where `atomos-init` handed the sealed key on, opening that copy with `systemd-creds decrypt` and the image's signature into a name of its own and moving it in place, the half-written one taken away however it ended, wanted by `sysinit.target`; the keygen and `atomos-ssh-host-key-seal.service` each only where `atomos-init` found no sealed key on the ESP and the installation's mark every disk atomos installs carries (`ConditionPathExists=/run/atomos-init/ssh-host-key-to-make`, its breaker the line taken away) and never in atomos Setup (`ConditionKernelCommandLine=!systemd.unit=atomos-setup.target`); the sealing unit after the keygen where the key's public half says it was made this boot, three commands and no shell -- `atomos-init sealing-allowed`, `systemd-creds encrypt` to the policy key for PCR 11 and to PCR 7 and 12 into its own runtime directory, and `atomos-init keep-the-sealed-host-key` -- wanted by `ssh.service`, writing `/run/atomos-ssh-host-key` and `/efi/EFI/ATOMOS/ssh` alone -- the keygen and the opening given that directory by `RuntimeDirectory=` (`0700`, kept once they end) -- requiring `atomos-ssh-host-key-directory.service`, which makes that directory with `mkdir` alone; the two that reach the TPM as root in the group `tss` with the TPM alone and no capability -- no socket, no network -- said on the console; the TPM Software Stack's libraries installed with the server; decision 0065's barrier on `systemd-pcrphase-sysinit.service` (`FailureAction=halt`, `Before=network-pre.target`), refused a step that does not install the stack | A machine whose vault keeps nothing keeps its key in its TPM, opens it where the policy opens it, and makes and seals a key only at the installation's first start, never where one was ever kept (decision 0065, M4.278, M4.276) |
| With a pool or without, the command is replaced — an empty `ExecStart=`, then `ssh-keygen -q -t ed25519` — and the configuration has one `HostKey` | One key, Ed25519 |
| `atomos_init::sealed_key` and the form it holds to, `atomos_init_interface::sealed_key`, held to credentials systemd 257.13 sealed itself: the one sealed as the sealing unit seals accepted and handed on as it was read, `0400`; `null`, `host`, `tpm2` and `host+tpm2-with-public-key` refused by name, another ID by its bytes; PCR 7 alone, the SHA-1 bank, a policy for other PCRs than 11, another public key, every cut through the headers, sizes past the end, no base64, more than 64 KiB, an unreadable file or key, and an image without a policy refused, each reason left `0444` for the claim; an ESP that keeps none said in a file of its own, for the claim's first boot; nothing half written left where a copy cannot be written; a byte changed in any field read refused, and any input answered (property tests, and the fuzz target `check_sealed_key`); its three places the config's and the opening unit's | A credential planted on the unsigned ESP is never opened, and the boot says why |
| With a pool and a vault: the unit also asks `!/run/atomos-keyring/kept/ssh_host_ed25519_key`, requires and runs after the vault opened (`atomos-vault-opened.service`) and hands what it made over (`ExecStartPost=`); the table, `0600`, lets the host key agent take the key itself (`take`) and `sshd-keygen.service` keep it; the agent's main process, `atomos-keyring host-key`, takes it from the keyring at its unit's first start of a boot and keeps it across its restarts in the unit's descriptor store; nothing sealed to the TPM | Made once, kept, and by nothing else |
| With a pool or without, the keygen's hardening drop-in: `ProtectSystem=strict`, nothing in `ReadWritePaths=`, `RuntimeDirectory=atomos-ssh-host-key` (`0700`, kept once it ends), `AF_UNIX` alone, no capability, no device | Root, but nothing of root's beyond the files it makes |
| With a pool or without: `HostKey /run/atomos-ssh-host-key-agent/ssh_host_ed25519_key` and `HostKeyAgent` its socket; `ssh.service`'s drop-in `Requires=` and `After=` the agent and gives no credential; no `/etc/systemd/system/ssh.service` | `sshd` signs through the agent and holds no key; Debian's unit untouched |
| The agent's unit: a user of the moment, `Type=forking`, `ssh-agent -P "" -a` the socket, `ssh-add` and then `ssh-keygen -y` once it is up, `SSH_AUTH_SOCK`, `TZ=UTC0`, its runtime directory, `Restart=always`, `SuccessExitStatus=2`, `PrivateNetwork=yes`, `AF_UNIX` alone, no capability, `PrivateDevices=yes`, no `[Install]`, nothing writable beside its directory | It holds the key and reaches nothing else |
| The build's audit of the finished image, Debian's `ssh.service` in it: fit to ship, with a pool and without; with the old drop-in that gave `sshd` the key laid over it, refused as root that may ask the keyring | §12b's rule 8 holds with no exception, and the test is shown able to fail |
| A configuration that gains a pool changes the server step's key, and every step's built on it | A machine that starts keeping its key is not served the server whose agent read it from `/run/atomos-ssh-host-key` (§13) |
| A certificate and the authority bound: `HostCertificate /etc/atomos/ssh-host-certificate.pub` after `HostKeyAgent`, the certificate there as bound, `0644`, root's; `/etc/ssh/ssh_known_hosts` `@cert-authority` for the project's names; the revocation list both revoked keys, byte for byte as `atomos_vault::ssh` writes it, and `RevokedHostKeys` naming it. A key not certified yet: no `HostCertificate`, the trust and an empty list all the same. No authority, or no SSH: none of it. A certificate issued again, or a key revoked: another plan | A machine shows what the project certified, trusts the others, and refuses what it revoked (decision 0268) |
| `sshd_config` written whole: atomos's header, `/etc/ssh/sshd_config.d` included first, `Subsystem sftp internal-sftp -p none` in the main part, and last `Match User nick` with `Subsystem sftp internal-sftp`; `/usr/lib/openssh/sftp-server` still there; `sshd -T` itself: the person `subsystem sftp internal-sftp`, any other account `subsystem sftp internal-sftp -p none` | SFTP never through the account's shell, for the accounts named alone (Q-057 as amended); a file a package installed is not this project's to delete |
| `/etc/pam.d/sshd` is Debian's stack, every line and comment in its place, but for its read of `/etc/default/locale` and the two lines that say why, whose place takes the command line's locale (`pam_env.so readenv=0 user_readenv=0 conffile=/etc/security/command-line-locale.conf`) with its two: after `pam_systemd`'s `common-session` and Debian's `pam_env`, the last line that writes the session's environment | An SSH login speaks English whatever the machine's language: the last writer decides (decision 0413 point 6, REQ-CLI-297) |
| A package whose stack is not Debian's (a line added at `/etc/pam.d/sshd`, or the stack moved to `/usr/lib/pam.d/sshd`): the build refused, naming the file | atomos's stack, written whole, would drop the package's new lines unseen (the review of commandlinelocale, finding 3) |
| `/etc/nftables.conf` has `iifname "private" tcp dport 22 accept` with its reason, and no `dport 22` without the block | The port is the block's statement, though the firewall writes it |
| A generated public key is the line in `/etc/atomos/ssh/nick`, and two different keys give two different plans | The account gets the key this build made, and the cache cannot serve the previous one |
| A build with no key for a `generate` account fails, naming `nick` and `ssh-nick`; validating plans without one | A machine locked against its own operator is a defect, not a configuration |
| The server is installed by a step of its own, which lets nobody in: `sshd_config` is still the package's own after it | Who may log in is the other step's, so that changing it does not install the server again (Q-106) |
| `ssh_config` read whole: no `Include`; `HashKnownHosts yes` and `RevokedHostKeys` before any `Host`; the project's names first, by their certificates alone and the register's lists; the server excepted over SSH, the classical exchanges, ciphers and MACs after the register's (an exception over TLS and a site's none; a server the project's names take none); `Host *` the register's lists, `RequiredRSASize 2048`, the persons' keys and `StrictHostKeyChecking ask`; `0644`, root's. A client a package names, no block: the step alone, `Host *` alone and no server's file. No authority: no list and no project block; no SSH at all: the file all the same, `Host *` alone | Every server is asked for what the register says, an older exchange only by a named, acknowledged exception (D-20261227-1555-8, D-20261227-2253-12) |

**The agent and `sshd` themselves (L2).** `sshd_signs_through_the_agent_and_a_client_sees_the_key_sshd_never_holds`
starts the agent with the very words its unit runs, its paths moved into a
directory of the test's own: the agent answers the moment the program that
forked it has ended, and holds no key yet; `ssh-add` and `ssh-keygen -y` as
the unit runs them; then Debian's `sshd` on the configuration this build writes,
on a port proven its own. `ssh-keyscan` is shown the key the agent holds --
sshd signed with it. Broken twice: the agent emptied (`ssh-add -D`), and the
agent stopped; each time no key is shown, and `sshd` says why (`agent refused
operation`, `Could not connect to agent`). `systemd_analyze_scores_the_host_key_agent_at_the_ceiling_it_says`
scores the agent's unit at the ceiling it says (`X-AtomosExposure=`, which the
unit builder derives from its walls) and not a tenth under it, and
`systemd_analyze_scores_the_units_of_the_sealed_host_key_at_the_ceilings_they_say`
the opening, the sealing and the directory's unit the same.

**The certificate and the list, held to OpenSSH (L2).**
`crates/atomos-vault/tests/ssh.rs`: `ssh-keygen -L` reads a certificate
atomos issued, field by field; atomos reads one `ssh-keygen -s` issued;
`ssh-keygen -Q` finds a key and its certificate in the list atomos writes,
and another key not. Debian's `sshd` shows a certificate atomos issued and
Debian's `ssh` takes the host by it; a host re-keyed and certified again by
the same one line; a key with no certificate and one certified by another
authority refused; a revoked key refused by the list and by `@revoked`. The
`mechanism` stage runs both, as the oracle group `openssh_`.

**The key itself (L2).** `crates/atomos-engine/tests/keys.rs` hands a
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
| `ssh:audited/<network>` | L4 | The prober's SSH auditor, run from each network the block names, finds nothing outside the cut in what the server offers there — the cut's algorithms as a client is offered them, judged by the daemon's own reader of the server's offer, which the mechanism stage holds to `ssh-audit`, a tool that is not ours ([an SSH server, audited](../boot/testd.md#an-ssh-server-audited)) |
| `ssh:closed/<network>` | L4 | Without a block: port 22 not reachable from any declared network |
| `ssh:allowed/<account>` | L2 | sshd's own reading for that account (`sshd -T`) has exactly `allowusers <account>` — not a line for a longer name that begins with it |
| `ssh:denied/<account>` | L2 | For every account the block does not name: `sshd -T -C user=<account>` does not print `allowusers <account>` |
| `ssh:key/<account>/<n>` | L1 | For each public key `keys` writes: the account's file of keys, `/etc/atomos/ssh/<account>`, holds its body — the comment at the end of a key line is free text nothing depends on |
| `ssh:generated_key/<account>` | L1 | For `keys: [generate]`: the account's file of keys holds an `ssh-ed25519` key |
| `ssh:logs_in/<account>` | L4 | For `keys: [generate]`: the account logs in from the first network SSH answers on, asked by [the prober](../planning/the-prober.md) with the private half the build kept in the keys directory, as the operator logs in with it (Q-159) -- sshd says it let that account in. Broken by the account's file of keys set aside |
| `ssh:root_by_key_only`, `ssh:root_refused` | L2 | sshd's own reading for root (`sshd -T -C user=root`): `permitrootlogin without-password` — `prohibit-password` by its older name — where the block names root, `permitrootlogin no` where it does not. Broken by a first line that permits root's login outright |
| `ssh:host_key_ed25519` | L3 | sshd's own reading (`sshd -T`) has exactly one `hostkey`, `/run/atomos-ssh-host-key-agent/ssh_host_ed25519_key`, and `hostkeyagent` the agent's socket. Broken by a second host key read first |
| `ssh:host_key_agent` | L3 | `sshd` signs with the key the agent holds: the agent (`ssh-add -L`, as root) holds the one key `sshd` names, and `ssh-keyscan` of the machine itself is shown that key -- which it is only with the server's signature by it. Where not, it says what the client heard, what `sshd` is told and what the agent answers. Broken by stopping the agent and leaving `sshd` running (`--job-mode=ignore-dependencies`), the agent held stopped while the claim is asked, mended by starting it again |
| `ssh:host_key_withheld` | L3 | `sshd` is given no key of its own: systemd's manager says over the bus (`busctl get-property`, what systemd took in, drop-ins and all) that every directive that gives a unit a credential -- `LoadCredential`, `LoadCredentialEncrypted`, `SetCredential`, `SetCredentialEncrypted`, `ImportCredential`, `ImportCredentialEx` -- is empty for `ssh.service`, a manager that does not answer counting as one that gives; `ssh.service`'s credential directory holds nothing, whatever form a key would take in it; and no private half lies beside the name `sshd` is told. Where not, it says each reason by its name, never a credential's value. Broken by a drop-in under `/run` giving `ssh.service` a credential (`SetCredential=`) and restarting it, mended by taking it away and restarting it again. `systemctl show` says each of these lists `[unprintable]`, set or not, and is not asked |
| `ssh:policy` | L3 | sshd's own reading (`sshd -T`) is every line of the policy it was [cut to](#cut-to-atomos) -- the key exchanges, ciphers and MACs and no others, keys alone and Ed25519's alone, nothing forwarded, SFTP refused in the main part, the limits on connections not yet logged in -- each as the policy table says `sshd -T` reports it -- and `port 22`, the port the firewall opens; where not, the line it does not say. The port line holds sshd to the firewall's figure, though it cannot tell the line the module writes from sshd's own default of the same number, which the golden files of the ssh module hold instead. Broken by a drop-in read first offering an older key exchange, cipher and MAC and a hundred unauthenticated connections |
| `ssh:host_certified` | L3 | Where the image carries the machine's [host certificate](#the-host-certificate): the machine's own client -- `ssh -v`, trusting nothing but `/etc/ssh/ssh_known_hosts`, held to the revocation list, `StrictHostKeyChecking yes`, for the machine's last name -- says it took the host by its certificate; the login after is refused and does not matter (one refusal is below `sshd`'s `PerSourcePenalties`, which refuse only from 15 seconds of them, measured). Broken by setting the certificate aside and restarting `sshd`, which then shows the bare key, refused |
| `ssh:host_uncertified_refused` | L3 | Where the image trusts the project's authority and the project recorded no key of the machine's, so that it carries no certificate: the same client, asked the same, refuses it -- `Host key verification failed`, never taken by a certificate or as a bare key. Broken by trusting the machine's bare key by its name in `ssh_known_hosts` (`ssh-keyscan`), as a client asked would, and mended by taking that line out |
| `ssh:hosts_revoked` | L2 | For every key the project revoked: OpenSSH's `ssh-keygen -Q` says the revocation list the machine's client reads, `/etc/atomos/ssh-revoked-hosts.krl`, holds it -- `REVOKED`, which refuses its certificates too. Broken by setting the list aside |
| `ssh:client/<keyword>`, `ssh:client/<server>/<keyword>` | L2 | One claim a line, each `ssh -G` asked with no shell and its output held to the line whole. Wherever the image carries OpenSSH's client: its own reading of `/etc/ssh/ssh_config` (`ssh -G`) for a server outside the project, `atomos-claim.invalid`, is the register's key exchange alone, its cipher and MAC, OpenSSH's own host keys -- the foreign signatures' -- `requiredrsasize 2048`, the persons' keys, `stricthostkeychecking ask` and `hashknownhosts yes`; and for each server a declared exception over SSH names that the project's names do not take, the classical exchanges, ciphers and MACs after the register's. The outside's broken by the file's `Host *` part left out, which leaves OpenSSH's own twelve key exchanges and `hmac-sha1`; an excepted server's by its `Host` line renamed |
| `ssh:client_revoking/<keyword>` | L2 | One claim a line, as `ssh:client`'s. Where the image trusts the project's authority: the same reading for the machine's own last name holds every host key to `/etc/atomos/ssh-revoked-hosts.krl` and takes a machine of the project with `stricthostkeychecking true` and the register's lists (for a class, which has no name of its own, the list alone). The list's broken by the file without its `RevokedHostKeys` line, the project's lists by its `Host` block, the file's first, renamed |
| `ssh:host_key_kept` | L3 | Where the vault keeps it: the agent's credential is there and not empty, and no host key is left in `/run/atomos-ssh-host-key`, where it was made |
| `ssh:host_key_sealed` | L3 | Where no vault keeps it: an ESP is mounted at `/efi`, the sealed key is there and not empty, and this boot's key was opened from it (`atomos-ssh-host-key-open.service` active) -- or, on the installation's first start, where nothing was sealed and the opening unit's condition was unmet, made and sealed at this boot (`atomos-ssh-host-key-seal.service` active). A sealed key that did not open fails it -- kept, no key made in its place and the start offering no SSH -- and so does one `atomos-init` refused as not sealed as atomos seals it (`/run/atomos-init/ssh-host-key-refused`, whose reason it says): the machine answers with no key, never with another than it had. A key made at this boot is taken for the first only where `atomos-init` said the ESP kept none and the installation's mark (`/run/atomos-init/ssh-host-key-to-make`); a boot it said nothing of the key at -- a key gone from the ESP, which no start makes anew -- fails it too. Where not, it says each reason, and how each unit ended. Broken by setting the sealed key aside, mended by putting it back |
| `ssh:host_key_sealing_proven` | L3 | Where no vault keeps it: what puts the key a start sealed on the ESP, `atomos-init keep-the-sealed-host-key`, asked as a sealing counted done before it wrote leaves it -- in a transient unit of the claim's own name, `atomos-ssh-host-key-sealing-proven.service`, whose `/run` is empty and to which `/efi` is read-only -- refuses, saying `the sealing left no credential at /run/atomos-ssh-host-key-seal/host.tpm` -- asked before PCR 12, so on every machine whatever its TPM. Broken by mounting `/usr/bin/true` over `atomos-init`, which then says nothing and refuses nothing, mended by unmounting it |
| `ssh:host_key_handed_kept` | L3 | Where no vault keeps it: the same program, in `atomos-ssh-host-key-handed-kept.service`, asked as a start leaves it where PID 1 handed the sealed key on -- `/dev/null` bound read-only at `/run/atomos-init/ssh-host-key.tpm` in that empty `/run` -- refuses before it looks for anything sealed, saying `PID 1 handed the sealed key on at this start (/run/atomos-init/ssh-host-key.tpm)`: a key made at a start whose sealed key did not open, or whose opening was counted done before it ended, is never sealed in its place. Broken and mended as the claim before |
| `ssh:sealed_moment_closed` | L3 | Where no vault keeps it, decision 0065's barrier: systemd's manager took it as written -- `systemctl show` says `FailureAction=halt` of `systemd-pcrphase-sysinit.service` and `network-pre.target` among the units after it, drop-ins and all -- systemd's record of its measurements (`/run/log/systemd/tpm2-measure.log`) holds `sysinit`, measured into PCR 11 past the value the policy signed, and PCR 12 (`/sys/class/tpm/tpm0/pcr-sha256/12`) is noughts. Where not, it says each reason. Broken by a drop-in under `/run` that takes the halt back (`FailureAction=none`), mended by taking it away |
| `hardening:no_private_keys` | L2 | No private key material anywhere in the image. Asked of every image, not only of one with a generated key; the key the machine made for itself lies under `/run`, which is no part of the image, so nothing is excused |

**Where they stand today.** The QEMU acceptance test
(`crates/atomos-cli/tests/qemu.rs`) boots
[the office gateway](../../examples/office/gw01.atomos.yaml) and requires
`Finished sshd-keygen.service` and `Started ssh.service` on the console — a key
made on the machine, and a server that started with it. And
`a_machine_keeps_the_host_key_its_first_boot_made` boots a virtual machine with
a pool, SSH and a vault its hypervisor opens, twice from one disk: the first
boot makes the key and hands it over, the second makes none, both answer the
claims above -- `ssh:host_key_agent` and `ssh:host_key_withheld` among them,
the agent holding the key `sshd` names and `sshd` given none -- and
`ssh-keyscan` from outside is shown the same Ed25519 key both times and no
key of another kind. And
`a_machine_whose_vault_keeps_no_key_keeps_it_sealed_to_its_tpm_across_reboots`
boots a machine with no pool sixteen times from one disk: on one TPM twice
-- the first boot makes the key and seals it, its record beside it naming
that key and a storage root key, the installation's mark taken away, and
says so with the key's public half, the second opens it and makes none, and
`ssh-keyscan` is shown the same key; on another TPM, the breaker, with no
TPM, and with Secure Boot switched off, which PCR 7 measures -- each says
[the finding](#a-key-that-does-not-open) with its own cause, the kept key
and its next step, offers no SSH, Debian's unit and the sealing
unit skipped by their condition and the ESP's `EFI/ATOMOS/ssh` byte for byte
as it was, `ssh:host_key_sealed` failing; on the first TPM with Secure Boot
on again -- the step taken -- which opens the key it sealed and serves it;
three times with a credential planted on its ESP in the key's place, sealed
as the sealing unit seals it but on another TPM to another image's PCR
public key, as an image signed with another policy key started from the
same ESP seals its own, and sealed with systemd's null key and with a host
secret: `atomos-init` refuses each, saying why in the finding, nothing opens
it, no key is made, the planted file stays as planted and
`ssh:host_key_sealed` fails; then its own sealed
key put back, which serves the key again; its sealed key alone taken off
the ESP, the record left, and then the record too: [a key gone](#a-key-is-made-once),
said with the key the record names while it is there, no key made, no SSH,
the ESP as it was -- and the key and its record put back, which serves the
machine's key again; a first start without a TPM, its sealed key and record
taken off the ESP and the installation's mark laid again: a key made, its
sealing refused before the TPM is asked, said, no key served and the ESP
as it was;
and last the power cut once a first start's console says its key may be
sealed -- during the sealing or after it, wherever the run is, which it
prints: whatever the ESP keeps then is no sealed key and the mark, or one
with its record, and the start after the cut serves the key the record
names, the mark gone; every
cut between two of the steps is `tests/sealing.rs`'s. How
`atomos-init` puts a sealed key on the ESP is tested where it is
(`crates/atomos-init/tests/sealing.rs`): a credential missing, refused or
cut short; a key handed on at this start; what a write cut short left on
the ESP; no installation's mark; and the act cut after each of its steps,
losing no sealed key and taking the mark away only once the key is put --
and in other orders, the breakers, losing the first. Test images carry a
signed PCR policy of a key of the run's own --
the test's, never the machine's -- so that this is the path a machine takes
([decision 0065](../decisions/0065-the-signed-pcr-policy.md)). And
`the_host_key_agent_restarted_or_ended_takes_sshd_with_it_and_signs_again`
kills the agent, and restarts it by hand, on a machine without a pool, and
holds what [it costs](#the-host-key-agent) says of both. The port claims are
answered from a network, not from inside the machine; the daemon in the image
reports them as asked elsewhere, and the harness boots with no network card.

sshd itself is asked about the configuration, by
`sshd_reads_the_file_this_build_writes_for_it`
([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)):
`sshd -t` checks it with a host key made for the occasion, and `sshd -T` says
what it would then do for `nick` — `allowusers nick`, no password, no root —
and reads the one `HostKey` and the `HostKeyAgent`, kept or not; and, for a configuration
that names root, what it would do for root — by key alone.
`sshd_gives_sftp_to_the_persons_alone` asks it the same of a machine an
administrator diagnoses: `allowusers nick` alone and `subsystem sftp
internal-sftp` for `nick`, `subsystem sftp internal-sftp -p none` for any
other account. The `mechanism` stage runs both where `sshd` is installed and
reports a named skip where it is not.

`systemd_analyze_scores_the_unit_that_makes_the_key_at_the_ceiling_it_derives`
scores `sshd-keygen.service` with its drop-ins at the ceiling Debian's unit
and its hardening drop-in derive, and not a tenth under it, by
`systemd-analyze security`'s own measure -- Debian's unit alone over it.

**Guesses and records on a running machine (L4).** The QEMU test
`a_right_held_on_a_machine_makes_no_login_there_and_its_people_log_in_as_declared`
asks the [guesses and
records](#guesses-records-and-a-neighbours-silent-connections) of its
machine's `sshd` last, from the host: a refused and an admitted login in the
journal as root reads it back, each by its source port, with the offered key's
fingerprint, within the machine's clock -- broken by `LogLevel INFO`, which
loses the refused key's line, and by `LogLevel ERROR` for the host's
connections, which loses the admitted key's too; and refused keys until `sshd`
says it penalises 10.0.2.2, for seconds within what `sshd -T` says of its
penalties, and refuses the next connection, ada's own key, by its own line --
broken by `PerSourcePenalties no`. Every breaker is the claims' own,
`sshd_told_first`. The neighbour's silent connections are measured by the
oracle
`a_neighbour_s_silent_connections_from_many_addresses_make_sshd_refuse_an_administrator`,
which the `mechanism` stage runs, its breaker `MaxStartups` unchecked.

## Pitfalls

**A new TPM, or a new Secure Boot state, leaves the machine without SSH.**
Where the TPM keeps the key, a mainboard replaced, a TPM cleared, Secure Boot
switched on or off or a key of the firmware's changed opens nothing: the
machine says so on its console (`Failed to start
atomos-ssh-host-key-open.service`) and offers no SSH, as the sealed key is
never replaced without a person -- what a person does then is roadmap
M4.276's. No key is made in its place, and a key gone from the ESP is never made
anew: the machine stays without SSH until a person brings the state or the
key back, or installs it anew ([a key is made once](#a-key-is-made-once)).
Where a machine was installed anew, check the key its first start says on
its console before admitting it: `ssh-keygen -lf
/run/atomos-ssh-host-key-agent/ssh_host_ed25519_key.pub`. A machine whose
firmware hands its boot loader a command line from outside the image
measures it into PCR 12, and its first key is not sealed: the sealing unit
says so at every boot until a start without it seals one.

**Restarting the host key agent ends the open sessions within the hour.**
Each connection's monitor keeps the agent connection it opened, and signs
every new exchange of keys through it; a new agent is a connection that no
longer answers, and the session ends at its next exchange (`RekeyLimit 1G
1h`) with `agent sign: communication with agent failed` in the journal.
Restart the agent -- and with it `sshd`, which needs it -- when the sessions
may go; a new connection is signed at once.

**SSH and a pool need a `vault:` block.** The key is kept in the vault, so a
configuration that would keep one says how its vault opens; the check step
refuses it otherwise, naming the three ways.

**A host key in the vault the build carries is refused.** A name is in one half
of the vault or the other: an entry `ssh_host_ed25519_key` in the configuration's
vault is one the keyring will not keep beside it, and `sshd-keygen.service`
fails at every boot saying so. Take it out of the vault; the machine makes its
own.

**Ed25519, on a security key or not, and nothing else.** A person signs in
with one of two keys: an Ed25519 key, made with `ssh-keygen -t ed25519`, or a
FIDO2 security key's Ed25519 key, `sk-ssh-ed25519@openssh.com`, made with
`ssh-keygen -t ed25519-sk`. `PubkeyAcceptedAlgorithms` names these alone,
each with its certificate, and the check refuses any other key type at its
line, saying why and how to make one that signs in -- rather than writing a
key the server would then refuse at login. An RSA key (`ssh-rsa`) is refused
since 2026-12-24 (the owner's decision of 01:20, D-20261224-0120-6): atomos
takes only the new, and whoever has an RSA key makes a new one. ECDSA on the
NIST curves, on a security key or not (`sk-ecdsa-sha2-nistp256@openssh.com`),
is refused (Q-087, and the owner's decision of 2026-12-23), and DSA, which
OpenSSH itself no longer takes. Keys held in a TPM, a Secure Enclave, Windows
Hello or a PIV card are mostly P-256 or RSA, so none of them signs in; a
FIDO2 security key does. A security key is the strongest of the two: the
private key never leaves the token, and with `PubkeyAuthOptions
touch-required` every login needs it touched, which no line in
`authorized_keys` can turn off (Q-087). A private key kept in the machine's
key directory for an account, `ssh-<account>`, is refused the same way
unless it is Ed25519: move it aside and build again, and a new pair is made.

```yaml refused ssh.users.keys
# gw01.atomos.yaml
networks:
  - network: office
users:
  - name: nick
    service: false
ssh:
  reachable_from: [office]
  users:
    - user: nick
      keys:
        - ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDFHunt468J1JRLcWk nick@laptop
```

```yaml refused ssh.users.keys
# gw01.atomos.yaml
networks:
  - network: office
users:
  - name: nick
    service: false
ssh:
  reachable_from: [office]
  users:
    - user: nick
      keys:
        - ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY= nick@laptop
```

**Three attempts.** `MaxAuthTries 3` counts every key a client offers. An agent
holding several keys can be disconnected before it reaches the right one;
`ssh -o IdentitiesOnly=yes -i <key>` offers only that one.

**Nothing is forwarded.** `ssh -L`, `-R`, `-D`, `-A` and X11 do not work, and
there is no field to change it. A forwarded port is a way into a network for
something that was only allowed a shell.

**An empty `users` list is refused.** It would not mean "nobody": the names
become `AllowUsers`, and with none the configuration has no such line, so `sshd`
would restrict no account by name. Name at least one account, or remove the
block.

```yaml refused ssh.users
# gw01.atomos.yaml
networks:
  - network: office
ssh:
  reachable_from: [office]
  users: []
```

**Keep the key directory.** With `keys: [generate]`, `atomos.project.keys/<machine>/` holds
the only copy of the private key. A second build uses what it finds there, so
clients keep trusting the machine, and nothing in it is ever overwritten.

**The configuration is generated.** Copying a file of your own to
`/etc/ssh/sshd_config`, into `/etc/ssh/sshd_config.d/`, or to the client's
`/etc/ssh/ssh_config` with `files` is refused: one path, one writer -- a
server the client must reach by a classical exchange is a declared
exception's, over SSH.

**Something to get in with.** An account let in with no key at all is
refused: it would be in the file and locked out of the machine.

```yaml refused ssh.users.keys
# gw01.atomos.yaml
networks:
  - network: office
users:
  - name: nick
    service: false
ssh:
  reachable_from: [office]
  users:
    - user: nick
      keys: []
```

**From the exposed network, with a warning.** Naming the network marked
`internet: exposed` makes SSH reachable from the internet (Q-336); the build
warns, with the reason
([`reached-from-the-internet`](../warnings/reached-from-the-internet.md)): an
administration port is what every scanner tries first, and no threat feed
screens it there -- the administrators' way in is exempt from every list the
machine fills itself ([decision
0309](../decisions/0309-the-ruleset-proved-from-its-text.md)), so an address
on a drop list reaches sshd, held by keys alone and the per-client limit. A
WireGuard access keeps it off the internet altogether. Behind somebody else's router,
`internet: outbound`, the network is an inward one and SSH answers there --
from the network's own subnet alone, which a machine taking its address by
DHCP says as the network's `range`; without one, the check refuses it, as the
router's subnet is not known when the image is built.

## Example

One account, its declared key, reachable from the one network the machine is on:

```yaml
# workstation.atomos.yaml
networks:
  - network: office
    socket: pci-0000:00:10.0
    tagged: false
users:
  - name: nick
    service: false
ssh:
  reachable_from: [office]
  users:
    - user: nick
      keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@workstation
```

A gateway reachable from the two networks it runs and from nowhere else, with a
person who brings a key, a deployment account whose key the build makes, and an
account that exists and is not let in:

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    socket: pci-0000:00:10.0
    tagged: false
    role: provider

  - network: admin
    socket: pci-0000:00:11.0
    tagged: false
    role: provider

  - network: external
    socket: pci-0000:00:12.0
    tagged: false

dns:
  upstream: [9.9.9.9, 149.112.112.112]

users:
  - name: nick
    service: false
  - name: deploy
    service: false
  - name: archivist
    service: false

ssh:
  reachable_from: [private, admin]
  users:
    - user: nick
      keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@workstation
    - user: deploy
      keys: [generate]

firewall:
  routes:
    - from: private
      to: external
vault:
  unlock: passphrase

acknowledge:
  - warning: state-in-memory
    digest: 51d43e018ac773eceb891e124234cb772570679b7dba58315b712078309a3ca7
    because: what it keeps is fetched or handed out again at every start
```

The configuration says `AllowUsers nick` and `AllowUsers deploy`, and ends
with their SFTP, `Match User nick,deploy`. The ruleset
opens 22/tcp on `private` and `admin`, and the derived claims say it is closed
from `external` and that `archivist` is not let in. The first build writes
`deploy`'s private key into the machine's own directory beside the project,
`atomos.project.keys/<machine>/`, and every later build uses it again.

## See also

- [`users`](users.md) — the accounts, and where a declared or generated key ends
  up
- [`firewall`](firewall.md) — who writes the opening, and the limit on it
- [`networks`](networks.md) — the networks `reachable_from` names
- [The schema: SSH, because it is the case everything else follows](../schema/README.md#ssh-because-it-is-the-case-everything-else-follows)
- [The first boot](../planning/the-first-boot.md) — the order a machine's
  identity comes up in
- [Decision 0033](../decisions/0033-the-runtime-vault.md) — the device vault,
  and how a unit is given what it keeps
- [Decision 0013](../decisions/0013-generated-key-material.md) — what a build
  hands the operator besides the image
