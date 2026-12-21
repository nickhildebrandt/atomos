# ssh

## Summary

Remote access for the accounts an `ssh` block names: the one way in by SSH
that is built, so a machine without the block lets nobody in.

**The default the owner decided (2026-12-16, by voice), not built yet.** The
administrators' shell is on wherever a machine provides services or serves
networks, and off until enabled elsewhere -- derived from what the
configuration holds, never from a label of what the machine is. A read-only
diagnostics principal, no shell, answering on internal networks alone, is on
every machine. Both log in with short-lived certificates of the SSH CA
([Q-392](../QUESTIONS.md#settled)), never with a long-lived key on an
account, so they come with the CA and this module rebuilt on it
([roadmap M18.11](../planning/roadmap.md)) and the diagnostics report
([M17](../planning/roadmap.md)). Until then nothing changes below: switching
a root shell on by default with the administrators' long-lived keys would be
weaker than the decision, not a step towards it.

When the block is there,
this module installs `openssh-server`, writes one fragment of settings —
`/etc/ssh/sshd_config.d/10-atomos.conf` — that lets in exactly the accounts the
block names, by key and by nothing else, and has every machine make its own
host key -- the ones the package made while the image was being built are
taken out by the package facility, whoever asked for the package
([apt](apt.md#what-a-package-makes-for-one-machine)): one,
Ed25519. A machine with a pool keeps it in the vault's runtime half, and `sshd`
is given it from there at every start
([decision 0033](../decisions/0033-the-runtime-vault.md)).

Two steps: the server — installed, its host keys taken out, the unit that makes
a machine's own key on its first boot and, where the machine keeps it, what
hands it to the vault and gives it to `sshd` — and the fragment that says who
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
| `ssh` | map | absent | no | Absent means SSH is off: no package, no fragment, no step, and port 22 closed on every network |
| `ssh.reachable_from` | list of network names | — | yes, at least one | The networks port 22 is opened on. Each must be declared under `networks`, and none may be one the internet reaches into (`internet: exposed`). On one the internet is behind and does not reach into (`internet: outbound`), port 22 is accepted from the network's own subnet and IPv6 link-local alone, and the network says its `range` where the machine takes its address by DHCP (Q-330). Read by [`firewall`](firewall.md), which writes the opening; this module does not open anything itself |
| `ssh.users` | list | — | yes | The accounts allowed in |
| `ssh.users.user` | string | — | yes | An account declared under `users`, listed once — or `root`, every image's, which has no entry there (Q-178). It becomes `AllowUsers <name>` |
| `ssh.users.keys` | list: public keys, and `generate` | — | yes, at least one | What the account logs in with (Q-250). A public key as a `.pub` file holds it, one line each in the account's file of keys, `/etc/atomos/ssh/<account>`; `generate`, an ed25519 pair made at build time, its public half into that file and its private half into the machine's key directory, `atomos.project.keys/<machine>/`, at 0600, and never into the image ([decision 0013](../decisions/0013-generated-key-material.md)). Root takes either, as every account does |

The keys are written here and nowhere else: what lets an account in is said
where it is let in, so no key can sit on an account nothing serves.

What is decided here and cannot be set:

| Setting | Values |
| --- | --- |
| Keys, and only keys — from one file, the one `users` writes | `PubkeyAuthentication yes`, `AuthenticationMethods publickey`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitEmptyPasswords no`, `AuthorizedKeysFile /etc/atomos/ssh/%u` — a file of root's in the image for each account, never the account's home: a key in a home is one the person, a program running as them or a filesystem mounted over the home could add, and OpenSSH's default reads two there, the second `authorized_keys2`, which nothing here writes and a copy could fill with keys nobody declared; a `files:` copy to `~/.ssh/authorized_keys*` is refused at the check step, naming `ssh.users` ([decision 0229](../decisions/0229-ssh-keys-are-declared-and-outside-the-home.md)) |
| No other door, by name | `GSSAPIAuthentication no`, `HostbasedAuthentication no`, `IgnoreRhosts yes`; `UsePAM yes`, so that PAM's account and session halves still run for a key's login |
| An RSA key long enough | `RequiredRSASize 3072`; the check step refuses a shorter key first, with its length |
| Root by key alone, and only where the block names it (Q-178) | `PermitRootLogin prohibit-password` where `ssh.users` names `root`, whose keys -- the one the build makes it, `keys: [generate]`, a public key of the operator's own, or both (Q-250) -- go into `/etc/atomos/ssh/root`, and which warns ([`root-over-ssh`](../warnings/root-over-ssh.md)); `PermitRootLogin no` where it does not — and then there is no key on root's account either; both are said rather than one relied on |
| Nothing carried but the session | `DisableForwarding yes`, and each kind of forwarding off by its own name too: `AllowTcpForwarding no`, `AllowAgentForwarding no`, `AllowStreamLocalForwarding no`, `GatewayPorts no`, `PermitTunnel no`, `X11Forwarding no` |
| The client's environment stays the client's | `PermitUserEnvironment no` |
| Modern algorithms, written out | `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com` — post-quantum hybrids alone; `Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com`; `MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com`; `HostKeyAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com`, the one host key there is; `RekeyLimit 1G 1h`; `PubkeyAcceptedAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-256`, and `PubkeyAuthOptions touch-required`, so a security key signs only when it is touched. Written out rather than left to the distribution, because "whatever this build of OpenSSH defaults to" is not something anybody can check |
| A connection that is not a session yet costs something | `MaxAuthTries 3`, `LoginGraceTime 20`, `MaxSessions 4`, `MaxStartups 10:30:60`, `PerSourcePenalties yes` |
| Who logged in with which key | `LogLevel VERBOSE`: the key's fingerprint in the journal, at every login |
| A client that has gone is let go | `ClientAliveInterval 300`, `ClientAliveCountMax 2` |
| The port | 22. A non-standard port is obscurity, and the firewall already decides who may reach it |
| SFTP | On. It could only be turned off by deleting the program behind it, and nothing a package ships is deleted ([Q-057](../QUESTIONS.md#settled)) |

**Where the fragment goes.** Into `sshd_config.d`, never on top of
`sshd_config`, which the next package upgrade would fight over. `sshd` takes the
first value it is given for a keyword, and Debian's own file includes the
directory on its first line, so what this writes wins without anything being
overwritten.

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
since there are no passwords.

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
  asks the packaged unit's other two again (`ConditionPathIsReadWrite=/etc/ssh`,
  `ConditionPathIsSymbolicLink=!/etc/ssh`), with
  `ConditionPathExists=!/etc/ssh/ssh_host_ed25519_key` in place of the first
  boot. It was found by booting an image whose `sshd` said
  `no hostkeys available -- exiting`, five times.
- **One key, Ed25519.** Debian's unit runs `ssh-keygen -A`, which makes RSA and
  ECDSA keys beside it; whatever a machine makes is as strong as it can be
  (Q-128). A second drop-in, `20-atomos-ed25519.conf`, replaces the command
  with `ssh-keygen -q -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key`, and
  the fragment names the one key with `HostKey`, so that `sshd` looks for no
  other. The same drop-in renames the unit to say whether the key lasts —
  `Make this machine's SSH host key, which its vault keeps`, or `…, which lasts
  until it stops` — which systemd says on the console and in the journal at
  every boot that makes one (Q-049).
- **Kept, where the machine has a pool** and its vault opens at boot (Q-128).
  The keyring marks every entry the vault's runtime half holds, at
  `/run/atomos-keyring/kept/<entry>`, before it says it is ready; the key is made
  only where `ssh_host_ed25519_key` is not marked, after the keyring, and the
  same unit then runs `atomos-keyring keep ssh_host_ed25519_key
  /etc/ssh/ssh_host_ed25519_key` (`ExecStartPost=`): the keyring keeps it,
  written to the pool before it answers, and the file and its public half are
  taken away. The key is never pointed at on a disk: the
  [host key agent](#the-host-key-agent) is given it
  (`LoadCredential=ssh_host_ed25519_key:/run/atomos-keyring/give`), and
  systemd asks the keyring for it whenever the agent starts. Which unit is
  given and which keeps is the table `/etc/atomos/credentials.d/ssh` (`0600`),
  and nothing else is either.
- **Held by an agent, never in `sshd`'s memory**, on every machine: the
  [host key agent](#the-host-key-agent) below.
- **The unit that makes the key is confined.** Debian's runs as root with
  nothing taken away; a third drop-in, `90-atomos-hardening.conf`, lays the
  baseline every unit of atomos's carries over it, as over the daemons
  ([Q-091](../QUESTIONS.md#settled)): no capability, nothing written but
  `/etc/ssh`, no socket but a local one. `systemd-analyze security` scores
  Debian's unit 9.4 and the confined one 1.6.
- **No account by accident.** `AllowUsers` names each granted account; an
  account with keys and no grant cannot be written in the first place.

What it does not do, deliberately: SFTP stays on (above), and the port is not
configurable. `ssh.service` and `sshd-keygen.service` are Debian's units and
stay as shipped; the drop-ins change a condition, the command that makes the
key and what `sshd` starts after, and the keygen's is confined; none confines
`sshd`, which is the parent of every login session, and a confinement would
confine every session too. Every drop-in is written by
[`systemd-unit`](systemd-unit.md), which renders all unit text (§5a).

## The administrators' principals

An administrator reaches a machine with the rights they hold on it
([decision 0096](../decisions/0096-the-administrators-rights.md)) as a
principal: an account of its own, which their right lets their key in to and
nothing else does. Today there is one, `atomos-diagnostics`, for
`diagnostics` -- `full` holds it too. Where an administrator of the project
holds it on this machine and the `ssh` block is there, the module

- makes the account, a service account whose shell is its one program,
  `/usr/lib/atomos/diagnose`, as the backup's endpoint is (OpenSSH runs a
  forced program through the account's shell, `$SHELL -c`): it prints the
  machine's name, version, kernel, uptime, load, memory, systemd's state and
  every failed unit, read where any account reads them, and refuses with
  status 2 any command a client sends;
- writes `/etc/atomos/ssh/atomos-diagnostics`, the account's file as every
  account's is -- root's, `0640`, in the account's own group: the keys of
  exactly the administrators who hold the right here, each named by its
  comment, from the project's signed list, and each `restrict`ed -- no
  forwarding, no terminal, no agent -- beside the fragment's own
  `DisableForwarding yes`;
- allows the account beside `ssh.users`, and ends the fragment with a
  `Match User atomos-diagnostics` block that says `PermitTTY no`; `sshd`
  finds the keys where it finds every account's,
  `AuthorizedKeysFile /etc/atomos/ssh/%u`. A `Match` block ends with the
  file that includes it (OpenSSH 10.0, checked with `sshd -T`), so it is
  last.

An administrator whose rights do not reach this machine has no key in the
file; a machine nobody holds `diagnostics` on has no account, no file and no
`Match` block, and its claims say `sshd` allows nobody in as it. The keys are
the administrators' own until the atomos CA signs certificates for the
principals (M18.11).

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
                                            holds the key: its credential
                                              ├─ with a pool: from the keyring,
                                              │  out of the vault's runtime half
                                              └─ without: /etc/ssh, made this boot
```

**How it runs.**

- `atomos-ssh-host-key-agent.service` runs `ssh-agent -P "" -a
  /run/atomos-ssh-host-key-agent/socket` as a user of the moment
  (`DynamicUser=yes`): it owns nothing that outlasts it, and the key never
  touches a disk it writes. `-P ""` lets it load no library for anyone.
- It is `Type=forking`: `ssh-agent` binds its socket before it forks, so the
  unit is up once the program systemd started has ended, and a client finds
  the socket there. Then `ssh-add` adds the key from the unit's credential
  directory, and `ssh-keygen -y` writes its public half beside the name `sshd`
  is told; the unit counts as started once both have run.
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
  `/run/credentials/atomos-ssh-host-key-agent.service/`, on every machine:
  systemd keeps the credential there, in memory, for as long as the agent
  runs, and root reads it.
- **`/etc/ssh/ssh_host_ed25519_key` on a machine without a pool**, for the
  whole boot. The agent reads its credential afresh at every start, so the
  key has to lie where systemd finds it for as long as the agent may be
  restarted. Where the machine keeps its key, that place is the keyring and
  `/etc/ssh` holds none (`ssh:host_key_kept`); without a pool there is no
  runtime vault to keep it in (Q-114), and every other place that outlasts a
  restart of the agent -- systemd's credential store under `/run`, the
  agent's own directory kept across restarts, a credential encrypted to the
  machine (`systemd-creds`), the kernel's keyring, systemd's store of a
  unit's descriptors -- is a file root reads as well, or is decrypted into
  the credential directory above at every start all the same. So the copy
  stays: moving it would change its name, not who reads it.
- **The agent's memory**, through `ptrace` (`kernel.yama.ptrace_scope=2`
  leaves that to root), and **the keyring itself**, from the agent's cgroup.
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
  version 2026-01, for SSH, and TR-02102-1 for the length of an RSA key.

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | Key exchange by `mlkem768x25519-sha256` and `sntrup761x25519-sha512` alone | Nobody can record a session now and read it with a quantum computer later; ssh-audit's Debian 13 policy, CIS 5.1.13. Every OpenSSH since 8.5 (2021) has one of them |
| Security | `aes256-gcm`, `aes128-gcm`, nothing else | The BSI's two AEAD ciphers; CIS 5.1.6 takes ChaCha20-Poly1305 away for a client without the strict key exchange that answers the Terrapin attack |
| Security | `DisableForwarding`, `GSSAPIAuthentication no`, `HostbasedAuthentication no`, `IgnoreRhosts yes`, `UsePAM yes`, written out | CIS 5.1.8 to 5.1.11 and 5.1.23, and each a line the oracle has `sshd -T` say back |
| Security | `RequiredRSASize 3072`, and the check step refuses a shorter key first | The BSI's 3000 bits; a key `sshd` refuses on the machine is a login that fails with nothing at build time saying why |
| Security | `RekeyLimit 1G 1h` | New session keys after a gibibyte or an hour (TR-02102-4, 3.3.1) |
| Security | `LogLevel VERBOSE` | The fingerprint of the key each login used, in the journal (CIS 5.1.15) |
| Security | `Compression no` | zlib in the server is more code a client can feed; ssh-audit's last warning |
| Security | The host key held by an agent of its own, `HostKeyAgent` (2026-12-14) | `sshd` never holds the private half in its memory; no credential for a unit of root's that may reach the keyring (§12b); [the host key agent](#the-host-key-agent) |
| Stability | `MaxStartups 10:30:60`, `PerSourcePenalties yes`, `MaxAuthTries 3`, `LoginGraceTime 20`, `MaxSessions 4` | A flood of connections that never log in is refused before it costs the machine its logins (CIS 5.1.14, 5.1.17 to 5.1.19); an address that keeps failing is refused for a while |
| Speed | ML-KEM first among the key exchanges | 6 ms a login over the X25519 exchange it replaces; NTRU Prime, for an older client, 40 ms |
| Speed | AES-GCM | 3.4 times as fast as ChaCha20-Poly1305 on a processor with AES instructions, which every one atomos runs on has |

Not taken, each with its reason:

- **AES in CTR mode**, which ssh-audit's policy and the BSI allow: it needs a
  MAC beside it, which GCM does not, and no client that has GCM lacks it.
- **RSA host keys**, which ssh-audit suggests: the machine has one host key,
  Ed25519 (Q-128).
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

The claim `ssh:algorithms` asks the running `sshd` which key exchanges, ciphers
and MACs it offers, and holds them to these lists; `ssh:audited/<network>` has
the prober ask `ssh-audit` the same from every network SSH answers on. What it
costs:
[measurement 0037](../measurements/0037-ssh.md).

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/ssh.rs` runs the planner and the
modules against an in-memory image, with a stand-in sandbox that leaves behind
what `openssh-server` leaves: host keys made in the sandbox, the SFTP program
and Debian's `sshd_config`. A sandbox that installed nothing would prove nothing
about either.

| Assertion | Why it is there |
| --- | --- |
| Without the block: no fragment, `openssh-server` never asked for, no `ssh` step | No account is let in that the block does not name; keys on an account are not a request (the derived default waits for M18.11) |
| With it: the package is asked for and `ssh.service` is linked into `multi-user.target.wants` | Asked for, so installed and started |
| Every line of keys only, no root, no forwarding, `PermitUserEnvironment no` | Each is a decision, and each is checked by name |
| Root named in the block: `PermitRootLogin prohibit-password`, `AllowUsers root`, and its keys -- the build's, the operator's own, or both (Q-250) -- in `/etc/atomos/ssh/root`, `0640`, root's; without it, `PermitRootLogin no` and no key there | Root by key alone, and only where the block says so (Q-178) |
| The algorithm lines are written, and nothing with `hmac-sha1` or `cbc` | Not left to the distribution |
| `AllowUsers nick`, and `archivist` — an account that exists and was not granted — nowhere | A key is not a permission |
| An owner and an administrator holding `diagnostics` at the machine's site: `atomos-diagnostics` in `/etc/passwd` with the report as its shell, the keys file holding both keys, `0640`, root's and in the account's own group, `AllowUsers atomos-diagnostics`, the `Match` block last, the step `Let administrators diagnose: ada, dora`; at another site, only the owner's key; with nobody holding it, no account, file or `Match` block; without SSH, no principal | A right reaches the machine where its scope does, and nowhere else (decision 0096) |
| The report run as `sshd` runs it: every line with no argument, status 2 and `refused:` with `-c` | Its one command, whatever a client asks |
| The claims: the keys file exactly, `sshd -T`'s reading for the account and the program, each with its breaker; `ssh:principal_refused/atomos-diagnostics` where nobody holds it | Each shown able to fail |
| No `etc/ssh/ssh_host_*` left in the image | The one thing a host key may never be is shared |
| `ssh.service.wants/sshd-keygen.service` exists, and the drop-in resets the conditions, asks the packaged unit's other two again, and `ConditionPathExists=!/etc/ssh/ssh_host_ed25519_key` | The machine makes its own keys, on any boot that has none |
| With a pool or without, the command is replaced — an empty `ExecStart=`, then `ssh-keygen -q -t ed25519` — and the fragment has one `HostKey` | One key, Ed25519 |
| Without a pool: the agent's credential read from `/etc/ssh/ssh_host_ed25519_key`, after the keygen; no keeper, no table, nothing asked of the keyring, and the unit says the key lasts until the machine stops | A machine that keeps nothing hands nothing to the keyring, and says so |
| With a pool and a vault: the unit also asks `!/run/atomos-keyring/kept/ssh_host_ed25519_key`, runs after the keyring and hands what it made over (`ExecStartPost=`); the table, `0600`, gives the host key agent its credential and lets `sshd-keygen.service` keep it; the agent asks the keyring, after it and the keygen | Made once, kept, and by nothing else |
| With a pool or without, the keygen's hardening drop-in: `ProtectSystem=strict`, `ReadWritePaths=/etc/ssh`, `AF_UNIX` alone, no capability, no device | Root, but nothing of root's beyond the files it makes |
| With a pool or without: `HostKey /run/atomos-ssh-host-key-agent/ssh_host_ed25519_key` and `HostKeyAgent` its socket; `ssh.service`'s drop-in `Requires=` and `After=` the agent and gives no credential; no `/etc/systemd/system/ssh.service` | `sshd` signs through the agent and holds no key; Debian's unit untouched |
| The agent's unit: a user of the moment, `Type=forking`, `ssh-agent -P "" -a` the socket, `ssh-add` and then `ssh-keygen -y` once it is up, `SSH_AUTH_SOCK`, its runtime directory, `Restart=always`, `SuccessExitStatus=2`, `PrivateNetwork=yes`, `AF_UNIX` alone, no capability, `PrivateDevices=yes`, no `[Install]`, nothing writable beside its directory | It holds the key and reaches nothing else |
| The build's audit of the finished image, Debian's `ssh.service` in it: fit to ship, with a pool and without; with the old drop-in that gave `sshd` the key laid over it, refused as root that may ask the keyring | §12b's rule 8 holds with no exception, and the test is shown able to fail |
| A configuration that gains a pool changes the server step's key, and every step's built on it | A machine that starts keeping its key is not served the server whose agent read it from `/etc/ssh` (§13) |
| `/usr/lib/openssh/sftp-server` and `/etc/ssh/sshd_config` are still there | A file a package installed is not this project's to delete |
| `/etc/nftables.conf` has `iifname "private" tcp dport 22 accept` with its reason, and no `dport 22` without the block | The port is the block's statement, though the firewall writes it |
| A generated public key is the line in `/etc/atomos/ssh/nick`, and two different keys give two different plans | The account gets the key this build made, and the cache cannot serve the previous one |
| A build with no key for a `generate` account fails, naming `nick` and `ssh-nick`; validating plans without one | A machine locked against its own operator is a defect, not a configuration |
| The server is installed by a step of its own, which lets nobody in | Who may log in is the other step's, so that changing it does not install the server again (Q-106) |

**The agent and `sshd` themselves (L2).** `sshd_signs_through_the_agent_and_a_client_sees_the_key_sshd_never_holds`
starts the agent with the very words its unit runs, its paths moved into a
directory of the test's own: the agent answers the moment the program that
forked it has ended, and holds no key yet; `ssh-add` and `ssh-keygen -y` as
the unit runs them; then Debian's `sshd` on the fragment this build writes,
on a port proven its own. `ssh-keyscan` is shown the key the agent holds --
sshd signed with it. Broken twice: the agent emptied (`ssh-add -D`), and the
agent stopped; each time no key is shown, and `sshd` says why (`agent refused
operation`, `Could not connect to agent`). `systemd_analyze_scores_the_host_key_agent_under_its_ceiling`
holds the agent's unit under 1.2 (it scores 0.8).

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
| `ssh:audited/<network>` | L4 | `ssh-audit`, run by the prober from each network the block names, fails and warns about nothing the server offers there — the cut's algorithms as a client is offered them, judged by a tool that is not ours |
| `ssh:closed/<network>` | L4 | Without a block: port 22 not reachable from any declared network |
| `ssh:allowed/<account>` | L2 | sshd's own reading for that account (`sshd -T`) has exactly `allowusers <account>` — not a line for a longer name that begins with it |
| `ssh:denied/<account>` | L2 | For every account the block does not name: `sshd -T -C user=<account>` does not print `allowusers <account>` |
| `ssh:key/<account>/<n>` | L1 | For each public key `keys` writes: the account's file of keys, `/etc/atomos/ssh/<account>`, holds its body — the comment at the end of a key line is free text nothing depends on |
| `ssh:generated_key/<account>` | L1 | For `keys: [generate]`: the account's file of keys holds an `ssh-ed25519` key |
| `ssh:logs_in/<account>` | L4 | For `keys: [generate]`: the account logs in from the first network SSH answers on, asked by [the prober](../planning/the-prober.md) with the private half the build kept in the keys directory, as the operator logs in with it (Q-159) -- sshd says it let that account in. Broken by the account's file of keys set aside |
| `ssh:root_by_key_only`, `ssh:root_refused` | L2 | sshd's own reading for root (`sshd -T -C user=root`): `permitrootlogin without-password` — `prohibit-password` by its older name — where the block names root, `permitrootlogin no` where it does not. Broken by a first line that permits root's login outright |
| `ssh:host_key_ed25519` | L3 | sshd's own reading (`sshd -T`) has exactly one `hostkey`, `/run/atomos-ssh-host-key-agent/ssh_host_ed25519_key`, and `hostkeyagent` the agent's socket. Broken by a second host key read first |
| `ssh:host_key_agent` | L3 | `sshd` signs with the key the agent holds: the agent (`ssh-add -L`, as root) holds the one key `sshd` names, and `ssh-keyscan` of the machine itself is shown that key -- which it is only with the server's signature by it. Where not, it says what the client heard, what `sshd` is told and what the agent answers. Broken by stopping the agent and leaving `sshd` running (`--job-mode=ignore-dependencies`), mended by starting both |
| `ssh:host_key_withheld` | L3 | `sshd` is given no key of its own: systemd's manager says over the bus (`busctl get-property`, what systemd took in, drop-ins and all) that every directive that gives a unit a credential -- `LoadCredential`, `LoadCredentialEncrypted`, `SetCredential`, `SetCredentialEncrypted`, `ImportCredential`, `ImportCredentialEx` -- is empty for `ssh.service`, a manager that does not answer counting as one that gives; `ssh.service`'s credential directory holds nothing, whatever form a key would take in it; and no private half lies beside the name `sshd` is told. Where not, it says each reason by its name, never a credential's value. Broken by a drop-in under `/run` giving `ssh.service` a credential (`SetCredential=`) and restarting it, mended by taking it away and restarting it again. `systemctl show` says each of these lists `[unprintable]`, set or not, and is not asked |
| `ssh:algorithms` | L3 | sshd's own reading (`sshd -T`) offers exactly the key exchanges, ciphers and MACs it was [cut to](#cut-to-atomos), and no others |
| `ssh:host_key_kept` | L3 | Where the machine keeps it: the agent's credential is there and not empty, and no host key is left in `/etc/ssh` |
| `hardening:no_private_keys` | L2 | No private key material anywhere in the image. Asked of every image, not only of one with a generated key; on the running machine it excuses `/etc/ssh/ssh_host_*`, which the machine made for itself |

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
`the_host_key_agent_restarted_or_ended_takes_sshd_with_it_and_signs_again`
kills the agent, and restarts it by hand, on a machine without a pool, and
holds what [it costs](#the-host-key-agent) says of both. The port claims are
answered from a network, not from inside the machine; the daemon in the image
reports them as asked elsewhere, and the harness boots with no network card.

sshd itself is asked about the fragment, by
`sshd_reads_the_file_this_build_writes_for_it`
([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)):
`sshd -t` checks it with a host key made for the occasion, and `sshd -T` says
what it would then do for `nick` — `allowusers nick`, no password, no root —
and reads the one `HostKey` and the `HostKeyAgent`, kept or not; and, for a configuration
that names root, what it would do for root — by key alone. The `mechanism` stage runs
it where `sshd` is installed and reports a named skip where it is not.

`systemd_analyze_scores_the_unit_that_makes_the_key_under_its_ceiling` holds
`sshd-keygen.service` with its drop-ins under 2.0 by `systemd-analyze
security`'s own measure — it scores 1.6 — and Debian's unit alone over it.

## Pitfalls

**A machine with no pool makes a new host key at every boot**, and so does one
whose vault a TPM opens until the installer exists — the summary says so, as
`ssh: host key` under "Not built yet". A client that connected yesterday warns
that the host key changed. Why that is preferred over a key made at build time
is [the first boot](../planning/the-first-boot.md#the-fallback-a-machine-with-no-runtime-vault).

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

**Ed25519, on a security key or not, and RSA.** `PubkeyAcceptedAlgorithms`
allows `ssh-ed25519` and `sk-ssh-ed25519@openssh.com` (each with its
certificate) and RSA with SHA-2, and the check refuses any other key type — ECDSA
on the NIST curves, `sk-ecdsa-sha2-nistp256@openssh.com` — rather than writing a
key the server would then refuse at login. A security key (`ssh-keygen -t
ed25519-sk`) is the strongest of them: the private key never leaves the token,
and with `PubkeyAuthOptions touch-required` every login needs it touched, which
no line in `authorized_keys` can turn off (Q-087). An `ssh-rsa` key still works,
signed with SHA-2.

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
become `AllowUsers`, and with none the fragment has no such line, so `sshd`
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

**The fragment is generated.** Copying a file of your own to
`/etc/ssh/sshd_config.d/10-atomos.conf` with `files` is refused: one path, one
writer.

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
administration port is what every scanner tries first, and a WireGuard access
keeps it off the internet altogether. Behind somebody else's router,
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
    role: provider

  - network: admin
    role: provider

  - network: external

dns:
  upstream: [9.9.9.9, 149.112.112.112]

users:
  - name: nick
    service: false
    groups: [sudo]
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
    because: what it keeps is fetched or handed out again at every start
```

The fragment ends with `AllowUsers nick` and `AllowUsers deploy`. The ruleset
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
- [Decision 0033](../decisions/0033-the-runtime-vault.md) — the runtime vault,
  and how a unit is given what it keeps
- [Decision 0013](../decisions/0013-generated-key-material.md) — what a build
  hands the operator besides the image
