# services

## Summary

A unit from a few lines of configuration. Each entry becomes
`/etc/systemd/system/<name>.service`, written through the
[systemd-unit](systemd-unit.md) module and enabled for `multi-user.target`.
The block says what the service *is*; how it is hardened is not something it
can say, because the answer is the same for every service
([§12](../../CONTRIBUTING.md#12-the-hardening-maxim)). Each entry is one step,
in the order the file lists them.

This is [§5b](../../CONTRIBUTING.md#5b-two-levels-rich-inside-curated-outside)
in twenty lines: one `isolated: true` becomes a network namespace of its own,
no state directory and no port, and none of those three appears in the
configuration.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `services[].name` | string | — | yes | The unit's name and its journal identifier. 1 to 64 characters of `a-z`, `0-9` and `-`, starting with a letter. Each name once |
| `services[].description` | string | — | yes | One line, shown by `systemctl status`. Anything printable; a line break, another control character or a backslash at the end is refused |
| `services[].command` | string | — | yes | An absolute path and its arguments, split on whitespace and nothing else. There is no shell and no quoting: `\|`, `>`, `<`, `&`, `;`, `$`, backticks, quotes, backslashes and control characters other than a tab, which separates words like a space, are refused |
| `services[].isolated` | boolean | **none** | yes | Whether it is cut off from the network and from anywhere to write. No default, on purpose: a service that reaches the network because nobody said otherwise is a service nobody decided about |
| `services[].port` | 1–65535 | none | with `reachable_from` | The TCP port it listens on, for the firewall to open |
| `services[].reachable_from` | list of network names | `[]` | no | The networks that may reach it. Declared networks only, and never the one marked `public: true` |
| `services[].state` | boolean | `false` | no | Whether it gets a directory of its own, `/var/lib/<name>` — refused unless a subvolume keeps it, because on the writable layer it would not outlive a boot |
| `services[].subvolume` | subvolume name | none | no | A subvolume declared under `storage.pools[].subvolumes` **with no `mount`**, to keep the state on: atomos mounts it at `/var/lib/<name>` (`/var/lib/private/<name>` with no `user`, where systemd keeps a made-up user's state) and systemd lays the directory out for whoever the service runs as. Gives the state directory, so `state: true` beside it says nothing more (Q-093) |
| `services[].user` | string | none | no | A service user declared under `users` with `service: true`, by name. Absent, systemd invents a user for the life of the service |
| `services[].runtime` | `java`, `node` or `dotnet` | none | no | The runtime the program is, when it is one that compiles while it runs. Such a service has `MemoryDenyWriteExecute` lifted and nothing else ([below](#hardening)) |

How the fields become the unit:

| Configuration | In the unit |
| --- | --- |
| `description` | `Description=`, with `%` escaped |
| `command` | `ExecStart=`, one word at a time, each escaped so that systemd hands the program exactly that word — `%` is not a specifier |
| `isolated: true` | `PrivateNetwork=yes` and `RestrictAddressFamilies=none` |
| `isolated: false` | `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` |
| `state: true`, or `subvolume` | `StateDirectory=<name>` |
| `subvolume` | `RequiresMountsFor=<the state directory>`, so the service starts once its subvolume is mounted |
| `user` absent | `DynamicUser=yes` |
| `user: <account>` | `User=<account>` and `Group=<account>` |
| — | `Type=simple`, `Restart=on-failure`, `WantedBy=multi-user.target`, and the baseline below |

`port` and `reachable_from` are not in the unit at all: the firewall opens a
port, and the unit says nothing about it. So they are not inputs of this
module's step either, and changing them does not rebuild the unit.

## Prerequisites

[`systemd-unit`](systemd-unit.md) and [`packages`](packages.md). Packages first,
because a service usually runs something a package put there, and a unit
pointing at a path nothing has installed fails at boot rather than at build.

The account under `user` comes from [users](users.md). The check step refuses a
name no account declares, and a name that belongs to a person.

## Declared ports

The module itself declares none. What `port` and `reachable_from` ask for is
opened by the [firewall](firewall.md) module, which derives every opening from
the configuration because a ruleset is one file with one writer:

| | |
| --- | --- |
| What is opened | TCP `port`, from each network in `reachable_from`, and from nowhere else |
| The reason in the ruleset | `the <name> service` |
| The rate limit | 300 new connections a second from one client address, counted per connection rather than per packet — the traffic inside a connection is the operator's business. There whether or not anybody asked for it ([§12](../../CONTRIBUTING.md#everything-has-a-rate-limit-and-nobody-has-to-switch-it-on)) |
| Which networks | Internal ones. A network marked `public: true` is refused here, because whether anything outside reaches this machine is one decision for the whole machine ([Q-018](../QUESTIONS.md)) |

A `port` with no `reachable_from` opens nothing: reachable from nowhere is the
default, and needs no rule.

## Hardening

Every unit carries the [§12](../../CONTRIBUTING.md#12-the-hardening-maxim)
baseline, from [systemd-unit](systemd-unit.md), and there is no field that could
take any of it away:

| Directive | Value |
| --- | --- |
| `NoNewPrivileges` | `yes` |
| `ProtectSystem` | `strict` |
| `ProtectHome` | `yes` |
| `PrivateTmp` | `yes` |
| `ProtectProc`, `ProcSubset` | `invisible`, `pid` |
| `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs` | `yes` |
| `ProtectControlGroups`, `ProtectClock`, `ProtectHostname` | `yes` |
| `RestrictSUIDSGID`, `RemoveIPC`, `RestrictRealtime`, `RestrictNamespaces`, `LockPersonality` | `yes` |
| `SystemCallArchitectures` | `native` |
| `SystemCallFilter`, `SystemCallErrorNumber` | `@system-service`, `EPERM` |
| `MemoryDenyWriteExecute` | `yes` |
| `UMask` | `0077` |
| `DevicePolicy` | `closed`: the standard pseudo devices — `/dev/null`, `/dev/urandom` and their kind — and no other |
| `CapabilityBoundingSet` | empty: no capability at all — except `CAP_NET_BIND_SERVICE` for a service whose `port` is below 1024, which it then demonstrably needs, and nothing else |

And a user of its own, never `root` — invented by systemd, or the named service
user ([§12b](../../CONTRIBUTING.md#12b-a-service-user-is-a-service-user)).

What is **deliberately absent**: `PrivateDevices`. Taking every device away and
handing some back is a blanket the caller then fights; device access is a
positive grant in the unit module's internal interface, and this block grants
none — so a declared service reaches the pseudo devices alone
([two directives, decided](../../CONTRIBUTING.md#two-directives-decided)).

`MemoryDenyWriteExecute` has a named exception for the runtimes that compile
while they run — a JVM, Node, .NET — under
[§15.6](../../CONTRIBUTING.md#15-exceptions): such a runtime writes the code it
then runs, which is exactly what the directive stops, so under it the program
fails at its first compiled function. A service asks for the exception by
naming what it is, `runtime: java`, `node` or `dotnet` — the case, never the
directive — and the unit lifts that one directive, says why in a comment, and
keeps everything else (Q-092). Nothing guesses it from the program's path, which
a wrapper script would defeat.

```yaml
name: shop
services:
  - name: app
    description: The order service
    command: /usr/bin/java -jar /srv/app/orders.jar
    isolated: false
    runtime: java
```

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `services:unit/<name>` | L1 | Is `/etc/systemd/system/<name>.service` a file? — asked of the filesystem | The unit file is there |
| `services:command/<name>` | L2 | `systemctl show --property=ExecStart` says `argv[]=<the words, one space apart> ;` | systemd runs what was written, word for word, as it read the unit — not only that the file says so |
| `services:description/<name>` | L2 | `systemctl show --property=Description` says `Description=<description>` as a whole line | The name `systemctl status` shows is the one written, `%` and all |
| `services:temporary/<name>` | L3 | Inside the running service's own mount namespace, by `nsenter`: `/tmp`, `/var/tmp` and `/dev/shm` are each on a tmpfs of nine or ten percent of `MemTotal` — the machine's own are half of it. Broken by a drop-in that gives it the machine's back, `PrivateTmp=yes` and no `TemporaryFileSystem`, and a restart |
| `services:hardened/<name>` | L2 | `systemctl show` for every property of the baseline but the system call filter, compared whole | systemd applied the baseline to the unit it runs, not only that the file says it. For a service with `runtime`, the same with `MemoryDenyWriteExecute=no`: the exception lifted one directive and nothing else moved |
| `services:running/<name>` | L3 | `systemctl show --property=ActiveState <name>.service` says `ActiveState=active` | The machine did it, rather than a file saying it would. The whole `ActiveState=active` rather than the word `active`, which is also inside `inactive` |
| `services:runs_as/<name>` | L3 | `systemctl show --property=User` says `User=<user>` | The account was applied, not only written — a `User=` that was not is a service running as `root`. Only with `user` |
| `services:isolated/<name>` | L3 | `systemctl show --property=PrivateNetwork` does **not** say `no` | The service has no network. Only with `isolated: true` |
| `services:state/<name>` | L2 | Is `/var/lib/<name>` a directory? — asked of the filesystem. For a service with no `user`, `/var/lib/private/<name>`: systemd keeps a made-up user's state there and makes `/var/lib/<name>` a link to it | The directory exists. Only with `state: true` or `subvolume` |
| `services:reachable/<name>/from/<network>` | L4 | The port answers, approached from that network | Reachable where it was declared. Only with `port` |
| `services:closed/<name>/from/<network>` | L4 | The port does **not** answer from that network | Closed everywhere else: one claim for every declared network not in `reachable_from`. Most of the claims are these, and they are the ones that catch an opening nobody asked for |

The two L4 claims are to be asked from the simulated networks, not by the
daemon inside the image: whether a machine is listening and whether a port
answers from a network are different questions
([what the daemon can answer](../boot/testd.md#what-it-can-answer-and-what-it-cannot)).
The daemon says so of them, and [the prober](../planning/the-prober.md) asks them, a second machine
with a card on each network: on the gateway of its acceptance test, a service
reachable from one network answers there and from nowhere else.

`services:unit` and `services:state` are asked of the filesystem itself: the
daemon judges a command by what it prints, and `test` prints nothing.

The module's own tests (`crates/atomos-modules/tests/build.rs`,
`crates/atomos-modules/tests/users.rs` and
`crates/atomos-modules/tests/services.rs`) are L1: a declared service becomes a
unit with its command, its description, its state directory, `DynamicUser` and
the baseline in it, and is enabled by the link `systemctl enable` would make;
`isolated: true` gives `PrivateNetwork=yes`, `RestrictAddressFamilies=none` and
no state directory; two services are two units and two steps in file order; a
named user is `User=` and `Group=`; and a service named like a unit the image
already runs — one a module enables, or one a package installed — is refused
rather than allowed to take its place.

## Pitfalls

**`isolated` decides three things, and contradicting any of them is refused**
rather than resolved by picking one. An isolated service has no port, no
network that may reach it, and no state:

```yaml refused services.port
name: gw
networks:
  - name: office
    role: consumer
    address: dhcp
services:
  - name: metrics
    description: Node exporter
    command: /usr/bin/prometheus-node-exporter
    isolated: true
    port: 9100
    reachable_from: [office]
```

**Reachable, but on which port?** The firewall opens a port, not a service, so
`reachable_from` without `port` is refused.

**The command is run, not interpreted.** A pipe, a redirection, a `&&` or a
variable is refused, because systemd runs the program directly and they would
otherwise quietly do nothing. A command that needs one wants a small script in
the image — copied with [files](files.md) or installed by a package — and the
script is visible where the command line is not:

```yaml refused services.command
name: gw
services:
  - name: report
    description: Writes the daily report
    command: /usr/local/bin/report > /var/log/report.txt
    isolated: true
```

**A relative command is refused.** systemd has no working directory and no
`PATH` to search.

**No quoting.** The command is split on spaces and nothing else, so a quote
or a backslash would reach the program as a quote or a backslash — not what a
shell would have done with it. Both are refused rather than guessed at, and so
is a line break, which ends a command in a shell and in a unit alike. An
argument with a space in it wants a script:

```yaml refused services.command
name: gw
services:
  - name: greeter
    description: Says hello
    command: /usr/bin/logger "hello world"
    isolated: true
```

What means nothing to a shell's quoting reaches the program as written, `%`
included: systemd would read `%h` as the home directory, and the unit says
`%%h` so that it does not.

**A service cannot take the name of a unit the image runs.** The unit is written
to `/etc/systemd/system/<name>.service`, which takes the place of a unit a
package installed under the same name: a service called `nftables` is a machine
whose firewall never loads. The check step refuses the names of the units
atomos's own modules enable, and anything under `systemd-` or `atomos-`; the
build refuses a name a package of the configuration installed a unit under:

```yaml refused services.name
name: gw
services:
  - name: nftables
    description: My own rules
    command: /usr/local/bin/rules
    isolated: true
```

**Nothing checks that the program is there.** Neither the check step nor the
build looks for the command's path in the image. A typo is a unit that fails at
boot — which `services:running` is there to notice.

**A port below 1024 is the one capability a service is given.** The service
runs as a user of its own with an empty capability bounding set, and listening
below 1024 needs `CAP_NET_BIND_SERVICE`. A service whose `port` is below 1024
demonstrably needs it (§12), so its unit grants exactly that one; every other
service's set stays empty. Which port it is does not reach the unit — the
firewall opens it — so moving from 8080 to 9090 does not rebuild the service.

**Writable means `/var/lib/<name>`, and only with a state directory.** With
`ProtectSystem=strict` and `ProtectHome=yes`, everything but that and a private
`/tmp` is read-only to the service, and there is no field for another path: a
service that wrote somewhere else would be a service the next one could read.

**State outlives a boot on a subvolume, and only there.** The writable layer of
a running atomos machine is memory ([atomos-init](../boot/atomos-init.md)), so a
state directory on it would survive the service restarting and be gone at the
next boot. `state: true` is therefore refused unless a subvolume keeps it — one
the service names with `subvolume:`, or one whose own `mount` covers
`/var/lib/<name>` — and on a `network_boot` machine, which has no disk, it is
refused outright (Q-093).

**A runtime with a just-in-time compiler** — a JVM, Node, .NET — fails under
`MemoryDenyWriteExecute=yes` unless the service names it with `runtime`
([hardening](#hardening)).

**One name, one unit.** Two services of the same name are refused: the second
would overwrite the first and the machine would run one of them.

## Example

The minimum: something that computes and exits, with no network and nowhere to
write.

```yaml
name: gw
services:
  - name: tidy
    description: Clears what yesterday left behind
    command: /usr/local/bin/tidy --once
    isolated: true
```

An exporter the office network may reach on one port and nothing else may, and
a nightly job that keeps state as a named service user:

```yaml
name: office_gateway
system:
  hostname: gw01
packages:
  - prometheus-node-exporter
networks:
  - name: office
    role: consumer
    address: dhcp
  - name: lab
    role: consumer
    address: dhcp
users:
  - name: backups
    service: true
services:
  - name: metrics
    description: Node exporter for the office dashboard
    command: /usr/bin/prometheus-node-exporter --web.listen-address=:9100
    isolated: false
    port: 9100
    reachable_from: [office]
  - name: nightly
    description: Copies what matters somewhere else
    command: /usr/local/bin/backup --once
    isolated: false
    subvolume: nightly
    user: backups

storage:
  pools:
    - name: data
      disks: 1
      enforce_integrity: false
      subvolumes:
        - name: nightly
```

`nightly` keeps its state on the subvolume of that name, mounted at
`/var/lib/nightly`: the name says where it goes. `metrics` brings `services:reachable/metrics/from/office` and
`services:closed/metrics/from/lab`: the second is the claim that the port is
not open where nobody asked for it.

## See also

- [systemd-unit](systemd-unit.md) — where everything this block cannot say is decided
- [firewall](firewall.md) — what opens `port` from `reachable_from`
- [users](users.md) — the service user a service may run as
- [packages](packages.md) and [files](files.md) — where the program comes from
- [The schema on services](../schema/README.md#services-say-what-they-are-not-how-they-are-hardened)
