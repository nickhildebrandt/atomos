# services

## Summary

A program run as a native service of the operator's own (M3.22,
[Q-314](../QUESTIONS.md#settled)): a general building block, not a module per
kind of application. A service says what it is -- its program, the Debian
package that brings it, the protocols it speaks and the networks that reach
them, what it reads -- and atomos writes its unit, under the baseline every
unit of atomos's carries, opens the ports of what it speaks on the networks
it names and on no other, and claims all of it on the running machine.

A service says what it speaks, never which port (Q-336): an application
protocol of [atomos's catalogue](../schema/protocols.md) -- `https`,
`smtp`, `postgresql` -- whose standard gives its ports, so that the
documentation and the risk analysis understand what is meant. Whether the
internet has any business reaching it is the protocol's judgement, wherever
it listens: PostgreSQL moved to 15432 is a database, and a web application
on 5432 is none.

This is M3.22's first slice: enough for the test laptop to serve its release
page over plain HTTP to its home network with Debian's nginx
([Q-332](../QUESTIONS.md#settled), [the example](#example)). Software brought
in with a checksum or a signature, device access, data on a dataset,
dependencies between services and updates are the slices after it
([the roadmap](../planning/roadmap.md)).

What the build writes for a service:

- **Its package, where it names one**, installed as packages are
  ([`apt`](apt.md)), in a step of its own that the plan can put first: a port
  changed is not a package installed again. **The units the package enables
  as it is installed do not start**: the image's preset disables them, as
  [`apt`](apt.md#a-plain-package-brings-programs) applies it after every
  install (Q-398). The package
  brings the program; the service is the unit atomos writes, and the
  package's own unit would run the program a second time, unconfined and on
  the same port. The package's units themselves stay as they were shipped
  ([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)), and
  the build says so among its decisions.
- **Its unit, `/etc/systemd/system/<name>.service`**, through
  [`systemd-unit`](systemd-unit.md), enabled for `multi-user.target`
  ([the unit, as written](#the-unit-as-written)).
- **Its openings in the firewall**: each port on each network
  `reachable_from` names, from [the one list of openings](firewall.md), so
  that the ruleset, its reason beside each rule, the per-client ceiling and
  the narrowing to a network's own range all apply as they do to SSH.

Its own configuration file comes through [`files`](files.md), as every file
the operator ships does.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `services` | list | absent | no | The services. Absent means none |
| `services[].name` | name | — | yes | What the operator calls it, by [the one grammar](../schema/rules.md#names): its unit is `<name>.service`, its directories `/run/<name>` and `/var/lib/<name>`, and the user systemd makes up for it is called so. Not beginning with `atomos-`, which every unit of atomos's own does; each name once; and no account's the machine has -- one the file declares, or one Debian or a package makes -- which systemd would run the service as instead of a user of its own |
| `services[].package` | Debian package name | absent | no | The package that brings the program, installed as `packages` are; absent, the program is one the image has already. Said here and not in `packages` as well: one thing in one place, and here is where it says what the package is for |
| `services[].command` | program | — | yes | [A program to run](../schema/rules.md#values): a list, the program by its absolute path, then each argument as the program receives it -- no shell reads it. It runs in the foreground: systemd keeps it, and what it writes to its standard output and error is the journal's. Refused: a PostgreSQL server -- `postgres`, `postmaster`, or `pg_ctl`, `pg_ctlcluster` or `pg_createcluster`, which start one -- by its file name wherever it lies, as PostgreSQL runs only through CloudNativePG in k3s (Q-362, [M5.9](../planning/roadmap.md)); a PostgreSQL package nothing starts stays a package |
| `services[].speaks` | list of [protocols](../schema/protocols.md) | absent | with `reachable_from` | The application protocols the program answers in, each on the ports its standard gives it: `https`. Where the software listens elsewhere, the port after a slash, `postgresql/15432`, over the protocol's own transports; a protocol with no port of its own, an `administration` interface, always with its port; software the catalogue does not describe by its transport and port, `tcp/7777`. What it speaks opens nothing by itself: it is opened on the networks `reachable_from` names and on no other, and a protocol with no network is refused. Each entry once, no port twice, and none another service or atomos's own answers on -- SSH's 22, the resolver's 53, the clock's 123, a WireGuard access's -- on any network: one program binds a port on every address the machine has |
| `services[].reachable_from` | list of network names | absent | with `speaks` | The networks that reach what it speaks, [the one expression of reachability](../schema/README.md#reachability-has-exactly-one-expression). Each declared under `networks`; the one the internet reaches into (`internet: exposed`) makes the service public (Q-336), with a warning where it has no business there. On a network the internet is behind and does not reach into (`internet: outbound`), each port is accepted from the network's own range alone (Q-330) |
| `services[].reads` | list of absolute paths | absent | no | The paths it reads beyond the system's own files: each has to be there for the service to start, and is waited for where a mount brings it. Read-only, as everything is to it. Refused: `/`; anything under `/etc`, `/usr` -- every service reads those already, read-only, so naming one does nothing -- `/boot`, `/home` and `/root` -- hidden from every service -- `/proc`, `/sys`, `/dev`, `/run`, `/tmp` and `/var/tmp` -- the kernel's or the boot's, made anew, or a service's own already; a path with whitespace; and each path twice |
| `services[].metrics` | block | absent | no | The endpoint the program serves its own metrics at, in Prometheus's exposition format ([Observing a workload](../../manual/src/guides/services/observe-a-workload.md)). The plane's collector reads it on the machine's loopback, so the port needs no network and no `speaks`; every series it keeps carries `workload`, `job`, `machine` and `instance` (and `site` at a site of the project), set by the collector over any the endpoint serves (`honor_labels: false`; a served label of one of those names is kept as `exported_<name>`). Absent, the workload is observed by what the platform reads of it alone |
| `services[].metrics.port` | port, 1 to 65535 | — | with `metrics` | The port it serves its metrics on. Where it is the port a login guards (`forward_auth`, roadmap M5.95), the held finding `metrics-bypasses-login` |
| `services[].metrics.path` | absolute path | `/metrics`, assumed | no | The endpoint's path: letters, digits and `-._~` between slashes, with no query, `.` or `..` |
| `services[].metrics.bearer_token` | vault reference | absent | no | The vault's entry of the bearer token the endpoint asks for, given the collector as a file and to nobody else; the held finding `metrics-bearer-token` |
| `services[].metrics.series_limit` | count | 20000 | no | The most series one scrape keeps; the rest are dropped and the scrape kept (vmagent's `series_limit`, never `sample_limit`). Above the standard, the held finding `metrics-series-limit-raised`; 0, which keeps nothing, and 20000, which says nothing, are turned away |
| `services[].dashboards` | list of relative paths | absent | no | Dashboards people made for it in Grafana, each a `.json` file of the repository by its path from this file, in Grafana's classic format or as a v2 resource. Read and checked as input from a person before anything is built: refused at its line and at the JSON path inside it where it names a data source not the workload's own, links or loads outside the project's domain, renders HTML, or does what a dashboard may not ([Observing a workload](../../manual/src/guides/services/observe-a-workload.md)). Each path once |

### Why the block is shaped so

By [the configuration's rules](../schema/rules.md) (Q-331):

- **`command`, not `run` or `exec`**: a program to run is `command`
  everywhere, as on a kiosk, a variable and a test.
- **`speaks`, never `ports`** (Q-336): a configuration says which service
  is reachable, how and from where, and the firewall follows. A port number
  says nothing of what answers on it -- 5432 may be a database or not -- so
  the service names its protocol, whose standard gives the port and whose
  judgement the risk analysis reads. A port is written only where the
  software listens elsewhere, a difference of its environment as
  WireGuard's `port` is; and what the catalogue does not describe is said as
  such, by transport and port, judged by nobody until the configuration
  acknowledges what it is. What opens any of it is `reachable_from` alone.
  A service's `ports` is refused at its line, naming Q-336 and
  [decision 0082](../decisions/0082-no-compatibility-before-1-0.md):
  nothing is translated before 1.0.
- **`package` on the service**: where the program comes from is a property
  of the service, and the slices that bring software with a checksum or a
  signature add their sources beside it, exactly one of them written.
- **`reachable_from`**, spelled as on SSH.
- **No field for the unit's hardening**: what a service may do is decided by
  the module, the same for every service, and nothing a service says loosens
  it ([§12](../../CONTRIBUTING.md#12-the-hardening-maxim),
  [§5b](../../CONTRIBUTING.md#5b-two-levels-rich-inside-curated-outside)).

## Prerequisites

- **A declared network** for each name `reachable_from` gives, one the
  internet does not reach into; on a network the internet is behind, its
  `range`, or a fixed address whose prefix says it.
- **The program in the image**: from `package`, or from what the image has.
  The build does not run it; a program that is not there is a unit that fails
  at boot and says so, and `services:running/<name>` fails with it.
- **What it reads, there when it starts**: `/srv/work/releases` made on the
  machine, and every file in it readable by everybody -- the user systemd
  makes up for the service is nobody the files could belong to.
- It declares [`system-file`](system-file.md), [`systemd-unit`](systemd-unit.md)
  and [`apt`](apt.md), the conventions it writes through.

## Declared ports

Exactly the ports of what `speaks` names, on exactly the networks
`reachable_from` names, each in [the one list of openings](firewall.md) with
its reason and its protocol -- `service releases (http), which this file
asked for`, `(unlisted)` for software the catalogue does not describe -- and
a ceiling of its own per
client: 300 new connections a second over TCP, 50 at once, which no person
reaches and a flood does; over UDP, 300 packets a second, which a program
that streams over UDP may find too few (the slice that needs more brings a
field for it). On a network the internet is behind and does not reach into,
each is accepted from the network's own range and from IPv6's link-local
addresses alone (Q-330).

## Hardening

The unit is atomos's own, written through [`systemd-unit`](systemd-unit.md),
so the whole baseline is in it -- `NoNewPrivileges`, `ProtectSystem=strict`,
`ProtectHome`, `PrivateTmp`, `SystemCallFilter=@system-service`,
`MemoryDenyWriteExecute`, `DevicePolicy=closed` among it -- and nothing a
service says takes any of it away. What a service is granted beyond it, and
why:

| Directive | Why |
| --- | --- |
| `DynamicUser=yes` | A user systemd makes up for it, named as the service and gone when it stops: nothing in `/etc/passwd`, nothing a later service inherits, files it makes readable by nobody else |
| `PrivateDevices=yes` | A `/dev` of its own with the pseudo devices in it and nothing else: device access is a positive grant (§12), and a service of the operator's is granted none in this slice |
| `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` | It answers on its ports and may ask the network; netlink, raw packets and every other family stay closed. Who reaches it is the firewall's to say |
| `CapabilityBoundingSet=` | Empty: none of root's power |
| `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `AmbientCapabilities=CAP_NET_BIND_SERVICE` | Instead, where it answers on a port below 1024: binding one is the one thing it is granted, ambient as well, as a program that is not root has no other way to hold it |
| `RuntimeDirectory=<name>`, `StateDirectory=<name>` | The two places it writes, both its own: what lasts until it stops, and what lasts beyond its stop. The writable layer is memory, so what is under `/var/lib/<name>` is lost at every start until a service may keep its data on a dataset: a gap the state model names ([decision 0094](../decisions/0094-one-state-model.md)) |
| `X-AtomosOperatorService=<name>` | The mark, which systemd reads past, by which the build's audit of the finished image knows the state directory as a service's of the operator's, and so as that gap, rather than refuse it as one the state model does not know |
| `ReadOnlyPaths=`, `RequiresMountsFor=` | Each path `reads` names: there, or the service does not start and says why; waited for, where a mount brings it |
| `Type=exec` | Up once the program has been started: one that is not there, or cannot be run, is a unit that failed |
| `Restart=on-failure` | Started again when it fails, never when it was stopped on purpose |

**No logs directory.** What the service says goes to the journal; no service
atomos runs keeps a log file of its own
([§12d](../../CONTRIBUTING.md#12d-everything-logs-to-the-journal)), and
`journal:no_log_files` asks every booted machine whether anything under
`/var/log` is one.

`systemd-analyze security` scores the release page's unit 1.6 -- 1.5 without
the capability -- and it is held under 2.0 on the running machine
(`services:confined/<name>`): the room a systemd update moving a weight
needs. An oracle holds both shapes the build writes to it offline.

**A service reached from the internet is an ordinary setting** (Q-336): the
network the internet reaches into is named in its `reachable_from` like any
other, and the build warns, with the reason, only where the service has no
business there ([the schema](../schema/README.md#what-the-internet-reaches),
[Pitfalls](#pitfalls)); a device elsewhere may still reach a service through
a WireGuard access. A service on an
inward network speaks whatever its program speaks: atomos cannot see whether
that is encrypted, and the release page is plain HTTP by the owner's decision,
its integrity carried by the checksums and signature beside each release
(Q-332).

## The unit, as written

The release page's, [below](#example):

```ini
[Unit]
Description=The service releases, which the configuration declares
RequiresMountsFor=/srv/work/releases

[Service]
Type=exec
ExecStart=/usr/sbin/nginx -e stderr -c /etc/releases/nginx.conf -g "daemon off;"
Restart=on-failure
DynamicUser=yes
StateDirectory=releases
RuntimeDirectory=releases
X-AtomosOperatorService=releases
ReadOnlyPaths=/srv/work/releases

# Decided by atomos, not by the service (§12).
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
PrivateDevices=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=disconnected
TemporaryFileSystem=/dev/shm:mode=1777
ProtectProc=invisible
ProcSubset=pid
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RemoveIPC=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
MemoryDenyWriteExecute=yes
UMask=0077
DevicePolicy=closed

[Install]
WantedBy=multi-user.target
```

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/services.rs`:

| Assertion | Why it is there |
| --- | --- |
| The unit runs the program, as a user systemd makes up for it, with a `/dev` of its own, its two directories, the internet's address families and the baseline; no logs directory, and no network namespace of its own | What a service is granted, and only that |
| A port below 1024 is the one capability granted, ambient too; above it, the bounding set is empty | The capability where it is needed, and nowhere else |
| What it reads is in `ReadOnlyPaths=` and `RequiresMountsFor=`; nothing where it reads nothing | A path it cannot start without, waited for |
| Its package is installed in one step however many services run it; a service of a program the image has installs nothing | One package, one install |
| A unit the package ships that the preset disables loses every link to it -- the one its script made and one that names it by another name, as `systemctl preset` takes them -- and a unit of the operator's, a drop-in and every other unit's link stay | The package's units do not start, and nothing else is touched |
| A unit or a state directory a package has of the service's name is refused, naming it | atomos writes no unit over a package's (§12a), and no package's directory becomes a service's |
| `systemd_verifies_the_unit_a_service_is_written_as` (oracle) | `systemd-analyze verify` reads both shapes the build writes without a word |
| `systemd_analyze_scores_every_service_under_its_ceiling` (oracle) | Both shapes under 2.0, offline |

**Golden cases**: `services/release-page` and `services/unprivileged`, in
`crates/atomos-modules/tests/golden/`.

**The configuration** (`crates/atomos-config/tests/services.rs`): every
refusal on the block's own terms and against the file -- each field, a port
another service, SSH, the resolver, a WireGuard access or a link
answers on, the package said twice, a name an account has -- the openings,
the decision the build prints, and every claim below, where it holds and
where it does not.

**Derived claims**, asked on the running machine:

| Claim | Level | What is asked | Broken by |
| --- | --- | --- | --- |
| `services:enabled/<name>` | L2 | `systemctl is-enabled` says `enabled` | `systemctl disable`, and enabled again |
| `services:running/<name>` | L3 | The unit is active | The unit stopped, and started again |
| `services:command/<name>` | L2 | systemd runs the program the file names, every word of it | A drop-in with another program, taken away again |
| `services:confined/<name>` | L3 | `systemd-analyze security` scores the unit under 2.0 | A drop-in setting the baseline back to systemd's defaults |
| `services:package/<name>` | L2 | dpkg says the package is installed | dpkg's database told it is removed, and put back |
| `services:reads/<name><path>` | L2 | The path is among what the unit reads | A drop-in emptying the list |
| `services:reachable/<name>/<network>/tcp/<port>` | L4 | The port answers from each network `reachable_from` names, at the machine's address there -- over TCP: a program that answers in its own protocol over UDP answers a scanner nothing | As its kind is: the prober's own traffic dropped |
| `services:unreachable/<name>/<network>/<port>` | L4 | And from every other declared network it does not | As its kind is: the port opened from there |
| `services:narrowed/<name>/<network>/tcp/<port>` | L4 | In place of the first, on a network the internet reaches into where `countries` narrows the service (decision 0092): the prober, at an address no country holds, is refused before the SYN proxy or the service hears it | The set of the countries made the whole internet's; mended by the loader run again |

Beside them the firewall's own claims of every opening: the rule accepted from
the network's range and no further on a network the internet is behind
(`firewall:within/…`, `firewall:not_beyond/…`), and what a scan of each
network finds answering (`firewall:answers/<network>`), the service's TCP
ports among it.

**Not booted yet.** No acceptance test boots a service: its claims, breakers
included, are first asked of the test laptop's release page, and an
acceptance test of its own is M3.22's next slice (the module's row in the
contract says so).

## Pitfalls

**A network the internet reaches into makes the service public** (Q-336). It
is named like any other network, and the build says nothing for a service
that speaks what belongs there -- HTTPS, mail. For one that speaks what does
not -- DNS, DHCP, a clock, a database, an administration interface such as
SSH -- or what nobody has judged, software the catalogue does not describe,
it says so, once for the service with each such protocol and its ports in
it ([`reached-from-the-internet`](../warnings/reached-from-the-internet.md)),
and the configuration acknowledges it by the service and those protocols,
`web redis`, with its own reason. The judgement is the protocol's, and so
is the acknowledgement's subject: moving a database to another port
changes nothing of either.

**A port is the machine's for one thing.** One program binds a port on every
address the machine has, whichever network it is opened on, so a service on
SSH's 22 is refused even where SSH answers on another network:

```yaml refused services.speaks
# laptop.atomos.yaml
networks:
  - network: home
  - network: admin
    role: provider
users:
  - name: nick
    service: false
ssh:
  reachable_from: [admin]
  users:
    - user: nick
      keys: [generate]
services:
  - name: tunnel
    command: [/usr/bin/socat, "TCP-LISTEN:22,fork", "TCP:10.99.0.1:22"]
    speaks: [ssh]
    reachable_from: [home]
```

**What every service reads already is not a path to read.** `/etc` and
`/usr` are read-only to every service and readable by it; naming them does
nothing, and a field that does nothing is refused:

```yaml refused services.reads
# laptop.atomos.yaml
networks:
  - network: home
services:
  - name: releases
    command: [/usr/sbin/nginx, -c, /etc/releases/nginx.conf, -g, "daemon off;"]
    reads: [/etc/releases]
```

**The package is said once**, on the service, and not in `packages` too:

```yaml refused services.package
# laptop.atomos.yaml
networks:
  - network: home
packages: [nginx]
services:
  - name: releases
    package: nginx
    command: [/usr/sbin/nginx, -c, /etc/releases/nginx.conf, -g, "daemon off;"]
```

**A service is named as no account.** systemd runs a service as an account of
its name where one exists, rather than as a user of its own: `www-data`, which
every Debian has, is refused.

```yaml refused services.name
# laptop.atomos.yaml
services:
  - name: www-data
    command: [/usr/sbin/nginx, -c, /etc/releases/nginx.conf, -g, "daemon off;"]
```

**A program that forks into the background is a unit that stops.** systemd
keeps the program it started; one that daemonises -- nginx without
`daemon off;` -- leaves it, and the unit with nothing in it is stopped and
started again until systemd gives up.

**A log file is not the journal.** A program writes where it is told: nginx
writes its errors to `/var/log/nginx` unless `-e stderr` says otherwise
before its configuration is read, and the service cannot write there. Point
every log at standard error or the journal's socket, as the example does.

## Example

The test laptop's release page (Q-332): Debian's nginx, on port 80 of the
home network -- behind somebody else's router, and accepted from its own range
alone -- serving `/srv/work/releases`, with its configuration from `files`:

```yaml
# laptop.atomos.yaml
networks:
  - network: home
    socket: pci-0000:00:10.0
    tagged: false

files:
  - from: ./releases-nginx.conf
    to: /etc/releases/nginx.conf

services:
  - name: releases
    package: nginx
    command: [/usr/sbin/nginx, -e, stderr, -c, /etc/releases/nginx.conf, -g, "daemon off;"]
    speaks: [http]
    reachable_from: [home]
    reads: [/srv/work/releases]
```

`releases-nginx.conf`, beside the configuration
([the file](fixtures/releases-nginx.conf)):

```nginx
worker_processes 1;
pid /run/releases/nginx.pid;

events {
    worker_connections 256;
}

http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;

    # Every request to the journal: a service's standard error is the
    # journal's socket, which no program can open by a path.
    access_log syslog:server=unix:/run/systemd/journal/dev-log,nohostname,tag=releases;

    # What nginx keeps for a moment, in the runtime directory the unit gives it.
    client_body_temp_path /run/releases/body;
    proxy_temp_path /run/releases/proxy;
    fastcgi_temp_path /run/releases/fastcgi;
    uwsgi_temp_path /run/releases/uwsgi;
    scgi_temp_path /run/releases/scgi;

    server_tokens off;
    sendfile on;

    server {
        listen 80;
        root /srv/work/releases;
        index index.html;
        autoindex off;
    }
}
```

Its errors go to standard error from the start, `-e stderr` on the command
line, before the file is read; every request goes to the journal by its
syslog socket. It writes nothing but its runtime directory -- the pid file and
what it keeps for a moment -- and reads its pages from the one path the
service says it reads, every file of which has to be readable by everybody.

A program the image has already, on a port above 1024, reading nothing,
needs no capability and no package -- and, speaking nothing the catalogue
describes, it is written by its transport and port:

```yaml
# laptop.atomos.yaml
networks:
  - network: home
    socket: pci-0000:00:10.0
    tagged: false

services:
  - name: echo
    command: [/usr/bin/socat, "TCP-LISTEN:7000,fork", "EXEC:/usr/bin/cat"]
    speaks: [tcp/7000]
    reachable_from: [home]
```

## See also

- [`systemd-unit`](systemd-unit.md), which writes the unit and carries the
  baseline.
- [`firewall`](firewall.md), which opens the ports from the one list of
  openings.
- [The application protocols](../schema/protocols.md), what a service
  speaks and how the risk analysis judges it.
- [`files`](files.md), which brings the service's own configuration.
- [`ssh`](ssh.md), the other service reached by `reachable_from`.
- [Observing a workload](../../manual/src/guides/services/observe-a-workload.md),
  the folder, data sources and dashboards every service gets.
