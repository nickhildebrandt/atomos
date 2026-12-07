# apps

**Superseded ([round 16](../planning/round-16.md)):** apps are dropped -- building and testing other
software is not atomos's (2026-12-06; Q-279 to Q-282 moot) -- and this module
is removed (roadmap M1.6). This page says what is built until then.

## Summary

The programs the operator runs, one block for all of them (Q-217): an app is
a program already in the image -- a package's -- or one atomos builds from a
source (Q-253, [the plan](../planning/apps.md)): a web app on Bun or Node so far,
built in an environment of the build's base image, its artifact placed in the
image. Each entry becomes `/etc/systemd/system/<name>.service`, written
through the [systemd-unit](systemd-unit.md) module and enabled for
`multi-user.target`. The block says what the app *is*; how it is hardened is
not something it can say, because the answer is the same for every app
([§12](../../CONTRIBUTING.md#12-the-hardening-maxim)). Each entry is one step,
in the order the file lists them.

The block was called `services` before Q-217; a configuration that still
says so is refused as any unknown field is, with no second spelling kept for
it (round 15's [rules](../schema/rules.md)).

This is [§5b](../../CONTRIBUTING.md#5b-two-levels-rich-inside-curated-outside)
in twenty lines: one `isolated: true` becomes a network namespace of its own,
no state directory and no port, and none of those three appears in the
configuration.

**An app on a port is a site** (Q-161): it speaks HTTP, and
[`caddy`](caddy.md) serves it as `<name>.<domain>` on 443 to the networks it
names, 80 redirecting there, with a certificate of the internal CA -- proxying
to its port on the loopback, which no network reaches itself. An app that
does not speak HTTP -- a database, a message broker -- says
`proxied: false`, and its own port is opened instead.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `apps[].name` | string | — | yes | The unit's name and its journal identifier. 1 to 64 characters of `a-z`, `0-9` and `-`, starting with a letter. Each name once |
| `apps[].description` | string | — | yes | One line, shown by `systemctl status`. Anything printable; a line break, another control character or a backslash at the end is refused |
| `apps[].command` | a [program to run](../schema/rules.md#values) | the preset's | without a `preset` | A list: the program by its absolute path, then each argument, handed to the program as written. No shell reads it: a space, a quote or a `\|` in an argument is that character and nothing else. A preset sets it where it is not written; written beside one, it wins |
| `apps[].preset` | `web` or `rust` | none | no | An app atomos builds (Q-166, Q-253): `web`, built on its runtime and run by it from `start`, always a site -- it needs `source`, `runtime`, `build`, `artifact`, `start` and `port`; `rust`, built by cargo on the Rust project's toolchain and run as the program it leaves (Q-212) -- it needs `source`, `build` and `artifact`, and names no `runtime` |
| `apps[].source.path` | a folder beside the configuration | — | with a `preset` | Where it is built from: its working folder as it is (Q-211), `.` for the configuration's own; no `..`, nothing absolute. Its dot files -- `.git`, `.env` -- and the project's vault, keys and lock file are never handed to the build |
| `apps[].build` | text | — | with a `preset` | What a shell runs in a copy of the source, in the build environment, in the sandbox (Q-252): `bun build index.ts --outdir dist --target bun`. No network yet (Q-280) |
| `apps[].test` | text | — | with a `preset` | The app's own test (Q-253): what a shell runs in the build environment after `build`, on what it left -- `bun test` -- where the build is tested, `build --test` or `atomos test`, and never otherwise. Its failure is the build's, saying it was the test; what it writes is not the artifact's |
| `apps[].artifact` | a path under the source | — | with a `preset` | What the build leaves that the image takes: a file or a folder, under `/usr/lib/atomos/apps/<name>/`. Nothing else of the build reaches the image |
| `apps[].start` | a path under the artifact | — | with `preset: web`; may with `rust` | The file the runtime starts; for a Rust app whose artifact is a folder, the program under it -- where the artifact is the program, `target/release/<name>`, none |
| `apps[].isolated` | boolean | **none** | yes | Whether it is cut off from the network and from anywhere to write. No default, on purpose: a service that reaches the network because nobody said otherwise is a service nobody decided about |
| `apps[].port` | 1–65535 | none | with `reachable_from` | The TCP port it listens on, handed to it in `PORT` -- and a site, in `HOST`, the loopback to listen on (Q-208). A site's, which Caddy proxies to on the loopback and no network reaches; with `proxied: false`, the port the firewall opens. One listener's: another service's, 22 with SSH, 53 where the machine serves a network, and 443 and 80 where there are sites are refused |
| `apps[].proxied` | boolean | `true` | no | `false`: the service does not speak HTTP, so it is no site and its port is opened as it is. Only beside a `port` |
| `apps[].certificate` | `internal` or `public` | `internal` | no | Whose certificate a site is served with: the internal CA's, which every device has to be told to trust and which warns, or Let's Encrypt's, by ACME, which every browser trusts -- its challenge answered from the internet, which needs a public network ([`caddy`](caddy.md)). Only for a site |
| `apps[].reachable_from` | list of network names | `[]` | no | The networks that may reach it. Declared networks only, and never the one marked `public: true` |
| `apps[].state` | boolean | `false` | no | Whether it gets a directory of its own, `/var/lib/<name>` — refused unless a subvolume keeps it, because on the writable layer it would not outlive a boot |
| `apps[].subvolume` | subvolume name | none | no | A subvolume declared under `storage.pools[].subvolumes` **with no `mount`**, to keep the state on: atomos mounts it at `/var/lib/<name>` (`/var/lib/private/<name>` with no `user`, where systemd keeps a made-up user's state) and systemd lays the directory out for whoever the service runs as. Gives the state directory, so `state: true` beside it says nothing more (Q-093) |
| `apps[].user` | string | none | no | A service user declared under `users` with `service: true`, by name. Absent, systemd invents a user for the life of the service |
| `apps[].runtime` | `java`, `node`, `bun` or `dotnet` | none | with `preset: web` | The runtime the program is, when it is one that compiles while it runs. Such a service has `MemoryDenyWriteExecute` lifted and nothing else ([below](#hardening)). For a web app, also what it is built and run on, which atomos fetches: `bun` or `node` so far |
| `apps[].databases` | list | `[]` | no | Databases of the machine's PostgreSQL it uses (Q-214, Q-216), each a `name` the `postgres` block declares and an `access`, `write` -- the default, working as the database's owner -- or `read`. It reaches the server by `peer` as the account it runs as: its `user`, or without one the account systemd makes up under the app's own name, which `libnss-systemd` names while the app runs (Q-232, [`nss`](nss.md)) -- and so the app's name is refused where the machine has an account of it already ([`postgres`](postgres.md)) |

How the fields become the unit:

| Configuration | In the unit |
| --- | --- |
| `description` | `Description=`, with `%` escaped |
| `command` | `ExecStart=`, one word at a time, each escaped so that systemd hands the program exactly that word — `%` is not a specifier |
| `isolated: true` | `PrivateNetwork=yes` and `RestrictAddressFamilies=none`; with `databases`, `RestrictAddressFamilies=AF_UNIX`, which the database's socket needs, and still no network |
| `isolated: false` | `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` |
| `state: true`, or `subvolume` | `StateDirectory=<name>` |
| `subvolume` | `RequiresMountsFor=<the state directory>`, so the service starts once its subvolume is mounted |
| `user` absent | `DynamicUser=yes`; with `databases`, `User=<name>` beside it, the app's own name for the account systemd makes up (Q-232) |
| `port` | `Environment=PORT=<port>`, and for a site `Environment=HOST=127.0.0.1` (Q-208): where most web frameworks read where to listen; a program that reads its own configuration instead is not harmed by them |
| `user: <account>` | `User=<account>` and `Group=<account>` |
| `databases` | `Environment=DATABASE_URL=postgresql://<account>@localhost/<database>?host=/run/postgresql`, `PGDATABASE`, `PGHOST` and `PGUSER` -- with several, `DATABASE_URL_<NAME>` for each and no plain one (Q-214) -- and `After=`/`Wants=atomos-postgresql-databases.service`, which gives its role what it uses |
| — | `Type=simple`, `Restart=on-failure`, `WantedBy=multi-user.target`, and the baseline below |

An app atomos builds is one step more, before its unit (Q-253): **Build app:
`<name>` on `bun`** (or `node`) -- **Build and test app** where the build is
tested and the app has a `test`, which runs next, in the same environment:
another step, as a build that did not run its test is not one that did. Its
result is kept with the project, in `.atomos/cache` beside it, rather than on
the build machine ([the cache](../build/cache.md#it-does-not-grow-without-bound),
Q-213). Its
runtime's release is the one the project's lock file,
`atomos.project.lock`, pins -- written by the first build that needs it, from
the release its project calls newest, and fetched by atomos and checked
against its project's key ([decision 0043](../decisions/0043-runtime-signing-keys.md));
the release and the source's contents are in the step's key, so either
changed is the step run again. What the runtime's program needs beside the
base image is installed in the image first, by apt -- for Node, whose
official build links `libatomic.so.1`, `libatomic1`; for Bun, nothing. Its
source is copied into an environment made from the build's base image, with
the runtime's release under `/usr/local` -- Bun at `/usr/local/bin/bun`, Node
at `/usr/local/bin/node` with npm beside it -- and the files of those packages
as the image has them, and `build` runs there through a shell, in a sandbox
beside the build's own (Q-252), with
`HOME=/root`, `CI=1` and no network yet (Q-280) -- the command said under the
step, what it says in the log as it says it. What it leaves at `artifact` is
placed under `/usr/lib/atomos/apps/<name>/`, root's: files `0644`, `0755`
where the build left one executable, folders `0755`; the runtime's release
the same way under `/usr/lib/atomos/runtimes/<runtime>/`, its program in
`bin/`. The unit runs
`/usr/lib/atomos/runtimes/<runtime>/bin/<runtime> /usr/lib/atomos/apps/<name>/<start>`,
with `MemoryDenyWriteExecute` lifted for the runtime's engine. An app on
Node whose `build` runs no pnpm warns
([`node-without-pnpm`](../warnings/node-without-pnpm.md), Q-220); how pnpm
comes to the environment is Q-281.

**A Rust app** (`preset: rust`, Q-212) is built the same way on the Rust
project's newest stable toolchain -- `rustc`, `cargo` and its standard library,
pinned in the lock file and held to the Rust project's key (decision 0043,
Q-283) -- or on the release its source's `rust-toolchain.toml` (or old
`rust-toolchain`) names, `channel = "1.80.0"`, pinned beside it as
`rust@1.80.0`. `stable` there is the newest; a nightly, a beta or a release
short of its patch is refused, saying the file; its components, targets and
profile are a developer's, and no build reads them. It is built with
Debian's `build-essential` and `pkg-config` installed by apt in its
environment, where cargo links with them, and in no image. What its build
leaves at `artifact` is placed as a web app's is, and the unit runs it: the
artifact itself, or `start` under it where the artifact is a folder. Neither
the toolchain nor the compiler is in the image, and a program compiled ahead
keeps `MemoryDenyWriteExecute`. A file of an artifact that is a hard link --
cargo leaves its program as one -- is the file it names. Not yet: the git
source, and keeping a build's whole output in its record.

`proxied` and `reachable_from` are not in the unit at all: the firewall
opens a port, Caddy serves a site, and the unit says nothing about either. So
they are not inputs of this module's step, and changing them does not rebuild
the unit. `port` is, as the app is told it.

A site needs the instance's `domain`, a name of at most 63 characters -- one
label of `<name>.<domain>` -- and a `vault`, which the internal CA's root is in
(`atomos vault ca` makes it). Each is refused without, naming the line.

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

| | A site | `proxied: false` |
| --- | --- | --- |
| What is opened | TCP 443 and 80, once on each network any site may be reached from; the service's own port from no network | TCP `port`, from each network in `reachable_from`, and from nowhere else |
| The reason in the ruleset | `the sites, through Caddy`, `the sites' redirect to 443` | `the <name> service` |
| The rate limit | 300 new connections a second from one client address, each port apart | 300 new connections a second from one client address, counted per connection rather than per packet — the traffic inside a connection is the operator's business. There whether or not anybody asked for it ([§12](../../CONTRIBUTING.md#everything-has-a-rate-limit-and-nobody-has-to-switch-it-on)) |
| Which networks | Internal ones, as for any service, and the public one where the exposure block names the site. Caddy refuses a site's clients from a network 443 is open on for another site only | Internal ones. A network marked `public: true` is refused here, because whether anything outside reaches this machine is one decision for the whole machine ([Q-018](../QUESTIONS.md)): the exposure block's, which opens the port on the public network too |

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
# shop.atomos.yaml
apps:
  - name: app
    description: The order service
    command: [/usr/bin/java, -jar, /srv/app/orders.jar]
    isolated: false
    runtime: java
```

## Tests

| Claim | Level | What is asked | What it proves |
| --- | --- | --- | --- |
| `apps:unit/<name>` | L1 | Is `/etc/systemd/system/<name>.service` a file? — asked of the filesystem | The unit file is there |
| `apps:command/<name>` | L2 | `systemctl show --property=ExecStart` says `argv[]=<the words, one space apart> ;` | systemd runs what was written, word for word, as it read the unit — not only that the file says so |
| `apps:description/<name>` | L2 | `systemctl show --property=Description` says `Description=<description>` as a whole line | The name `systemctl status` shows is the one written, `%` and all |
| `apps:temporary/<name>` | L3 | Inside the running service's own mount namespace, by `nsenter`: `/tmp`, `/var/tmp` and `/dev/shm` are each on a tmpfs of nine or ten percent of `MemTotal` — the machine's own are half of it. Broken by a drop-in that gives it the machine's back, `PrivateTmp=yes` and no `TemporaryFileSystem`, and a restart |
| `apps:hardened/<name>` | L2 | `systemctl show` for every property of the baseline but the system call filter, compared whole | systemd applied the baseline to the unit it runs, not only that the file says it. For a service with `runtime`, the same with `MemoryDenyWriteExecute=no`: the exception lifted one directive and nothing else moved |
| `apps:told/<name>` | L3 | The running process holds `PORT=<port>`, and for a site `HOST=127.0.0.1`, in its environment -- `/proc/<its pid>/environ` | What the app was handed, not what the unit says it would be. Broken by a drop-in telling it another port, and the app started anew |
| `apps:given/<name>` | L3 | The running process holds its databases' URLs, `PGHOST` and `PGUSER` in its environment | Where it was told its databases are. Only with `databases`; broken by a drop-in telling it another URL. What it may do there is [`postgres`](postgres.md)'s to claim |
| `apps:running/<name>` | L3 | `systemctl show --property=ActiveState <name>.service` says `ActiveState=active` | The machine did it, rather than a file saying it would. The whole `ActiveState=active` rather than the word `active`, which is also inside `inactive` |
| `apps:runs_as/<name>` | L3 | `systemctl show --property=User` says `User=<user>` | The account was applied, not only written — a `User=` that was not is a service running as `root`. With `user`; and for an app with `databases` and no `user`, `DynamicUser=yes` and `User=<name>` each a whole line, broken by a drop-in of `DynamicUser=no` and `User=0` |
| `apps:named/<name>` | L3 | `getent passwd <name>` answers a line of that name | The account systemd made up for the app is found by its name while the app runs — the name PostgreSQL's `peer` check knows it by. Only with `databases` and no `user`; broken by stopping the app, which takes the account with it |
| `apps:isolated/<name>` | L3 | `systemctl show --property=PrivateNetwork` does **not** say `no` | The service has no network. Only with `isolated: true` |
| `apps:state/<name>` | L2 | Is `/var/lib/<name>` a directory? — asked of the filesystem. For a service with no `user`, `/var/lib/private/<name>`: systemd keeps a made-up user's state there and makes `/var/lib/<name>` a link to it | The directory exists. Only with `state: true` or `subvolume`. Broken by moving it aside -- a subvolume, mounted there, once the service is stopped and the subvolume unmounted, the service started again after |
| `apps:built/<name>` | L1 | Is `/usr/lib/atomos/apps/<name>` a directory? | What the build left is in the image. Only for an app atomos builds |
| `apps:artifact/<name>` | L1 | `/usr/lib/atomos/apps/<name>` is root's | Nobody but root may change what runs |
| `apps:starts/<name>` | L1 | Is `/usr/lib/atomos/apps/<name>/<start>` a file? | The file the runtime starts is there |
| `apps:runtime_given/<name>` | L1 | Is `/usr/lib/atomos/runtimes/<runtime>` a file? | The runtime it runs on is where its unit starts it from |
| `apps:reachable/<name>/from/<network>` | L4 | The port answers, approached from that network -- for a site, 443 | Reachable where it was declared -- by `reachable_from`, or for the public network by the exposure block. Only with `port` |
| `apps:closed/<name>/from/<network>` | L4 | The port does **not** answer from that network -- for a site, 443, from a network no site may be reached from | Closed everywhere else: one claim for every declared network not in `reachable_from`. Most of the claims are these, and they are the ones that catch an opening nobody asked for |
| `apps:port_closed/<name>/from/<network>` | L4 | A site's own port does **not** answer from that network | It is the loopback's: one claim for every declared network. Only for a site |

The L4 claims are to be asked from the simulated networks, not by the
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
rather than allowed to take its place. And a web app
(`a_web_app_is_built_on_its_pinned_runtime_and_run_by_it_from_its_artifact`)
is two steps -- its build, on the release the build is pinned to, then its
unit -- its source handed over without its dot files or the project's vault, keys and
lock file at any depth, its artifact placed root's with atomos's modes, Bun
beside it, and its unit starting Bun with the file it names; planned without a
pin only where nothing was produced. One on Node
(`a_web_app_on_node_has_what_its_program_needs_installed_and_handed_to_its_build`)
installs `libatomic1` and hands its build the library and its link as dpkg
lists them. Its own test
(`a_web_app_s_own_test_is_run_only_where_the_build_is_tested`) is in the
build's step and handed to the build only where the build is tested. The engine's sandbox test builds an app in a real sandbox with a
runtime the cache holds and a library it is given, and its test after it --
on what the build left, which the test's writes do not change, a failing one
the build's failure; its network test fetches
Bun's and Node's newest releases, held to their keys, kept by the cache as
they were fetched, and has Bun bundle a small server, on the base image a
build stands on; and the apt network test builds an app on Node as the step
does, with `libatomic1` installed for real and npm run through its link.

## Pitfalls

**`isolated` decides three things, and contradicting any of them is refused**
rather than resolved by picking one. An isolated service has no port, no
network that may reach it, and no state:

```yaml refused apps.port
# gw01.atomos.yaml
networks:
  - name: office
    role: consumer
    address: dhcp
apps:
  - name: metrics
    description: Node exporter
    command: [/usr/bin/prometheus-node-exporter]
    isolated: true
    port: 9100
    reachable_from: [office]
```

**Reachable, but on which port?** The firewall opens a port, not a service, so
`reachable_from` without `port` is refused.

**A port is a site unless the service says otherwise.** A service on a port
with no `domain` is refused, with both ways out: the domain, or `proxied:
false` for a service that does not speak HTTP:

```yaml refused apps.port
# gw01.atomos.yaml
networks:
  - name: office
    role: consumer
    address: dhcp
apps:
  - name: wiki
    description: The office's wiki
    command: [/usr/bin/wiki]
    isolated: false
    port: 8080
    reachable_from: [office]
```

**Sites are told apart by their clients' addresses.** 443 is open wherever any
site may be reached, so Caddy refuses a site's clients from a network another
site opened it on. On a network whose addresses somebody else hands out -- a
`consumer` network by DHCP -- it cannot, and two sites reached from it
differently are refused.

**One port, one listener.** Two services on one port, a service on 22 where
SSH is on, on 53 where the machine serves a network, or on 443 or 80 where
there are sites -- Caddy's -- are refused: the second listener would not start,
and only its journal would say so.

**The command is run, not interpreted.** It is a list, each argument an item,
and systemd hands the program exactly those words: a `|`, a `>` or a `&&`
written as an argument is that word, and nothing a shell would have made of
it happens. A command that needs a shell wants a small script in the image —
copied with [files](files.md) or installed by a package — and the script is
visible where the command line is not. A command written as one line of text
is refused, saying to write the words as a list:

```yaml refused syntax
# gw01.atomos.yaml
apps:
  - name: report
    description: Writes the daily report
    command: /usr/local/bin/report > /var/log/report.txt
    isolated: true
```

**A relative command is refused.** systemd has no working directory and no
`PATH` to search.

An argument reaches the program as written, `%`
included: systemd would read `%h` as the home directory, and the unit says
`%%h` so that it does not.

**A service cannot take the name of a unit the image runs.** The unit is written
to `/etc/systemd/system/<name>.service`, which takes the place of a unit a
package installed under the same name: a service called `nftables` is a machine
whose firewall never loads. The check step refuses the names of the units
atomos's own modules enable, and anything under `systemd-` or `atomos-`; the
build refuses a name a package of the configuration installed a unit under:

```yaml refused apps.name
# gw01.atomos.yaml
apps:
  - name: nftables
    description: My own rules
    command: [/usr/local/bin/rules]
    isolated: true
```

**The build checks that the program is there.** The check step cannot — the
image is not built when it reads the file — but the build's last look at the
finished tree does: a command whose path nothing in the image is at, followed
through every link on the way, or a file that may not be run, is refused,
naming the unit and the program
([what the finished image may not carry](../build/modules.md#what-the-finished-image-may-not-carry)).
A program comes from a package in `packages`, or from a file in `files`.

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
# gw01.atomos.yaml
apps:
  - name: tidy
    description: Clears what yesterday left behind
    command: [/usr/local/bin/tidy, --once]
    isolated: true
```

A message broker the office network may reach on its own port and nothing
else may -- it speaks MQTT over TLS, not HTTP, so it is no site -- and a
nightly job that keeps state as a named service user:

```yaml
# gw01.atomos.yaml
packages:
  - mosquitto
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
apps:
  - name: broker
    description: The office's sensors report here
    command: [/usr/sbin/mosquitto, -c, /etc/mosquitto/mosquitto.conf]
    isolated: false
    port: 8883
    proxied: false
    reachable_from: [office]
  - name: nightly
    description: Copies what matters somewhere else
    command: [/usr/local/bin/backup, --once]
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
acknowledge:
  - warning: pool-without-integrity
    because: its one disk is backed up every night, and that copy is the repair
```

`nightly` keeps its state on the subvolume of that name, mounted at
`/var/lib/nightly`: the name says where it goes. `broker` brings `apps:reachable/broker/from/office` and
`apps:closed/broker/from/lab`: the second is the claim that the port is
not open where nobody asked for it.

A site: the office's wiki, `wiki.office.example.com` on 443 to the private
network, its own port 8080 the loopback's. The vault holds the internal CA's
root, which `atomos vault ca` makes:

```yaml
# gw01.atomos.yaml
networks:
  - name: private
    role: provider
  - name: external
    role: consumer
    address: dhcp
dns:
  upstream: [9.9.9.9, 149.112.112.112]
apps:
  - name: wiki
    description: The office's wiki
    command: [/usr/bin/busybox, httpd, -f, -p, "8080", -h, /srv]
    isolated: false
    port: 8080
    reachable_from: [private]
vault:
  unlock: passphrase
```

It brings `apps:reachable/wiki/from/private` on 443,
`apps:port_closed/wiki/from/private` on 8080, and the claims of
[`caddy`](caddy.md): the site served over a chain to the root, TLS 1.3 alone,
the redirect, the headers.

## See also

- [systemd-unit](systemd-unit.md) — where everything this block cannot say is decided
- [firewall](firewall.md) — what opens `port` from `reachable_from`
- [caddy](caddy.md) — what serves a site
- [users](users.md) — the service user a service may run as
- [packages](packages.md) and [files](files.md) — where the program comes from
- [The schema on apps](../schema/README.md#apps-say-what-they-are-not-how-they-are-hardened)
