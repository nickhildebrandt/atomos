# networkmanager

## Summary

The one place the network backend is installed and settled. It installs
`network-manager` and `iproute2` -- `ip`, which an administrator reads a
network's state with and the claims about each network ask, named here as
Debian makes it no part of every system, so that no claim holds by what
another package brings along -- enables
`NetworkManager.service`, and writes one file of
settings that are true of the machine rather than of any network:
`/etc/NetworkManager/conf.d/90-atomos.conf`; and the bonding driver's one
option, `/etc/modprobe.d/90-atomos-bonding.conf` (`options bonding
max_bonds=0`), so that loading the driver -- which making any bond does --
makes no `bond0` nobody declared, read by the module when it loads and
nothing run at boot. It is a base module
([§5a](../../CONTRIBUTING.md#5a-shared-logic-is-a-module-not-a-copy)) with no
steps of its own; [`networks`](networks.md) calls it once per machine, so that
what "the backend" means is decided once (D-31, master prompt section 11).

What it does **not** write is the profiles — one keyfile per network under
`/etc/NetworkManager/system-connections/`. A keyfile's connection type and a
VLAN's parent both depend on which socket the cable is in, which is hardware and
comes from outside the configuration
([Q-034](../QUESTIONS.md#settled)). They are [`networks`](networks.md)'s, from
`atomos-settings`: written by the build for a machine whose wiring is known when
it is built — `--settings`, or a `socket:` in the configuration (Q-052, Q-119) —
and by the installer for one whose wiring is found on the machine, which is not
built; the design is [the network phase](../planning/the-network-phase.md).

## Parameters

None: the configuration cannot address this module. Three facts about the
`networks` block decide everything it does.

| What decides | What follows |
| --- | --- |
| `networks` has at least one entry | The package is installed, the service is enabled, and `90-atomos.conf` and the bonding option are written. With no networks there is nothing for a backend to own, and none of it happens |
| The machine runs its own resolver: a network has `role: provider`, a `dns` block names the resolvers it asks, or it names none and every network that tells it a resolver is one the project's machine runs ([`networks`](networks.md), who the machine asks) | NetworkManager is told the file is not its to write: `dns=none` and `rc-manager=unmanaged`. [`networks`](networks.md) writes `/etc/resolv.conf` with `nameserver 127.0.0.1`, and [`unbound`](unbound.md) listens on the loopback |
| It runs none: every network is a `consumer`, no `dns` block, and a network nobody here runs tells it a resolver, or none does | It takes what DHCP or PPPoE names -- no profile names a resolver of its own -- which is NetworkManager's own job: `dns=default`, and [`networks`](networks.md) makes `/etc/resolv.conf` a link to `../run/NetworkManager/resolv.conf`, the file NetworkManager writes there |
| A wired network's `address` is written — `192.168.10.1/24` | A section `[device-atomos-written]` names its device — `match-device=interface-name:office`, each such network in one list — with `ignore-carrier=yes`: it keeps its address while its cable is out, and comes up with it before a cable is in. A network that asks for its address, by `dhcp` or a `pppoe` session, or is a WLAN, is left as NetworkManager has it: taken down six seconds after its carrier goes, and asked again when it is back, as the cable may now be in another network |

None is a field, because each is a fact about the configuration — where the
machine asks is derived once from its roles, its addresses and its `dns` block
([Q-053](../QUESTIONS.md#settled)), and an address written is one nobody else
hands out.
`atomos validate` says which one was derived, and why, on the `resolver` line
under `decided:`.

The rest of the file is the same on every machine, and a field for any of it
would be a field for undoing it ([§11b](../../CONTRIBUTING.md#11b-the-surface-is-curated-not-configurable)):

| Setting | Why |
| --- | --- |
| `[main] plugins=keyfile` | The keyfile plugin and nothing else. Debian's own configuration also lists `ifupdown`, which reads `/etc/network/interfaces`; there are no hand-written interface files on this machine, and a second source is a second place to look when an interface is wrong |
| `[main] no-auto-default=*` | NetworkManager never invents a connection. Out of the box it makes a profile for any ethernet device nothing claims and asks DHCP for an address on it, which on a machine whose premise is declared addressing is the opposite of the point |
| `[main] auth-polkit=root-only` | Only root drives NetworkManager — the keyring, which answers its requests for secrets, and a project administrator who holds `full` on the machine, acting as root through `run0` (Q-364 as changed on 2026-12-23; atomos's authority behind `run0` is roadmap M4.125, not built yet). Every other account's request is refused, and no polkit rule a package brings along can say otherwise |
| `[main] hostname-mode=none` | The machine's name is the one its configuration gives it: NetworkManager neither takes one from DHCP nor looks the machine's address up in reverse DNS to find one |
| `[connectivity] enabled=false` | No connectivity check: it is an HTTP request to somebody else's server at every boot and every carrier change, answering a question this machine does not ask |
| `[keyfile] unmanaged-devices=type:wifi`, where no network is a WLAN | No radio is NetworkManager's: it neither scans nor connects with one, and a card with a radio in the machine stays down (CIS 3.1.2) |

The file is rendered from a template rather than assembled with string
replacement, because one thing in it depends on the machine
([decision 0014](../decisions/0014-minijinja-for-templates.md)).

**Why `90-`.** NetworkManager reads `/usr/lib/NetworkManager/conf.d`, then its
main file, then `/etc/NetworkManager/conf.d` in alphabetical order with later
files overriding earlier ones. A low number would be outranked by the
distribution's own snippets; 90 wins and leaves room for something that must be
later still.

## Prerequisites

- **Needed by** [`networks`](networks.md) on its machine (Q-464): wherever a
  network is, this module is on the machine too, pulled in by that need and
  never written in a file; `atomos validate` lists it under **Pulled in**
  ([`atomos module show`](../../manual/src/concepts/how-a-configuration-is-checked.md#modules-pulled-in) names who needs it).
  The install itself is still the step `networks` plans, below.

- **Runs after** [`system-file`](system-file.md),
  [`systemd-unit`](systemd-unit.md) and [`apt`](apt.md): the settings go through
  the first, the service is enabled through the second, the package comes from
  the third. The package's script enables `NetworkManager.service` and
  `NetworkManager-wait-online.service`; `apt` takes that back, as it does for
  every package (Q-398), and the module decides both in the image's preset
  after the install, linked as their units say.
- **Its script runner is not in the image** (the owner, 2026-12-26 17:07:
  what atomos does itself may leave the image). `nm-dispatcher` runs, as
  root, the scripts packages put in NetworkManager's `dispatcher.d` as a
  network goes up or down, and no package the modules install puts one
  there: the last were chrony's, and atomos keeps the time itself
  ([time](time.md)). dpkg leaves its program, its unit, the system bus's file
  that starts it by its name, its bus policy and its manual page out of the
  package ([apt](apt.md#what-dpkg-leaves-out); REQ-BUILD-718). So no preset
  line names it, NetworkManager's unit, which names it in `Also=`, enables
  nothing more -- `Also=` enables nothing that has no file, as `systemctl`
  does -- and no alias `dbus-org.freedesktop.nm-dispatcher.service` is made.
  NetworkManager 1.52 still asks for it over the bus at every change of a
  network, scripts or none (`_dispatcher_call` in its
  `src/core/nm-dispatcher.c`); with no file for the name, the bus answers at
  once that nothing provides it (`org.freedesktop.DBus.Error.ServiceUnknown`,
  dbus 1.16's `bus/activation.c`), which the claim below asks of the running
  machine. On that way the bus asks systemd nothing and writes nothing to
  the journal, and NetworkManager says the answer at debug level: observed
  once on the pooled machine in QEMU on 2026-12-26 (dispatcheralias2's fix
  round), through its boot and a stop and start of NetworkManager, the
  journal held no line at warning level or above, and no bus activation,
  that named the dispatcher. By NetworkManager 1.52's sources it would say
  a warning for a call it waits for while it stops and takes a device or a
  VPN down (`src/core/nm-dispatcher.c`); that stop, which leaves the
  devices up, took none down, so that warning was not seen. NetworkManager
  has no setting that keeps it from calling; what is left of it goes with
  NetworkManager itself (roadmap M21.27). A script a package of a
  configuration's `packages` list puts in the directory is not run either:
  a service runs only through a module (Q-398), and none runs the
  dispatcher. Two claims hold it on the running machine (below).
- **Reached only through [`networks`](networks.md)**, in the step the build log
  calls `Install NetworkManager to manage the interfaces`. It is the first of that
  module's steps, because everything else on a network needs something to own
  the interfaces.

## Declared ports

None. NetworkManager answers nothing from the network, and this module registers
no opening with [`firewall`](firewall.md). The one thing it would otherwise send
unasked — the connectivity check — is switched off.

## Hardening

What it applies is the table above: one source of interface configuration, no
connection nobody declared, no request to an outside server, and on a machine
that runs a resolver, no rewriting of `/etc/resolv.conf` by anybody but us.

**It waits for the firewall, and does not start without it.** A drop-in of
the [firewall](firewall.md)'s, `NetworkManager.service.d/20-atomos-firewall.conf`,
makes it require `nftables.service` and start after it: a ruleset that fails to
load leaves the machine on no network, rather than on every network with
nothing in front of it ([measurement 0043](../measurements/0043-firewall.md)).
The services that listen on a card are safe for that reason alone, so the
build holds it: it refuses an image whose NetworkManager unit lost either
line, one with any other unit that brings a card up without both, and one
in which a bus's file or a udev rule brings one up
([the image's audit](../build/modules.md)).

**It waits for nothing above the network.** NetworkManager asks the
[keyring](keyring.md) for a network's secrets (Q-120) as its secret agent,
and is ordered after nothing of it: a connection that needs a secret comes
up once the agent is there, and every other comes up at once -- the network
never waits for the trust layer above it ([decision 0152](../decisions/0152-layer-isolation.md)
§7, amended 2026-12-23: the drop-in that ordered it after the keyring is
gone). It stands in the network's layer, `base-network.slice`, said by its
hardening drop-in; the package's wait for the network is placed there too
(`systemd::place`).
NetworkManager activates again the connections it held back for want of a
secret once the keyring registers, so the LAN comes up with nobody at the
console while the keyring still waits for a passphrase typed there (Q-499,
the coordinator's ruling on finding 6 of the vaultdegraded review,
2026-12-24).

**The daemon runs confined** (Q-091). Debian's unit keeps NetworkManager from
little — `systemd-analyze security` scores it 7.8 — and it is the one daemon
that configures every network the machine is on. A drop-in of atomos's,
`/etc/systemd/system/NetworkManager.service.d/90-atomos-hardening.conf`, lays
the baseline every unit of atomos's carries over it; the unit stays the
package's ([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)).
What it keeps is Debian's own set of capabilities but loading modules and
changing root, which the kernel and nothing else does for it here: configuring
interfaces, addresses and routes, DHCP over a raw socket, a client port below
1024, starting its helpers as other users and stopping them, reading what root
reads, and the audit log. It opens `/dev/rfkill` for the radios and no other
device but what a profile needs, granted with it and not ahead of it: on a
machine that dials a PPPoE session, `pppd` is installed and NetworkManager may
open `/dev/ppp` and sockets of the `AF_PPPOX` family for it (Q-112), and a
VPN's `/dev/net/tun` (Q-017) will come the same way — and writes its profiles, its state and
`/run/NetworkManager` — a directory systemd makes for it and keeps when it
stops, as the one it made itself would be kept, so that a restart finds the
devices it left there. One baseline directive is lifted by name: `UMask`,
because the resolver file it writes is one every program on the machine reads.
That scores 3.1, the ceiling the drop-in says (`X-AtomosExposure=`).

**It is bounded in the same drop-in** ([decision
0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)
item 8), each bound with why: `TasksMax=64` -- its own threads, its main
loop, GLib's and GDBus's and GLib's pool for blocking work, and what it
starts in its group, `pppd` for a PPPoE session, `nm-daemon-helper` for a
name it looks up, `modprobe` and `busctl` for a reload, all of which a
restart leaves beside its successor (`KillMode=process`): a few tens at the
most, twice over, as a thread GLib cannot start ends the daemon and every
network with it. `MemoryHigh=64M`, a throttle and never an end: more than
three times the 19,544 kB it held resident on a machine of one network
([measurement 0040](../measurements/0040-networkmanager.md)), a reading of
its process at rest -- its group's peak, which counts the pages it read
and grows with what it keeps of the kernel's interfaces, addresses and
routes, no record has read, and the claim `memory:within-bounds` reads it on
every run. The image's requirements count it in the rest of the machine,
not by a share of its own. The package's wait for the network, a oneshot,
is placed without bounds: nothing of it runs on. The same drop-in keeps
its memory where the secrets of its networks -- a wireless network's key, a
PPPoE session's password, which the keyring hands it as its secret agent
([decision 0032](../decisions/0032-networkmanager-asks-the-keyring.md)) --
would outlive it: `MemorySwapMax=0`, `MemoryZSwapMax=0` and `LimitCORE=0`,
said why (`systemd::Given::Handed`, decision 0411 item 8).

So that it never writes into `/etc`, a machine that runs no resolver of its
own has its `/etc/resolv.conf` made a link to `/run/NetworkManager/resolv.conf` at build
time, and NetworkManager is told to write that file and leave the link alone
(`rc-manager=symlink`). On a machine that runs a resolver nothing changes:
NetworkManager does not touch the file at all.

## Cut to atomos

**Checked:** 2026-10-17

What was read:

- [`NetworkManager.conf(5)`](https://manpages.debian.org/trixie/network-manager/NetworkManager.conf.5.en.html)
  as Debian 13 ships it;
- the [CIS Debian Linux 13 Benchmark](https://www.cisecurity.org/benchmark/debian_linux)
  1.0.0, section 3.1 — wireless interfaces off where they are not used, and
  Bluetooth not in use, which atomos installs for nothing.

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | `auth-polkit=root-only` | Polkit is not on the machine, so every other account was refused already — by its absence, which a package bringing it would end. Now by rule |
| Security | `hostname-mode=none` | No DHCP server names this machine, and no reverse lookup tells the network what it is called |
| Security | Wi-Fi unmanaged where no network is a WLAN | CIS 3.1.2: a radio nothing uses neither scans nor joins |
| Security | As before: keyfiles only, no invented connection, no connectivity check | The table above |
| Stability | `no-auto-default=*`, `rc-manager` as the role says | A socket nobody assigned stays down; the resolver file is written once, by one writer |
| Stability | A written address stays while the cable is out (2026-10-22) | NetworkManager took it away when a cable was pulled, and gave it back when it was plugged in again; `dnsmasq`, binding to addresses as they come, did not bind to it again in two runs of three, and the network had no resolver until something else woke it: [measurement 0058](../measurements/0058-a-cable-pulled-out.md) |
| Speed | Nothing to change | NetworkManager holds 19.5 MB and wakes for events, not on a timer |

The claim `networks:root_only` asks the running machine as `nobody`. What it
costs: [measurement 0040](../measurements/0040-networkmanager.md).

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/networkmanager.rs` runs the
planner and the modules against an in-memory image, with a stand-in sandbox
that records what it was asked to install:

| Assertion | Why it is there |
| --- | --- |
| `network-manager` is asked for, and `multi-user.target.wants/NetworkManager.service` exists | A backend that is installed and not running owns nothing |
| `iproute2` is asked for | The claims about each network run `ip`; no other package is relied on to bring it |
| `no-auto-default=*` is in the file | The negative that matters: no connection for a socket nobody assigned |
| Exactly one `plugins=` line, and it is `plugins=keyfile` | One place interfaces come from, not one of several |
| `enabled=false` | The machine does not ask somebody else whether it is online |
| `[device-atomos-written]` names the wired networks with written addresses, `ignore-carrier=yes`, and none that asks for its address or is a WLAN; a machine with none has no such section | A written address stays while the cable is out, and an asked one is asked again |
| A configuration with no networks has neither the file nor the service link | An image carries what it needs |
| `90-atomos.conf` is the only file in `conf.d` | The number is part of the decision |
| A step that reaches this module is refused, naming `own_the_interfaces` | It contributes no steps; one arriving is a defect |
| `networkmanager_stands_in_the_network_s_layer_on_a_vaulted_machine`: on a machine with a vault, the hardening drop-in says `Slice=base-network.slice` once, and no drop-in of NetworkManager's names the keyring | The network waits for nothing above it (decision 0152 §7, Q-499) |

`crates/atomos-modules/tests/networks.rs` adds the two answers to who writes
`/etc/resolv.conf`: `dns=none` and `rc-manager=unmanaged` on a machine that
runs its own resolver, and `dns=default` with `/etc/resolv.conf` a link to the
file NetworkManager writes under `/run` on one that runs none -- each held, over
every kind of machine, to the one answer the resolver file, the resolver, the
profiles, the decision and the claims give.

**Derived claims**, asked on the running machine:

| Claim | Level | What is asked |
| --- | --- | --- |
| `networks:backend` | L3 | its manager says `NetworkManager.service` `active` ([`unit-active`](../boot/testd.md#the-file-it-reads)). One claim for the machine, made whenever `networks` is not empty: without it, every claim about a profile is about a profile nobody read |
| `networks:root_only` | L3 | Asked as `nobody` (`setpriv`), `nmcli -t general permissions` prints its permissions, every one a plain `no`: `auth-polkit=root-only` in force, which no polkit rule can turn into an `auth` or a `yes` |
| `networks:not_shipped/NetworkManager-dispatcher.service` | L3 | `systemctl show --property=LoadState NetworkManager-dispatcher.service` says `LoadState=not-found`: NetworkManager's script runner is not in the image, and systemd finds no file of it anywhere it reads units. Broken by a unit of the name written to `/etc/systemd/system` and systemd reloaded |
| `networks:unknown_to_the_bus/org.freedesktop.nm_dispatcher` | L3 | A message to `org.freedesktop.nm_dispatcher` that lets the bus start its owner, as NetworkManager's call does (`busctl --system --timeout=5 call org.freedesktop.nm_dispatcher / org.freedesktop.DBus.Peer Ping`), is refused by the bus itself within five seconds: `Call failed: The name org.freedesktop.nm_dispatcher was not provided by any .service files`, on its standard error. Broken by a file of the bus's for the name in `/run/atomos-broken-services`, added to the bus's directories by a policy in `/etc/dbus-1/system.d` that lets root call the name, and the bus reloaded: the bus then asks systemd, and the answer is systemd's that no unit of the name is there |
| `dns:the_machine_is_told_where_to_ask` | L3 | On a machine that runs no resolver of its own: `/etc/resolv.conf` — through the link, the file NetworkManager wrote — has a `nameserver ` line. That whoever it names answers is the clock's to show: its servers are names, looked up there before `time:synchronised` can hold |
| `dns:everybody_may_read_where_to_ask` | L3 | The same file has the mode `0644`: written under the confinement's lifted `UMask`, and readable by every program that resolves a name |
| `dns:the_machine_asks_nobody` | L3 | Instead of the two above, on a machine told no name server -- a fixed address on networks nobody in the project runs, none of them its way out, and no `dns` block, which `validate` takes: `/etc/resolv.conf` names no `nameserver`, so that no lookup leaves the machine for a resolver nothing in the configuration names. Broken by writing one into the file NetworkManager keeps there |
| `hardening:confined/NetworkManager.service` | L3 | `systemd-analyze security --threshold=` the ceiling the unit says -- the last `X-AtomosExposure=` `systemctl cat NetworkManager.service` shows, which `harden` derives from Debian's unit and its hardening drop-in -- passes for `NetworkManager.service` on the running machine |
| `hardening:running/NetworkManager.service` | L3 | its manager says it `active` ([`unit-active`](../boot/testd.md#the-file-it-reads)) |

The claims about each profile — `networks:configured/…`, `networks:address/…`,
`networks:vlan/…` and the rest — ask `nmcli`, and `networks:up/…` asks the
kernel what came of it; they are listed on the
[`networks`](networks.md#tests) page. The QEMU acceptance tests answer them on
a router built with `--settings` and a client whose configuration binds its
networks itself (`socket:`), where each network has its keyfile; on the gateway,
built without either, they are excused by name, because there is no keyfile
there. `networks:backend` is never excused.

NetworkManager itself is asked about `90-atomos.conf`, by
`networkmanager_reads_the_settings_this_build_writes_for_it`
([§7](../../CONTRIBUTING.md#generated-configuration-is-validated-by-the-tool-that-reads-it)):
`NetworkManager --print-config`, pointed at the file and at empty directories,
reads it without complaint and says `plugins=keyfile`, and the section of the
networks with written addresses as it is written. The keyfiles
themselves are read by the oracle §7 names for them, `nmcli --offline`, where
they are made, in `atomos-settings`. The `mechanism` stage runs both, with
Debian's `network-manager` as an image installs it, pinned and laid over the
machine's in namespaces of the test's own
([decision 0077](../decisions/0077-oracles-from-pinned-debian-packages.md)):
nothing of NetworkManager is installed where the tests run, no daemon of it
is started, and the machine's network is not the test's.

## Pitfalls

**A cable pulled out of a network with a written address leaves the address
there.** `ip address` still shows it, on a link that is down: what is routed
through it goes nowhere until the cable is back, as on any router, and every
server bound to it keeps its socket. That the machine comes back whole when the
cable is plugged in again is what `atomos test` asks after it pulls every cable
([the disturbed world](../../manual/src/concepts/how-a-machine-is-tested.md#disturbing-the-machine)).

**A network nothing bound comes up nowhere.** The keyfiles are written for a
machine whose wiring is known when it is built — `--settings`, or `socket:` in the
configuration — and `no-auto-default=*` stops NetworkManager making one of its
own for any other. So a network of an image built without either gets no
address on the machine booted from it, `address: dhcp` or not, until the
installer binds it: deliberate in the settings, and the installer's half of
[the network phase](../planning/the-network-phase.md).

**No `networks` block, no backend.** A configuration without one gets no
NetworkManager and this project installs no other backend. A machine that only
needs an address from somebody's DHCP server still declares that network:

```yaml
# laptop.atomos.yaml
networks:
  - network: office
    socket: pci-0000:00:10.0
    tagged: false
```

**On a machine that runs its own resolver, `/etc/resolv.conf` is ours and
fixed** -- one that provides a network, or one whose `dns` block names the
resolvers it asks. It says `nameserver 127.0.0.1`, and NetworkManager does not
change it, whatever the uplink's DHCP server suggests. Where the machine's own
resolver forwards to is the `dns` block; see [`unbound`](unbound.md).

**`/etc/network/interfaces` is not read** by NetworkManager here: the keyfile
plugin is the only one.

## Example

A machine that only joins a network: NetworkManager is installed and takes
`/etc/resolv.conf` from whatever the network hands out (`dns=default`).

```yaml
# workstation.atomos.yaml
networks:
  - network: office
    socket: pci-0000:00:10.0
    tagged: false
```

A gateway: one network it runs, one it dials. Because `private` is a `provider`
network, the file says `dns=none` and `rc-manager=unmanaged`, and the machine
asks its own resolver.

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    socket: pci-0000:00:10.0
    tagged: false
    role: provider

  - network: uplink
    socket: pci-0000:00:11.0
    tagged: false
    pppoe:
      username: ISP-user-12345
      password: vault:pppoe-isp

dns:
  upstream: [9.9.9.9, 149.112.112.112]

firewall:
  routes:
    - from: private
      to: uplink
vault:
  unlock: tpm

acknowledge:
  - warning: unbuilt-tpm-staging
    digest: f0497097dcf73a1dcb9363601be08c2c627c178effd449d57e16ba26a8aba753
    because: atomos Setup seals the vault to the TPM once it is built (M8.24); until then the image is built and tested
  - warning: state-in-memory
    digest: 51d43e018ac773eceb891e124234cb772570679b7dba58315b712078309a3ca7
    because: what it keeps is fetched or handed out again at every start
```

## See also

- [`networks`](networks.md) — the module that calls this one, and the block
  that decides it
- [`unbound`](unbound.md) — the resolver a providing machine asks instead
- [The network phase](../planning/the-network-phase.md) — the keyfiles, who
  writes them, and the oracle that will check them
- [The schema: and where the machine itself asks](../schema/README.md#and-where-the-machine-itself-asks)
