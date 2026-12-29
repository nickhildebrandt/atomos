# The network phase

26 September 2026 · a design, and the three decisions it needs

The master prompt asks for this one explicitly: *"This is the largest
functional block of the project. Do not plan it as a sideline next to the
modules, but as its own phase with its own design."* (section 11). This is that
design, written before any of it is built, because the central question turns
out not to be answerable from what has been decided so far — and building
around it would mean unbuilding it later.

Everything the machine does *on* a network is built: DHCP, DNS, the clock, the
firewall, forwarding, translation. What is missing is the network itself. A
machine built today writes `interface=private` into dnsmasq's configuration and
`iifname "private"` into the ruleset, and nothing anywhere creates `private` or
puts an address on it.

## What is already decided

| | |
| --- | --- |
| The backend is **NetworkManager**, for everything — addresses, VLANs, WLAN, PPPoE | D-31, master prompt section 11 |
| **IPv4 only.** IPv6 is off as a stack: in the kernel, in NetworkManager, in every service | Master prompt section 11; the sysctls are written today |
| **Every internal network declares a VLAN id**, because the id is a property of the network and two machines have to agree about it | §11c, Q-046 |
| **One native untagged network per socket, any number tagged on top.** Which socket, and tagged or not, is *hardware* | §11c, Q-046 |
| **Hardware assignment never comes from the YAML.** It is recorded against the machine in front of you, in the settings YAML | Q-034, master prompt section 10 |
| Rules and services **bind to names**, never to `eth0` | Master prompt section 12 |
| The upstream resolvers are named by the operator, two of them | Q-035 |
| A `pppoe:` block, which dials the address, with the password in the vault | Q-047 |
| The WLAN passphrase comes from the vault at runtime | Q-038 hole 3 |

## The model on a running machine

**Every network is a kernel device with the network's name.** That is not a
preference; three things already written down require it:

- dnsmasq binds to the interface it serves — `interface=private`, and one
  server per network (`bind-dynamic`, which binds the interface when it appears).
- The ruleset says `iifname "private"`, and an nftables rule cannot say
  "whatever device NetworkManager gave this connection".
- The derived expectations ask the running machine `nmcli connection show
  private` and `ip route get`, and a claim that cannot name the thing
  it is about is not a claim.

There are exactly two ways such a device comes to exist, and the socket rule
decides which:

| The network is | The device is | Made by |
| --- | --- | --- |
| **untagged** on its socket | the physical socket, *renamed* to the network's name | `systemd-udevd`, from a `.link` file with `[Match] PermanentMACAddress=` and `[Link] Name=` |
| **tagged** on its socket | a VLAN device the network's name, on top of the socket | NetworkManager, from a `vlan` connection with `parent=` and `id=` |

And that is where the difficulty is. **A tagged network's parent is the
untagged network of the same socket** — because the socket carries exactly one
untagged network and has therefore been renamed to *its* name. So:

```
                  aa:bb:cc:dd:ee:01                aa:bb:cc:dd:ee:02
                         │                                 │
   .link renames    ┌────┴────┐                       ┌────┴────┐
                    │  wan    │ untagged              │ private │ untagged
                    └────┬────┘                       └────┬────┘
   NM creates            │                                 │
                    (nothing)                     ┌────────┴────────┐
                                                  │ guests  vlan 40 │ tagged
                                                  └─────────────────┘
```

`guests` is a VLAN device with `parent=private`, and nothing in the image can
know that: it depends on which socket the operator plugged the switch into.

> **Amended 2026-12-29** (block dhcpvlan; [measurement
> 0487](../measurements/0487-what-a-vlan-gets-of-the-port-network-s-dhcp-server.md),
> roadmap M5.270): a socket that carries a tagged network as well is named
> as its untagged network's port, `private_port`, and the untagged network is
> a `passthru` macvlan link of its own name above it, made by NetworkManager
> from a `macvlan` connection; `guests` then has `parent=private_port`. On
> the socket itself every packet tap -- a DHCP server's -- reads the VLANs'
> frames as the untagged network's, before the VLAN's device has them
> ([networks](../modules/networks.md)).
> The parent is still decided by the wiring alone.

## What the image can hold, and what it cannot

For each network the image knows everything about **what it is**: the address
or DHCP, the gateway, whether it is the public one, the VLAN id, the SSID, the
PPPoE username, that IPv6 is disabled, that secrets are held by an agent. It
knows nothing about **where it is**.

Two things come from the wiring, not one:

1. **The `parent`** of a tagged network — which the installer plan already says
   ([step 4](the-installer.md)).
2. **The connection's `type`** — `ethernet` for an untagged network, `vlan` for
   a tagged one. This is the part the installer plan gets wrong when it says
   each profile is missing "one line each": a keyfile whose type is not decided
   is not a keyfile with a gap in it, it is two different files.

A network that declares `vlan: 30` is **not** necessarily a VLAN device: §11c
is explicit that "untagged here" is not the absence of an id, and the master
prompt's ordinary case — several networks over one physical interface — has one
of them untagged on that same interface. So the id does not decide the type
either.

## The three candidates

### A — the installer writes the keyfiles · **chosen** (Q-052)

The image ships the network declarations in a form of our own, somewhere
NetworkManager does not read. The installer combines them with the bindings it
just recorded and writes the keyfile — **a self-contained one that
NetworkManager loads beside anything else**, patching nothing.

**Written once.** Changed wiring is a deliberate act: an installation or a
reconfiguration, never a unit that regenerates a file at every boot. A live boot
has no installer and is therefore allowed to have no binding at all.

*What it costs:* the installer becomes a generator of configuration, so the §7
rule that generated configuration is validated by the tool that reads it applies
on the target, where the oracle is not available — which is an argument for the
function being pure and tested here rather than clever there. And a machine whose
settings change gets new keyfiles by being reconfigured, which is the point.

*What is left:* where that pure function lives, and how the declarations reach a
program that may not read the image's schema. That is [Q-060](../QUESTIONS.md).

### B — the image ships incomplete keyfiles and something patches them

*Costs:* an incomplete keyfile is a keyfile NetworkManager reads and rejects,
so the window between boot and patching is a window in which the machine's
network is broken in a way the journal reports as our defect. And `/etc` is a
RAM overlay, so the patching happens on **every** boot — which makes this
candidate C with extra steps.

### C — a unit at boot writes the keyfiles · **not chosen**

The image ships the declarations (candidate A's file), the settings YAML
supplies the bindings, and a small program of ours writes the keyfiles into the
`/etc` overlay before NetworkManager starts. It runs on every boot, which is
not a cost but the point: `/etc` is a RAM overlay, so every boot is a first
boot as far as configuration files go.

*Why it is the right shape:*

- **One source of truth.** The declarations are in the image, the bindings are
  in the settings, and the keyfile is a function of the two. Nothing is stored
  twice and nothing drifts.
- **Changing a binding is a reboot**, not a reinstall.
- **The network-boot case is defined rather than broken**: no settings YAML
  means no bindings, which means no keyfiles and a machine that says so —
  instead of a machine with keyfiles NetworkManager cannot bring up.
- **It is testable without hardware.** The function is pure: declarations plus
  bindings in, keyfiles out, and the oracle below checks every one of them.

*Costs:* a program that runs on the target, which is a target-side crate, and
the declarations need a file format of our own. Both are the third question
below.

### D — the build writes them, for a machine whose wiring is known at build time · **chosen with A** (Q-052)

Q-034 already says this case exists: with PXE the MAC is known at build time and
the profile is complete. **PXE always has a fixed configuration written at build
time** — `atomos build --settings <file>` — which is the same pure function as
A's, run earlier. That is what makes the function worth writing once: the
installer calls it on the machine, the build calls it for a machine it will never
see.

## The keyfile, concretely

NetworkManager's keyfile format, one file per network in
`/etc/NetworkManager/system-connections/<name>.nmconnection`, mode **0600** —
NetworkManager refuses a file with secrets in it that anybody can read.

```ini
[connection]                      [connection]
id=private                        id=guests
uuid=<deterministic>              uuid=<deterministic>
type=ethernet                     type=vlan
interface-name=private            interface-name=guests

[ipv4]                            [vlan]
method=manual                     id=40
address1=192.168.10.1/24          parent=private
                                  flags=1
[ipv6]
method=disabled                   [ipv4]
                                  method=manual
                                  address1=192.168.40.1/24

                                  [ipv6]
                                  method=disabled
```

Four details that are decisions rather than syntax:

- **The uuid has to be deterministic.** A keyfile without one makes
  NetworkManager invent a uuid and **rewrite the file**, which on a RAM overlay
  means a different machine identity on every boot and, at build time, an image
  whose bytes differ from the last one's (§13). It is derived from the machine
  name and the network name, so the same configuration produces the same uuid
  everywhere and two machines never share one.
- **Secrets are never in the file.** `802-11-wireless-security.psk-flags=1` and
  `pppoe.password-flags=1` mean "an agent holds this", which is what the
  derived expectations already assert — and what the runtime vault is for
  ([the first boot](the-first-boot.md)).
- **`[ipv6] method=disabled` in every profile**, not only the sysctls: a
  half-disabled stack is one where something still listens on `::1`.
- **NetworkManager must never invent a connection.** `no-auto-default=*` in
  `/etc/NetworkManager/conf.d/`, or a socket nobody assigned gets an address
  from a DHCP server nobody asked, on a machine whose whole point is that
  addressing is declared.

## There is an oracle, and it needs no root

`nmcli --offline` reads and writes keyfiles without a running NetworkManager and
without privilege, which makes it exactly the kind of oracle §7 asks for — the
same shape as `nft --check` for the ruleset:

```console
$ printf '[connection]\nid=x\ntype=nonsense\n' | nmcli --offline connection modify connection.zone ''
Error: invalid connection type; nonsense.          # exit 2
```

What it catches, measured on NetworkManager 1.52.1:

| | |
| --- | --- |
| A section or key NetworkManager does not know | error, exit 2 |
| A type that does not exist | error, exit 2 |
| A `manual` method with no usable address | error, exit 1 |
| A value out of range — `vlan.id=99999` | **silently dropped**, exit 0 |

The last one is why the test compares the **canonical form** rather than the
exit status: a value NetworkManager dropped is missing from what comes back, and
a round-trip that loses `id=40` is a test that fails. A comparison against
`nmcli --offline connection add`'s own output for the same intent is stronger
still, and is what the mechanism stage should run.

## What the machine's own name resolution is · **decided and built** (Q-053)

dnsmasq is told `no-resolv` and never reads `/etc/resolv.conf`, and **nothing
in the image writes that file**. So the machine itself — `apt`, the ACME
client, the dyndns client, a container — resolves nothing today. Two different
answers are right for two different machines:

- A machine with a **provider** network runs the resolver, so it should ask
  itself: `nameserver 127.0.0.1`, plus dnsmasq listening on the loopback, which
  binding to the served interface alone would prevent.
- A machine that only **joins** networks has no resolver of its own and has to
  take what DHCP or PPPoE offers, which is NetworkManager's `dns=default` and a
  file it manages.

Both are derivable from the configuration, so both are derived: a provider
machine gets `nameserver 127.0.0.1` and a dnsmasq that also listens on the
loopback, and a consumer-only machine gets NetworkManager's own management. The
claim is a real lookup on the running machine in each case, and a machine with a
resolver carries something to ask it with.

**2026-12-22** (archreview-r5 R5-1, roadmap M3 resolverfacts): the answer is
derived once, `Config::resolution`, and every place that acts on it reads
that -- six had decided it apart, and a server at a fixed address with a
`dns` block ran a TLS-forwarding Unbound nobody asked while NetworkManager
asked its upstream in the clear. Such a machine now asks its own Unbound, as
a provider does, so that the block's TLS name and DNSSEC hold -- the owner's
answer of the same day (item 11.8: the newest rules win, STD-SEC-59 and
Q-634), which amends this section: a declared upstream is used on every
machine, serving networks or not, and the project's own names are asked of
the project's resolver that runs the network the machine is on.

## The steps, once the questions are answered

1. **The global NetworkManager configuration** — the package, the service,
   `plugins=keyfile`, `no-auto-default=*`. **Built.**
2. **The keyfile writer**, as a pure function with the oracle behind it:
   `atomos_settings::profiles`, the `.link` files and the keyfiles for ethernet,
   VLAN and wireless networks, bonds and PPPoE sessions — on a socket of their
   own, tagged on a socket to the modem that carries nothing else (Q-112, Q-121) — held
   to `nmcli --offline`. **Built**; a session logs in once the vault at boot
   delivers its password ([Q-123](../QUESTIONS.md)).
3. **The settings YAML** — [installer step 1](the-installer.md), the format
   that supplies the bindings. **Built.**
4. **The thing that combines them** — D's build flag, `atomos build
   --settings`, **built**: the kiosk example starts bound to its card and its
   network claims hold. And the configuration's own bindings,
   `socket:` and `bonds:` (Q-119), **built**: held to the same check, booted with
   no settings file. The installer's half waits for the installer.
5. **`.link` files** for the untagged networks — written by the same function,
   so the installer writes them when it calls it.
6. **LACP, and several networks per socket in anger** — what the master prompt's
   bar asks for, once one network works. **Built** (Q-116): a bond in the
   settings is a port like a card, LACP by default, and a router and a client
   boot over two wires each, agree on LACP and carry two networks over it —
   one untagged, one in VLAN 20 — the client holding a lease on each.

## What the three questions turned into

All three are answered, and two of them are built:

- **Who assembles the keyfiles**: the installer, as a self-contained keyfile
  loaded beside the image's, written once — and the build for the PXE case, from
  the same pure function (Q-052), which lives in `atomos-settings` (Q-060). The
  function and the build's half are built ([the settings file](../settings.md)).
- **Who writes `/etc/resolv.conf`**: both, derived from the roles — built
  (Q-053).
- **Where the settings file's parser lives**: `atomos-settings`, with the
  installer as a second crate that only uses it — built
  ([the settings file](../settings.md), Q-054).
