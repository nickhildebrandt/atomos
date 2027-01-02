# The settings file

Two descriptions, and the separation is the whole concept (master prompt
section 10):

| File | Answers | Applies to |
| --- | --- | --- |
| The image's YAML | What is this system? | Every machine alike |
| The settings file | Which machine does it run on? | Exactly this one |

The image is **built**. The settings file **comes into being when a machine is
installed**, lives on its disk, and survives every update: an update replaces
the UKI, never the machine's bindings.

```yaml
# gw01.settings.yaml
hostname: gw01

bonds:
  - name: uplink
    mode: lacp
    sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03]

networks:
  - network: wan
    socket: uplink
    tagged: false
  - network: private
    socket: a4:bb:6d:00:1f:02
    tagged: false
  - network: guests
    socket: a4:bb:6d:00:1f:02
    tagged: true

adapters:
  - adapter: a4:bb:6d:00:1f:01
    bus: pci
  - adapter: a4:bb:6d:00:1f:02
    bus: usb
    vendor: "0bda"
    product: "8153"
    serial: "000001"
  - adapter: a4:bb:6d:00:1f:03
    bus: pci

pools:
  - pool: data
    disks: [S3Z8NB0KA12345, S3Z8NB0KA67890]
    adopt: false

layout: 0e5c1d2b9a7f4e63
```

The words are the configuration's: a network's entry names the `network` it
binds and the `socket` it is on, a bond lists its `sockets`, and the disks are
listed under `pools`, as in a machine's file.

`atomos validate --settings` reads such a file, by the one reader `atomos
build` and `atomos install` read it with, refuses one that contradicts
itself, and says what it binds -- what the file *means* rather than what it
says. A tagged network names the socket it sits on top of, its VLAN's
parent, which is usually the thing being checked. Named alone -- in a
project's directory too -- the file is all that is checked, and the answer
says so in one line; `--expectations` and `--plan`, which list what a build
of a configuration expects and does, are refused with it. Named with a
configuration, `atomos validate gw01.atomos.yaml --settings
gw01.settings.yaml`, the configuration is bound by the file as `atomos
build --settings` binds it, by the same functions: whatever that build
refuses of the files is refused here in the same words -- a file naming a
machine the command does not read, a network the configuration does not
declare, a stateless image's network bound nowhere -- and the expectations
and the plan listed are those of the machine as bound. Given again, each
file is checked by itself, or, with a project, each machine bound by the
file that names it. Run on the example above,
as `tests/documented.rs` runs it and holds it to what the program says:

```
$ atomos validate --settings gw01.settings.yaml
Check gw01.settings.yaml · 1 step
 ✓ [1/1] Read settings and check them for contradictions                                       [..] s
┌─ Settings usable ────────────────────────────────────────────────────────────────────────────────┐
│ File      gw01.settings.yaml                                                                     │
│ Checked   the settings file alone; name a configuration to check it against                      │
│ Hostname  gw01                                                                                   │
│ Layout    0e5c1d2b9a7f4e63                                                                       │
├─ Bonds ──────────────────────────────────────────────────────────────────────────────────────────┤
│ Bond    Mode            Sockets                                                                  │
│ uplink  lacp (802.3ad)  a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:03                                     │
├─ Adapters ───────────────────────────────────────────────────────────────────────────────────────┤
│ Adapter            Bus                                                                           │
│ a4:bb:6d:00:1f:01  pci                                                                           │
│ a4:bb:6d:00:1f:02  usb 0bda:8153, serial 000001                                                  │
│ a4:bb:6d:00:1f:03  pci                                                                           │
├─ Networks ───────────────────────────────────────────────────────────────────────────────────────┤
│ Network  Socket             How                                                                  │
│ wan      uplink             untagged, and the bond's device has this name                        │
│ private  a4:bb:6d:00:1f:02  untagged beside VLANs, on the socket named private_port              │
│ guests   a4:bb:6d:00:1f:02  tagged, on top of private_port                                       │
├─ Pools ──────────────────────────────────────────────────────────────────────────────────────────┤
│ Pool  How                    Disks                                                               │
│ data  2 disks, created here  S3Z8NB0KA12345, S3Z8NB0KA67890                                      │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

## Why it is a crate of its own

Three sides read it and they do not know each other: the
[installer](planning/the-installer.md) writes it, `atomos build --settings` reads
it for a machine whose wiring is known in advance (a virtual machine, a
test's machine), and the target reads it at every boot. A format read in several places belongs in exactly one,
or two parsers drift and the difference is a machine that does not come up
(§5, Q-054).

`atomos-settings` therefore depends on **nothing** of this project: whoever may
read the settings may not inherit half the build through them. The program
with the terminal interface, atomos Setup (roadmap M8.24), is not in this crate,
because a program with a person in front of it in the same crate as a file
format is a crate nobody can test.

## No secret, ever

Not a rule to keep — a shape. There is no field here that could hold one. A
passphrase, a key, a PPPoE password: all of them are the vault's (master prompt
section 20, Q-047). How the vault opens is not here either: the image says it,
in the configuration's `vault.unlock` (Q-123), and two places would be two
answers. A `vault` block here is a field nobody knows, refused like any other.

## No version, and a reader that keeps up

The file says which machine, not which atomos wrote it: there is no version
line ([§13a](../CONTRIBUTING.md#13a-our-files-carry-no-version), Q-122). A
machine keeps its settings for years while newer atomos releases update it, so
from 1.0 on **the reader keeps itself compatible with every earlier form of the
file** — it migrates what it finds, or simply still reads it — rather than
refusing an older file by number. Before 1.0 the format may still change.

## What each part says, and why it is that and not something else

**The name.** Here rather than in the image, because a name is a property of a
machine and not of a system: two machines built from one configuration are two
machines. The installer always asks for one, and there is deliberately no option
to take it from DHCP: every machine boots from its own disk, installed, and
none is named by the network (Q-404).

The name is also how a file finds its machine where several are built: `atomos
build`, `atomos test` and `atomos validate` take `--settings` once for each
machine, and give each file to the machine of the project whose name its
`hostname` is -- matched once, before anything is built, so that each machine
is bound by its own file and never by another's (roadmap M3.198,
[each machine its own settings](../manual/src/concepts/projects-machines-and-settings.md#each-machine-its-own-settings)). A file naming no
machine the command builds, two files for one machine, and a file without a
name where several machines are built are refused. A class's device's
settings carry no name ([below](#what-the-file-cannot-say)): such a file
goes to the one machine a command builds, and where several are built, the
class's networks are bound by the `socket:` its own file names, alike for
every device (Q-119).

**The wiring**, network by network: the socket it is on, by the **hardware
address** of the interface or by the **PCI slot** it is in, as udev writes the
device's `ID_PATH` (`pci-0000:03:00.0`, Q-119). Not `enp3s0` — that is a name
the kernel invents from a bus position, and a machine that gets a second card
renames the first. The installer writes a `.link` file matching the address or
the slot (`PermanentMACAddress=` or `Path=`), and `systemd-udevd` gives the
socket the network's name before anything else looks. The address matched is
the card's permanent one, not its current one: a socket in a bond wears the
bond's address, and a match on that would leave it nameless the next time
udev looks at it.

An address is no one card's, though: another adapter can say it, and a link the
machine makes above a card wears it — NetworkManager's passthru macvlan, which
gives the untagged network its name beside tagged ones, has the card's address
as its permanent one. So a socket named by its address is bound by **where its
adapter was found** as well, under `adapters:` — `bus: pci`, or `bus: usb` with
the `vendor`, `product` and `serial` udev reads from it (four lowercase hex
digits each for the first two; a `serial` only where the adapter reports one).
The `.link` file matches the address beside a PCI path in any slot, never one
through USB, or beside `ID_BUS=usb` and the three numbers; a link the machine
makes has neither, so no match takes it. Two adapters saying all four are one
card to udev: the first it reads is named, and the second keeps the kernel's
name. An adapter recorded with no `serial` is matched by its vendor and product
alone. The entry is written from what udev says of the adapter (`udevadm info
--query=property /sys/class/net/<interface>`: `ID_BUS`, `ID_VENDOR_ID`,
`ID_MODEL_ID`, `ID_SERIAL_SHORT`), in the file that names its socket; a socket
by its address that `adapters:` does not record is refused, and so is an entry
no socket names.

A configuration may bind a network itself, as `socket:` and `tagged:` on it, with
its own `bonds:` — when every machine it builds has the same sockets
([the schema](schema/README.md#naming-the-socket-when-every-machine-has-the-same-one)).
Those bindings are put together with this file's and held to the same rules by
the same check; a network bound there is refused here.

`tagged` is the socket rule of §11c, written down per machine: **exactly one
network per socket arrives untagged**, and any number arrive tagged on top of it.
That is required rather than conventional, and the file is refused without it —
because the untagged network is what gives the socket its name, and a tagged
network's VLAN device sits on that name.

**The bonds** (Q-116): two or more sockets bundled into one, each bond a
name and its `sockets`, by hardware address or PCI slot. A network's `socket`
names a bond as it names a hardware address, and **the bond is then its
socket**: the socket rule holds for it
unchanged — one network untagged, whose name the bond's device takes, any
number tagged on top — and its sockets carry nothing but the bond. The modes
have names that say what they do; what the kernel calls each is written into the
profile:

| `mode` | The kernel's | What it is |
| --- | --- | --- |
| `lacp` | `802.3ad` | Link aggregation negotiated with the switch, which has to be set up to match: every socket carries traffic, and one that fails is dropped by both sides |
| `active-backup` | `active-backup` | One socket carries everything; another takes over when it fails. Any switch |
| `balance-rr` | `balance-rr` | Every socket in turn, packet by packet; the switch bundles the ports statically |
| `balance-xor` | `balance-xor` | A socket chosen by a hash of the addresses; static bundling on the switch |
| `balance-tlb` | `balance-tlb` | Outgoing traffic shared by load, incoming on one socket. No switch support needed |
| `balance-alb` | `balance-alb` | Both directions shared by load. No switch support needed |

**No mode is the default**: `mode` is written for every bond, since which
mode works is a fact about the switch atomos cannot know, and a wrong
guess leaves a bond that never comes up
([decision 0100](decisions/0100-no-implicit-choices.md)). *(Amended
2026-12-25, M0.129 fix round 1, the review's pair 17: "`lacp` -- the
default" of Q-116 is superseded by Q-518, the owner's voice of 2026-12-17,
no implicit choices -- his later word; decision 0100 lists `bonds.mode`
among the facts newly required.)*

Every mode checks each socket's link every 100 ms (`miimon=100`). LACP asks
its partner for a message every second rather than every thirty
(`lacp_rate=fast`): a socket whose partner went quiet — a switch port that is up
and passes nothing — leaves the bond after three seconds rather than ninety. The
hash LACP spreads traffic by is the kernel's default, layer 2, which every
switch that speaks 802.3ad accepts.

**The disks**, pool by pool, by **serial number**. Not `/dev/sda`: that is where
the kernel happened to find it this boot, and a machine whose pool depends on the
order two controllers answered in eventually does not start. `adopt` says the
pool is being *taken over* rather than created, which is a different set of
refusals — the installer has to recognise a pool it did not make and leave every
byte in it alone.

**The layout checksum** is the storage layout this machine was installed against
(master prompt section 9). Opaque here on purpose: what goes into it is the
pools' business, and this file only has to say what it was, so that an
update which would change it is a barrier rather than a surprise.

What atomos writes puts every name, serial and the layout in double quotes, so
that whatever is in them reads back as itself — a serial with a comma in it
would otherwise come back as two disks, and one with ` #` in it cut off at the
comment. A file written by hand may leave the quotes out where nothing in
the value means anything to YAML, as above.

## A virtual machine's settings are derived

Whoever attaches a card to a virtual machine chooses its hardware address,
so a single virtual machine's settings are no answer anybody has to give:
"a `vm`'s is known at build time" ([Q-034](QUESTIONS.md), as Q-404 amended
it), and its hypervisor gives it the hardware they say (Q-424). `atomos
build` of a `target: vm` machine of `instances: one` -- or a member of a
router pair -- given no `--settings` derives them, binds the image by them,
and writes them beside the image, named as its other files are, as
`<name>.derived.settings.yaml` -- an ending no settings file written for a
machine takes, so that the build replaces none, and takes its own away where
a later build derives none -- with the settings' one writer. Its summary
says under **Hardware** every card the image is bound to by its address,
each derived one marked: the cards to give the machine on its hypervisor,
every one of them (roadmap M11.8). A network the machine's file binds itself
is the file's, and not in the derived file:

```yaml
# runner.derived.settings.yaml, beside runner.efi
hostname: "runner"

networks:
  - network: "lan"
    socket: "92:9d:fb:72:f0:48"
    tagged: false
```

- **One card per wired network**, untagged: each network the machine's file
  binds to no `socket` (Q-119) is on a card of its own -- but a WireGuard
  network of its own, a tunnel on no card at all, and a wireless one, whose
  radio's address is its maker's, not the hypervisor's to choose: the file
  binds it, or `--settings` does. A virtual card costs
  nothing, and the hypervisor's switch carries the VLAN, not the guest; so
  there are no bonds and no tagged networks.
- **The address is the network's own**: the framed SHA-256
  (`atomos_cryptography::digest::framed`, the domain
  `"atomos guest hardware address"`) of the project's name, the
  machine's and the network's, its first six bytes with the first octet's low four bits `0010` -- unicast,
  locally administered, and in the quadrant IEEE 802c-2017 gives to
  addresses an administrator assigns. The same names give the same address
  in every build on every computer, and a network added or taken away moves
  no other network's card.
- **Every derived address is its card's alone in the project**: one that
  another machine's card has -- derived, or a socket a file writes -- is
  refused by `atomos validate` and the build, at the later of the two cards
  in the project's order, the other beside it. 44 bits leave about one chance in two million of a
  collision among four thousand cards; the check makes it a refusal rather
  than two machines taking each other's frames. The refusal says what ends
  it: two derived cards, by renaming one of the two machines or networks, or
  binding one of the two networks by its `socket:`; a derived card and a
  written socket, by writing the address of the card that is there, or
  binding the virtual machine's network by its own `socket:`.
- **No disk serials and no pools**: a virtual machine has one disk, which the
  installer writes with a partition for each pool, found by the GUID its
  list on the ESP names it by ([decision
  0141](decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md),
  Q-370).
- **A class derives none**: a class's devices are told apart by whoever
  makes each, never by its image (rule 4); nor does a machine whose file
  binds every network itself.

Settings given with `--settings` bind in their place, as for any machine,
and the build writes no derived file then. The project is still assembled
as for every command, so the addresses its virtual machines derive are still
held to be their cards' alone: `--settings` does not end a collision, which
only the remedies above do.

**VMware vSphere** takes a static hardware address on a card only from
VMware's own range, `00:50:56:00:00:00` to `00:50:56:3f:ff:ff`, unless the
virtual machine's advanced configuration sets `ethernetN.checkMACAddress =
"FALSE"` for the card, `N` its number. A derived address is outside that
range: on vSphere, set that for each card, or give `--settings` addresses in
VMware's range. Roadmap M11.7's spike checks vSphere with a derived
address.

## What the file cannot say

Reading and checking are one step: a file that parses and then contradicts
itself is not settings anybody can act on, and the moment to say so is while
somebody is still standing in front of the machine.

| Refused | Because |
| --- | --- |
| A hostname the kernel would not take | One label, `a-z0-9-`, not starting or ending with a hyphen, and not a fully qualified name — the domain is the image's |
| A single machine's settings without a `hostname` | Its settings name it |
| A class's device's settings with a `hostname`, at its line | Its image names it at boot, by the class's name and its machine ID ([Q-273](QUESTIONS.md)); a name here would be one device's in the image every device boots. Its settings carry its wiring and disks alone. Which of the two a file is, only the image says: `atomos build` and `atomos install` ask it, a check of the settings alone does not |
| A `socket` that is not a hardware address, a PCI slot, nor a bond | Six lowercase hex pairs, or `pci-` with the domain, bus, device and function in lowercase hex as udev writes them, so that what the installer writes into a `.link` file matches — or the name of a bond under `bonds` |
| A bond of fewer than two sockets | One socket is written on its own, by its address or its slot |
| A socket in two bonds, or in a bond and bound to a network as well | A socket in a bond carries the bond and nothing else |
| A bond with a network's name, or one bond listed twice | A network's `socket` names a bond or a hardware socket; the two kinds of name are kept apart |
| A bond no network is on | It would bundle sockets nothing uses |
| A bond mode it does not know | The six above, by their names — not the kernel's `802.3ad` |
| Two untagged networks on one socket | Untagged traffic has no tag to tell it apart; one socket cannot be two networks |
| A socket with only tagged networks | It would have no name for the tagged ones to sit on (§11c) |
| A socket by its hardware address that no entry of `adapters` records | An address alone is any adapter's that says it, a link the machine makes above the card included |
| An entry of `adapters` that no socket names, or one address recorded twice | It would record a card nothing is bound to, or say two things of one |
| `bus: pci` with a `vendor`, `product` or `serial`; `bus: usb` without its `vendor` or `product` | A PCI card is found by its slot's path; a USB adapter by the numbers udev reads from it |
| A `vendor` or `product` that is not four lowercase hex digits, or a `serial` udev would not record so | What is written is what the `.link` file asks udev for: 1 to 126 of `0-9A-Za-z#+-.:=@_` |
| One network bound twice, or one pool listed twice | Two entries for one thing are the same thing only by coincidence |
| One disk in two pools | Two pools writing to one disk is the data of both gone |
| A pool made of no disks | That is not a pool |
| A network or pool name the image could not have given | The image declares the names and this file only binds them, so it holds them to the image's rule: 1 to 15 characters of `a-z0-9_` starting with a letter for a network (it becomes an interface name), 1 to 32 for a pool. A copy of the rule, because this crate depends on nothing, and a test that asks both the same question |
| An empty disk serial or layout | Neither is something a machine can have nothing of |
| A control character in a serial or the layout | udev leaves nothing unprintable in a serial, so it is no disk there is — and refusing it is what keeps `atomos validate --settings` printing back only what was written |
| A field nobody knows | An option somebody misspelled is a binding they think they made |

Whether the hardware is actually *there* is not a question a file can answer.
That is the installer's, and §7 says it confirms every binding live before it
says it is done.

## What a machine's networks become

The image declares what each network is; the settings say which socket it is
on. `atomos_settings::profiles` puts the two together — a pure function, so
that the installer runs it on the machine, `atomos build --settings` runs it for
a machine it will never see, and the tests run it with neither (Q-052, Q-060):

| File | For | What it says |
| --- | --- | --- |
| `/etc/systemd/network/10-atomos-<network>.link` | Every socket, by the network that arrives on it untagged, and every socket of a bond, as `<network>_<n>`: the bond's device's name and the socket's place in `sockets`, from 0 | The socket with this permanent hardware address found where `adapters:` says (`PermanentMACAddress=` beside `Path=pci-????:??:??.?` or `Property=ID_BUS=usb ID_VENDOR_ID=… ID_MODEL_ID=…`), or in this PCI slot (`Path=`), is called so; `systemd-udevd` names it at every boot, before anything looks |
| `/etc/NetworkManager/system-connections/<network>.nmconnection`, mode 0600 | Every network | `ethernet` on the renamed socket, `bond` in its mode as the bond's device, `vlan` with its id on top of the socket's untagged network, or `wifi` with its SSID — as NetworkManager's own writer puts one: a leading space, a backslash and a semicolon escaped, a name that is not ASCII as the list of its bytes; the address or DHCP; IPv6 disabled |
| `/etc/NetworkManager/system-connections/<network>-port-<socket>.nmconnection`, mode 0600 | Every socket of a bond | A port of the bond, found by the name its `.link` file gives it (`interface-name=`), with no address of its own — a keyfile's `[match]` reads no udev property, so it could not tell a USB adapter from another saying its address |

Every profile's uuid is derived from the machine's name and the network's, so
NetworkManager never rewrites one with a uuid of its own — on a RAM overlay that
would be a new identity at every boot (§13). No profile holds a secret: a
wireless passphrase is an agent's, `psk-flags=1`. And only the public network
routes by default; every other one says `never-default`, so that a DHCP server
on a network somebody else runs cannot become the machine's way out. A wired
network that asks for its address by DHCP, and a PPPoE session, are tried
again for ever (`autoconnect-retries=0`): NetworkManager gives up after four
tries otherwise and waits five minutes, which left a router offline for
nearly three after its provider's server was back
([measurement 0059](measurements/0059-dhcp-gone.md)).

Refused, before anything is built: a declared network the settings leave out, a
bound one the image does not declare, a tagged network with no VLAN id, a
wireless one bound tagged or to a bond, and a PPPoE network on a wireless card.
`nmcli --offline` reads every profile back, in the `mechanism` stage, with
every key and value kept (§7): Debian's, pinned and laid over the machine's
in a namespace of the test's own (decision 0077).

**A PPPoE network** (Q-112, Q-121) is a session over a socket: the session's
device has the network's name, its socket `<network>_port` and, tagged, the
VLAN device between them `<network>_vlan` — each a profile with no address of
its own. The session's profile names its account, leaves the password to an
agent (`password-flags=1`), and refuses every way of proving it but the one the
configuration chose, if it chose one.

**The socket rule needs the image as well** (Q-121). That a socket carries no
network untagged is allowed when every network on it is a PPPoE session, each
tagged — and which networks are sessions only the image says. So a settings
file alone reads, and the rule is held where both are known: by
`atomos build --settings` and the configuration's own bindings, and by the
installer, which has the image in front of it.

## Related

- [The installer](planning/the-installer.md) — the steps that write this file
- [The network phase](planning/the-network-phase.md) — what the bindings become
- [The first boot](planning/the-first-boot.md) — what reads them, and in what order
