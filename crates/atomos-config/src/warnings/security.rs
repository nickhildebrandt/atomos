// SPDX-License-Identifier: Apache-2.0

//! The entries of the catalogue of findings about security: the machine is less
//! safe than it could be, or than it looks -- each with the text of its page:
//! what a finding of it says, why it matters and what to do ([`super`]).

entries! {
    SECURITY;

    /// `isolation: none` on a network a machine provides: its clients reach
    /// each other unfiltered, where atomos's standard keeps them apart
    /// (Q-492, Q-518).
    CLIENTS_NOT_ISOLATED = "clients-not-isolated", Security, Held(Medium), Configuration, Some("network"),
        "A network's clients reach each other unfiltered",
        says: "A network this machine provides says `isolation: none`: its clients -- every device \
               it hands an address to, its WireGuard peers, the machines of the project on it -- \
               reach each other through it, and on a wire past it. It is said at the network's \
               `isolation`, naming the network and what it carries, once for the network.",
        matters: "atomos keeps every network's clients apart by default \
                  ([Q-492](../QUESTIONS.md#settled)): no device needs to talk to another directly, \
                  and one reaches another only through the network's provider, on what a machine \
                  of the project there opens to the network (its `reachable_from`), where the \
                  firewall counts every other attempt and the provider's inspection sees the flow \
                  -- on a wire, where the switch keeps its ports apart \
                  ([`clients-isolated-on-a-wire`](clients-isolated-on-a-wire.md)). A network that \
                  lets its clients reach each other gives that up: a device taken over there -- a \
                  laptop, a printer, a camera, a guest's telephone -- reaches every other one on \
                  it, on every port, which is how an intrusion moves from its first device to the \
                  next (NIST SP 800-207's east-west traffic). `none` is written, and so it is a \
                  weakening the file chose ([decision \
                  0100](../decisions/0100-no-implicit-choices.md), Q-518), held until the \
                  configuration says why.",
        remedy: "Take `isolation: none` out, and let what clients must reach be reached as a \
                 service: a machine of the project that answers there names the network in its \
                 `reachable_from`, and its provider lets the network's clients through to that \
                 machine's address on those ports, and to nothing else. A foreign device that \
                 others must reach -- a printer, a NAS -- goes on a network of its own, reached by \
                 a route narrowed to its ports.\n\nWhere the devices of the network truly talk to \
                 each other by nature, acknowledge it in the project's file, where `isolation` is \
                 written, naming the network, with the reason:\n\n```yaml\nacknowledge:\n  - \
                 warning: clients-not-isolated\n    subject: voice\n    digest: \
                 b7b009efb2cd3992738e6d0d41552190eceff284aeaeab8abdf7b26021098d78\n    because: \
                 the desk phones send their calls to each other directly\n```\n\nOn a wire, \
                 isolation holds only where the switch between two clients keeps them apart as \
                 well -- protected ports or an isolated private VLAN, the router's port \
                 promiscuous: a frame a switch carries from one client straight to another never \
                 reaches the provider. That is a fact of the wiring, which no configuration \
                 states; until an administrator states, signed, that the switch keeps its ports \
                 apart, which a leak found at run time revokes (M5.74), each machine that provides \
                 wired networks kept apart says so once, an operational finding \
                 ([`clients-isolated-on-a-wire`](clients-isolated-on-a-wire.md)).";

    /// A machine that keeps the clients of wired networks apart (Q-492):
    /// on a wire, they are apart only where the switch keeps its ports
    /// apart, which nothing detects until the wiring is known at run time
    /// (M5.74) -- once per machine, naming every such network (Q-338).
    CLIENTS_ISOLATED_ON_A_WIRE = "clients-isolated-on-a-wire", Security, Operational, Configuration, None,
        "Clients kept apart on a wire depend on the switch",
        says: "This machine provides one or more wired networks -- Ethernet or a VLAN, rather than \
               a WireGuard network of its own -- whose clients it keeps apart, the standard \
               ([Q-492](../QUESTIONS.md#settled)). It is said once for the machine, naming every \
               such network.",
        matters: "The machine keeps a network's clients apart where what one sends another passes \
                  it: it forwards from one client to another only what a machine of the project \
                  there opens, and drops and counts the rest. On a wire, a frame from one client \
                  to another passes it only where the switch keeps its ports apart -- protected \
                  ports, an isolated private VLAN, the router's port the promiscuous one. On any \
                  other switch the two reach each other directly, past the machine, and nothing \
                  the configuration says changes that: the wiring is a fact the configuration \
                  cannot describe, found only at run time.\n\nUntil an administrator states, \
                  signed, that the switch keeps its ports apart -- a statement the [isolation-leak \
                  finding](../modules/networks.md#isolation-leaks-found-at-run-time) watches, and \
                  a leak it finds revokes (roadmap M5.74) -- or atomos manages the switch itself \
                  (M5.71), the machine does not answer on those wires for its clients' addresses \
                  (`proxy_arp_pvlan`, RFC 3069): behind a switch that does not keep its ports \
                  apart, such answers would send a Windows or macOS client's traffic to a peer one \
                  way through the machine while the answer came back past it -- a connection the \
                  machine's tracking then drops as invalid, so that reaching a file server hangs \
                  -- and keep nobody apart besides. Behind a switch that does keep its ports \
                  apart, a client meanwhile reaches no peer at all, what a machine opens there \
                  included, as nobody answers it for the peer's address. Once it is stated so, \
                  atomos enforces isolation there, and lets through what is opened.\n\nIt is \
                  operational, not held: it is about the wiring, which no line of the \
                  configuration states, and there is nothing to acknowledge.",
        example: {
            shows: "The office example's gateway, which keeps the clients of its wired networks apart: on a wire that holds only where the switch keeps its ports apart.",
            listing: "examples/office/gw01.atomos.yaml",
            said: "Validate examples/office/gw01.atomos.yaml \u{b7} 6 steps
...
warning[clients-isolated-on-a-wire]: the clients of \"private\", \"admin\" are kept apart where what one sends another passes this machine, and on a wire it passes only where the switch keeps its ports apart -- protected ports, an isolated private VLAN: on any other switch they reach each other directly. Isolation there depends on the switch, and atomos enforces it once an administrator states, signed, that the switch keeps its ports apart, a statement a leak found at run time revokes (M5.74)
...
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, control-plane-at-the-switch, data-without-backup, unlock-key-without-escrow, instance-root-not-made, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing
",
        },
        remedy: "Keep the clients apart on the switch -- protected ports or an isolated private \
                 VLAN, with the router's port the one that reaches every other -- and the \
                 network's clients reach each other only through the machine once atomos detects \
                 it. Until then, a machine they must reach on such a switch -- a file server, a \
                 printer -- is reached from a network of its own, by a route narrowed to its \
                 ports. Or put the clients that must be kept apart on a WireGuard network, where \
                 every packet passes the machine. A network whose clients truly talk to each other \
                 says `isolation: none` ([`clients-not-isolated`](clients-not-isolated.md)), and \
                 is not named here.\n\nA machine of the project that is a client of such a network \
                 says at run time when a device reaches it directly, past this machine: \
                 `isolation-leak` in its journal ([isolation leaks found at run \
                 time](../modules/networks.md#isolation-leaks-found-at-run-time)). That proves the \
                 switch does not keep its ports apart; its silence proves nothing, so this warning \
                 stays.\n\nThe same wiring leaves the link's control plane -- who answers DHCP, \
                 who advertises a router, whose ARP replies stand -- to the switch: \
                 [`control-plane-at-the-switch`](control-plane-at-the-switch.md) names what to \
                 switch on there (DHCP snooping with ARP inspection, RA guard and \
                 DHCPv6-Shield).";

    /// A machine that serves networks through one socket each (Q-446,
    /// D-20261229-2137-4): their link's control
    /// plane -- who answers DHCP, who advertises a router, whose ARP
    /// answers stand -- is the switch's or access point's beyond the
    /// socket, which atomos does not run; once per machine, naming every
    /// such network (Q-338, Q-617).
    CONTROL_PLANE_AT_THE_SWITCH = "control-plane-at-the-switch", Security, Operational, Configuration, None,
        "A served network's link is guarded by the switch",
        says: "This machine serves one or more networks on a wire -- Ethernet or a VLAN, rather \
               than a WireGuard network of its own -- each through one socket: a card, a bond of \
               cards, or a VLAN on one. It is said once for the machine, naming every such \
               network and the cells of its protection matrix it opens (`atomos protection \
               show`): the admission and the firewall of the link's control plane (class C11).",
        matters: "Beyond the socket, a switch or an access point atomos does not run carries the \
                  network to its clients. What decides who a client's router, resolver and \
                  neighbours are -- a DHCP server's answer, a router advertisement, an ARP reply \
                  -- goes from one port of that switch to another without passing this machine, \
                  and only that switch's ports can drop it. atomos bridges no network on such a \
                  machine, so DHCP snooping of its own (roadmap M5.45) never applies \
                  there.\n\natomos serves IPv4 alone ([Q-570](../QUESTIONS.md#settled)): on every \
                  network it serves, the IPv6 router and the DHCPv6 server are vacant roles. A \
                  device that sends a router advertisement, or answers a DHCPv6 Solicit, becomes \
                  the router and the resolver of every client that keeps IPv6 on -- Windows, \
                  macOS, phones, printers -- and takes their names and their traffic. DHCP \
                  snooping alone does nothing against it: it guards DHCPv4.\n\nThis machine says \
                  what its port hears of such a server, at run time, from its intrusion \
                  detection engine's capture, once the engine runs on the image (roadmap \
                  M5.269): a router advertisement (`rogue-ipv6-router`) or a DHCPv4 server that \
                  is not this machine (`rogue-dhcp-server`), naming the network, this machine's \
                  socket, the sender's address and hardware address -- or the client that chose \
                  it -- and what to switch on, and `rogue-ipv6-router-cleared` and \
                  `rogue-dhcp-server-cleared` once the lifetimes the sender gave ran out (roadmap \
                  M5.285). It blocks nothing and answers nothing: the switch's ports are not its \
                  to hold. What never reaches its port it cannot say: a router advertisement sent \
                  to one client by unicast, and a DHCPv6 server's answers, which go to the client \
                  that asked. Nor does it say a router advertisement whose every lifetime is \
                  nought: it gives no route, prefix or resolver for a time and has no end to \
                  clear a finding by, yet a host that keeps IPv6 on still takes its hop limit, \
                  its link MTU and its managed and other flags, which send the host to ask a \
                  DHCPv6 server (RFC 4861 section 6.3.4) -- a device can lower every client's hop \
                  limit or push them to a DHCPv6 server of its own so, unsaid. Only the switch's \
                  guards stop those.\n\nNor does it see a device that sends from the hardware \
                  address of this machine's partner, the other router of its pair: it takes a \
                  frame from that card for the partner's, whatever sends it, learns the IPv4 \
                  address it comes from as the partner's own and lets go of a finding of that \
                  address -- so a neighbour that forges the partner's card address is not said, \
                  and can end a finding that was. The engine trusts that address alone until the \
                  partner is held to what the configuration names (roadmap M5.285).\n\nIt is \
                  operational, not held: it is about the wiring, which no line of the \
                  configuration states, and there is nothing to acknowledge (D-20261229-2137-4, \
                  the coordinator's ruling of 2026-12-29 on Q-446; decision 0154, Q-617).",
        remedy: "On the switch or access point each named network runs over, with this machine's \
                 port the one trusted port:\n\n- **DHCP snooping**, with **dynamic ARP \
                 inspection** against its bindings: a DHCPv4 answer from any other port is \
                 dropped, and an ARP reply that does not match a binding.\n- **RA guard** (RFC \
                 6105): a router advertisement from any port but a router's is dropped -- here \
                 from every port, as no router of IPv6 is meant to be there.\n- \
                 **DHCPv6-Shield** (RFC 7610): a DHCPv6 server's message from any port but a \
                 server's is dropped -- here from every port.\n\nSwitches name them in their own \
                 words (DHCP snooping and ARP inspection, IPv6 RA guard, DHCPv6 guard or shield); \
                 on an access point, client isolation and its DHCP and RA filters do the same \
                 between its clients. This finding stays, as the configuration cannot know the \
                 switch: once atomos bridges a network itself (roadmap M5.42), its own switch \
                 holds these cells and the network is not named here.\n\nSee also \
                 [`clients-isolated-on-a-wire`](clients-isolated-on-a-wire.md), which the same \
                 wiring raises for the clients kept apart.";

    /// The machines of a project are to trust the project's CA root, and
    /// there is none to give them yet (round 15): made by the build of a
    /// machine of the project.
    INSTANCE_ROOT_NOT_MADE = "instance-root-not-made", Security, Operational, Configuration, None,
        "The project's machines are to trust a root that is not made yet",
        says: "A machine of the project serves its clock over NTS with a certificate of the \
               internal CA ([`time`](../modules/time.md)), so every machine of the project is to \
               trust the CA's root -- derived, nobody writes it \
               ([projects](../planning/projects.md#derivation)). The root is read from the \
               project's keys, `atomos.project.keys/ca-root.crt` beside the project file, or from \
               the directory `--keys` names, and it is not there. Said by `validate` before a \
               machine of the project has made it, and by the build of a machine that does not \
               make it itself -- one with no vault of its own, or of a project with no vault yet \
               -- naming the clocks the root is for.",
        matters: "An image built now does not trust the root: a machine of the project that asks \
                  one of its clocks over NTS refuses the certificate as it would a stranger's. The \
                  warning never concerns a machine's journal shipper: the build of a machine that \
                  ships its journal makes the root itself, since its vault opens at boot \
                  ([`telemetry`](../modules/telemetry.md)). Nothing is wrong with the \
                  configuration; something is missing beside it, and the image is built without it \
                  rather than not at all, so that a project can be built before its CA is made.",
        example: {
            shows: "The office example's gateway, whose clock and resolver are served with a certificate of the project's internal CA before the CA's root is made.",
            listing: "examples/office/gw01.atomos.yaml",
            said: "Validate examples/office/gw01.atomos.yaml \u{b7} 6 steps
...
warning[instance-root-not-made]: every machine of the project is to trust the project's CA root, as the clock and the resolver of gw01 are served with a certificate of the internal CA, and every machine of the project may ask them -- and the root is not made: this image trusts it not, until a build of a machine of the project makes it in the project's vault and the image is built again
...
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for no-vault-to-check-against, clients-isolated-on-a-wire, control-plane-at-the-switch, data-without-backup, unlock-key-without-escrow, instance-root-not-made, unbuilt-network-sockets, unbuilt-tpm-staging, unbuilt-journal-sealing
",
        },
        remedy: "Build the machine whose clock is certified by the root: its build makes the root \
                 where the project's vault lacks it ([the command \
                 line](../../manual/src/concepts/what-a-build-delivers.md)), into the vault and \
                 its certificate into `atomos.project.keys/`, and the image it builds trusts it. A \
                 project without a vault makes one first, `atomos vault init`. Then build the \
                 others again: every machine's image trusts it.\n\nIt goes when the root is made.";

    /// The project's CA root the project's machines trust ends within
    /// `crate::project::Trust::WARNED_DAYS` days, or has ended
    /// (Q-485: "the CLI warns well before expiry"): every machine's issuing
    /// intermediate ends with it, and no build issues past it.
    CA_ROOT_ENDING = "ca-root-ending", Security, Operational, Configuration, None,
        "The project's CA root ends within two months, or has ended",
        says: "The project's CA root the project's machines trust -- its certificate kept \
               beside the project's keys, `ca-root.crt` -- ends within sixty days, or has ended: \
               the day it ends and the days left. Said by `atomos validate` and `atomos build` of \
               every machine that trusts it, from that certificate and without a passphrase \
               (Q-485: \"the CLI warns well before expiry\").",
        matters: "The root's key is kept in the administrators' vault alone, in its compartment \
                  `signing/ca_root`, and on no machine: nothing on a machine can make another. \
                  Each machine that serves its clock over NTS has an issuing intermediate of its \
                  own, which the root issues at the build and which never outlives the root; the \
                  build issues it again in its last sixty days, but never past the root's end. On \
                  the day the root ends, every certificate the machines issued from it ends with \
                  it, and every device that checks the clock's certificate refuses it. The \
                  machine's own watch says the same of its intermediate every day from thirty days \
                  before it ends ([the keyring](../boot/atomos-keyring.md#the-expiry-watch)).",
        remedy: "An administrator makes the root anew -- `atomos key rotate ca-root`, which issues \
                 every machine's intermediate again under it -- and builds every machine of the \
                 project, whose images carry the new root and what it issued.\n\nIt goes when the \
                 root is made anew, and no configuration decides the day.";

    /// A machine's issuing intermediate, as the newest build of it left it
    /// beside the project's keys, ends within
    /// `atomos_pki::authority::LAGGING_WITHIN` days (decision 0392,
    /// REQ-VAULT-366): its NTS and its DNS over TLS stop that day unless
    /// it is built and updated before.
    ISSUING_INTERMEDIATE_ENDING = "issuing-intermediate-ending", Security, Operational, Configuration, None,
        "A machine's issuing intermediate ends within thirty days",
        says: "A machine of the project's issuing intermediate -- its certificate kept beside the \
               project's keys, `ca-issuing-<machine>.crt` -- ends within thirty days: the machine, \
               the day it ends and the days left. Said by `atomos validate` and `atomos build` of \
               every machine of the project, from that certificate and without a passphrase, so \
               that it reaches the administrators and not the machine's own journal alone \
               (decision 0392, REQ-VAULT-366).",
        matters: "A machine that serves its clock over NTS carries an intermediate of its own, \
                  which the build issues for ninety days and issues again in its last sixty \
                  ([decision \
                  0392](../decisions/0392-a-machine-s-issuing-intermediate-held-in-its-vault-for-ninety-days.md)): \
                  the keyring issues its time server's certificate from it, and its resolver's \
                  front for DNS over TLS where it serves one. On the day it ends both stop: the \
                  time is served plain, and the front serves no certificate -- the machines \
                  behind a router are answered no name over TLS, and ask none in the clear \
                  instead. Thirty days before is a month after a build would have issued \
                  another, the day the machine's own keyring begins to say the same every day \
                  ([the keyring](../boot/atomos-keyring.md#the-expiry-watch)), and the day the \
                  machines behind it begin to say it of their resolver.\n\nWhat it sees, and what \
                  not: the file holds the newest intermediate a build of the machine made, so it \
                  sees a machine not built for two months -- and never one built and never \
                  delivered, whose image still holds the intermediate before. The machine's own \
                  daily line in its journal, shipped where the project configures telemetry, \
                  sees both; no receiver alerts on it before roadmap M7.6.",
        remedy: "Build the machine where the project's vault is, which issues another \
                 intermediate, and deliver the update -- by a medium where its site is cut off -- \
                 before the day.\n\nIt goes when the machine is built again, and no configuration \
                 decides the day.";

    /// A machine's issuing intermediate, as the newest build of it left it
    /// beside the project's keys, has ended (decision 0392,
    /// REQ-VAULT-366): its NTS and its DNS over TLS stopped, and the
    /// machines behind it are answered no name over TLS until it is built
    /// and updated -- the stronger finding of `issuing-intermediate-ending`.
    ISSUING_INTERMEDIATE_ENDED = "issuing-intermediate-ended", Security, Operational, Configuration, None,
        "A machine's issuing intermediate has ended",
        says: "A machine of the project's issuing intermediate -- its certificate kept beside the \
               project's keys, `ca-issuing-<machine>.crt` -- has ended: the machine and the day it \
               ended. Said by `atomos validate` and `atomos build` of every machine of the \
               project, from that certificate and without a passphrase (decision 0392, \
               REQ-VAULT-366). It is the stronger finding of \
               [`issuing-intermediate-ending`](issuing-intermediate-ending.md).",
        matters: "The machine's keyring issues its time server and its resolver's front for DNS \
                  over TLS no certificate from an intermediate that ended ([decision \
                  0392](../decisions/0392-a-machine-s-issuing-intermediate-held-in-its-vault-for-ninety-days.md)): \
                  the time is served plain, the key exchange of NTS refused at once, and the \
                  front serves no certificate. The machines that ask it their names over TLS -- \
                  every machine behind a router -- are answered no name, and ask none in the \
                  clear instead (D-20261224-0545); each says why every day.\n\nAs with \
                  [`issuing-intermediate-ending`](issuing-intermediate-ending.md), the file holds \
                  the newest intermediate a build made: it sees a machine not built for ninety \
                  days, never one built and never delivered.",
        remedy: "Build the machine where the project's vault is, which issues another \
                 intermediate, and deliver the update -- by a medium where its site is cut off, \
                 as its names are gone. It serves NTS and DNS over TLS again from its next \
                 start.\n\nIt goes when the machine is built again.";

    /// An entry of a project's vault no machine of the project refers to
    /// (round 15): the vault's contents, not the configuration.
    VAULT_ENTRY_UNUSED = "vault-entry-unused", Security, Operational, Configuration, None,
        "The project's vault holds an entry no machine refers to",
        says: "An entry of the project's vault, `atomos.project.vault`, is named by no `vault:` \
               reference of any machine of the project, and by nothing the project derives a \
               reason for -- the project's CA root for a machine that serves a site of it, a \
               WireGuard server's key for the machine that runs the access. What atomos keeps of \
               its own in the vault's compartments -- a machine's vault and its passphrase in \
               `machines/<machine>` (Q-489) -- is no entry, and is not counted. Read without a \
               passphrase, as the names are in the clear; said by every command that reads a \
               machine of the project, naming the entries.",
        matters: "Every entry of the vault has a reason \
                  ([projects](../planning/projects.md#vaults)), and an entry without one is a \
                  secret kept for nothing: one more to lose, and one more a stolen copy of the \
                  vault holds. And it is a trap: the next field to refer to an entry by that name \
                  gets whatever is in it, which nobody checked was meant for it.",
        remedy: "Take it out, `atomos vault delete <project> <entry>`, or refer to it from the \
                 machine it is for.\n\nIt goes when the entry goes, or a machine refers to it.";

    /// `/dev/zfs` left open to every account on a machine whose backup's
    /// accounts act on its pools through it (attack-r35-1, roadmap M19.76):
    /// what atomos builds, not what the configuration describes, until
    /// those accounts act through a service of root's (00-backupzfsright)
    /// -- recorded and shown, never acknowledged.
    ZFS_DEVICE_OPEN = "zfs-device-open", Security, Operational, Configuration, None,
        "ZFS's device stays open to every account where the backup acts on the pools",
        says: "This machine has a pool and a backup: it is pulled by its hub, or it is a hub. \
               `/dev/zfs`, ZFS's one device, stays as OpenZFS's own rule of `udev` leaves it, open \
               to every account (`0666`), where on every other machine with a pool atomos's rule \
               makes it root's alone (`0600 root:root`; roadmap M19.76). The claim \
               `storage:zfs_device` says the same on the running machine, as not built.\n\nIt is \
               never acknowledged: it is about what atomos builds for a machine with a backup, not \
               about what the configuration describes.",
        matters: "The kernel judges an act on a pool that a process asks through the device by the \
                  process's capabilities, and an act ZFS delegates -- `snapshot`, `send`, `hold`, \
                  `rollback`, `destroy` -- by the grants stored on the dataset. Those grants lie \
                  outside the dataset's encryption: whoever holds the disk sets one without any \
                  key (attack-r35-1, proven on the OpenZFS atomos ships). With the device open, \
                  every account of the machine can use such a grant once the machine runs: a grant \
                  to everybody of `snapshot` and `send`, planted while the machine was off, lets \
                  any account take a snapshot of every dataset whose key is loaded and send it in \
                  the clear -- every person's files and every system log, past every file's \
                  permissions.\n\nThe backup's accounts -- the endpoint's, the snapshot's, the \
                  restore's, the thinning's and, on a hub, one receiving account for each machine \
                  it pulls -- act on the pools as themselves, through the delegations the backup \
                  grants them (roadmap M10.24), and can use them only through the device. Made \
                  root's alone, it would stop every backup. So on a machine with a backup, atomos \
                  lays no rule of its own, and says so here.\n\nIt is operational, not held: \
                  nothing in the configuration describes the device's mode, and nothing an \
                  administrator writes there can change it but the backup itself -- an \
                  acknowledgement would answer nothing, and would be refused once \
                  00-backupzfsright takes the case away. Decision 0154 holds a security finding \
                  about the configuration until it is acknowledged; this one is about what atomos \
                  builds, as [`clients-isolated-on-a-wire`](clients-isolated-on-a-wire.md) is \
                  about the wiring.",
        remedy: "Nothing in the configuration: this ends when the backup's accounts act on the \
                 pools through a service of root's that grants each act by a declared right, never \
                 through the device (00-backupzfsright), and every machine with a pool has the \
                 device root's alone. Until then, keep the accounts of a machine with a backup to \
                 the backup's own and its administrators'.";

    /// An administrator of the project is none of its organisation's staff
    /// (decision 0096): a contractor or a service provider, whose leaving
    /// nothing of the organisation's own records.
    EXTERNAL_ADMINISTRATOR = "external-administrator", Security, Held(High), Configuration, Some("administrator"),
        "An administrator is none of the organisation's staff",
        says: "An entry of the project's administrator list says `external: true`: the person it \
               names works for another organisation -- a contractor, a service provider's \
               helpdesk, a consultant -- and was admitted to rights of this one ([decision \
               0096](../decisions/0096-the-administrators-rights.md)). Said once for each such \
               administrator, at their `external` line, naming them; the administrator's name is \
               the finding's subject.",
        matters: "Whatever rights an administrator holds, the organisation answers for what is \
                  done with them, and it reaches its own staff by its own means: their contracts, \
                  their training, the day they leave and their keys go with them. A person of \
                  another organisation is reached only through that organisation: when they leave \
                  it, nobody here may be told; their key lives on machines this organisation does \
                  not run; and what they did is asked of a firm, not of a colleague. ISO/IEC \
                  27001:2022 Annex A 5.19 to 5.22 and BSI IT-Grundschutz OPS.2.3 treat access by \
                  suppliers as a risk of its own for these reasons, which no right narrow enough \
                  takes away -- it only makes it smaller.\n\nThe flag is written by the owner who \
                  admits the person, and is part of what the admission signs: no administrator can \
                  say of themselves that they are staff, and taking the flag off is an admission \
                  anew.",
        remedy: "Give the person only the rights their contract needs, in the scope it covers: \
                 `diagnostics` to look, `lock` where they keep watch -- never `full`, which would \
                 put the project's signing and its vault in another organisation's hands. Write \
                 the contract's end into the key's expiry, so the key stops by itself where nobody \
                 remembers to remove it. Then acknowledge the warning with who the person works \
                 for and why, naming them:\n\n```yaml\nacknowledge:\n  - warning: \
                 external-administrator\n    subject: dora\n    digest: <the digest its refusal \
                 says>\n    because: dora's firm runs the night helpdesk under contract, with \
                 diagnostics and lock alone\n```\n\nIt is acknowledged in the project's file.";

    /// A limit of the velocity brake raised above atomos's default
    /// (decision 0097): a stolen key does that much more before any
    /// machine stops it.
    BRAKE_RAISED = "brake-raised", Security, Held(Medium), Configuration, Some("limit, by its field and window -- `brake.deletions per hour`"),
        "A limit of the velocity brake is raised past atomos's default",
        says: "The project's `brake` block writes a rate higher than atomos's default for its \
               class: how many acts of one class one administrator may make in an hour or a day \
               before the next is blocked ([decision \
               0097](../decisions/0097-the-velocity-brake.md)). Said at the rate's line, naming \
               the class, the window, the rate written and the default, by every command that \
               reads a machine of the project -- once for each limit raised, whose subject is its \
               field and its window, `brake.device_admissions per hour` say: a field writes a rate \
               for each window, each a limit of its own, and a reason for the hour's never answers \
               the day's.",
        matters: "The brake is what stops a stolen administrator key, or a script gone wrong, \
                  before it adds fifty administrators or deletes every backup: the limits are how \
                  much damage is done before anything stops it. A limit raised lets that much more \
                  through, on every machine that counts the class. Lowering a limit is never \
                  warned of.",
        remedy: "Leave the default where the project's ordinary work stays under it: the brake \
                 stops a burst past it, and nothing else. A raised limit takes effect on a machine \
                 only once the version raising it was admitted under the old limits. Where the \
                 project's ordinary work really is past the default, acknowledge the warning in \
                 the project's `acknowledge` with the reason, naming the limit's field and window; \
                 it is said with it, as acknowledged, at every \
                 build:\n\n```yaml\nacknowledge:\n  - warning: brake-raised\n    subject: \
                 brake.device_admissions per day\n    digest: <the digest its refusal \
                 says>\n    because: the help desk admits a class of forty laptops on the first \
                 day of each term\n```\n\nIt is acknowledged in the project's file.";

    /// A minimum length of a person's password below the standard's 15
    /// (decision 0270): right only where every login also asks a second
    /// factor.
    PASSWORDS_BELOW_STANDARD = "passwords-below-standard", Security, Held(Medium), Configuration, None,
        "A person's password may be shorter than the standard's fifteen characters",
        says: "The project's `passwords` block writes a `minimum_length` below 15 ([decision \
               0270](../decisions/0270-one-password-policy-enforced-through-the-login-daemon.md)). \
               Said at the field's line, naming the minimum written, by every command that reads a \
               machine of the project.",
        matters: "NIST Special Publication 800-63 part B, revision 4, asks fifteen characters of a \
                  password that is the only factor of a login, and allows eight only where every \
                  login also asks a second factor. Every other rule of the policy -- the list of \
                  compromised passwords, the growing wait after failed attempts -- stays as it is; \
                  a shorter password is still found sooner by a guesser who has the list and the \
                  time.",
        remedy: "Leave the field out: fifteen characters are a few words, easier to remember than \
                 a short password with symbols. Where every login of the project's persons does \
                 ask a second factor, acknowledge the warning in the project's `acknowledge` with \
                 that reason; it is said with it, as acknowledged, at every \
                 build:\n\n```yaml\nacknowledge:\n  - warning: \
                 passwords-below-standard\n    digest: <the digest its refusal says>\n    because: \
                 every person signs in with a security key as the second factor\n```\n\nIt is \
                 acknowledged in the project's file.";

    /// A person's desktop session that opens at boot with nothing asked
    /// (Q-338 as confirmed by Q-479): whoever holds the machine is its
    /// person, and that person's data is open to anyone who starts it --
    /// raised on every machine where one opens so, whatever else its
    /// configuration says.
    SESSION_OPENS_UNASKED = "session-opens-unasked", Security, Held(High), Configuration, None,
        "A person's desktop session opens at boot with nothing asked",
        says: "The machine's `desktop` block names a person, and the machine opens that person's \
               session as it starts, asking nobody who sits at it. Said once for the machine, at \
               the line of `desktop.users` that names the person, naming them: the person is \
               among the finding's facts, so that an acknowledgement given for one person's \
               session answers no other's.",
        matters: "Whoever holds the machine is its person. Everything the session opens with is \
                  open to anyone who switches the machine on: the person's files, the sessions \
                  their browser keeps signed in, and the passwords their Secret Service keeps, \
                  which opens with the session. A stolen laptop, or a desk in a room others walk \
                  through, gives all of it away without a word typed.\n\nIt is raised on every \
                  machine where a session opens so, whatever else its configuration says: weaker \
                  than the standard, which asks who sits at the machine before it opens anyone's \
                  session, it is a finding wherever it is (Q-338 as confirmed by Q-479). No other \
                  field of the configuration decides it; a machine kept where only its person \
                  reaches it says so in the acknowledgement's reason.",
        remedy: "Keep the machine where only its person reaches it -- a laptop with its person, a \
                 desk in a room nobody else enters -- and acknowledge the warning with that \
                 reason, in the machine's file; it is said with it, as acknowledged, at every \
                 build:\n\n```yaml\nacknowledge:\n  - warning: session-opens-unasked\n    digest: \
                 <the digest its refusal says>\n    because: the laptop stays with its one \
                 person, who locks it away when it is not with her\n```\n\nA machine whose screen \
                 is for nobody in particular writes no `desktop`: a [kiosk](../modules/kiosk.md) \
                 shows one program under an account of its own, which holds no person's data.";

    /// The project's Management Plane on a machine the internet reaches or
    /// that serves networks to others, where another single machine of the
    /// project is neither (the perimeter known by facts, never by kinds of
    /// machine: D-20261223-0828; Q-622 lets such a machine carry it,
    /// acknowledged).
    PLANE_ON_THE_PERIMETER = "plane-on-the-perimeter", Security, Held(High), Configuration, None,
        "The Management Plane runs on the perimeter, where another machine could carry it",
        says: "The project's `plane` names a machine on the perimeter -- a network the internet \
               reaches into is one of its own, or it serves networks to other machines -- and \
               another single machine of the project with no desktop session stands off it: \
               neither does the internet reach it, nor does it serve a network. Where every \
               machine off the perimeter has a desktop session -- a router, or a router pair, and \
               the laptops it serves -- nothing is said: the placement model ranks a desktop \
               session first (Q-622: \"only a desktop should not carry them\"), and puts the plane \
               on the perimeter itself. The finding names what puts the plane's \
               machine on the perimeter, and the machine the placement model would put the plane \
               on instead ([where the plane \
               runs](../../manual/src/concepts/the-management-plane.md#where-it-runs)). Said at \
               the project's `plane`, on the plane's machine.\n\nThe perimeter is a fact of the \
               files, never a kind of machine (Q-623: no special cases by role; the owner, \
               2026-12-23 08:28: atomos cannot know a server from a desktop and builds nothing on \
               it): a machine is on it by what the internet reaches of it and what it serves, \
               whatever it is called.",
        matters: "The plane holds the project's management key, its directory of persons and \
                  devices, its CA and its telemetry: what reaches the plane's machine reaches all \
                  of them at once. The perimeter is where an attack arrives first -- every packet \
                  from the internet, every client a network serves, passes it -- so a plane there \
                  shares the exposure of the most attacked machine of the project, where a machine \
                  behind it would not. (**Corrected 2026-12-25:** this once named Q-345's rule for \
                  the CA, never an internet-facing router where a server exists, as its precedent; \
                  the owner reversed that rule, D-20261225-0427 and -0429, and the finding rests \
                  on the exposure alone.)",
        remedy: "Write the machine the finding names as `plane`, and the plane moves there with \
                 the next build. Where the perimeter is the right place -- a home or a small \
                 office whose router is the only machine that never sleeps, which Q-622 allows, \
                 k3s and the plane in their own slice below routing, the router held to the \
                 plane's floor -- acknowledge the finding in the project's `acknowledge` with the \
                 reason and the digest its refusal names: the digest is of the plane's machine and \
                 what puts it on the perimeter, so a network it comes to serve, or another the \
                 internet reaches, asks again ([acknowledging a \
                 finding](README.md#acknowledging-a-finding)):\n\n```yaml\nacknowledge:\n  - \
                 warning: plane-on-the-perimeter\n    digest: \
                 5ea70d35b729e182707fe0a19ee9bba541ef9946406f707d220dcc939d9229f4\n    because: \
                 the router is the one machine of the office that never sleeps\n```\n\nIt is \
                 acknowledged in the project's file.";

    /// Fewer than two persons hold `full` in a large project -- 250 people
    /// or machines or more (D-20261227-1912, its record drafted): nobody else
    /// notices what the one owner does, and nobody else can act when that
    /// owner is away or their key is lost.
    SOLE_OWNER_AT_ORGANISATION_SCALE = "sole-owner-at-organisation-scale", Security, Held(High), Configuration, None,
        "Fewer than two owners administer a large project",
        says: "Fewer than two persons hold `full` -- the project's *owners* ([decision \
               0096](../decisions/0096-the-administrators-rights.md)) -- and the project is large. \
               The owners are counted once, as persons: the entries of the administrator list that \
               an administrator admitted and that are granted `full`, one per mail address -- the \
               list refuses an address written twice -- and never by their keys. Administrators of \
               narrower rights do not count, nor an entry nobody admitted \
               ([`administrator-not-admitted`](administrator-not-admitted.md)). The same count \
               says when there are too many ([`too-many-owners`](too-many-owners.md)).\n\nToo few \
               owners are judged by proportion (the owner, voice, 2026-12-23 02:48 and 2026-12-27 \
               19:12, D-20261227-1912; [decision 0097](../decisions/0097-the-velocity-brake.md) as \
               amended, [roadmap M4.83](../planning/roadmap.md), Q-617). For one person, a \
               household, a handful of people or machines, or an enterprise short of large, one \
               owner is appropriate, and nothing is said:\n\n- **The scale** is the people of all \
               the project's sites together -- each site's `people` -- and its machines: a pair's \
               two members count two, and a class's devices count as the people who use them, not \
               as machines. The greater of the two is put in a tier of the European Commission's \
               Recommendation 2003/361/EC: micro (fewer than 10), small (fewer than 50), \
               medium-sized (fewer than 250), large (250 or more).\n- **It is raised from the \
               large tier**, 250 people or machines and more: the owner's words, \"only where the \
               infrastructure is large\", as the Recommendation draws that line (the coordinator's \
               ruling of 2026-12-23 on the review of roadmap M4.83).\n- **Two persons** is the \
               least: control 1.1.3 of the CIS Microsoft 365 Foundations Benchmark asks \"between \
               two and four global admins\", and Microsoft Entra and Google Workspace ask at least \
               two holders of the role that holds everything. No published guidance asks more by \
               size, so none is asked here.\n- **The impact** of too few owners is high: the whole \
               administration rests on one person and one key. Against a large project's tier it \
               is critical, in the risk matrix after NIST SP 800-30 Rev. 1 ([the \
               severity](README.md#severity)).\n\nWhat one machine keeps or how the internet \
               reaches it never raises it nor its severity: it is about the project, said at the \
               project's `administrators` line -- once in a run of `atomos validate` of the whole \
               project, however many machines raise it -- naming the owner, the project's people \
               and machines and its tier:\n\n```text\nwarning[sole-owner-at-organisation-scale]: \
               ada is the one administrator who holds `full` of a project of 300 people at its \
               sites and 60 machines -- large by the European Commission's measure: \
               ...\n```\n\nIts facts, which an acknowledgement's digest binds, are the owners and \
               the tier, never the counts: a machine added lapses nothing, another owner or a \
               project grown out of the large tier does.",
        matters: "The owner decided that no act of atomos waits for a second person \
                  (D-20261227-1912): whoever holds the right an act asks does it alone, under \
                  their own signature. That is decided and not yet built everywhere -- until the \
                  admission register's and the velocity brake's own rules carry it (roadmap \
                  M18.57), the step from one owner to two still asks the recovery key's signature, \
                  as [What to do](#what-to-do) shows. Either way the reason for a second owner is \
                  not a second signature but the two things one owner leaves without anybody \
                  else:\n\n- **Notice.** Every act is signed, logged and alarmed to the other \
                  administrators; with one owner, nobody else is there to notice what that owner \
                  does, or what a thief of their key does in their name.\n- **Continuity.** With \
                  one owner away, ill or gone, or their key lost, nobody can admit, publish or act \
                  for the whole project -- the recovery key aside, which brings back an owner, not \
                  a colleague.\n\nFor a household that is a fair trade; for a large organisation, \
                  whose work stops with its machines, it is a single point of failure.",
        remedy: "A second person makes their key, `atomos admin init <name> --mail <address>`, and \
                 an owner admits them as a second owner, `atomos admin add <name> --right full`, \
                 with the recovery key's signature, which the step from one owner to two still \
                 asks of a machine's brake and of the admission register until the owner's \
                 decision is built there (D-20261227-1912; roadmap M18.57): they are an owner once \
                 the admission is signed (D-20261228-0305-4). A project needs no Management Plane \
                 for that: who is an administrator follows the project's groups, from Identity \
                 where the plane runs it and from the project's file without it, several either \
                 way (D-20261227-1526-31). Where the project has one person who can administer it, \
                 acknowledge the warning once, in the project's `acknowledge`, with the \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: \
                 sole-owner-at-organisation-scale\n    digest: \
                 7c3dd07a74e048e7f45e77a4df0053400e4c1e4a20ab9b0d8f0d43dd87bac652\n    because: \
                 one person administers; a second owner is hired in the spring\n    expires: \
                 2027-06-30\n```";

    /// More than four persons hold `full` (D-20261225-0852; CIS Microsoft
    /// 365 Foundations 1.1.3, Microsoft): each owner's key reads every
    /// secret of the project alone (D-20261225-0846), so every one beyond
    /// what continuity needs is one more key whose theft is the whole
    /// administration.
    TOO_MANY_OWNERS = "too-many-owners", Security, Held(Medium), Configuration, None,
        "More than four owners administer the project",
        says: "More than four persons hold `full` -- the project's *owners* ([decision \
               0096](../decisions/0096-the-administrators-rights.md)) -- at whatever scale. The \
               owners are counted as \
               [`sole-owner-at-organisation-scale`](sole-owner-at-organisation-scale.md) counts \
               them, by one count: the entries of the administrator list that an administrator \
               admitted and that are granted `full`, one per mail address, never by their keys. \
               Administrators of narrower rights do not count. Said at the project's \
               `administrators` line, once in a run of `atomos validate` of the whole project, \
               naming the owners:\n\n```text\nwarning[too-many-owners]: 5 administrators hold \
               `full` -- ada, bert, carl, dora, erin -- where at most 4 are asked ...\n```\n\nIts \
               facts, which an acknowledgement's digest binds, are the owners by name: another \
               owner, or one fewer, is another finding. Its own impact is medium, weighed against \
               the project's tier in the risk matrix after NIST SP 800-30 Rev. 1 ([the \
               severity](README.md#severity)).",
        matters: "The owner decided that a few hold all rights, single rights are recommended for \
                  the rest, and atomos warns when that group grows large (the owner, voice, \
                  2026-12-25 08:52). Each owner's key reads every secret of the project alone \
                  (D-20261225-0846), and the owner decided that no act of atomos waits for a \
                  second person (D-20261227-1912) -- decided, and carried into the admission \
                  register's and the velocity brake's rules by their own lanes (roadmap M18.57): \
                  from then each owner's key does alone whatever atomos does, publish a version \
                  every machine takes and change the administrator list among it. So every owner \
                  beyond what continuity needs is one more key whose loss or theft is the whole \
                  administration. Where every administrator of a team holds `full` and there are \
                  four or fewer, [`every-administrator-an-owner`](every-administrator-an-owner.md) \
                  says so as a hint instead.\n\nThe bound is the published one, and does not grow \
                  with the organisation: control 1.1.3 of the CIS Microsoft 365 Foundations \
                  Benchmark asks \"between two and four global admins\", and Microsoft recommends \
                  fewer than five Global Administrators in Entra ID. Two is the least \
                  ([`sole-owner-at-organisation-scale`](sole-owner-at-organisation-scale.md)); \
                  four is the most.",
        remedy: "Give each administrator whose work is narrower the rights that work needs, where \
                 it is done: `rollout` to run rollouts, `enrol` to enrol devices, `diagnostics` to \
                 look, `lock` to keep watch -- each on named machines or sites where it is held \
                 there alone -- `atomos admin set <name> --right <right>`. Where the project needs \
                 more than four owners, acknowledge it with the \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: too-many-owners\n    digest: <the \
                 digest its refusal says>\n    because: five owners share the night watch of five \
                 sites\n```";

    /// Every administrator in force of a team of three or more holds `full`
    /// (D-20261225-0852: "single rights are recommended"): a hint, never
    /// acknowledged, that those whose work is narrower would do it with a
    /// single right.
    EVERY_ADMINISTRATOR_AN_OWNER = "every-administrator-an-owner", Security, Information, Configuration, None,
        "Every administrator of the project holds `full`",
        says: "Every administrator in force of a team of three or more holds `full`: each is an \
               *owner* ([decision 0096](../decisions/0096-the-administrators-rights.md)), and none \
               holds a single right. The administrators are counted as \
               [`too-many-owners`](too-many-owners.md) counts the owners: the entries of the \
               administrator list that an administrator admitted, one per mail address, never by \
               their keys; an entry nobody admitted counts as nobody. Said at the project's \
               `administrators` line, naming the \
               owners:\n\n```text\nnote[every-administrator-an-owner]: all 3 administrators of the \
               project hold `full` -- ada, bert, carl: a single right is the better choice \
               ...\n```\n\nWhere there are more than four owners, \
               [`too-many-owners`](too-many-owners.md) is said instead, as it asks the same.\n\nIt \
               is never acknowledged: a hint.",
        matters: "The owner decided that a small group holds all rights and that single rights are \
                  recommended for everyone else (the owner, voice, 2026-12-25 08:52). Two owners \
                  are the fewest a large project is held to \
                  ([`sole-owner-at-organisation-scale`](sole-owner-at-organisation-scale.md)); a \
                  third who holds `full` too is the first whose right was chosen rather than \
                  needed. A key that holds one right does only that when it is lost or misused -- \
                  `rollout` runs rollouts, `lock` locks -- where one that holds `full` reads every \
                  secret of the project (D-20261225-0846) and admits anyone. That is least \
                  privilege (NIST SP 800-53, AC-6), and control 1.1.3 of the CIS Microsoft 365 \
                  Foundations Benchmark keeps the role that holds everything to between two and \
                  four people for the same reason.\n\nA team may choose otherwise -- three people \
                  who each stand in for the whole project -- and nothing is wrong with it today, \
                  so the finding holds nothing back and is never acknowledged.",
        remedy: "Give each administrator whose work is narrower the right that work needs, where \
                 it is done: `rollout` to run rollouts, `enrol` to enrol devices, `diagnostics` to \
                 look, `lock` to keep watch -- each on named machines or sites where it is held \
                 there alone -- `atomos admin set <name> --right <right>`. Where every one of them \
                 needs `full`, leave it: the note says it again and asks nothing.";

    /// An entry of the administrator list that no administrator admitted
    /// (D-20261228-0305-4): not in force, its key signing nothing, said so
    /// until an administrator who holds `full` admits it.
    ADMINISTRATOR_NOT_ADMITTED = "administrator-not-admitted", Security, Operational, Configuration, None,
        "An administrator's entry is not admitted and is not in force",
        says: "An entry of the project's administrator list carries no admission: a person asked \
               to be an administrator, with `atomos admin init`, or the entry was written by hand, \
               and no administrator who holds `full` has signed it. Said by every command that \
               reads a machine of the project, `validate`, `build` and `test`, at the entry's \
               `name`, naming the person.\n\nA new administrator is in force only once an existing \
               one has signed (D-20261228-0305-4). Until then the entry holds no right, its key \
               signs nothing and opens no vault, and it counts as nobody: neither as an owner for \
               [`sole-owner-at-organisation-scale`](sole-owner-at-organisation-scale.md) and \
               [`too-many-owners`](too-many-owners.md), nor as a recipient of anything.",
        matters: "An entry that is not in force looks like one that is: whoever reads the \
                  project's file sees a name, a mail and a key among the administrators. It is \
                  said, so that the person waiting is admitted or told, and so that an entry \
                  written by hand is never taken for an administrator.",
        remedy: "An administrator who holds `full` checks the person's key with them -- its \
                 fingerprint over a channel they trust -- and admits them with the rights their \
                 work needs, `atomos admin add <name> --right <right>`, which signs the entry. An \
                 entry nobody is to admit is taken out of the list.\n\nIt goes when an \
                 administrator admits the entry, or the entry is taken out of the list.";

    /// An administrator's key expires within a month (Q-389).
    ADMINISTRATOR_KEY_EXPIRING = "administrator-key-expiring", Security, Operational, Configuration, None,
        "An administrator's key expires within a month",
        says: "An administrator the project admits -- named, with the day -- holds a key that \
               expires within thirty days ([Q-389](../QUESTIONS.md)). Said by every command that \
               reads a machine of the project, `validate`, `build` and `test`, at the end of what \
               it says, at the entry's `expires`. Read without a passphrase, from the project's \
               file alone. The person at the keyboard is told of their own key by \
               [`own-administrator-key-expiring`](own-administrator-key-expiring.md) instead.",
        matters: "A key past its day signs nothing new: a commit, an admission or a publish signed \
                  with it is refused ([the \
                  administrators](../planning/administrators.md#renewing-a-key)). An administrator \
                  who misses the day can renew it for a month more, and after that only another \
                  administrator, or the recovery key, admits a new key for them -- so the month \
                  before is the time to renew, and their colleagues are told as well as they.",
        remedy: "The administrator named runs `atomos key rotate administrator` in the project, \
                 and the change is committed. One who has left is removed instead, `atomos admin \
                 remove <name>`.\n\nIt goes when the key is renewed, and no configuration decides \
                 the day.";

    /// An administrator's key has expired, and renews itself still (Q-389).
    ADMINISTRATOR_KEY_EXPIRED = "administrator-key-expired", Security, Operational, Configuration, None,
        "An administrator's key has expired and signs nothing new",
        says: "An administrator the project admits -- named, with the day it expired -- holds a \
               key past its day, which still renews itself until the day named: the thirty days \
               after it expired ([`GRACE`](../planning/administrators.md#renewing-a-key), Q-389). \
               Said by every command that reads a machine of the project, at the entry's \
               `expires`. The person at the keyboard is told of their own key by \
               [`own-administrator-key-expiring`](own-administrator-key-expiring.md) instead.",
        matters: "The key signs nothing but its own renewal: no commit, admission or publish of \
                  its holder's is accepted until they renew it. And the vault is still encrypted \
                  to it. Once the month is over the key renews nothing either, and `validate`, \
                  `build` and `test` refuse the project at this entry until another administrator \
                  acts: a key nobody can renew any more is a key the vault should no longer open.",
        remedy: "The administrator named runs `atomos key rotate administrator` before the day \
                 named. Where they cannot -- they have left, or lost the key -- another \
                 administrator removes them, `atomos admin remove <name>`, and admits the new key \
                 they ask with, `atomos admin add <name>`.\n\nIt goes when the key is renewed, or \
                 its holder removed.";

    /// The key of the person at the keyboard expires within a month, or has
    /// expired (Q-389): the stronger notice, to the one who renews it.
    OWN_ADMINISTRATOR_KEY_EXPIRING = "own-administrator-key-expiring", Security, Operational, Configuration, None,
        "Your own administrator key expires within a month, or has expired",
        says: "The key of the person at the keyboard -- the one beside `ATOMOS_ADMIN_KEY`, or \
               `~/.ssh/id_atomos`, as its `.pub` says it -- is an administrator's of the project, \
               and expires within thirty days, or has expired and renews itself for a month more \
               ([Q-389](../QUESTIONS.md)). It is the stronger form of \
               [`administrator-key-expiring`](administrator-key-expiring.md) and \
               [`administrator-key-expired`](administrator-key-expired.md): written in capitals, \
               to the one who can act on it, with the day and the command.",
        matters: "Nobody but the holder renews a key: once its month after the day is over, \
                  another administrator has to admit a new one for you, or the recovery key does, \
                  and until then every command that reads the project refuses it.",
        remedy: "Run `atomos key rotate administrator` in the project, then in every other project \
                 you administer, and commit each.\n\nIt goes when you renew the key.";

    /// The project's recovery key was used, and no administrator admitted
    /// independently of the use has confirmed it yet (Q-384): an operational
    /// event, said for each use until another administrator confirms it in
    /// the use's own record -- with one administrator, said and blocking
    /// nothing.
    // The read and the devices are said as the product does them today
    // (attack-r61-1): where the answer to attack-r61 D1 or to esc-1 changes
    // what the paper reaches, or 04-escrowrotation renews the devices'
    // escrows, the block that does it rewrites these paragraphs.
    RECOVERY_KEY_USED = "recovery-key-used", Security, Operational, Configuration, None,
        "The recovery key was used, and no owner has confirmed it",
        says: "The project's recovery key admitted an administrator -- named, with their key's \
               fingerprint and the day -- and the use, recorded and signed by the key under \
               [`recovery.used`](../schema/README.md#the-projects-recovery-key), is not confirmed \
               yet: it has no `confirmed`. Said by every command that reads a machine of the \
               project, `validate`, `build` and `test`, at the use's `on`, once for each use \
               nobody confirmed ([the recovery \
               key](../planning/administrators.md#the-recovery-key), Q-384). It stops no command \
               by itself.\n\nIt is never acknowledged: each use is confirmed in its own record, by \
               another owner admitted independently of it.",
        matters: "The recovery key stands in for every administrator: whoever holds the paper \
                  admits whom they like, and opens the vault. An admission with it is right where \
                  every administrator was gone, and it is how a stolen paper takes the project. So \
                  no admission passes unseen: it is said to everybody who builds the project until \
                  another administrator has looked at it and written down why it was \
                  right.\n\nThis warning sees the admissions the paper signs, never a read. \
                  Whoever sees its words opens the vault with them, and with a device's disk or a \
                  copy of its ESP that device's unlock key, and so its vault and pools: offline, a \
                  computation on a copy that writes nothing, which nothing records and no warning \
                  says. A stolen or photographed paper is read before anything else is done with \
                  it, so the paper's custody is the one wall against it.\n\nIt is an event of the project's operation, not a state its \
                  configuration describes, so `acknowledge` never answers it -- an acknowledgement \
                  by the finding's identifier would silence the next use as well, unread. Each use \
                  is confirmed in its own record instead, where the confirmation names the one use \
                  it answers and is signed by the administrator who gives it.",
        remedy: "An administrator who knows the use was right, and was admitted independently of \
                 it -- not the one it admitted, nor by way of them, nor of another use nobody \
                 confirmed -- confirms it, naming whom the use admitted and why the recovery key \
                 was used; for `bert`, admitted after ada's laptop was wiped:\n\n```\n$ atomos \
                 admin confirm bert --because \"ada's laptop was wiped, and nobody else \
                 administered it\"\n```\n\nwhich writes the confirmation under that use -- \
                 `confirmed`, with their name, the reason and their signature over both -- and \
                 commits it, signed. One written by hand is refused, as the project is \
                 read.\n\nWhere the project has one administrator, or every administrator came by \
                 the recovery key -- those from before are gone -- nobody can confirm it, and the \
                 warning says so. Nothing blocks: the use stays said, in every command that reads \
                 the project, until an administrator admitted independently of it signs a \
                 confirmation.\n\nWhere nobody knows the use -- the paper was taken -- the \
                 administrator admitted by it is removed (`atomos admin remove`), the key is \
                 replaced (`atomos key rotate recovery`), and the vault's entries are changed as \
                 `remove` lists them: the recovery key could open every one. The same is done \
                 where the paper may have been seen and no use is recorded, as a read shows \
                 nowhere.\n\nThe devices stay open to the old paper. Each device installed from \
                 an image built while the old key was the project's keeps its unlock key escrowed \
                 to the old key on its ESPs until that device's escrow is renewed, and an older \
                 copy of an ESP keeps it whatever is renewed; the replacement's summary names the \
                 devices, under *Still opens*. With a device's disk or such a copy, the old paper \
                 opens that device's vault and pools. What you can do today: keep the devices' \
                 disks and every copy of their ESPs out of reach, and install anew, with atomos \
                 Setup from an image built after the replacement, each device whose disk someone \
                 else may hold: the installation gives it a new unlock key, escrowed to the new \
                 paper.";

    /// The last print of the emergency sheet of the current recovery key
    /// says another name, domain or root than the project, or is not signed
    /// by an administrator who holds `full` (roadmap M18.28): an
    /// operational event, said as a use of the key is, until a sheet is
    /// printed anew.
    EMERGENCY_SHEET_OUTDATED = "emergency-sheet-outdated", Security, Operational, Configuration, None,
        "The emergency sheet says what the project no longer is",
        says: "The last print of the emergency sheet of the project's current recovery key -- \
               recorded under \
               [`recovery.printed`](../schema/README.md#the-projects-recovery-key), with the day \
               and the administrator who printed it -- says another name, another domain or \
               another root than the project now has, named beside what the project says; or the \
               print is not taken, as it is not signed by an administrator of the list who holds \
               `full`. Said by every command that reads a machine of the project, `validate`, \
               `build` and `test`, at the print's `on` (roadmap M18.28). It stops no command by \
               itself.\n\nA root the sheet does not name -- one printed before the first build \
               that needs the project's root made it -- is nothing it says wrong, and a root the \
               command cannot read here is not compared. So the sheet `atomos init` prints names \
               no root, as the root is made after it, and says so: a sheet of the same words \
               printed again by an act of its own, and this warning for a sheet that names no \
               root where one is read, wait for roadmap M18.66. Until then a sheet that names the \
               root comes with new words, by `atomos key rotate recovery --blank-sheet-output \
               <file>`. A project whose current key has no print recorded is said nothing of: its \
               words may be on any paper.\n\nIt is never acknowledged: it is said until a sheet \
               is printed anew.",
        matters: "The emergency sheet is the paper a person reaches for when every administrator \
                  is gone, with nothing else to go by: the sheet names the project, its domain and \
                  the fingerprint of its root, so that whoever holds it finds the project and \
                  knows its root by sight. A sheet that names another domain or another root \
                  misleads them on the day it is needed, and a print nobody of the list signed, or \
                  one by an administrator removed since, may be a paper that person still \
                  holds.\n\nIt is an event of the project's operation, the paper's, not a state \
                  its configuration describes, so `acknowledge` never answers it.",
        remedy: "An administrator who holds `full` prints a new sheet. The sheet holds the recovery \
                 key's words, which atomos keeps nowhere, so a new sheet comes with new words: \
                 replace the key, writing its sheet first, and write the new words in by hand as \
                 they are shown:\n\n```\n$ atomos key rotate recovery --blank-sheet-output \
                 emergency-sheet.pdf\n```\n\nThe print is recorded, signed, with what the new sheet \
                 says; the old paper admits nobody once the key is replaced, and is destroyed. A \
                 sheet printed again for the same words waits for a command of its own (roadmap \
                 M18.28).";

    /// A grant of the project's admission register names a right, or a
    /// kind of scope, this version of atomos does not know: a later
    /// version wrote it. It gives nothing here, and the rest of the
    /// register is read (decision 0379 item 3 as the coordinator ruled on
    /// finding unknownright-1, 2026-12-29); said once a run by every command
    /// that reads the register.
    REGISTER_RIGHT_UNKNOWN = "register-right-unknown", Security, Operational, Operation, None,
        "The admission register grants a right this version does not know",
        says: "A grant, a renewal or a scope in the project's admission register names a right \
               this version of atomos does not know, or scopes a right it knows to a kind of place \
               it does not know: a later version wrote it, as it may grant a right of a later \
               catalogue or scope one to a later kind of place. Said by every command that reads \
               the register -- `atomos publish`, `atomos device`, `atomos admin`, `atomos key`, \
               `atomos ledger` -- once a run for each such right, naming the right as it is \
               written, the key it was granted to and the register's entry that granted it, as \
               long as a key on the administrator list holds it:\n\n```text\n\
               warning[register-right-unknown]: this version does not know the right `administer \
               images laptops` granted to SHA256:Cv1Ojg2... at entry 3; it gives nothing \
               here\n```\n\nIt stops no command by itself. The command line says it; a machine's \
               own reader of the register says it once 47-registeranswer builds that reader.",
        matters: "The register is read whole or not at all, so that every machine judges an act \
                  alike. Were a right it does not know a reason to refuse the register, the first \
                  grant of a new right would shut every machine whose version predates it out of \
                  every lock, wipe and admission the register holds -- a machine that falls back \
                  to the version before after an update, or one that updates later than the \
                  others. So the right is read as held nowhere: it gives nothing here, the grant's \
                  other rights hold, and every other act of the register is read (decision 0379 \
                  item 3 as the coordinator ruled on finding unknownright-1, 2026-12-29). A key \
                  granted only rights this version does not know is an administrator who holds \
                  nothing here.\n\nIt is said because a right that gives nothing looks like one \
                  that does: whoever was granted it can do with it, on this version, nothing at \
                  all.",
        remedy: "Update the command line to the version that wrote the grant: it knows the right \
                 and holds it as granted. This version never writes a right it does not know. The \
                 renewal of a key that holds one is refused, naming the version, before anything \
                 is written. An act granting one that a later version left pending -- its run \
                 stopped before it logged the act -- is never logged here either: the project \
                 file that says the act names the right, and does not read on this version \
                 (below); or it does not say the act, which is then discarded, with an alert, as \
                 every pending act the project file does not say. The version that knows the \
                 right logs it.\n\nThe project file is no register: a command reads it as strictly \
                 as every configuration, and refuses a right its version does not know written \
                 there. A command line older than the right says this warning only where the \
                 register holds the right and the project file does not name it.\n\nIt goes when \
                 the command line is updated to a version that knows the right, when a scope takes \
                 the right from the key, or when the key is removed.";

    /// A machine's SSH host certificate ends within
    /// `atomos_vault::ssh::RENEWED_DAYS`, or has ended -- or a build no
    /// owner's key opens the vault for ships none (Q-485, decision 0268):
    /// no build an owner's key opens the vault for has issued it again, and
    /// the day it ends, every client that trusts the project's authority
    /// refuses the machine.
    SSH_HOST_CERTIFICATE_ENDING = "ssh-host-certificate-ending", Security, Operational, Configuration, None,
        "A machine's SSH host certificate ends within two months, or it ships none",
        says: "The machine -- named, with the day its certificate ends and the days left -- shows \
               an SSH host certificate ([decision \
               0268](../decisions/0268-ssh-host-certificates-from-the-project-s-vault.md)) that \
               ends within sixty days, or has ended; or its build could not open the vault and has \
               no certificate of its key to ship. Said by `atomos validate` of the machine, from \
               the certificate kept beside the project's keys and without a passphrase, and by \
               `atomos build` of it where the build issues no new one: once for each machine that \
               lags, as each machine's validation and build is the risk analysis of that machine \
               (Q-485: the command line warns well before expiry, the risk analysis when devices \
               lag).",
        matters: "The project's SSH host authority signs only where an owner's key opens the vault \
                  -- never on a machine, never on a build host that updates machines by itself. A \
                  build an owner runs issues a machine's certificate again within its last sixty \
                  days; an automatic security update, built without the vault, ships the \
                  certificate the machine had, and says how long it holds. A machine updated only \
                  so keeps its certificate until its end, and on that day every client that trusts \
                  the project's authority -- the project's other machines, and every \
                  administrator's computer `atomos ssh trust` wrote -- refuses it, as it refuses a \
                  machine the project never certified.",
        remedy: "An owner builds the machine named -- `atomos build <machine>`, with their key, \
                 which opens the vault -- and the image is installed or pushed as every version \
                 is. The build issues the certificate for another year.\n\nIt goes when a build an \
                 owner's key opens the vault for issues the certificate again, and no \
                 configuration decides the day.";

    /// A running machine's vault, or its early key, did not open at this
    /// start (Q-499, roadmap M7.34): nothing sealed, a seal refused,
    /// another TPM or Secure Boot state, a credential that does not open
    /// it. Said by the keyring on the machine's console and in its journal
    /// at every start until it opens; the machine runs without the secrets,
    /// and what needs one does not start.
    VAULT_NOT_OPENED = "vault-not-opened", Security, Operational, Operation, None,
        "The machine's vault did not open: it runs without its secrets",
        says: "`atomos-keyring` could not open the vault the image carries at this start, and says \
               why, at the critical priority, on the machine's console and in its journal -- \
               `warning[vault-not-opened]: ...` -- with the cause:\n\n- **another Secure Boot \
               state**: the seal is this image's, made for this machine under another PCR 7 -- a \
               firmware update, a certificate enrolled in `db` or `dbx`, Secure Boot turned off -- \
               told apart by the PCR 7 the seal records, its policy the proof; the line names both \
               values;\n- **the TPM opened nothing** for any other cause, said as it stands: no \
               ESP keeps a seal that reads, a seal refused as not this moment's (another image's \
               key, another TPM, one planted on the ESP), the image's PCR key or signature unfit, \
               a TPM that did not answer, or a secret that is no unlock key;\n- **the device's own \
               key not whole on its ESP**, where a passphrase opens the vault: the passphrase is \
               the image's, and no key wrap the boot set keeps opens with it to the device's key \
               its master wrap opens with (D-20261224-0120) -- an installation cut short, or its \
               files changed;\n- **no key wrap opens with the image's key**, where a passphrase \
               opens the vault: the passphrase is the image's, and none of the key wraps on the \
               device's ESPs opens with it. Two causes look alike here, and the line names both, \
               each with its way back: the vault was made anew since the device was installed -- \
               the version before opens it, and a version on trial falls back to it -- or the key \
               wraps on its ESPs were changed (the review of 2026-12-28, decision 0258);\n- **a \
               credential that does not open it**, a hypervisor's credential missing, nobody to \
               ask, or a vault the image carries damaged.\n\nThe early unit, on a machine whose \
               first pool is encrypted, says the same of the early key that opens the device \
               vault's and the journal's datasets (Q-399): then the device vault is kept in memory \
               and the journal in `/run`, so the line is on the console and in the volatile \
               journal of this start.\n\nIt is said at every start until the vault opens again. It \
               stays on the machine: the shipper of the journal is given its certificate by the \
               keyring, so it does not start while the vault is shut, and the line is read on the \
               console or in the journal there.\n\nIt is said on the machine and recorded in its \
               journal, never acknowledged: it is what the machine met at this start, not a state \
               its configuration describes.",
        matters: "Q-499 (the owner, 2026-12-16): failure is local -- a vault or a TPM that does \
                  not open never takes the whole machine down. The verified image keeps running \
                  **without secrets**: the LAN, DHCP, DNS, routing and the firewall serve as ever; \
                  whatever takes a secret from the keyring -- WireGuard, a credentialed PPPoE, an \
                  encrypted pool's datasets, the updater's receiver, the services given a \
                  certificate of the internal CA -- does not start. Exactly those units require \
                  `atomos-vault-opened.service` and start only where the keyring's socket that \
                  gives secrets is there; nothing else does. So does the SSH host key's agent, and \
                  with it SSH: **only the console reaches the machine** while it runs so. The \
                  updater's receiver does not start either, so no update is pushed to it and no \
                  report read from it, and the journal's shipper sends nothing (the preceding \
                  section): each proves the machine to others with a key the vault holds, and none \
                  is served without it (the coordinator's ruling of 2026-12-24 on Q-499). The time \
                  service keeps the clock: its NTS servers' time is asked as ever. **The NTS key \
                  exchange it serves the networks is closed** -- the keyring issues its \
                  certificate -- so it serves them plain NTP alone, and the time they are given is \
                  **not authenticated**; the alarm says so. A client that asks it for NTS is \
                  refused the key exchange, and a request with a cookie is answered with the \
                  negative acknowledgement alone (RFC 8915 section 5.7), which carries no time a \
                  client may take: nothing it sends makes a client of NTS fall back to plain. A \
                  router pair member's Kea, which wants its failover certificates and does not \
                  require them, serves alone where it is the pair's primary and not at all where \
                  it is the standby (decision 0128).\n\nThe machine is less safe than it looks \
                  while it runs so: a seal that no longer opens may be a firmware update, or \
                  somebody who changed what the machine boots. It is never worked around on the \
                  machine -- where the TPM opens the vault, its passphrase is never asked for \
                  there (Q-484); where a person types it, the console asks again at the next \
                  start.\n\nOn a version on trial (decision 0067) the cause decides. Another \
                  Secure Boot state is the machine's, never the version's doing: the gate ends \
                  with 69, which its unit declares its success, what needs the vault is skipped by \
                  its condition, no unit fails, and the version is marked good where everything \
                  else holds -- atomos Setup, which recovers the vault, is reached from it \
                  (decisions 0067, 0283). Every other cause may be the version's, or not shared by \
                  the version before: the gate fails, which `systemd-boot-check-no-failures` \
                  counts, and the version before is started again -- it may well open the vault, \
                  and while the vault is shut only the console reaches the machine (the \
                  coordinator's ruling of 2026-12-24 05:35). Not told apart yet: a version signed \
                  under another `db` certificate than the one the seal was made under moves PCR 7 \
                  too, and passes as the machine's change (roadmap M7.34, \
                  open).\n\n`atomos-vault-opened.service` gives its verdict once a boot: a keyring \
                  started again by hand that opens the vault starts nothing that waits for it \
                  until `systemctl reset-failed atomos-vault-opened.service` and a new start of it \
                  -- or the next boot.",
        remedy: "Find the cause in the line, and in `journalctl -b -u atomos-keyring.service -u \
                 atomos-vault-opened.service`; the line ends with the way back its cause has. \
                 Where the passphrase was missing or wrong -- a hypervisor's credential, or one \
                 typed -- start the machine again with the right one. Where the device's own key \
                 is not whole on its ESP, install the machine again with atomos Setup, or recover \
                 its key from the escrow beside it. Where no key wrap opens with the image's key, \
                 start the version before where the vault was made anew -- this version's vault \
                 reaches the device by installing it again with atomos Setup (D-20261224-0123) -- \
                 and otherwise, its key wraps changed, install it again or recover its key from \
                 the escrow. Where it was a firmware or Secure Boot change you made, recover the \
                 vault through atomos Setup from the escrow, planned in [roadmap \
                 M8.24](../planning/roadmap.md), which seals it again to the machine as it boots \
                 now. Where nobody changed the machine, treat it as tampering: take it off the \
                 network and look at what it boots before you recover it.";

    /// An organisation's authority the project names ends within
    /// `Trust::WARNED_DAYS` (D-20261223-0652-4): the day it ends, every
    /// certificate it signed is refused on the project's machines, the
    /// organisation's own sites among them, until the project names the
    /// authority that follows it.
    AUTHORITY_ENDING = "authority-ending", Security, Operational, Configuration, None,
        "An organisation's authority the project names ends within two months",
        says: "The authority -- named, with its SHA-256 fingerprint, the project's domain it is \
               trusted for, the day it ends and the days left -- is one of the project's \
               `authorities` ([decision \
               0391](../decisions/0391-an-organisation-s-authority-held-to-the-project-s-domain-by-a-cross-certified-anchor.md)) \
               and ends within sixty days, as the instance's root is warned of sixty days before \
               its end. Said by `atomos validate` and `atomos build` of every machine of the \
               project, on the build host: an authority that has ended is refused where the \
               project is read.",
        matters: "atomos never renews an organisation's authority: the organisation does, and the \
                  project names the new one. Until it does, the day the old one ends every \
                  certificate it signed is refused on the project's machines -- in the browser, \
                  by curl and by every program that reads the machine's bundle -- the \
                  organisation's own sites among them. The running machine's claim \
                  `trust:authority_lasts` fails on the same day as this warning appears.",
        remedy: "Name the authority that follows it in the project's `authorities` -- both, until \
                 the old one has ended -- and build the machines again; every machine then trusts \
                 the new one for the same domain.\n\nIt goes when the project names the authority \
                 that follows it, and no configuration decides the day.";

    /// `ssh.users` names root, which logs in by a generated key (Q-178).
    ROOT_OVER_SSH = "root-over-ssh", Security, Held(High), Configuration, None,
        "Root may log in over SSH, by key",
        says: "The `ssh` block names `root` among its users, which lets root in by its keys \
               (Q-178, Q-250): the one the build makes it -- `keys: [generate]`, the private half \
               kept in the keys directory beside the configuration, never in the image -- or a \
               public key of the operator's own, written there as anybody's is, or both. Said \
               once, naming the line and which of them it is, and held on every machine whose file \
               writes it, however SSH is reached.",
        matters: "Root may log in, and by key alone: `PermitRootLogin prohibit-password`, with \
                  `AuthenticationMethods publickey` for every account. That is the owner's rule \
                  (Q-178), and CIS 5.1.20 has root's login off all the same, for two reasons that \
                  hold for a key as for a password. Whoever holds the key holds the whole machine \
                  at once, with nothing between it and everything the machine does. And what was \
                  done is done as root: the journal names no person's account, so on a machine \
                  several people administer nobody can tell afterwards who it was.",
        remedy: "Give each person an account of their own, in `users` and under `ssh.users`: they \
                 log in as themselves, and what they do is said as theirs. Only the project's \
                 administrators who hold `full` on the machine act as root, through `run0` and \
                 under their own names (Q-364 as changed on 2026-12-23): an atomos machine has no \
                 `sudo`, and no group grants root. atomos's authority behind `run0` is not built \
                 yet (roadmap M4.125); until it is, no person's account reaches root. Where root \
                 itself has to log in -- a tool that knows no other account, a machine one person \
                 keeps alone -- keep its private key where nobody else can read it, and \
                 acknowledge the warning with what it is for.";

    /// A service of the project's is granted a capability, an address family
    /// or a device beyond the baseline (the owner's F2, 2026-12-22 22:23):
    /// exactly what it needs, each pointed out and acknowledged with its
    /// reason.
    SERVICE_GRANTED = "service-granted", Security, Held(Medium), Configuration,
        Some("service and grant -- `tunnel CAP_NET_ADMIN`"),
        "A service of the project's is granted more than the baseline",
        says: "A service in `services` is granted one thing the baseline every service runs under \
               leaves out: a capability by the kernel's name under `capabilities` \
               (`CAP_NET_ADMIN`), an address family beside its network's under `families` \
               (`AF_NETLINK`), or a device by its word under `devices` (`serial`, `kvm`, `tun`). \
               Said once for each grant, naming the line, on every machine whose file writes it \
               -- the owner's rule for a project's own services (F2, 2026-12-22): exactly the \
               rights it needs, whoever wrote it, and every one pointed out.",
        matters: "Each grant is power the program has whatever it does with it. A capability lets \
                  it do what only root may -- `CAP_NET_ADMIN` reconfigures every interface and \
                  route of the machine, `CAP_SYS_ADMIN` nearly anything --, a family lets it \
                  reach the kernel or an interface's frames, a device lets it speak to hardware \
                  through its driver, and `kvm` and `tun` open the kernel's own hypervisor and \
                  network stack -- the tunnel's device carries the machine's traffic where it \
                  likes. What the program does with it by mistake, or by the hand of whoever \
                  takes it over, it does with that power. The rest of the baseline holds: an \
                  account of its own, a read-only system, no new privileges, its system calls \
                  filtered, its native code run from the image alone.",
        remedy: "Grant the service what it needs and nothing more: one capability rather than \
                 root, the device it opens rather than every device. Acknowledge each grant with \
                 why the service needs it and why nothing narrower does -- the digest the refusal \
                 names binds the acknowledgement to that grant and the program it is granted to, \
                 so a grant added or changed, or the same grant to another program, is said \
                 again. It weighs medium, and high for a capability that comes close to root's \
                 power: `CAP_SYS_ADMIN`, `CAP_SYS_RAWIO`, `CAP_DAC_OVERRIDE`, \
                 `CAP_DAC_READ_SEARCH`, `CAP_CHOWN` and `CAP_BPF`, and for `kvm` and `tun`; a \
                 device that opens hardware through its driver weighs low. Where a program asks \
                 for more than it needs, configure it to ask less, or run it in a virtual machine.";

    /// A service of the project's runs as root (the owner's F2): full root,
    /// as a process of root's that reaches systemd's socket administers the
    /// machine -- only where no narrower grant does.
    SERVICE_AS_ROOT = "service-as-root", Security, Held(Critical), Configuration,
        Some("service"),
        "A service of the project's runs as root, an administrator of the machine",
        says: "A service in `services` writes `root: true`, and runs as root rather than as an \
               account of its own. Said once for the service, naming the line, on every machine \
               whose file writes it.",
        matters: "Root is the machine's administrator, whatever capabilities it holds: a process \
                  of root's that reaches systemd's socket or the system bus is obeyed as one, and \
                  starts what it asks for outside every confinement. So a service that runs as \
                  root is full root, and its unit says so. Its capabilities stay those it is \
                  granted and the rest of the baseline holds -- a read-only system, no new \
                  privileges, its system calls filtered, its code run from the image alone, a \
                  process namespace of its own -- which keeps what it does by mistake narrower \
                  than what it may do on purpose. The owner's rule (F2, 2026-12-22): full root \
                  only where narrower rights provably do not do, as a finding acknowledged with \
                  its reason. atomos's own services never run as a project's root: each of theirs \
                  is a case argued one by one (CONTRIBUTING \u{a7}12b, Q-220).",
        remedy: "Grant the capabilities, families and devices the program needs instead \
                 ([`service-granted`](service-granted.md)), and give it the files it writes \
                 through its state directory: what it keeps is its account's. Only where a \
                 program will not run as anybody but root, and nothing narrower does, acknowledge \
                 it, saying what needs root and why no grant does. The acknowledgement binds the \
                 service and its program: another program run as the same service is said again.";

    /// No network reaches the receiver -- `updates.reachable_from: []`, or
    /// none named and none derived: no version reaches the machine but by
    /// somebody at it, a fix of a flaw among them (decision 0098).
    UPDATES_BY_STICK_ALONE = "updates-by-stick-alone", Security, Held(High), Configuration, None,
        "Versions reach the machine by an installer stick alone",
        says: "No network reaches the machine's receiver, so a new version reaches it only by an \
               installer stick. Every single machine of a project that admits an administrator \
               takes the versions an administrator pushes with `atomos publish` by default: it \
               runs a receiver of its own, which admits over mutual TLS a certificate an \
               administrator issues for this machine alone, and opens the receiver's port on the \
               networks `updates.reachable_from` names -- left out, the networks the project runs \
               that the machine is on, but one the internet reaches into or one for guests. It is \
               said in two cases:\n\n- the machine's file writes `updates.reachable_from: []`: no \
               receiver, no account, no opening;\n- its file names no network and none is derived: \
               the machine is on networks somebody else runs alone -- a provider's, a customer's, \
               a cafe's -- or on the project's guest networks and the internet's.",
        matters: "A version is how a fix reaches a machine: the next Debian security update, a key \
                  rotated, a rule made stricter. Pushed, it is there within the hour the \
                  administrator publishes it. By stick, it is there when somebody walks to the \
                  machine with one -- for a machine at a branch office, a cupboard or a customer's \
                  site, weeks later, or never. The machine runs what it was installed with in the \
                  meantime, its known flaws among it. That holds whatever the machine carries and \
                  however it is reached, so the finding is held on every machine it is raised on: \
                  a risk accepted, not a level of one ([decision \
                  0098](../decisions/0098-versions-pushed-without-a-management-server.md)).",
        remedy: "Where the machine can be reached from a network an administrator pushes from, \
                 name it: `updates.reachable_from: [<network>]` -- on a network the internet is \
                 behind, the receiver is reached from that network's own subnet alone, and its \
                 receiver admits a certificate for this machine alone, for fifteen minutes at \
                 most.\n\natomos recommends no network whose DHCP pool hands an address to any \
                 device that asks: it takes such a network for one of guests, whose clients it \
                 cannot tell from its administrators', until `for: guests` says which networks are \
                 guests' (roadmap M5.125). A machine on such networks alone -- an office's router \
                 whose one inside network has a pool -- is recommended none. What mends it is a \
                 network of the administrators' own that the machine is on: no pool, each device \
                 at the address its administrator gave it, so that nobody is on it whom nobody \
                 named. The office example does this -- [its \
                 project](../../examples/office/atomos.project.yaml) runs `admin` beside \
                 `private`, and [its router](../../examples/office/gw01.atomos.yaml) is reached \
                 from there, for SSH as for versions -- and its admission recommends \
                 `updates.reachable_from: [admin]`. Where only the project's own devices take an \
                 address from a pool, name that network yourself instead.\n\nWhere it must not be \
                 reachable at all -- a machine on an isolated network, one whose owner forbids any \
                 server on it -- acknowledge the warning with that reason, and update it by stick.";

    /// A machine pushed to whose clock nothing it reaches can set (decision
    /// 0207): no authenticated time ever says an entry of the velocity
    /// brake's ledger is past the security evidence's period, so the ESP
    /// keeps every entry without end (decisions 0097 and 0160).
    BRAKE_EVIDENCE_WITHOUT_END = "brake-evidence-without-end", Security, Held(Low), Configuration, None,
        "The velocity brake's evidence is kept without end, as nothing sets the clock",
        says: "The machine takes the versions an administrator pushes, so its velocity brake keeps \
               a ledger of what each version did on the ESP ([decision \
               0097](../decisions/0097-the-velocity-brake.md)), and its keeper takes away every \
               hour what is past the security evidence's period (`retention.security_evidence`, \
               [decision 0160](../decisions/0160-three-retention-classes.md)). It takes an entry \
               away only where authenticated time says it is past the period: the wall clock set \
               by the time service from a source that proved itself, then and now ([decision \
               0207](../decisions/0207-the-time-service.md)). Nothing this machine reaches can set \
               its clock -- no time server it reaches, and no hypervisor's clock -- so no such \
               time ever comes, and the ESP keeps every entry of the ledger without end.",
        matters: "A wall clock nobody authenticated can be set ahead by whoever reaches the \
                  firmware or root, and a keeper that believed it would take away the evidence an \
                  attacker most wants gone. So the keeper keeps it, and says so at every round \
                  without failing its unit. The cost is room on the ESP: about 68 KiB for each \
                  tile of 256 entries, an entry for each act a version does and each epoch, \
                  against an ESP of 1 GiB. And the ledger names the administrators who acted for \
                  as long as it is kept, beyond the period the project set for its security \
                  evidence.",
        remedy: "Let the machine reach a time server -- one of the project's machines that serves \
                 time on a network it is on, or the world's over its uplink -- or run it as a \
                 virtual machine whose hypervisor's clock it reads. Where it must stay without \
                 one, acknowledge the warning with that reason: its ledger then stays until \
                 somebody empties the ESP.";

    /// The project keeps its security evidence -- the journal, incidents,
    /// containment acts, the audit trail -- fewer days than atomos
    /// recommends, the ninety of the BSI's minimum standard for logging
    /// (decision 0160): the period is the project's choice (Q-518, decision
    /// 0100), a works council's among the reasons, and a shorter one a
    /// weakening it acknowledges with why.
    SECURITY_EVIDENCE_KEPT_SHORT = "security-evidence-kept-short", Security, Held(Low), Configuration, None,
        "The project keeps its security evidence for fewer days than recommended",
        says: "The project's `retention` writes how long its security evidence is kept -- the \
               journal of every machine, incidents, containment acts, the audit trail of \
               administrators' acts and the ledgers' records ([decision \
               0160](../decisions/0160-three-retention-classes.md)) -- and writes fewer days than \
               the ninety atomos recommends. The period is the project's choice (Q-518, [decision \
               0100](../decisions/0100-no-implicit-choices.md)): the owner made every period the \
               project's to set, because works councils differ. A shorter one is a weakening the \
               project states, as leaving a threat feed out is, and every machine of the project \
               raises it at the project's line until the project's `acknowledge` names it with \
               the reason.",
        matters: "An attack is commonly found weeks after it began. The journal that would show \
                  how it began, which account it used and what it reached is gone by then if it \
                  is kept for less: the BSI's minimum standard for logging and detecting cyber \
                  attacks (version 2.1, 2024) asks that what detection needs be kept for ninety \
                  days, which is why atomos recommends them. A machine's journal is its security \
                  evidence, so a shorter period shortens it on every machine of the project at \
                  once.\n\nThe hub's copies of the journal are not shortened by it yet: until the \
                  hub's thinning ages each dataset by its class ([roadmap \
                  M10.12](../planning/roadmap.md)), it keeps a journal's copy for the backups' \
                  period, `retention.backups`. Where that is longer, this warning says so on every \
                  machine the hub pulls, with the days, so that a works agreement is not believed \
                  kept where it is not, and the backups' days are among the facts it is \
                  acknowledged by: an acknowledgement given while the hub kept no longer lapses \
                  once it keeps longer. A security evidence of ninety days or more raises no \
                  warning, and nothing says the hub keeps its copies longer until M10.12 lands.",
        remedy: "Keep the security evidence for ninety days or longer. Where a works agreement or \
                 another duty sets a shorter period, write that period and acknowledge the \
                 warning in the project's file with the agreement as the reason; a period written \
                 anew is asked anew, the backups' too where the hub keeps them longer. Write the \
                 backups' period no longer than the agreement allows, or acknowledge knowing \
                 it:\n\n```yaml\nretention:\n  security_evidence: 30d  # the works agreement of \
                 2026: thirty days\nacknowledge:\n  - warning: security-evidence-kept-short\n    \
                 digest: <the digest its refusal says>\n    because: the works agreement of 2026 \
                 keeps the journal for thirty days\n```";

    /// Something the internet reaches that has no business there: SSH, a
    /// database, a resolver, a clock, DHCP, administration (Q-336).
    REACHED_FROM_THE_INTERNET = "reached-from-the-internet", Security, Held(Critical), Configuration,
        Some("thing the internet reaches -- `ssh`, `updates`, or a service, `service web`"),
        "The internet reaches something that has no business there",
        says: "The network marked `internet: exposed` is named in a `reachable_from` like any \
               other network (Q-336), and what it opens is one of the things a public network has \
               no business reaching. It is said once for each thing reached, naming the line, and \
               each is a finding of its own, whose subject is what is reached:\n\n- SSH, by \
               `ssh.reachable_from` -- the subject `ssh`;\n- the receiver of the versions an \
               administrator pushes, by `updates.reachable_from` -- never derived onto such a \
               network ([decision \
               0098](../decisions/0098-versions-pushed-without-a-management-server.md)) -- the \
               subject `updates`;\n- a service that speaks what has no business there by [its \
               protocol's judgement](../schema/protocols.md) -- DNS, DHCP, a clock, a database or \
               a cache, an administration interface such as SSH or a remote desktop, Windows's \
               sharing, SNMP, Telnet -- or what nobody has judged, software the catalogue does not \
               describe (`tcp/7777`) -- the subject `service` and the service's name, `service \
               web` say, never taken for `ssh` or `updates` whatever the service is called.\n\nA \
               service is one finding, however many such protocols it speaks: one root cause, one \
               finding (Q-617). The finding lists every such protocol, each with its ports, its \
               line and why it has no business there, and is said at the \
               first:\n\n```text\nwarning[reached-from-the-internet]: the service \"web\" speaks \
               to the internet what has no business there (services.speaks) -- redis on tcp/6379 \
               (line 12): a database, against which the internet's scanners try every password and \
               every flaw anybody has found; memcache on tcp/11211 and udp/11211 (line 12): a \
               cache, which the internet uses to amplify floods at others with forged \
               questions\n```\n\nIts facts are the protocols it is judged by, each once and in \
               order of their names, never a port number: `speaks: postgresql, redis` say, whether \
               PostgreSQL listens on 5432 or on 15432; software the catalogue does not describe by \
               its transport and port, `speaks: udp/27015`. A protocol added that has no business \
               there adds no finding; it changes the one finding's facts, and so its \
               [digest](README.md#acknowledging-a-finding): an acknowledgement that names the \
               digest lapses, and the finding holds again until it is acknowledged for what the \
               service speaks now (Q-479). A second service that speaks such a protocol is a \
               finding of its own.\n\nThe judgement is the protocol's, wherever it listens: a \
               database moved to port 443 is a database, and HTTPS on 5432 is HTTPS. A public \
               service that belongs on the internet -- HTTPS, mail -- is said nowhere: it is an \
               ordinary setting.",
        matters: "Each of these is what the internet's scanners ask for first, or what it uses \
                  against somebody else: an open resolver, clock or cache answers a forged \
                  question with a far larger answer, at whoever the question claimed to come from. \
                  An administration port or a database invites every password and every flaw \
                  anybody has found in it, and a clock or DHCP that answers strangers lets them \
                  set what the machine's own network believes. What nobody has judged is held for \
                  the doubt (Q-479): atomos cannot know whether a protocol it does not know \
                  belongs there. Every opening is still counted per sender (\u{a7}12), and from \
                  the internet a sender is counted by the /64 it is in.\n\nSSH costs one thing \
                  more there. No list the machine fills itself -- a threat feed's, a country's -- \
                  may close the administrators' way in, so that no feed that lists an \
                  administrator's address can lock them out (the owner's A-8 (a); [decision \
                  0309](../decisions/0309-the-ruleset-proved-from-its-text.md)). Where SSH is \
                  reached from the internet, an address on a feed's drop list therefore reaches \
                  sshd as any other does, held by keys alone -- password logins are off -- and by \
                  the per-client limit of new connections.",
        example: {
            shows: "A web server whose pages the internet reaches, an ordinary public service said nowhere, and whose console on 9090, an administration interface, holds the build until it is acknowledged.",
            listing: "docs/listings/refused/public/web.atomos.yaml",
            said: "? failed
Validate docs/listings/refused/public/web.atomos.yaml \u{b7} 6 steps
 \u{2713} [1/6] Read configuration and resolve variables                                             [..] s
   [2/6] Check schema and coherence                                               failed after [..] s
error[finding-not-acknowledged]: docs/listings/refused/public/web.atomos.yaml: warning[reached-from-the-internet] holds the build until it is acknowledged
 --> docs/listings/refused/public/web.atomos.yaml, line 20, services.speaks
  = the service \"console\" speaks to the internet what has no business there (services.speaks) -- administration/9090 on tcp/9090 (line 20): an administration interface, the first thing every scanner tries -- a WireGuard access keeps it off the internet altogether
  = severity: high -- what is at stake on the machine, against its project's scale
  = mend it, or acknowledge it in the machine's file, with why it is right anyway:
      acknowledge:
        - warning: reached-from-the-internet
          subject: service console
          digest: 359151ade0142cf68cb33729245e29753610f0297aba0bf6357a2f58499758aa
          because: <why it is right anyway>
...
error: refused: 3 refusals above, each of them to mend
note: what each means and what to do: https://atomos.ts13.de/manual/reference/warnings/<id>.html, for finding-not-acknowledged, reached-from-the-internet, application-without-tests
",
        },
        remedy: "Reach it through a WireGuard access instead: the device elsewhere joins the \
                 network the service answers on, and the internet reaches nothing but the access. \
                 Where it has to be public -- a resolver one runs for others, a machine \
                 administered from wherever its owner is, a game server -- acknowledge the warning \
                 with what it is for, naming what is reached; one acknowledgement answers that one \
                 thing alone -- a service as `service <name>`, for every protocol it is judged by. \
                 Software the catalogue does not describe, but whose protocol it does, says that \
                 protocol instead, and is judged by it:\n\n```yaml\nacknowledge:\n  - warning: \
                 reached-from-the-internet\n    subject: ssh\n    digest: <the digest its refusal \
                 says>\n    because: the machine is administered from wherever its owner is, by \
                 key alone\n  - warning: reached-from-the-internet\n    subject: service \
                 game\n    digest: <the digest its refusal says>\n    because: a game server, \
                 public by design; its protocol has no row in the catalogue\n```\n\nThe `digest` \
                 is the one the refusal says to copy, of the finding's facts -- for a service, the \
                 protocols it speaks to the internet that have no business there: the \
                 acknowledgement accepts them as they are and no others, wherever they listen, and \
                 lapses the day such a protocol is added to the service or taken from it.";

    /// `external: true`: a pool whose members may be on a disk anybody can
    /// take out, carry away, or put a copy in place of (Q-370).
    POOL_ON_EXTERNAL_DISKS = "pool-on-external-disks", Security, Held(Medium), Configuration, Some("pool"),
        "A pool's disks may be ones anybody can take out",
        says: "A pool says `external: true`: the machine takes a member of it on a disk anybody \
               can put in or take out -- USB, an MMC or SD card, Thunderbolt, FireWire, a disk the \
               kernel calls removable -- where the list of members on its ESP names it. It is said \
               once for each such pool, naming it, and held on every machine that writes it, \
               encrypted or not.",
        matters: "Without the field the machine refuses such a member, whatever the list says \
                  (Q-370): the list is on the ESP, which nothing signs, and the pool's field is in \
                  the image, which the UKI's signature covers. With it two things are open to \
                  whoever stands at the machine:\n\n- **A member carried away.** A disk on USB is \
                  taken out in a second, and with it everything the pool keeps -- readable \
                  anywhere, unless the pool is encrypted, whose key the vault derives and no disk \
                  holds.\n- **A copy put in its place.** Whoever can write the ESP as well can \
                  list a stick of their own as the member, and the machine creates or imports the \
                  pool on it. On an encrypted pool what they put in lacks the key, and opens \
                  nothing; on a plain one the machine writes its data to their \
                  stick.\n\nEncryption closes what is read and what is written, and leaves the \
                  disk as easy to take: what the pool kept goes with it.\n\nThe common case is a \
                  machine whose only disk is a stick or a card. Whether nobody can take that disk \
                  out of it is for the acknowledgement to say.",
        remedy: "Put the pool on a disk fixed in the machine and drop `external`. Where it is on a \
                 disk that can be taken out on purpose, encrypt it -- its key in the vault, which \
                 a TPM opens on an installation where nothing says otherwise -- and acknowledge \
                 the warning with the reason, naming the pool:\n\n```yaml\npools:\n  - name: \
                 data\n    disks: 1\n    external: true\n    encrypted: true\nacknowledge:\n  - \
                 warning: pool-on-external-disks\n    subject: data\n    digest: <the digest its \
                 refusal says>\n    because: the mini PC has one disk, an SD card, and stands in a \
                 locked rack\n```";

    /// A server the project's machines ask, or a site they serve, named
    /// in `cryptographic_exceptions` for an older key exchange or TLS 1.2
    /// (decision 0066 as amended, D-20261227-2253-12, Q-412): what is sent
    /// over it can be read once a quantum computer breaks the classical
    /// curve, by whoever recorded it.
    OLDER_CRYPTOGRAPHY_EXCEPTED = "older-cryptography-excepted", Security, Held(Medium), Configuration, Some("server or site, by its name -- `s3.storage.example.net`"),
        "A server or a site is let in without a post-quantum key exchange",
        says: "The project's file names a server in `cryptographic_exceptions` that its machines \
               ask (`server:`), or a site they serve (`served:`), with what it allows there:\n\n- \
               `classical_key_agreement`: the key is agreed in a classical group -- X25519, P-384 \
               or P-256 -- after the post-quantum ones, under TLS 1.3 and its 256-bit suites;\n- \
               `tls_1_2`: TLS 1.2 as well, its key agreed by ECDHE in one of those groups under a \
               256-bit AEAD suite, for a server that speaks nothing newer -- a server's alone: no \
               server of atomos's speaks TLS 1.2, so a site's is refused.\n\nEverything else is \
               asked as atomos asks: the highest post-quantum exchange, SecP384r1MLKEM1024, \
               between atomos's machines alone; towards the outside that one and X25519MLKEM768 \
               (decision 0066 as amended by D-20261227-1555-8). An exception names one host, by \
               its name in lower case or -- a device reached by its address -- its IPv4 address, \
               never a wildcard, a network, a machine or every server; and every machine of the \
               project applies it, to that host alone (D-20261227-2253-12, Q-412).\n\nAn exception \
               is what a person adds for a system of their own or of their choice -- a printer, a \
               foreign S3, a provider they have an account with. What atomos itself fetches is no \
               exception and needs none: the servers it approves below the strict exchange, each \
               with what it fetches there and why -- the sources of a build at GitHub, GNU, GnuPG, \
               MPFR and SourceForge, the registries' images, one threat feed, Let's Encrypt -- are \
               constants of the product ([what atomos \
               approves](../downloads.md#what-atomos-approves-below-the-strict-key-exchange)), and \
               time servers are asked at their category's own minimum, the classical groups after \
               the post-quantum ones, which no exception changes (the owner's answer of 2026-12-29 \
               to he-1). An exception naming either is refused, as it would let in nothing.",
        matters: "A key agreed without a post-quantum exchange holds only until a quantum computer \
                  breaks the classical curve. Whoever records the connection today -- anybody on \
                  the way: the network, the provider, every router between -- keeps it, and reads \
                  everything that was sent over it then, years from now: \"harvest now, decrypt \
                  later\". TLS 1.2 also shows the certificates and more of the handshake to \
                  everybody on the way.\n\nWithout the exception the connection is refused, and \
                  the refusal names the server, what it offered and the field to write: nothing \
                  falls back to an older exchange by itself. A build's own fetches -- the \
                  registries, archives and downloads its recipes name, beyond those atomos \
                  approves -- are made as the machine that builds, never as the project being \
                  built: a refusal of one names the line to write in that machine's \
                  `/etc/atomos/cryptographic-exceptions`, which on an atomos machine its own \
                  project declares and acknowledges here.",
        remedy: "Ask the server's operator for a post-quantum key exchange -- X25519MLKEM768 is \
                 enough towards a server of the world's -- or take another server of the same \
                 trust that has one. Where none can be had yet, name that server alone and \
                 acknowledge it, with what you know:\n\n```yaml\ncryptographic_exceptions:\n  - \
                 server: s3.storage.example.net\n    allows: \
                 classical_key_agreement\nacknowledge:\n  - warning: \
                 older-cryptography-excepted\n    subject: s3.storage.example.net\n    digest: \
                 <the digest its refusal says>\n    because: the offsite store's S3 has no \
                 post-quantum exchange yet; what we send it is sealed before it \
                 leaves\n    expires: 2027-06-30\n```\n\nAn acknowledgement of it answers for a \
                 year at the most (Q-412): it names its last day, `expires:`, no more than 365 \
                 days ahead. Without one, or with a later day, the finding holds and the build is \
                 refused, saying the latest day to write; after its last day the exception is \
                 reviewed again -- the server asked once more whether it has a post-quantum \
                 exchange by now -- and acknowledged anew, or the build is refused.\n\nA site the \
                 project serves is named the same way, `served:` and the name its visitors ask for \
                 -- the name its certificate is for -- where devices that have no post-quantum \
                 exchange -- an NTS client of a network's devices -- must still be served. The \
                 servers of atomos's that serve the outside read it; today that is the clock's NTS \
                 key exchange (`atomos-time serve`), which speaks TLS 1.3 alone (RFC 8915 section \
                 3), so a site allows `classical_key_agreement` alone. The server reads each \
                 visitor's hello for the name it asks for (TLS's `server_name`) and serves it by \
                 that site's exception: a certificate for the sites of several networks serves the \
                 devices of one by its own exception and the others strictly, and a refusal names \
                 the site the visitor asked for. A visitor that asks for no name of the \
                 certificate's is a visitor of its first. Every other server of atomos's reads \
                 none: its refusal says so, and names no field.";

    /// `dns.dnssec: false`: answers passed on unchecked (Q-151, Q-220).
    DNS_WITHOUT_DNSSEC = "dns-without-dnssec", Security, Held(Low), Configuration, None,
        "Names are passed on without their signatures checked",
        says: "The machine runs the resolver for the networks it serves, and the configuration \
               turns its checking off: `dns.dnssec: false`. A weakening the file writes, it is \
               held on every machine that writes it.",
        matters: "Without the check, the resolver passes on whatever answer reaches it first. \
                  Anybody who can answer in the upstream resolver's place -- a network on the way, \
                  a resolver that lies, a poisoned cache -- hands this machine and every client it \
                  serves a forged address for a name, as if it were the true one: a bank's, an \
                  update server's, the vault's provider's. With the check, an answer for a signed \
                  name that does not carry its zone's signature is refused before anybody sees it \
                  ([Q-151](../QUESTIONS.md#settled), the [owner's \
                  line](../../CONTRIBUTING.md#forbidden-or-warned)).\n\nA client that checks for \
                  itself is not protected by this machine either way; most do not.",
        remedy: "Find what the checking broke -- a resolver upstream that strips the signatures, a \
                 name whose zone is signed wrongly -- and fix it there, then drop `dnssec: false`. \
                 Where that cannot be had, acknowledge the warning with that reason in the \
                 configuration.";

    /// `dns.tls_name: none`: the resolvers upstream asked in the clear, on
    /// port 53, where anybody on the way reads and changes every question
    /// and answer (M3.55, Q-518).
    DNS_IN_THE_CLEAR = "dns-in-the-clear", Security, Held(Medium), Configuration, None,
        "The resolvers upstream are asked in the clear",
        says: "The machine's file writes `dns.tls_name: none`: every question its resolver \
               forwards goes to the resolvers in `dns.upstream` on port 53, unencrypted (RFC \
               1035), rather than over TLS on port 853 (RFC 7858).\n\nNothing else asks in the \
               clear. Over TLS is atomos's standard: where every resolver `dns.upstream` names is \
               one atomos knows -- Quad9's, Cloudflare's, Google's -- the name their certificates \
               prove follows from their addresses; for any other resolver the file writes that \
               name, or `validate` refuses it ([M3.55](../planning/roadmap.md), decision 0100). A \
               file that writes `tls_name: none` weakens the machine on purpose, and is held on \
               every machine that writes it, as [`dns-without-dnssec`](dns-without-dnssec.md) is.",
        matters: "A question in the clear is read by everybody on the way: the network it leaves \
                  by, the access provider, every router between. Together the questions say which \
                  sites every client of the machine visits, and when. And an answer in the clear \
                  can be changed on the way: whoever answers first, in the resolvers' place, is \
                  believed for every name whose zone is not signed -- DNSSEC protects the signed \
                  ones alone, and most are not.\n\nOver TLS the resolver proves the name it is \
                  asked under, and nobody between reads or changes a question or its answer.",
        remedy: "Ask resolvers that answer over TLS, and drop `tls_name: none`: name the ones \
                 atomos knows, or write the name your own resolvers prove. Where only a resolver \
                 in the clear can be had -- a provider's network that forwards nothing else, a \
                 resolver inside a network you trust as a whole -- acknowledge the warning with \
                 that reason:\n\n```yaml\ndns:\n  upstream: [192.0.2.53, 192.0.2.54]\n  tls_name: \
                 none\nacknowledge:\n  - warning: dns-in-the-clear\n    digest: <the digest its \
                 refusal says>\n    because: the plant's network lets no question out but to its \
                 own resolvers, on port 53\n```";

    /// `networks.pppoe.authentication: pap`: PAP admitted beside CHAP, so
    /// that the session sends its password in the clear to whoever answers
    /// the line's discovery first, where the concentrator insists on PAP
    /// (A-7, Q-547's answer) -- once for the network.
    PPPOE_PASSWORD_IN_THE_CLEAR = atomos_network_plan::PAP_ACKNOWLEDGEMENT, Security, Held(Medium), Configuration, Some("network"),
        "A PPPoE session may send its password in the clear",
        says: "A network's `pppoe` block writes `authentication: pap`: its session admits PAP (RFC \
               1334) beside CHAP with MD5 (RFC 1994), so that wherever the provider's access \
               concentrator insists on PAP, the session sends the account's password over the line \
               in the clear. It is said at the session's `authentication`, naming the network, \
               once for the network.\n\nLeft out, a session proves itself by CHAP alone, atomos's \
               standard (A-7, the owner's decision of 2026-12-18), and `authentication: chap` is \
               refused as the standard written. MS-CHAPv1 and EAP are never admitted (M4.29, the \
               cryptography standard of 2026-12-13), and MS-CHAPv2 is not either until a provider \
               that needs it is named ([Q-547](../QUESTIONS.md#settled)'s answer): each is refused \
               at its line.",
        matters: "PPPoE's discovery is not authenticated (RFC 2516): whoever answers the line's \
                  PADI first is the session's concentrator. On a line others share -- a building's \
                  network, a provider's access network a device on it reaches, a cable to a modem \
                  anybody can unplug -- that may be a device that only asks for PAP and keeps what \
                  it is sent. With PAP the password itself crosses the line, and whoever reads it \
                  logs in as this machine's account wherever the provider takes it. With CHAP only \
                  an answer to a random challenge does, and the password stays with the machine. \
                  The provider's own PAP leaves the password readable to everything between the \
                  line and its concentrator.\n\n`pap` is written, and so it is a weakening the \
                  file chose ([decision 0100](../decisions/0100-no-implicit-choices.md)), held \
                  until the configuration says why.",
        remedy: "Leave `authentication` out: nearly every provider's concentrator takes CHAP. \
                 Where the provider's takes PAP alone -- its documentation says so, or the session \
                 never comes up and its provider confirms PAP is all it takes -- acknowledge the \
                 warning in the configuration, naming the network, with the \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: \
                 pppoe-password-in-the-clear\n    subject: fibre\n    digest: \
                 1064f2d310109cb70d50fd4d5c1e729bbe59464b56b2eca61a27a45b5b59a049\n    because: \
                 the fibre provider's concentrator takes PAP alone, and its line is its \
                 own\n```\n\nWith PAP admitted, NetworkManager's pppd, which dials every session \
                 today, agrees to PAP as soon as the concentrator asks for it, even one that would \
                 take CHAP; atomos's own client, once it replaces pppd, declines PAP once and \
                 suggests CHAP, so that a concentrator that takes either gets CHAP. The [internet \
                 uplinks](../../manual/src/foundations/networking/internet-uplinks.md) page \
                 compares the two.";

    /// A free feed of the catalogue the project's `threats` leaves out where
    /// a machine of it would take it -- or `threats: []` -- so that the
    /// resolver refuses, or the firewall drops, less than it could (Q-496,
    /// Q-518, decision 0100).
    THREAT_FEED_LEFT_OUT = "threat-feed-left-out", Security, Held(Low), Configuration, None,
        "A free threat feed is left out of the project's threats",
        says: "The project's `threats` lists the threat feeds its machines take ([decisions \
               0089](../decisions/0089-dns-threat-feeds.md) and \
               [0092](../decisions/0092-ip-reputation-and-country-narrowing.md), decision 0100): a \
               resolver that asks upstream refuses the names the feeds of names list, and a \
               machine a route crosses drops the addresses and networks the feeds of addresses \
               list. The list leaves out a feed free for any use that such a machine of the \
               project would take -- or is written empty, `threats: []`, and leaves out every \
               one.\n\nThe feeds abuse.ch publishes under a key -- URLhaus and ThreatFox -- are \
               not free for every use: a project takes them where its terms allow, by naming them \
               with the vault entry of the key, and leaving them out is no weakening.\n\nLeaving a \
               free feed out is a risk accepted, as a MAC authentication bypass is ([decision \
               0085](../decisions/0085-atomos-as-a-switch.md)): every machine of the project that \
               would take the feed raises it until the project's `acknowledge` names it with the \
               reason.",
        matters: "The feeds are the one place where a connection to a known botnet controller, a \
                  phishing site or a malware download is refused for every device of a network at \
                  once -- the printer and the camera as much as the laptop. Without them each \
                  device is on its own.\n\nThe protection is narrow by design: security lists, \
                  which atomos recommends -- any other category is to be opt-in and never \
                  recommended (Q-569) --; every version held to bounds before it replaces the \
                  last, a version withdrawn rather than kept past belief, and the names atomos \
                  needs never refused. A name it refuses wrongly is let through by an allowance, \
                  for the clients that need it, with the reason -- the project's `allowances`, the \
                  one place a name is let through. `atomos dns why <name>` says which feed refuses \
                  a name and the lines that let it through.",
        remedy: "Let through what a feed refuses wrongly, and add the feed to `threats`. Where a \
                 feed has to stay out -- a network whose resolver is somebody else's filter \
                 already, an emergency while a feed is wrong -- acknowledge the warning in the \
                 project's file with that reason, and take the acknowledgement out once the reason \
                 is gone:\n\n```yaml\nthreats:\n  - feed: feodo  # abuse.ch Feodo Tracker, CC0: \
                 the addresses of botnets' command-and-control servers\nacknowledge:\n  - warning: \
                 threat-feed-left-out\n    digest: <the digest its refusal says>\n    because: the \
                 plant's network filters names upstream already, at its own resolver\n```";

    /// The project's security receiver (`telemetry.security`), which keeps
    /// the security events it is sent by its own rules: the project's
    /// `retention` does not reach it, and what it keeps may outlive the
    /// period of their class (decisions 0160 and 0356).
    RECEIVER_OUTSIDE_RETENTION = "receiver-outside-retention", Security, Held(Low), Configuration, None,
        "The security receiver keeps what it is sent beyond the project's retention",
        says: "The project names a security receiver, `telemetry.security`, and every machine \
               that ships its journal sends it its security events: the entries atomos classes as \
               the Open Cybersecurity Schema Framework does -- a person logged on, a session \
               ended, an authentication that failed -- each with its OCSF class \
               ([`telemetry`](../modules/telemetry.md#the-security-receiver); [decision \
               0356](../decisions/0356-security-events-classed-by-ocsf-over-otlp.md), the owner's \
               answer Q6 (a)). Such a receiver is a system of its own -- a security information \
               and event management system (SIEM) -- which keeps what it is sent by its own \
               rules.\n\nThose events are **security evidence**, one of the project's three \
               classes of data ([decision 0160](../decisions/0160-three-retention-classes.md)), \
               which the project keeps for its `retention.security_evidence`. atomos sets that \
               period where it keeps the data -- a machine's journal, and the project's own \
               stores, which the journal's receiver is (decision 0122) -- and cannot set it where \
               another system keeps it: the receiver may keep the events longer, a person's \
               account names and logons among them. The warning names the receiver and the \
               period.",
        matters: "Decision 0160's rule is that nothing keeps data longer than its class's period, \
                  because the period is what the project agreed -- with its works council, under \
                  data protection's storage limitation (GDPR Art. 5(1)(e)). A consumer atomos \
                  builds that would outlive its class is refused (`retention-outlived`); a \
                  receiver outside the project's control is neither refused nor silent: the \
                  project says, once, that it knows, and why the receiver's own retention is \
                  right.\n\nThe finding is raised for the receiver and the period together: an \
                  acknowledgement answers those, and lapses when either changes.",
        remedy: "Set the receiver's own retention to the period the warning names -- or the one \
                 the project's agreement allows the SIEM -- and acknowledge the warning with that \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: receiver-outside-retention\n    \
                 digest: <the digest validate says>\n    because: the SIEM keeps security events \
                 for 90 days, as our works agreement sets\n```\n\nWhere the project needs no \
                 system beside its own stores, take `telemetry.security` out: the journal's \
                 receiver is sent every security event already, with its OCSF class.";

    /// What the machine keeps that a pool is declared for -- Kea's leases,
    /// the DNS threat feeds' zones, its people's homes -- in memory, on a
    /// machine with no pool, and lost at every start (decision 0094,
    /// D-20261229-1348). With the homes the person records lie in memory
    /// too, so every sign-in after a start is a person's first on the
    /// machine: a person of Identity signs in only while Identity is in
    /// reach (D-20261231-0841-3), and a local person's record is made anew
    /// at their next sign-in.
    STATE_IN_MEMORY = "state-in-memory", Security, Held(Low), Configuration, None,
        "What the machine keeps is in memory, and lost at every reboot",
        says: "The machine has no pool, so every place its services keep state in is in the \
               writable layer, in memory, and is gone at the next start ([decision \
               0094](../decisions/0094-one-state-model.md)) -- and so is every home of the people \
               its desktop is for. The build says so as a decision too. The warning is raised \
               where a place's loss leaves somebody unprotected, or where the machine has a \
               desktop, and names each place the machine has and each home, with what is \
               lost:\n\n- **Kea's leases**, where the machine hands addresses out: after a reboot \
               Kea knows no lease it handed out, and may hand an address a client still holds to \
               another. RFC 2131 has a DHCP server keep \"a database of allocated addresses and \
               leases in local permanent storage\" (section 4, its opening) and commit each \
               binding \"to persistent storage\" before it acknowledges it (section 3.1, step 4) \
               for exactly this reason. How long the harm lasts follows from how atomos \
               configures Kea, and is read from that configuration, not measured -- Kea probes no \
               address before it offers it (RFC 2131 has a server probe a reused address, section \
               2.2 and section 3.1, step 2; Kea does so only through a hook atomos does not \
               load), so a client that asks may be handed a held address at once. Both may then \
               use it until its holder next renews, at half its lease: up to six hours after the \
               reboot, the lease being twelve hours. Renewing, the holder is refused the address, \
               now another's, and asks for a new one. A client that probes an address before it \
               uses it, as RFC 5227 has a host do, finds the holder, declines the address and \
               asks again some ten seconds later; one that does not takes it, and the two \
               clients' connections break wherever the network's devices follow whichever of them \
               spoke last.\n- **The threat feeds' zones and lists**, where the machine runs \
               threat protection ([decision 0089](../decisions/0089-dns-threat-feeds.md), \
               [decision 0092](../decisions/0092-ip-reputation-and-country-narrowing.md)): after \
               a reboot the resolver refuses nothing a feed lists, and the firewall drops nothing \
               a list names, until the first fetch succeeds -- and nothing at all while a feed's \
               server is unreachable or limits its rate, although a version was believed for days \
               before.\n- **The keys of the scanners a person confirmed**, where the machine runs \
               the scan service ([decision \
               0224](../decisions/0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md)) -- \
               a desktop, once the Desktop root takes it, which it does not until the service's \
               reach is held to the scanners a browse found (roadmap M22.130): after a reboot a \
               scanner whose key changed since it was confirmed is no longer refused as changed, \
               but shown as one nobody confirmed, and its person is asked to confirm every \
               scanner again at every start -- and learns to confirm whatever key is shown.\n- \
               **The timers' records**, on every machine (roadmap M24.61): systemd keeps when \
               each persistent calendar timer last fired in `/var/lib/systemd/timers`, and with \
               no record a timer waits for its next moment -- a run missed while the machine was \
               off or restarting is not made up. Its loss leaves nobody unprotected, only the \
               machine's upkeep behind -- on a machine without a pool, the memory controllers' \
               daily check -- so it is named here where another place raises the warning, and \
               said as the build's decision on every machine without a pool, but it never raises \
               the warning alone.\n- **The home of each person the desktop is for** \
               (`desktop.users`), named by their account -- `the home of ada`, at `/home/ada`: \
               everything they save there, their files, their settings, their browser's profile, \
               is lost at every start, and while the machine runs it shares the writable layer's \
               half of the memory (`atomos.upper_size`) with everything else the machine writes. \
               The person records lie in memory with the homes (`/var/lib/atomos-persons`), so \
               every sign-in after a start is a person's first on the machine: a person of \
               Identity signs in only while Identity is in reach (D-20261231-0841-3), and a local \
               person's record is made anew at their next sign-in. A person's home lies on a pool \
               (D-20261229-1348), and on a machine without one it has nowhere else to lie. A home \
               is no place of the model: on a pool it lies in a dataset of the pool at the home \
               or above it. An account that logs in to a machine without a desktop -- an \
               administrator's on a router or a server -- begins anew at every start as well, \
               which the build's persistence decision says of everything written, and is not \
               named here.\n\nWhat a service makes again at its next start is no place, on any \
               machine. Nor is a place whose loss leaves nobody unprotected one this warning \
               names: **the last time the clock was known synchronised**, which the time service \
               keeps in `/var/lib/systemd/timesync` and raises the clock to as it starts \
               ([`time`](../modules/time.md#the-clock-at-start)), is a place of the model that \
               nothing waits for (decision 0094, amended 2026-12-22). In memory, a machine whose \
               real-time clock lost the time starts at its image's date rather than at the time \
               it last knew, until a time server answers -- and the time service sets the clock \
               from servers that prove who they are either way. The build says it among its \
               decisions, and does not warn of it. Said once, naming every place.",
        matters: "The loss is silent. A router reboots after a power cut, and nothing says that \
                  its clients may now be handed one another's addresses, or that the threat \
                  protection its users rely on is off until the network comes back. A laptop is \
                  switched off at the end of the day, and nothing says that the document its \
                  person saved is gone in the morning -- validate passed, and only one row among \
                  the decisions said that nothing outlives a boot.\n\nA desktop without a pool is \
                  warned of, never refused (D-20261231-0841-2, the coordinator's ruling of \
                  2026-12-31 by the owner's general rule Q-172: a configuration without \
                  persistence that makes no sense is warned of, not refused): its homes in memory \
                  hold the build until it is acknowledged.\n\nIt is a security finding, and so it \
                  stops `validate` and `build` until it is fixed or acknowledged (the owner's \
                  rule of 2026-12-16), wherever it is raised: it is raised only for places a pool \
                  is declared for (`state::Loss::Holding`) and for a desktop's homes, never for \
                  the timers' records alone.\n\n### What an acknowledgement answers\n\nThe \
                  warning's facts -- what its [digest](README.md#acknowledging-a-finding) is \
                  taken over -- are the places a pool is declared for that the machine has, and \
                  the homes, by name and nothing else: `in memory: Kea's leases` on a router that \
                  hands addresses out and runs no threat protection, `in memory: the home of ada` \
                  on ada's laptop. A place of upkeep -- the timers' records today, and any place \
                  of upkeep the model gains later -- is named in the warning's text but is none \
                  of its facts, so the model gaining one leaves every acknowledgement standing. \
                  The machine gaining a place a pool is declared for -- threat protection \
                  switched on where only leases were acknowledged -- changes the facts, and the \
                  acknowledgement answers them no more: `validate` names the digest to write for \
                  the new facts. So does a person added to the desktop: each home is acknowledged \
                  by name.",
        remedy: "Give the machine a pool: each place is then kept on the first one, in a dataset \
                 of its own -- `<pool>/atomos-kea` at `/var/lib/kea`, `<pool>/atomos-feeds` at \
                 `/var/lib/atomos-feeds`, `<pool>/atomos-scand` at `/var/lib/atomos-scand`, \
                 `<pool>/atomos-timers` at `/var/lib/systemd/timers` -- and outlives every \
                 reboot, which a claim of its own holds (`state:outlived<path>`): of Kea's, that \
                 every lease still to run before the reboot is there after it, the same address \
                 held by the same card, read from Kea's files as Kea reads them back. A person's \
                 home lies in a dataset of the pool at the home or above it -- one at `/home` \
                 holds every home ([`pools`](../schema/README.md)). Where the machine is meant to \
                 begin every start afresh -- a test bench whose clients go with it, a router \
                 whose clients hold static addresses, a desk whose person confirms a scanner \
                 again after a start, a classroom's or a lending laptop that starts clean for its \
                 next person -- acknowledge the warning with why.";

    /// The archive could not be asked, and the packages are as of its last
    /// answer (decision 0034).
    ARCHIVE_NOT_ASKED = "archive-not-asked", Security, Operational, Operation, None,
        "The archive could not be asked: security updates since may be missing",
        says: "The build could not reach Debian's archive, and took the steps that install \
               packages from the cache, as of the archive's last answer on this machine.\n\nIt is \
               never acknowledged: it is about one build, not about the configuration.",
        matters: "Packages are installed as the archive's signed indexes named them on that day \
                  ([decision 0034](../decisions/0034-apt-reaches-no-network.md)). Security updates \
                  Debian published since are not in this image.",
        remedy: "Build again once the archive can be reached -- the warning says why it could not \
                 -- or with `--fresh` to install today's packages. It is never acknowledged: an \
                 acknowledgement answers what the configuration describes, and this is about one \
                 build; the build's record keeps it.";

    /// The archive could not be asked and never was on this machine.
    ARCHIVE_NEVER_ANSWERED = "archive-never-answered", Security, Operational, Operation, None,
        "The archive has never answered on this machine",
        says: "The build could not reach Debian's archive, and the archive has never answered on \
               this machine.\n\nIt is never acknowledged: it is about one build, not about the \
               configuration.",
        matters: "There is no verified index to install packages from, so no step that installs \
                  packages can run, nor come from the cache.",
        remedy: "Make the archive reachable from the build machine -- the warning says why it was \
                 not -- and build again.";

    /// A cached step installed packages, and nothing said where from.
    PACKAGES_NOT_CHECKED = "packages-not-checked", Security, Operational, Operation, None,
        "Packages from the cache were not checked against the archive",
        says: "A step that installs packages was taken from the cache, and no module said what it \
               installs from, so whether the archive changed since was not asked.\n\nIt is never \
               acknowledged: it is about one build, not about the configuration.",
        matters: "The packages are as of the build that kept the step; Debian may have published \
                  updates since.",
        remedy: "Build with `--fresh` to install today's packages.";

    /// Installed packages the archive's indexes do not name.
    PACKAGES_WITHOUT_CHECKSUM = "packages-without-checksum", Security, Operational, Operation, None,
        "Installed packages are recorded without a checksum",
        says: "Packages are installed that the archive's current indexes do not name, and the \
               record has no checksum for them. Every package from the archive, the root's among \
               them, is installed from the indexes the build verified, and a package atomos built \
               itself -- `atomos-openzfs` -- is recorded by the SHA-256 of its file and the source \
               it was built from, so what is left is one the archive no longer has at all.\n\nIt \
               is never acknowledged: it is about one build, not about the configuration.",
        matters: "The bill of materials says what is in the image by name and checksum ([decision \
                  0025](../decisions/0025-each-package-checksummed-and-an-sbom.md)); for these it \
                  has the name alone, and nothing that ties them to a file the archive signed.",
        remedy: "Read which packages it names. One the archive has dropped is one Debian no longer \
                 maintains in this release: install its successor in the configuration if the \
                 image needs what it did.";

    /// The project's lock list names a state of the archive the archive has
    /// moved on from (Q-372): its security updates since are not in the
    /// image.
    LOCK_BEHIND_ARCHIVE = "lock-behind-archive", Security, Operational, Operation, None,
        "The lock list is behind the archive: updates published since are not in the image",
        says: "The build took the project's lock list, `atomos.project.lock`, as every build does \
               ([the \
               packages](../build/packages.md#2-which-packages-resolved-once-into-a-lock-list)), \
               and Debian's archive answered with a state that is not the one the lock list names: \
               one of its suites -- the warning names which -- has moved on since the lock list \
               was resolved. The image is built as the lock list names it, its release files, \
               indexes and packages from `snapshot.debian.org` where the archive no longer has \
               them.\n\nIt is never acknowledged: it is about the lock list one build took, not \
               about the configuration.",
        matters: "A lock list is what makes a build reproducible from the project's repository \
                  alone, and that is also what keeps a security update out of the image until the \
                  lock list is raised ([Q-372](../QUESTIONS.md)). Where the suite that moved is \
                  `trixie-security`, the warning says so: Debian has published a fix this image \
                  does not carry.",
        remedy: "Raise the lock list -- `atomos lock update` resolves every image of the project \
                 against the archive as it is now and writes it again ([the \
                 command](../../manual/src/concepts/debian-underneath.md#raising-the-lock-list)) \
                 -- review its diff, and build again. A daily job does both, and builds only when \
                 the lock list changed. It is never acknowledged: it is about one lock list and \
                 the archive on one day, which no configuration decides.";

    /// A mirror of Debian's archive the build machine names, whose newest
    /// release file is older than a week: one that stopped following holds
    /// back what is not a security update past the owner's bound of a week
    /// (D-20261221-0750, decision 0357).
    MIRROR_BEHIND = "mirror-behind", Security, Operational, Operation, None,
        "The mirror of Debian's archive the build machine names is more than a week behind",
        says: "The build machine names its own mirror of Debian's archive in `ATOMOS_MIRROR` ([the \
               mirror](../decisions/0357-the-archive-mirror-is-the-build-machine-s.md)), and the \
               newest of that archive's release files this build verified from it -- trixie's, and \
               trixie-updates' where a module asks it -- was signed by Debian more than a week \
               before the build. The warning names the mirror and that date.\n\nIt is never \
               acknowledged: it is about one mirror on one day, not about the configuration.",
        matters: "A mirror that stopped following Debian still serves files Debian signed, so \
                  every check of a signature passes, and the build takes what it serves: an older \
                  system than the one Debian publishes. The owner bounds how long a stuck mirror \
                  may hold back an update that is not a security update to a week \
                  (D-20261221-0750). A raced mirror is held to Debian's own network and cannot win \
                  behind it; a named one stands alone -- a builder behind a firewall may reach \
                  nothing else -- so this warning is what says it fell behind. Security updates \
                  never wait on it: the security archive is always taken from Debian itself.",
        remedy: "Tell whoever runs the mirror, or name another: a mirror that follows again ends \
                 the warning at the next build. Debian signs trixie-updates' release file at least \
                 every week; trixie's own changes only at a point release, so a build whose \
                 modules ask trixie alone may warn of an honest mirror between point releases -- \
                 the date it names says which.";

    /// The raced mirror of Debian's archive gave a release file the build
    /// did not take -- another suite's, one older than this machine or the
    /// lock list hold it to -- or none, and Debian's network was asked in
    /// its place (decision 0357).
    MIRROR_PASSED_OVER = "mirror-passed-over", Security, Operational, Operation, None,
        "A mirror of Debian's archive gave an answer the build did not take",
        says: "The build machine reaches Debian's archive through the mirror a race chose for it \
               ([the mirror](../decisions/0357-the-archive-mirror-is-the-build-machine-s.md)), and \
               that mirror gave an answer for a release file, an index or a package the build did \
               not take, or none at all. The warning names each place and why: a release file of \
               another suite than its path names, one older than the newest this build machine \
               verified or than the lock list names, one that is not signed by Debian's keys or \
               past its own `Valid-Until`; an index or a package other than the hash that names \
               it; or no file. Debian's own network, `deb.debian.org`, was asked in its place, and \
               every byte the build took is held to what Debian signed, as always.\n\nIt is never \
               acknowledged: it is about one mirror on one day, not about the configuration.",
        matters: "A mirror that serves an older release file than Debian publishes **withholds** \
                  what came after it -- a point release, an update -- and one that stopped \
                  following the archive has **frozen**: both look like a working mirror to \
                  anything that only checks signatures, since every file it serves was signed by \
                  Debian once. A mirror that serves another suite's file in a suite's place is \
                  worse: Debian's keys sign every suite. None of them can put a byte into an image \
                  that Debian did not sign for that place, but a build that quietly took their \
                  word would build an older system than the one it was asked for. The warning says \
                  which mirror did it, so that its operator, or the person who named it, can be \
                  told.",
        remedy: "Nothing: the build already took the file from Debian's network, and the next \
                 build races again rather than ask that mirror first. A mirror the build machine \
                 names in `ATOMOS_MIRROR` stands alone -- a builder that may reach nothing else -- \
                 so its refused answer is no warning of this kind: the build has no other place to \
                 ask, and says so with [`archive-not-asked`](archive-not-asked.md) or \
                 [`archive-never-answered`](archive-never-answered.md), naming the file and why; \
                 the build's summary names the mirror it was asked of. One that fell behind is \
                 [`mirror-behind`](mirror-behind.md).";

    /// A file beside a configuration under a name the editor writes that
    /// it did not write for the running user -- its seal does not open
    /// under their journal key, or it is no regular file of theirs -- left
    /// as it is and never honoured: a project's directory comes from a
    /// repository (decision 0101).
    WRITE_FOREIGN = "write-foreign", Security, Operational, Configuration, None,
        "A file under a name atomos writes was not written by atomos for this user",
        says: "Beside a file it read -- the project's file, a machine's, an administrator's key -- \
               the command found a file under a name only atomos's writer gives, \
               `.atomos-edit.<id>.journal`, `.atomos-edit.<id>.staged.<name>` and the like, that \
               atomos did not write there for the user who runs it. It left the file as it was, \
               read nothing of it, and went on reading:\n\n```text\nwarning[write-foreign]: \
               /srv/office/.atomos-edit.1-1-9f2c...journal: not written by atomos for this user; \
               ignored, remove it if it is not yours\n```\n\nIt is never acknowledged: it is about \
               a file beside the configuration, which no configuration decides.",
        matters: "A write of several files leaves a journal beside its first file, so that the \
                  next command can finish it after a crash ([decision \
                  0101](../decisions/0101-the-configuration-editor.md), \"Written whole\"). A \
                  project's directory comes from a repository, so a journal there could be \
                  anyone's: one committed with digests that fit the files would rewrite the vault \
                  or the project's file on the next read, past every review of the commit. So \
                  everything atomos's writer puts beside a file is sealed under a key of the \
                  user's own, `$XDG_STATE_HOME/atomos/journal.key` (or \
                  `~/.local/state/atomos/journal.key`): every name it writes carries a seal of its \
                  write, and every journal ends with a seal of its directory, its write and its \
                  text. What does not open under the user's key -- or is another user's file, a \
                  link, a directory -- is never honoured, never taken away and never in the way of \
                  a write.\n\nIt is a security finding because a file under such a name that \
                  nobody wrote on this machine is either left over from another user or another \
                  machine, or put there on purpose. Either way it changes nothing; it is said so \
                  that a person looks at it.",
        remedy: "Look at the file. Where it is yours -- left by a command run as another user \
                 (`sudo` with another home), on another machine, or by an atomos whose key was \
                 removed since -- and you know the write it records finished or is not wanted, \
                 remove it. Where it is not yours, remove it, and find out how it came into the \
                 directory: a commit that adds such a file is not one atomos made, since atomos's \
                 writer never leaves one behind but after a crash. Where it is a journal of yours \
                 from before the key changed and its write was cut short, put every file it names \
                 back as the repository has it, then remove it.";

    /// A workload that migrates its database itself when it starts
    /// (DAS-1401, DAS-1404): its pods act as the database's owner, and the
    /// separation of the migrator from the runtime is given up for it.
    DATABASE_MIGRATES_AT_START = "database-migrates-at-start", Security, Held(Medium), Configuration, Some("workload"),
        "A workload migrates its database itself, as the database's owner",
        says: "A workload writes `migrations: { at_start: true }`: its app changes its database's \
               schema itself when it starts, rather than a command atomos runs as the migrator \
               before each new version rolls out (DAS-1401, [database \
               access](../database/access.md)). It is raised at that line, about the workload, \
               which the acknowledgement names as its `subject`.",
        matters: "atomos keeps three roles per app: the owner, the migrator that changes the \
                  schema, and the runtime that reads and writes rows. An app that migrates when it \
                  starts needs the right to change the schema in every copy, all the time: its \
                  pods act as the owner, a flaw in it reaches the schema rather than the rows, and \
                  every change of version is exclusive -- one copy at a time, with a snapshot \
                  first -- so that two versions never migrate against each other (DAS-1404).",
        remedy: "Where the image has a migration command -- most frameworks do, `rails \
                 db:migrate`, `manage.py migrate`, `flask db upgrade` -- write \
                 it:\n\n```yaml\nworkloads:\n  - name: shop\n    migrations: { command: \
                 [bin/rails, db:migrate] }\n```\n\nWhere it migrates only at its start, \
                 acknowledge it in the project's file with the \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: \
                 database-migrates-at-start\n    subject: search\n    digest: <the digest its \
                 refusal says>\n    because: the image migrates only at its start, and its maker \
                 offers no command\n```";

    /// A database an outside system reaches with a password, SCRAM inside
    /// TLS, rather than a certificate (DAS-206).
    DATABASE_PASSWORD = "database-password", Security, Held(Medium), Configuration, Some("database"),
        "A database takes a password from an outside system",
        says: "A database writes `password_authentication: scram-sha-256`: an outside system -- \
               one that is no workload of the project -- reaches it with a password, SCRAM-SHA-256 \
               inside TLS, from the networks its `reachable_from` names (DAS-206, [database \
               access](../database/access.md)). It is raised at that line, about the database, \
               which the acknowledgement names as its `subject`. A workload of the project never \
               takes this way: it reaches its database by its certificate, and a database a \
               workload refers to refuses a password.",
        matters: "A certificate proves who connects with a key that never leaves its machine, and \
                  is renewed and revoked by the project's authority. A password is a secret the \
                  outside system keeps somewhere, which may be copied, phished or leaked from that \
                  system's configuration, and is valid wherever it is presented until it is \
                  changed.",
        remedy: "Give the outside system a client certificate where it can present one; or \
                 acknowledge it in the project's file with the \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: database-password\n    subject: \
                 reports\n    digest: <the digest its refusal says>\n    because: the accounting \
                 suite connects with a password alone; its vendor offers no client certificate\n```";

    /// A workload's variable that holds a secret's value itself (`secret:
    /// vault:<entry>`, research `platform-services.md` §6.3): inherited by
    /// every child process, readable in `/proc/<pid>/environ` by the same
    /// user, printed by many frameworks' error pages -- where a file of it
    /// would do (roadmap M5.37).
    SECRET_IN_ENVIRONMENT = "secret-in-environment", Security, Held(Medium), Configuration, Some("workload"),
        "A workload's variable holds a secret's value",
        says: "A workload writes a variable whose source is `secret: vault:<entry>`: the program \
               finds the secret's value itself in that variable, where `secret_file: \
               vault:<entry>` would give it the path of a file under `/run/secrets` holding it. It \
               is raised at the first such variable, about the workload, which the acknowledgement \
               names as its `subject`; its facts name each variable and the entry it holds.",
        matters: "A file under `/run/secrets` is read by the program alone, through a mount of the \
                  workload's one Secret whose files are mode `0440`, owned by root and readable by \
                  the pod's group. A variable's value is inherited by every process the program \
                  starts, is shown by `/proc/<pid>/environ` to whatever may read it, and is \
                  written out by many programs' error pages, crash reports and debug dumps. The \
                  file is the stronger way, and atomos takes it wherever the program can.\n\nThe \
                  operator writes the workload's configuration and can choose the file: a program \
                  that reads its secret from a file at a path a variable names is given \
                  `secret_file`. A program that reads the value from its environment alone is \
                  given `secret`, and the weakening is acknowledged once, with its reason, rather \
                  than taken silently. In development, by contrast, atomos does not change a \
                  program's configuration -- the developer's tools give the variable as the \
                  program asks for it, without this finding -- because there the program and its \
                  secrets are the developer's own and no server's.",
        remedy: "Read the secret from the file: write `secret_file: vault:<entry>` and let the \
                 program read the path the variable holds. Where the program takes the value from \
                 its environment alone, acknowledge it in the project's file with the \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: \
                 secret-in-environment\n    subject: shop\n    digest: <the digest its refusal \
                 says>\n    because: the payment library reads STRIPE_SECRET_KEY from the \
                 environment alone\n```";

    /// A workload's secret under a variable's name its web framework puts
    /// into the pages it serves, by design (`VITE_`, `NEXT_PUBLIC_`, ...;
    /// `projectsecrets` §2.2).
    SECRET_IN_PUBLIC_VARIABLE = "secret-in-public-variable", Security, Held(High), Configuration, Some("workload"),
        "A workload's secret goes under a name its framework makes public",
        says: "A workload gives a secret -- `secret_file` or `secret` -- under a variable whose \
               name begins with a prefix a web framework reserves for values it writes into the \
               pages it serves: `VITE_` (Vite), `NEXT_PUBLIC_` (Next.js), `REACT_APP_` (Create \
               React App), `PUBLIC_` (SvelteKit), `NUXT_PUBLIC_` (Nuxt) or `EXPO_PUBLIC_` (Expo). \
               It is raised at the first such variable, about the workload, which the \
               acknowledgement names as its `subject`; its facts name each such variable and the \
               entry it holds.",
        matters: "A framework copies a variable under such a prefix into the code it sends every \
                  visitor's browser, where anyone reads it. A secret given under it is published \
                  to the world at the next build of the program's pages. The one table of prefixes \
                  is atomos's own and is shared with the development tools' check of the same \
                  kind.\n\nIt is held at High, not only said: the C7 addendum to the brief of \
                  roadmap M5.37 wrote that `validate` warns of it, and the coordinator ruled on \
                  2026-12-30 to hold it as built -- a secret a framework publishes by design is a \
                  disclosure, which a build stops before an image carries it.",
        remedy: "Give the secret under a name without the prefix and read it on the server alone. \
                 Where the name is the program's and the value is meant to be public after all -- \
                 a key a payment provider publishes for browsers -- keep it out of the vault, or \
                 acknowledge it in the project's file with the \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: \
                 secret-in-public-variable\n    subject: shop\n    digest: <the digest its refusal \
                 says>\n    because: VITE_MAPS_KEY is the map service's browser key, restricted to \
                 our domain\n```";

    /// A workload's metrics read on the port people reach it on past its
    /// login (`forward_auth`): the collector reaches the whole application
    /// there, past the login that guards it (decision 0278 section 1).
    METRICS_BYPASSES_LOGIN = "metrics-bypasses-login", Security, Held(High), Configuration, Some("workload"),
        "A workload's metrics are read past its login",
        says: "A workload's `metrics.port` is the port people reach it on through its login \
               (`forward_auth`, roadmap M5.95). The collector reads its metrics there, and on that \
               port it reaches the whole app, past the login that guards it for everybody else \
               ([decision 0278](../decisions/0278-every-workload-observed-by-declaration.md), \
               section 1). It is raised at `metrics.port`, once per workload, about the workload, \
               which the acknowledgement names as its `subject`.\n\nNo block of the configuration \
               says a workload's login yet: the finding is raised once it does.",
        matters: "The collector is one of atomos's own, and reaches the port from the plane; but \
                  whoever controls a component the collector's path crosses reaches the app as the \
                  collector does, with no login asked. A login that guards everything but one port \
                  guards less than it says.",
        remedy: "Serve the metrics on a port of their own, which the login does not guard and \
                 nothing else answers on, and write that port. Where the app serves its metrics on \
                 its one port alone -- Home Assistant does -- acknowledge it with that \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: \
                 metrics-bypasses-login\n    subject: home\n    digest: <the digest its refusal \
                 says>\n    because: Home Assistant serves its metrics on its one port; its \
                 endpoint asks for a token of a user that is no administrator\n```";

    /// A workload whose metrics' endpoint asks for a bearer token (RFC
    /// 6750): a credential the collector presents across the network,
    /// where the rulebook asks for a certificate (Q-264).
    METRICS_BEARER_TOKEN = "metrics-bearer-token", Security, Held(Medium), Configuration, Some("workload"),
        "A workload's metrics are read with a bearer token",
        says: "A workload's `metrics.bearer_token` names a vault entry the collector presents to \
               the workload's endpoint, as RFC 6750's bearer token ([decision \
               0278](../decisions/0278-every-workload-observed-by-declaration.md), section 1). It \
               is raised at `metrics.bearer_token`, once per workload, about the workload, which \
               the acknowledgement names as its `subject`.",
        matters: "A bearer token is a credential the collector presents across the network: \
                  whoever holds it is let in, with whatever rights the account it belongs to has. \
                  The rulebook asks for a certificate across the network, never a password \
                  (Q-264); a token is a password by another name.",
        remedy: "Give the token to an account of its own with the least rights the app offers -- \
                 for Home Assistant, a user that is no administrator, whose long-lived token reads \
                 and changes nothing else -- keep it in the vault, and acknowledge it with that \
                 reason:\n\n```yaml\nacknowledge:\n  - warning: metrics-bearer-token\n    subject: \
                 home\n    digest: <the digest its refusal says>\n    because: the token is a \
                 long-lived token of a Home Assistant user that is no administrator, made for the \
                 collector alone\n```";

    /// The image's systemd is older than 263, under which a unit confined
    /// by `ProtectSystem=strict` can still write `/run` -- the host's,
    /// where it shares it -- and `/sys` where it has no `PrivateNetwork=`:
    /// one finding for the one cause, said until the image takes the
    /// line's systemd (roadmap M24.78; the coordinator's ruling of
    /// 2026-12-25 on systemdrecipe's review, decision 1).
    SYSTEMD_WALLS_OPEN = "systemd-walls-open", Security, Operational, Tree, None,
        "The image's systemd leaves /run writable to the services it confines",
        says: "The image's systemd is older than 263 -- Debian's 257 on every image built from \
               Debian's packages -- and the build says which. Until 263, a unit confined by \
               `ProtectSystem=strict` is left a writable `/run` wherever it also mounts the \
               kernel's file systems of its own (`MountAPIVFS=`, which `ProtectKernelTunables=`, \
               `ProtectControlGroups=` and `ProtectProc=` imply, as atomos's unit baseline sets \
               them): the host's `/run` itself where the unit shares it (systemd's v263 release \
               notes: \"/run/ is now correctly read-only under ProtectSystem=strict\" -- a bug \
               since v248); and `/sys` is writable to a unit that has no `PrivateNetwork=`. Said \
               once for the image, for the one cause.\n\nIt is never acknowledged: it is about the \
               systemd the image is built with, not about the configuration.",
        matters: "Who could use it: whoever takes over a service of the image -- a flaw in a \
                  daemon the network reaches, a file it parses. What it would gain them: what the \
                  service's account may write below the host's `/run` outlives the service and \
                  reaches others -- another service's socket or lock file put in place of its own, \
                  a runtime file another program trusts. A service of root's that is taken over \
                  gains most: a unit written to `/run/systemd/system` is loaded by the service \
                  manager at its next reload and runs outside every confinement, until the machine \
                  restarts. Each service still writes only as its own account, and no service of \
                  atomos's is known to be open to anybody today; the wall its unit says it has is \
                  not there, and nothing else tells.",
        remedy: "Nothing in the configuration: atomos's units declare what they write below `/run` \
                 (`RuntimeDirectory=`, `ReadWritePaths=`), so the wall closes once the image runs \
                 systemd 263, which atomos builds from its own recipe ([the \
                 recipes](../build/recipes.md), \"systemd\"; roadmap M24.78). Until then, keep \
                 services the network reaches to the ones the machine needs.";

    /// An urgent vulnerability of a component the finished image holds --
    /// by the owner's one definition, a warning on every machine (decision
    /// 0162, Q-479) -- once for each such vulnerability of each package,
    /// its facts the version held, what mends it and its urgency. Its own
    /// impact is critical, as an urgent finding weighs (the owner's fleet
    /// part 4: "KEV-with-fix first").
    KNOWN_VULNERABILITY = "known-vulnerability", Security, Held(Critical), Image,
        Some("vulnerability, by its identifier, package and version held -- `CVE-2024-6387 openssh 1:9.2p1-2`"),
        "The image holds an urgent known vulnerability",
        says: "The software-advisory step held the finished image's bill of materials to the \
               advisory feeds and found an **urgent** vulnerability of one of its packages ([the \
               step](../build/scan.md#the-software-advisory-step), [decision \
               0162](../decisions/0162-one-software-advisory-step.md)): listed in CISA's catalogue \
               of known exploited vulnerabilities, or of a CVSS score of 9.0 or more -- unless its \
               distribution holds it unimportant for its build -- the owner's one definition of a \
               severe vulnerability. It is a warning on every machine, said once for each urgent \
               vulnerability of each package, with the version the image holds, the rating its \
               sources give it, what mends it, and whether CISA knows it \
               exploited:\n\n```text\nwarning[known-vulnerability]: gw: CVE-2024-6387 of openssh \
               1:9.2p1-2, rated high by its sources: 1:9.7p1-7 mends it; known exploited, in \
               CISA's catalogue since 2026-11-02\n```",
        matters: "An urgent vulnerability is the one finding that stands alone, never gathered \
                  with its package's others: \"KEV-with-fix first\" (the owner's fleet part 4). \
                  Its severity, said beside it, is its entry's own impact, critical, raised by the \
                  machine's exposure and held against its project's scale -- the highest a machine \
                  can weigh it. The package's other vulnerabilities the step holds back are one \
                  finding, [`vulnerable-package`](vulnerable-package.md); those of little weight \
                  are a hint, said once for the image \
                  ([`vulnerabilities-of-little-weight`](vulnerabilities-of-little-weight.md)); \
                  malicious code is an error ([`malicious-component`](malicious-component.md)).",
        remedy: "Mend it: build the image again where a released version mends it, so that it \
                 holds that version; take the package out where nothing needs it. Or acknowledge \
                 it in the machine's file, with why the machine is not exposed to it -- the stop \
                 prints the item to copy, its digest among it:\n\n```yaml\nacknowledge:\n  - \
                 warning: known-vulnerability\n    subject: CVE-2024-6387 openssh \
                 1:9.2p1-2\n    digest: \
                 f9181bbd9ff5ca2382fcf6320ea14644cd3ff728997aeb1040f975b98e8af117\n    because: \
                 the SSH server of this machine is reached from the console network \
                 alone\n```\n\nThe acknowledgement changes nothing of the image: `atomos scan \
                 --machine <name> --bill-of-materials <image>.cdx.json` runs the step again, and \
                 nothing else. It answers the facts it was given for -- the version held, what \
                 mends it, its urgency -- and lapses the day they change: a version that mends \
                 what had none, another version held. One that answers no finding any more is \
                 refused, where the step assessed every image against today's feeds \
                 ([`acknowledged-but-not-raised`](acknowledged-but-not-raised.md)).\n\nIt is \
                 acknowledged in the machine's file.";

    /// A package of the finished image at the version it holds, of which
    /// the software-advisory step levels known vulnerabilities, none urgent,
    /// a warning (decision 0162, Q-479): mended by a released version the
    /// image does not hold, or of high weight on this machine by the risk
    /// analysis (Q-338) -- once for the package, one root cause (Q-617), its
    /// facts each vulnerability's. The step weighs it as its most severe
    /// vulnerability's rating on the machine, a producer's weight
    /// [`crate::risk::judged`] keeps; its own impact, high, weighs it where
    /// nothing did.
    VULNERABLE_PACKAGE = "vulnerable-package", Security, Held(High), Image,
        Some("package, by its name and the version held -- `openssh 1:9.2p1-2`"),
        "A package of the image holds known vulnerabilities",
        says: "The software-advisory step held the finished image's bill of materials to the \
               advisory feeds and found vulnerabilities of one of its packages, none urgent, that \
               it levels a warning ([the step](../build/scan.md#the-software-advisory-step), \
               [decision 0162](../decisions/0162-one-software-advisory-step.md)). They are one \
               finding for the package at the version the image holds -- one root cause, the \
               package not mended, one finding (Q-617) -- and the report lists every one. One \
               vulnerability is said as it is; several, by how many, how many a released version \
               mends, and the most severe:\n\n```text\nwarning[vulnerable-package]: gw: CVE-2026-6 \
               of zfs-linux (OpenZFS 2.4.5), rated medium by its sources: 2.4.6 mends it\n```",
        matters: "A vulnerability that is not urgent is a warning -- held until acknowledged -- \
                  where one of these holds, in this order (Q-479):\n\n- a **released version mends \
                  it**, which the image does not hold: a build against the archive of today takes \
                  it -- the image is weaker than the standard;\n- the **risk analysis weighs it \
                  high or critical on this machine**: its rating's severity, raised by how exposed \
                  the machine is and held against how many depend on its project (Q-338) -- the \
                  same unfixed flaw is a hint on a household's laptop and a warning on a large \
                  organisation's gateway.\n\nThe finding's severity is its most severe \
                  vulnerability's on the machine, and orders what to mend first. An urgent \
                  vulnerability is a finding of its own \
                  ([`known-vulnerability`](known-vulnerability.md)); every other is a hint, said \
                  once for the image \
                  ([`vulnerabilities-of-little-weight`](vulnerabilities-of-little-weight.md)).",
        remedy: "Mend it: build the image again where released versions mend them, so that it \
                 holds them; take the package out where nothing needs it. Or acknowledge it in the \
                 machine's file, with why the machine is not exposed to them -- the stop prints \
                 the item to copy, its digest among it:\n\n```yaml\nacknowledge:\n  - warning: \
                 vulnerable-package\n    subject: zfs-linux 2.4.5\n    digest: \
                 4e5759a9600e002f75b70393f670e166ebd54b2c68afbc4e5216c9473e9a7cba\n    because: \
                 the pools of this machine hold nothing anybody else can write\n```\n\nThe \
                 acknowledgement changes nothing of the image: `atomos scan --machine <name> \
                 --bill-of-materials <image>.cdx.json` runs the step again, and nothing else. It \
                 answers the facts of every vulnerability it was given for -- the version held, \
                 what mends each, its urgency -- and lapses the day they change: a version that \
                 mends what had none, another version held, a vulnerability more weighed a \
                 warning. One that answers no finding any more is refused, where the step assessed \
                 every image against today's feeds \
                 ([`acknowledged-but-not-raised`](acknowledged-but-not-raised.md)).\n\nIt is \
                 acknowledged in the machine's file.";

    /// A package of the hand list "against atomos's principles", versioned
    /// with atomos (decision 0162): once for each such package the finished
    /// image holds.
    SOFTWARE_AGAINST_PRINCIPLES = "software-against-principles", Security, Held(Medium), Image, Some("package"),
        "The image holds software that runs against atomos's principles",
        says: "The finished image holds a package of atomos's hand list \"against atomos's \
               principles,\" versioned with atomos and reviewed with every release ([decision \
               0162](../decisions/0162-one-software-advisory-step.md), [the \
               step](../build/scan.md#the-hand-lists)). It names the package, the version the \
               image holds, why atomos advises against it and the decision that says \
               so:\n\n```text\nwarning[software-against-principles]: gw: python3 3.13.5-1 is \
               against atomos's principles: no compilers or languages are in an image: foreign \
               programs, and the languages they are written in, run in the dev environments \
               (decision 0300, point 12)\n```\n\nA row names its package exactly: a library of a \
               language (`libpython3.13`) is none of them, nor a package of another name.",
        matters: "No compilers or languages are in an image: foreign programs, and the languages \
                  they are written in, run in the dev environments, where a person uses apt and no \
                  automation of atomos's runs ([decision \
                  0300](../decisions/0300-the-exit-from-debian.md), point 12). An image that \
                  carries one carries what any script of anybody's runs on. Its severity is its \
                  entry's impact, medium, raised by the machine's exposure and held against its \
                  project's scale, as every held finding's.\n\nPoint 12 admits no exception, which \
                  makes this an error; it is a warning until roadmap M24.19 has landed, for \
                  atomos's own prober, which carries Python for ssh-audit as the makeshift record \
                  `PYTHON` says until then ([decision \
                  0162](../decisions/0162-one-software-advisory-step.md), as amended 2026-12-25). \
                  Once M24.19 has landed, it is an error: no acknowledgement answers it.",
        remedy: "Take the package out of `packages:`, and run the program in a development \
                 environment. Or acknowledge it in the machine's file, with why the image needs \
                 it; the acknowledgement answers that package whatever version the image \
                 holds:\n\n```yaml\nacknowledge:\n  - warning: \
                 software-against-principles\n    subject: python3\n    digest: <the digest its \
                 refusal says>\n    because: the vendor's agent of the storage array is written in \
                 Python\n```\n\nIt is acknowledged in the machine's file.";

    /// Malicious code in the finished image: a component published to
    /// attack whoever builds with it or runs it -- an error no
    /// acknowledgement passes (evening item 4.9, Q9).
    MALICIOUS_COMPONENT = "malicious-component", Security, Refused, Image, None,
        "The image holds malicious code",
        says: "The finished image holds a component an advisory database names malicious code -- \
               OpenSSF's record of it (`MAL-...`), or one RustSec files as `malicious` -- a \
               package published to attack whoever builds with it or runs it ([decision \
               0287](../decisions/0287-the-crates-of-crates-io-in-the-scan.md)):\n\n```text\nerror[malicious-component]: \
               gw: the crate rustdecimal <version> is malicious code, MAL-2022-1: take it out of \
               the image\n```",
        matters: "The component itself is the attack: no reason makes it right, and no \
                  distribution's word on its build outweighs it. The software-advisory step holds \
                  the image back whatever the machine's file says (Q-479's error; the \
                  coordinator's ruling on the security interfaces, told to the owner, evening item \
                  4.9), and an acknowledgement of it is refused at its line, as one of any finding \
                  that is not held.",
        remedy: "Take the component out of the image: build it again without whatever brought it \
                 in. A crate of atomos's own programs that an advisory names malicious is a fault \
                 of atomos's -- report it.";

    /// The vulnerabilities of the finished image the step levels a hint:
    /// mended by no released version, of little weight on this machine,
    /// or held unimportant by its distribution -- said once for the image,
    /// never acknowledged (Q-479's info).
    VULNERABILITIES_OF_LITTLE_WEIGHT = "vulnerabilities-of-little-weight", Security, Information, Image, None,
        "Vulnerabilities the image holds weigh little on this machine",
        says: "The software-advisory step found vulnerabilities of the finished image that it \
               levels hints ([the step](../build/scan.md#the-software-advisory-step)): it says how \
               many, once for the image, and the report lists each with its \
               level:\n\n```text\nnote[vulnerabilities-of-little-weight]: gw: 1 vulnerability \
               weighs little on this machine -- each mended by no released version and weighed \
               below high by the risk analysis, or held unimportant by its distribution for its \
               build: the report lists every one\n```\n\nIt is never acknowledged: it is Q-479's \
               hint.",
        matters: "A vulnerability no released version mends leaves nothing to build again; where \
                  the risk analysis weighs it below high on this machine -- its rating, the \
                  machine's exposure and its project's scale (Q-338) -- holding the image back for \
                  it would hold back every image of the same packages for nothing a person can do. \
                  One its distribution holds unimportant for its build is no problem in practice \
                  there, and the step has no false positives (Q-567). The same vulnerability on a \
                  more exposed machine, or of a larger project, is a warning, its package's \
                  ([`vulnerable-package`](vulnerable-package.md)).",
        remedy: "Nothing, unless the machine is more exposed than its file says. The day a \
                 released version mends one, it is a warning -- but one its distribution holds \
                 unimportant for its build, or of a score of 0.0, which stays a hint.";

    /// An advisory of a component that is no vulnerability: the component
    /// unmaintained, or a notice of its maintainers (decision 0287) -- a
    /// hint, never acknowledged.
    COMPONENT_UNMAINTAINED = "component-unmaintained", Security, Information, Image, None,
        "A component of the image is unmaintained, or its maintainers give notice",
        says: "An advisory database says of a component of the finished image something that is no \
               vulnerability -- RustSec's informational advisory of a crate -- it is unmaintained, \
               or a notice of its maintainers -- with the version beyond it, where one is \
               ([decision \
               0287](../decisions/0287-the-crates-of-crates-io-in-the-scan.md)):\n\n```text\nnote[component-unmaintained]: \
               gw: RUSTSEC-2020-0144 of the crate lzw 0.10.0: RustSec's advisory of the kind \
               `unmaintained`, not of 0.10.1-0 and later\n```\n\nThe report lists it under \
               `maintenance`, with the rating a mirror of GitHub's gives it, which rates \
               nothing.\n\nIt is never acknowledged: it is Q-479's hint.",
        matters: "Nobody mends what is found in it next, and nothing is known to be wrong with it \
                  today: it is no vulnerability, and holds nothing back ([the \
                  step](../build/scan.md#the-software-advisory-step)). An advisory that a crate is \
                  unsound is a vulnerability, and levelled as one.",
        remedy: "For a crate of atomos's own programs: nothing -- atomos's own sources are held to \
                 RustSec's database, which refuses an unmaintained crate. For one the project \
                 brings: move to a maintained replacement when there is one.";

    /// A document a copy's supplier attached (decision 0281, R3) that holds
    /// something of the image from every feed: what it declares the copy
    /// holds and the software-advisory step cannot assess -- a package of
    /// an ecosystem it has no feed for, a component named by no package
    /// URL -- or the document itself, which the image's bill refers to and
    /// the step could not read. Once for each such document: what it alone
    /// would hold at "no verdict" is a finding of its own (R7), and the
    /// image's verdict stays what atomos measured. Its facts the document's
    /// digest and what it leaves unassessed, so that another release of the
    /// document, or another component unassessed, asks again.
    SUPPLIER_DOCUMENT_UNASSESSED = "supplier-document-unassessed", Security, Held(High), Image,
        Some("document, by the copy and where the configuration names it -- `/usr/local/bin/shop vendor/shop.cdx.json`"),
        "A supplier's document holds part of the image from the advisory step",
        says: "A copy the configuration makes carries a document its supplier attached with \
               `security_documents` ([files](../modules/files.md#a-suppliers-documents); [decision \
               0281](../decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md), R3), \
               and the software-advisory step cannot hold to any feed what that document declares \
               the copy holds -- a package of an ecosystem it has no feed for yet, a component \
               named by no package URL -- or could not read the document the image's bill refers \
               to at all: no machine was named whose configuration names it, no file of its digest \
               is named there any more, or it does not read. It names the copy, the document, and \
               each component it leaves unassessed with \
               why:\n\n```text\nwarning[supplier-document-unassessed]: shop: the supplier's \
               document vendor/shop.cdx.json of /usr/local/bin/shop: it declares 2 components the \
               step cannot assess, said of the document and not as the image's own: \
               github.com/google/uuid (a package of `golang`, for which a scan has no feed yet \
               (roadmap M4.82)); libbundled (declared by its supplier with no package URL, which a \
               feed knows a component by)\n```\n\nThe report lists each such document under the \
               image's `supplied`.",
        matters: "What the step cannot assess may hold anything. A component the image holds that \
                  no feed covers leaves the whole image at no verdict (exit 3, \
                  [`not-assessed`](not-assessed.md)); what a supplier declares is not atomos's \
                  measurement of the image, so a document that alone would hold the image there is \
                  a finding of its own instead (decision 0281, R7), held as a warning is when in \
                  doubt (Q-479): someone says, in the machine's file, that the project knows these \
                  components are not assessed. Its severity is its entry's impact, high, raised by \
                  the machine's exposure and held against its project's scale, as every held \
                  finding's.\n\nIts facts are the document's digest and the components it leaves \
                  unassessed: another release of the document, or another component it cannot \
                  assess, asks again.",
        remedy: "Where the supplier publishes its components with package URLs of an ecosystem the \
                 step covers, attach that bill. Where a document was not read, name the machine \
                 (`atomos scan --machine <name>`), or attach the document the image was built with \
                 again. Or acknowledge it in the machine's file, with why the project accepts \
                 it:\n\n```yaml\nacknowledge:\n  - warning: \
                 supplier-document-unassessed\n    subject: /usr/local/bin/shop \
                 vendor/shop.cdx.json\n    digest: <the digest its refusal says>\n    because: the \
                 supplier's Go modules are checked by its own pipeline, whose report we keep\n```";

    /// A run of a scanner of the project's own -- its SARIF log attached to
    /// a copy with `security_documents` (decision 0281, R2 and R7; roadmap
    /// M4.107) -- that leaves results open bearing on security or
    /// correctness, or that may: of a rule tagged neither way, or of none.
    /// Or a run that did not end, which says nothing of what is open. Once
    /// for each run and copy, with its count and its rules (Q-617); what the
    /// log suppresses itself is counted open all the same -- a log raises a
    /// finding and never lowers one. Its facts the log's digest and each
    /// rule's count, so that another run of the scanner asks again.
    SCANNER_RESULTS_OPEN = "scanner-results-open", Security, Held(High), Image,
        Some("run, by the copy, where the configuration names the log, and the tool -- `/usr/local/bin/shop reports/shop.sarif CodeQL`"),
        "A scanner of the project's own leaves results open in a copy",
        says: "A copy the configuration makes carries the SARIF log of a scanner the project runs \
               itself -- CodeQL, Semgrep, a linter of its own -- attached with \
               `security_documents` ([files](../modules/files.md#a-suppliers-documents); [decision \
               0281](../decisions/0281-what-software-s-suppliers-and-tools-say-about-it.md), R2 \
               and R7; roadmap M4.107), and a run of that log leaves results open that bear on \
               security or correctness, or may. Or the run did not end, and says nothing of what \
               is open. The software-advisory step says it once for each run and copy, with how \
               many results it leaves open and of which \
               rules:\n\n```text\nwarning[scanner-results-open]: shop: CodeQL 2.20.1's run 1 of \
               /usr/local/bin/shop, in reports/shop.sarif: 3 results open: js/xss (2), of no rule \
               (1); 1 of them suppressed by the log itself, and open all the same\n```\n\nThe \
               report lists each run under the image's `analysed`.\n\nA result is open where it is \
               a failure, a review or an open question (SARIF's `fail`, `review` and `open`), and \
               not absent since the log's baseline. What the log suppresses itself is counted, and \
               open all the same: a scanner's own suppression is not the project's \
               acknowledgement, and a log raises a finding and never lowers one. A run bears on \
               security or correctness unless the rules of all its open results are tagged and \
               none of them `security` or `correctness`, and none has GitHub's \
               `security-severity`; then it is [`scanner-results-noted`](scanner-results-noted.md).",
        matters: "What a scanner of the project's own found open in what the image carries is what \
                  the project knows of its weaknesses: it is held as a warning is when in doubt \
                  (Q-479), until someone says, in the machine's file, that the project knows of it \
                  and why it ships. Its severity is its entry's impact, high, raised by the \
                  machine's exposure and held against its project's scale, as every held \
                  finding's.\n\nIts facts are the log's digest and each rule's count: another run \
                  of the scanner, or a result more or fewer, asks again.",
        remedy: "Mend what the scanner found, run it again and attach its new log. Or acknowledge \
                 it in the machine's file, with why the project accepts \
                 it:\n\n```yaml\nacknowledge:\n  - warning: scanner-results-open\n    subject: \
                 /usr/local/bin/shop reports/shop.sarif CodeQL\n    digest: <the digest its \
                 refusal says>\n    because: the two results are in the admin page, which only the \
                 LAN reaches; mended in 3.2\n```";

    /// The same of a run whose open results bear on neither security nor
    /// correctness, as their rules' tags say: information (decision 0154).
    SCANNER_RESULTS_NOTED = "scanner-results-noted", Scan, Information, Image, None,
        "A scanner of the project's own leaves results open that bear on neither security nor correctness",
        says: "A run of a scanner's SARIF log attached to a copy \
               ([`scanner-results-open`](scanner-results-open.md) says how) leaves results open, \
               and the rules of all of them are tagged as bearing on something else -- style, \
               readability, maintainability -- and none on security or \
               correctness:\n\n```text\nnote[scanner-results-noted]: shop: CodeQL's run 2 of \
               /usr/local/bin/shop, in reports/shop.sarif: 1 result open: js/unused-local \
               (1)\n```\n\nIt is never acknowledged: it says what the project's scanner found, and \
               holds nothing back.",
        matters: "What bears on neither security nor correctness holds nothing back (decision \
                  0154): it is said, so that the project sees what its own scanner left, and \
                  nobody acknowledges it.",
        remedy: "Nothing, for the image. Mend it in the sources where the project wants to.";

    /// A browser of the finished image behind its maker's newest release
    /// of the channel it follows (roadmap M4.257, decision 0162): past the
    /// day the one upstream watch's intake had a release it lacks due --
    /// more than a week after it came out, or at once for an urgent
    /// vulnerability of the browser; the milestones it lacks are said and
    /// decide nothing of their own. Once for each browser at the version
    /// held, its facts the version held, the milestone of its maker's
    /// newest and what makes a release due at once. Its own impact is high; the step weighs it critical
    /// where a release is due at once, as an urgent finding weighs.
    BROWSER_BEHIND = "browser-behind", Security, Held(High), Image,
        Some("browser's package, by its name and the version held -- `chromium 156.0.8078.159-1~deb13u1`"),
        "The image's browser is behind its maker's newest release",
        says: "The software-advisory step held the version of the image's browser to the releases \
               its maker publishes -- Google's listing of Chromium's releases for Linux, Stable, \
               the one line Google releases for Linux -- and found it lacks a release it should \
               hold by now ([the step](../build/scan.md#how-far-the-browser-is-behind), [decision \
               0162](../decisions/0162-one-software-advisory-step.md), roadmap M4.257). It says by \
               how many milestones and days the browser is behind the newest release, which \
               release it lacks first, and when that one was \
               due:\n\n```text\nwarning[browser-behind]: kiosk: Chromium 156.0.8078.159 is 3 \
               milestones and 49 days behind the newest of Google's Stable for Linux, \
               159.0.8154.112 of 2026-12-17: 157.0.8103.38 of 2026-11-03, the first release it \
               lacks, was due by the intake on 2026-11-10\n```\n\nThat is Debian's Chromium of \
               2026-12-22, built from Google's Extended Stable line, on the listing of that day. \
               The days are counted from the first release the browser lacks to the day the \
               listing was fetched; \"at least\" stands before them where the browser is older \
               than every release the listing holds (the newest 120).",
        matters: "A browser renders what anybody sends it: each release of Google's is a release \
                  of security fixes, most of them unsaid until it is out, and the fixes are public \
                  in Chromium's sources the day it is. One release lacked is the whole of it \
                  unmended. It is a warning where the first release it lacks is **past its \
                  intake**: every release is taken a week after it is published, and at once where \
                  a vulnerability of the browser's package is urgent (the one intake rule, \
                  `atomos_intake::rule::due`) -- past that day the image holds what every build of \
                  today would mend.\n\nThe milestones it lacks are said, and decide nothing of \
                  their own: a newer milestone's first release is held a week by the intake as \
                  every release is, so an image the intake keeps current is never held back for \
                  it, and one a week past it is behind by the rule above (the coordinator's ruling \
                  of 2026-12-28, point 1).\n\nThe listing does not say which release mends which \
                  vulnerability: an urgent one of the browser's package, rated so by a source other \
                  than its maker (KEV, NVD, a numbering authority not Google's), makes every \
                  release the browser lacks due at once. It is its own finding as well, \
                  [`known-vulnerability`](known-vulnerability.md); this one is the browser's \
                  distance from its maker.\n\nIts severity is high on the machine, weighed as \
                  every finding of the catalogue is (the matrix of [the catalogue](README.md)), \
                  and critical where a release it lacks is due at once for an urgent vulnerability \
                  -- as every urgent finding weighs -- a warning, never an error, as every urgent \
                  finding is (the same ruling, point 3). Within its week a browser behind is a \
                  hint, [`browser-release-pending`](browser-release-pending.md).",
        remedy: "Build the image again, so that it takes the browser's newest release. Or \
                 acknowledge it in the machine's file, with why the machine is not exposed -- the \
                 stop prints the item to copy, its digest among it:\n\n```yaml\nacknowledge:\n  - \
                 warning: browser-behind\n    subject: chromium \
                 156.0.8078.159-1~deb13u1\n    digest: \
                 d9950d3b2781f3371ec24e2e377dcf798ceb5d604ac7fc7940d21c6782158a7f\n    because: \
                 the kiosk shows the one page of this machine's own server and nothing \
                 else\n```\n\nThe acknowledgement answers the browser's package and version, the \
                 milestone of Google's newest release and the urgent vulnerabilities it is due \
                 for, and lapses the day one of them changes: a newer milestone of Google's is a \
                 browser further behind, and asks again; Google's next release of the same \
                 milestone, about every week, does not (the same ruling, point 2). `atomos scan \
                 --machine <name> --bill-of-materials <image>.cdx.json` runs the step again, and \
                 nothing else.";

    /// A browser of the finished image that lacks only releases the intake
    /// still holds by its week (roadmap M4.257): a hint, never
    /// acknowledged -- the image is as current as the intake keeps it.
    BROWSER_RELEASE_PENDING = "browser-release-pending", Security, Information, Image, None,
        "The image's browser lacks a release the intake takes within its week",
        says: "The software-advisory step held the version of the image's browser to the releases \
               its maker publishes -- Google's listing of Chromium's releases for Linux, Stable -- \
               and found a newer release, of its own milestone or a newer one, that the intake \
               does not take yet ([the step](../build/scan.md#how-far-the-browser-is-behind), \
               roadmap M4.257):\n\n```text\nnote[browser-release-pending]: kiosk: Chromium \
               159.0.8154.107 lacks the newest of Google's Stable for Linux, 159.0.8154.112 of \
               2026-12-17, out 1 day: the intake takes it on 2026-12-24\n```\n\nA newer milestone \
               the browser lacks is named beside the release (`, a milestone above its \
               own`).\n\nIt is never acknowledged: Q-479's hint.",
        matters: "Every release is taken a week after it is published (the one intake rule, \
                  `atomos_intake::rule::due`): a build of today would not hold it either, so there \
                  is nothing to do yet but wait for the day the note names. That holds of a newer \
                  milestone's first release too: the intake holds it a week as every release (the \
                  coordinator's ruling of 2026-12-28, point 1). A release due at once -- a \
                  vulnerability of the browser's package is urgent, rated so by a source other than \
                  its maker -- or a week passed, is a warning, [`browser-behind`](browser-behind.md).",
        remedy: "Nothing now: build the image again on or after the day the note names, so that it \
                 takes the release. A browser at Google's newest release says nothing at all but \
                 the fact in the report, where the step lists every image's browser.";

    /// A program action left what every machine of the image would share
    /// and none may: a private key, a keystore, an SSH host key, or the
    /// bytes of a secret it was granted, raw, in base64 or in hexadecimal
    /// (decision 0326 points 9 and 14, roadmap M15.95).
    GENERATED_SECRET = "generated-secret", Security, Refused, Tree, None,
        "A program action left a key or a secret's bytes in the tree",
        says: "A program the build ran for an action -- a project's command, a recipe's tools -- \
               left in its layer a file that every machine of the image would share and none may: \
               a private key in a text form keys are kept in, a keystore (Java's JKS or JCEKS, \
               PKCS #12, a Lucene codec's keystore), one of OpenSSH's host keys, or the bytes of a \
               secret the action was granted -- as they are, in base64, standard or URL-safe, or \
               in hexadecimal. It names the path and what it found there, never the \
               bytes:\n\n```text\nerror[generated-secret]: /etc/example/certs/http.p12 holds a \
               keystore (PKCS #12): every machine of the image would share it (decision 0326 point \
               14)\nerror[generated-secret]: /opt/example/licence.log holds the bytes of the \
               secret vendor-licence, in base64: a secret granted to an action never reaches its \
               results (decision 0326 point 9)\n```",
        matters: "A key made in the build is the same key on every machine built from the \
                  configuration, and whoever reads one image holds it for all of them; a granted \
                  secret that reaches the tree reaches every machine of the project (decision 0326 \
                  points 9 and 14, the study `foreignsoftware`'s D-13 and section 4.2, where an \
                  installer's script made a CA's key, a keystore and a password inside the build). \
                  Lifting reads every file the action left \
                  ([lifting](../build/sandbox.md#what-an-action-left-lifted)) and searches it for \
                  these forms and for each granted secret's bytes -- a log or a cache the image \
                  drops too, for a granted secret: the action wrote it out; what the search cannot \
                  see -- a hash of the secret, a ciphertext, a compressed member -- is why a \
                  secret's grant taints the action's results too (point 10).",
        remedy: "Make the key where it belongs: on the machine, at its first start, by the service \
                 that uses it -- `keys: [generate]` hands a key the configuration needs to its \
                 operator ([decision 0013](../decisions/0013-generated-key-material.md)), and the \
                 vault holds a secret a machine is given. Where the program wrote a secret it was \
                 given into a log or a file it keeps, change its switches so that it does not; a \
                 secret is handed to a command as a file to read, never to keep.";

    /// A program action laid a path naming the kernel of the machine the
    /// build ran on: what it built is that machine's, not the image's
    /// (decision 0326 point 14, the study's section 4.2).
    BUILD_HOST_LEAKED = "build-host-leaked", Security, Refused, Tree, None,
        "A program action laid a path naming the build machine's kernel",
        says: "A program the build ran for an action left a path one of whose components is the \
               release of the kernel the build machine runs -- or ends in it after a `-` --, such \
               as kernel modules built for it or its \
               headers:\n\n```text\nerror[build-host-leaked]: \
               /usr/lib/modules/6.12.122+deb13-cloud-amd64/misc/vboxdrv.ko names the release of \
               the build machine's kernel, 6.12.122+deb13-cloud-amd64: the build machine's, which \
               no machine of the image runs, so the path leads nowhere there (decision 0326 point \
               14)\n```\n\nA release that is also one of the image's own kernels says nothing of \
               the build machine and is not refused.",
        matters: "What the program built is the build machine's, not the image's: modules for a \
                  kernel the image does not boot, headers that pull a whole kernel package in. The \
                  study `foreignsoftware` measured it (section 4.2: an installer built its modules for \
                  the build host's kernel, by `uname -r`), and the same image built on another \
                  machine would differ (section 13).",
        remedy: "Build for the image's kernel, which the build names, never for the kernel the \
                 build runs on: a step that asks `uname` takes what the sandbox answers -- one \
                 machine on every host --, and a module of atomos's own is built by its recipe for \
                 the image's kernel.";

    /// A program action laid an activation point or a trust anchor of the
    /// closed list -- a generator, PAM, sudoers, a trust store and the rest
    /// -- that has no typed form: held until acknowledged, path by path
    /// (decision 0326 point 13).
    ACTIVATION_POINT_LAID = "activation-point-laid", Security, Held(High), Tree, Some("path"),
        "A program action laid an activation point or a trust anchor",
        says: "A program the build ran for an action laid a file in one of the places of atomos's \
               closed list of activation points and trust anchors, kept in one place (decision \
               0326 point 13): a systemd generator, a drop-in for every unit of a type \
               (`service.d/`), systemd-tmpfiles' configuration beyond a directory made, a udev \
               rule that runs a program or starts a unit (`RUN`, `PROGRAM`, `IMPORT{program}`, \
               `IMPORT{file}`, `SYSTEMD_WANTS`), modprobe's `install` or `remove`, a bus's \
               activation file, a binary format of binfmt.d(5), the dynamic loader's preload list \
               or search path, PAM, the name service switch, sudo's configuration, polkit's \
               actions and rules, a store of trusted certificate authorities, dpkg's or apt's \
               configuration -- in `/etc`, `/usr/local` or `/usr` alike. It is laid as any other \
               file is, within what the action claims and by an owner the accounts know, and held \
               besides:\n\n```text\nwarning[activation-point-laid]: /etc/sudoers.d/example is \
               sudo's configuration: it runs or is trusted outside every review (decision 0326 \
               point 13); a project that means it acknowledges this path for the facts its finding \
               names\n```\n\nThe facts it is acknowledged for are the file's digest; for a link, \
               its target and the digest of the file it leads to -- the layer's, or the tree's \
               below it -- so that bytes changed behind the link lapse the acknowledgement too. A \
               link there that leads to no file -- to a link, a directory or nothing, or through a \
               link -- is refused ([landed-out-of-place](landed-out-of-place.md)): no bytes there \
               can be acknowledged.",
        matters: "A file there runs a program, or is trusted, outside every review: at every boot, \
                  at every event, for every login, in every process. atomos renders such things \
                  itself through their typed forms, as it renders a person's declaration, and an \
                  action's bytes reach them only where no typed form can exist and a person said \
                  so, path by path (the study `foreignsoftware`'s D-11, inverted from a deny list \
                  to an allow list by its security review's S-4). Where a typed form exists, the \
                  file is refused instead ([landed-out-of-place](landed-out-of-place.md)), the \
                  refusal saying how a project declares what it meant: a kernel parameter naming a \
                  program the kernel runs as root (`core_pattern`, `modprobe`, `poweroff_cmd`, \
                  `hotplug`) is a `Sysctl` resource of the project's own, and the service \
                  manager's own configuration (`system.conf`, `user.conf` and their drop-ins, \
                  whose `DefaultEnvironment=` reaches every service) a `DropIn` resource on the \
                  manager (decision 0326 point 13, amended 2026-12-29).\n\nWhat remains: an \
                  acknowledged file that itself names another -- PAM's `@include`, sudo's \
                  `@includedir`, the loader's `include` -- is acknowledged for its own bytes, not \
                  for what it names one level deeper; a file it names that lies on the closed list \
                  is held on its own, one that does not is not.",
        remedy: "Prefer the typed form: a unit, a drop-in for the one unit, a kernel parameter, a \
                 module's options. Where none exists and the file is what the action is for, \
                 acknowledge it for its path with the reason; the acknowledgement names these \
                 bytes, and a changed file is asked again.";

    /// A program action laid something where it may not: outside what it
    /// claims, in a typed kind's place and not in its form, an activation
    /// point that has a typed form, what the package step owns, or a
    /// program, library or link leading into a place a booted machine
    /// writes (decision 0326 points 13 and 14, the study's D-30).
    LANDED_OUT_OF_PLACE = "landed-out-of-place", Security, Refused, Tree, None,
        "A program action laid something where it may not land",
        says: "A program the build ran for an action laid a path that bytes atomos did not write \
               may not reach (decision 0326 points 13 and 14, the study `foreignsoftware`'s D-11 \
               and D-30), and says which rule it broke:\n\n- outside what the action claims -- its \
               `outputs` -- where it is not granted to write the tree;\n- where a typed kind lives \
               -- a unit's, a drop-in's, a kernel parameter's, a kernel module's or \
               systemd-tmpfiles' place -- and not in that kind's form, so that its writer cannot \
               render it again;\n- an activation point that has a typed form, the kernel's \
               `core_pattern`;\n- what the package step owns: dpkg's database, apt's sources and \
               keyrings;\n- a unit's program, a link, or a `PATH` or `LD_LIBRARY_PATH` that leads \
               into `/var`, `/home`, `/srv`, `/tmp`, `/run` or a pool's dataset, places a booted \
               machine writes;\n- a link where a file is read for where it reaches -- a user's \
               unit, an `environment.d` file -- that leads to no file, or one at, above or within \
               their directories that would lead that reading past them.\n\n```text\n\
               error[landed-out-of-place]: \
               /root/.npm/_logs/debug-0.log may not be laid by this action: it lies outside what \
               the action claims\nerror[landed-out-of-place]: /etc/systemd/system/example.service \
               may not be laid by this action: it runs /var/lib/example/bin/example, from a place \
               a booted machine writes (D-30)\n```",
        matters: "An action's bytes land only where it says they will -- what it claims, and typed \
                  kinds atomos renders again through the same schema and policy as a person's \
                  declaration -- so that one writer decides every object and every byte that runs \
                  is reviewed (decision 0326 point 13). A program run from a place the machine \
                  writes is a program the image does not hold: a self-updater replaces it, and \
                  nothing signed vouches for it (D-30).",
        remedy: "Claim what the action makes in its `outputs`; declare a unit, a kernel parameter \
                 or a module's setting as its kind rather than a file in its place; take what the \
                 package step owns to the package step; install programs and libraries under \
                 `/usr` or `/opt` and keep only state in `/var`.";

    /// A program action left a file owned by an identifier no account or
    /// group of the image has (decision 0326 point 18).
    OWNER_NOT_ALLOCATED = "owner-not-allocated", Security, Refused, Tree, None,
        "A program action left a file whose owner no account is",
        says: "A program the build ran for an action left a file or a directory owned by a user or \
               group identifier that no account or group of the image has, the action's own among \
               them:\n\n```text\nerror[owner-not-allocated]: /opt/example/bin/example is owned by \
               1001:1001, an identifier no account or group of the image has, which the first \
               account made later would own (decision 0326 point 18)\n```",
        matters: "An identifier nobody has is the identifier of whoever is given it next: the \
                  first account the machine makes later would own the file (decision 0326 point \
                  18, the study `foreignsoftware`'s D-34 and its security review's S-15; the \
                  study's lab found an archive's files owned by `1001:1001`). A file the action \
                  owns is root's, or an account's the accounts' owner gives its identifier: an \
                  account the action made is lifted as a contribution to the accounts, and its \
                  files are kept by its name.",
        remedy: "Have the program lay its files as root, or as an account the action makes or the \
                 configuration declares; an archive unpacked keeps the owners its maker had unless \
                 it is told not to (`tar --no-same-owner`).";

    /// A file or a directory a program action laid that every account may
    /// write, a directory without its sticky bit (decision 0326 point 14).
    WORLD_WRITABLE_LAID = "world-writable-laid", Security, Held(Medium), Tree, Some("path"),
        "A program action laid a path every account may write",
        says: "A program the build ran for an action left a file every account of the machine may \
               write, or a directory every account may write without the sticky bit that keeps one \
               account from taking away another's files (chmod(1), \"Restricted deletion flag\") \
               -- laid, or made at every boot by a `d` line of systemd-tmpfiles' it laid, which \
               names the line's path as the subject. It is kept as laid until \
               acknowledged:\n\n```text\nwarning[world-writable-laid]: /opt/example/cache is a \
               directory every account may write, without the sticky bit: any account may change \
               or take away what it holds\n```",
        matters: "A path every account may write lets any program running on the machine, under \
                  any account, change what the software reads or runs from it -- an installer's \
                  `chmod 777` or a `umask` left at `000` is enough (decision 0326 point 14, the \
                  study `foreignsoftware`'s D-11a: one finding per root cause). The image's own \
                  audit sees the finished tree; this finding names the action that laid it, when \
                  the build ran it.",
        remedy: "Change the program's switches or the action so that it lays the path with the \
                 mode it needs -- `0755` for a directory only its owner writes, a directory of the \
                 service's own under `/var/lib` declared in its module for what the service writes \
                 at run time -- or, where every account must write there, give the directory its \
                 sticky bit (`1777`, as `/tmp` has) and acknowledge the path with the reason.";
}
