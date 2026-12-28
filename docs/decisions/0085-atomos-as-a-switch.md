# 0085 -- atomos as a switch: derived, guarded, and admitted by certificate

**Date:** 2026-12-14 · **Status:** amended; accepted 2026-12-14, by the
owner's voice (Q-445 to Q-450); the design beyond the owner's answers is the
research's, the builder's to settle; the device enrolment's design pending
(F51); not built (roadmap M5.42-M5.52, M18.31) · **Amends:** Q-348 (hostapd
runs as the wired authenticator, never as a Wi-Fi access point on a router),
Q-199 (`clients: isolated` becomes the kernel's port isolation), Q-342
(every device's certificate issued centrally, the design pending) ·
**Research:** atomos-coordination `research/atomos-as-a-switch.md` ·
**Paragraphs:** §11b, §12, §12a · **Amended by:** Q-570 and Q-484 to Q-487
(2026-12-20: IPv4 only on bridges, no MLD; F51 answered; BPDU guard mstpd's
alone); [0284](0284-mdns-and-ssdp-reflected-one-way.md), proposed (SSDP
reflected one way); [0433](0433-the-wired-802-1x-authenticator-is-atomos-s-own.md)
(2026-12-28: the wired 802.1X authenticator atomos's own, hostapd out of
1.0)

> **Amended 2026-12-28** ([0433](0433-the-wired-802-1x-authenticator-is-atomos-s-own.md);
> the owner, chat 2026-12-27 ~10:55, D-20261227-1045-2). "802.1X ... by
> hostapd's wired driver" below reads: by atomos's own authenticator,
> which passes EAP to RADIUS/1.1 and derives no key; hostapd is in no image
> of 1.0, and Wi-Fi access points are not planned for 1.0. The rest of the
> 802.1X paragraphs -- EAP-TLS with atomos CA's certificates, no MAC
> bypass by default -- stands.

> **Amended 2026-12-20** (reconciliation R-12, R-50, R-54; Q-570). The
> text below stays for its reasons; three points of it are settled
> otherwise:
> - **No link-local IPv6 on bridges, and no MLD.** The owner, voice,
>   2026-12-15 about 20:35 (F06): "IPv4 only, inside and outside" -- Q-330
>   stands; bridges get no link-local IPv6, and multicast uses IGMP
>   snooping for IPv4 alone, "which answers the bridge question". The
>   open point of the last bullet of the Consequences is answered so, and
>   "IGMP and MLD snooping" reads IGMP snooping. IPv6 on foreign networks
>   a machine joins as a client is a separate decision (A-6, the owner,
>   voice, the night of 2026-12-18: "fully supported in 1.0, with privacy
>   addresses; the firewall covers v6 like v4") and does not reach the
>   networks atomos provides (Q-570).
> - **The device enrolment (F51) is designed**: answered by the owner on
>   2026-12-16 as Q-484 to Q-487 (enrolment at installation admitted by a
>   personal key, certificates from every build and update, the device
>   directory, foreign devices as runtime data); the status's "pending
>   (F51)" no longer holds.
> - **The kernel's BPDU guard does nothing under mstpd** (the
>   network-security gap audit of 2026-12-15, research
>   `network-security-gaps.md` L2.5 and C1, one of four switch defects "to
>   fix in the switch block"): in Linux 6.12 `br_stp_rcv()` returns before
>   the `BR_BPDU_GUARD` check whenever spanning tree is not the kernel's, so
>   the kernel's bridge flag is inert; the guards are mstpd's alone, and
>   their claim reads `mstpctl`, not the kernel flag. Roadmap M5.43 carries
>   the fix.

> **Amended 2026-12-22** (reflect block, roadmap M5.68; Q-492). "SSDP and
> UPnP are not relayed" no longer holds for SSDP: the owner decided on
> 2026-12-16 (Q-492, voice ~13:55) that SSDP is reflected one way exactly
> as mDNS is, which [decision 0284](0284-mdns-and-ssdp-reflected-one-way.md)
> builds -- by `atomos-reflect`, a program of its own, not `atomos-node`
> (Q-497). UPnP's Internet Gateway Device stays never relayed, in either
> direction.

## Context

A network today names one socket, shared through VLANs, and nothing
bridges. The owner asked for the whole picture of a switch -- spanning
tree, multicast, port security and the rest -- "derived from context, so
that nobody has to think about it, options only where they make sense, and
atomos always behaves correctly". Debian 13's kernel speaks only 802.1D's
old spanning tree, in which a new device waits 30 seconds, and RSTP needs
mstpd, which Debian carries from forky on.

## Decision

**A network on two or more sockets of a machine is a bridge** -- one
VLAN-aware bridge per machine, its ports' VLANs from the existing `vlan`
and `tagged` -- and nobody writes "bridge". What a switch does follows from
the project:

- **Loops: RSTP by mstpd**, on every bridge, always (with STP off the
  kernel forwards foreign BPDUs, and a loop through atomos would go
  unseen). **mstpd is built from pinned source in the build sandbox,
  reproducibly, as OpenZFS is** (decision 0054), until Debian forky
  carries it; then Debian's package replaces it. It runs in user space, so
  kernel updates do not touch it, and it makes failover a matter of
  seconds instead of 30 to 50, speaks RSTP with modern switches, and makes
  MSTP per VLAN possible later. The providing machine is root; edge ports
  by auto-edge; root guard and topology-change guard on every downstream
  port; BPDU guard only on ports of isolated networks. A port census reads
  the forwarding table and reports what spanning tree cannot see (a MAC
  flapping between ports, the machine's own address on a port).
- **Multicast**: IGMP and MLD snooping on, the querier where the machine
  has an address on the network, per VLAN; fast leave only where one host
  is seen behind a port. mDNS is reflected one way, along the firewall's
  routes; SSDP and UPnP are not relayed.
- **DHCP snooping, automatic**: on wherever atomos bridges ports, DHCP
  answers dropped from every port but the trusted one, an address binding
  from Kea's leases, its reservations and the project's machines, ARP
  checked against it. On a machine with a single uplink to a foreign
  switch, the risk analysis recommends enabling snooping on that switch.
- **Always on, with no switch**: router-advertisement and DHCPv6 guard on
  every bridge, a MAC limit per port, a storm-control floor in nftables'
  bridge family (XDP in front where the card has it natively, decision
  [0086](0086-xdp-and-the-dhcp-limit.md)), LLDP received and never sent.
- **One new fact**: on a machine that bridges a network it does not
  provide, which socket leads to the provider (`upstream`), confirmed at
  run time by the provider's DHCP answers and LLDP.

**802.1X in 1.0** (*against the recommendation*, which was after 1.0):
wired port authentication by hostapd's wired driver, EAP-TLS with
certificates of atomos CA. atomos-built devices get theirs automatically;
**external devices** -- printers and the like -- get theirs from atomos's
device management, the pattern of Q-342's external clients: exported as
PKCS#12 or PEM, the device's own renewal limits stated, a reminder before
expiry. How device management issues them is the enrolment design, pending
(below).

**802.1X only; no MAC authentication bypass by default.** 802.1X scales,
and a MAC address can be forged. MAB exists only as an explicit,
acknowledged risk acceptance (Q-338's form) for a named port or device. A
device without 802.1X otherwise gets no access, or an isolated network the
user chooses. Segmentation is the user's choice; atomos derives what it can
and explains it.

**Every device's certificate is issued centrally, the design pending**
(Q-450). One per device, for the LAN (wired 802.1X), Wi-Fi (WPA3-Enterprise,
the same 802.1X and EAP-TLS) and the VPN (WireGuard clients, Q-342): one
place, one CA chain, revocation, renewal and reminders. It works without
atomos Identity Management being deployed -- Identity Management is
optional, never a precondition and never in the way -- and atomos images
get their 802.1X centrally through the image. **How devices are enrolled
and where they are recorded is not decided** (F51, research
`device-enrolment.md`): the first proposal, a device registry in the
project's Git as the source of truth, was rejected by the owner, since
hundreds of laptops or external devices cannot live in the project; how
far atomos manages devices it does not build, which the owner views
critically, is part of the same open answer.

## Alternatives

- **The kernel's own spanning tree**: 30 seconds before a new device
  talks, longer than many DHCP clients wait.
- **mstpd from forky's package on trixie**: a package of another release,
  against §12a; building the pinned source is what decision 0054 does for
  OpenZFS.
- **802.1X after 1.0** (the recommendation): the owner chose 1.0.
- **MAB as a fallback by default**: a forged MAC opens the port, so the
  authentication proves nothing.
- **A switch section the user writes** (STP priorities, guards, snooping
  per port): every value derivable from the project, so a field would only
  be a way to get it wrong (§11b).

## Consequences

- Two new words in the language: `upstream`, a fact, and the port
  admission's choice for 802.1X, the only real option.
- A hand-addressed device on a snooped network needs a reservation; the
  drop is journalled with its MAC.
- mstpd joins OpenZFS as software atomos builds from source, with its own
  pin, oracle and replacement plan.
- On a bridge, Kea's packet socket sits behind the bridge's hooks, so the
  ruleset's per-client DHCP limit applies again there (to be measured as
  measurement 0095 was).
- Open, for the owner: a link-local IPv6 address on bridges, which the MLD
  querier needs (without it IPv6 multicast, mDNS among it, floods); and the
  device enrolment's design (F51), on which the issuing of certificates to
  devices atomos does not build waits.
