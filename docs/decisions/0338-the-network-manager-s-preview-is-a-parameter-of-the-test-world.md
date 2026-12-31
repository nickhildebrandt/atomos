# 0338 -- The atomos Network Manager's preview is a parameter of the test world

**Date:** 2026-12-24 · **Status:** proposed 2026-12-24 by the netimage block
(roadmap M21.1's remainder, archreview-r46 R46-3; the reading of the
one-build rule ruled right by the coordinator, 2026-12-24), for the
coordinator's review · **Paragraphs:** §3, §5, §7, §12b; "One way, no
relocation" · **Amends:** CONTRIBUTING.md "One way, no relocation", for
the duration below · **Cites:** the owner's decisions A-1 to A-10
(2026-12-18, atomos-coordination `research/atomos-network-manager.md`
section 10 step 1),
[0121](0121-the-network-manager-speaks-route-netlink-itself.md),
[0136](0136-varlink-synchronous-for-the-network-manager-s-model.md),
roadmap M21.1, M21.3, M21.4 and M21.27, D-20261223-0852-2 (one build)

**Amended by:** the coordinator's ruling of 2026-12-30 (no debt row for the
service: its profile enforced -- see "Amendment (2026-12-30)" below).

## Context

The owner's decisions A-1 to A-10 replace NetworkManager by the atomos
Network Manager on every machine, in one release (M21.27, "never two
subsystems in one release"). Until that switch, the new subsystem has to
run in images -- every acceptance topology is to pass every claim on it
before the switch is made (research section 10 step 2) -- while no image
that ships carries it. Research section 10 step 1 fixed the mechanism as
**one cargo feature of the build**, `network-manager-preview` on
`atomos-modules`, refused by the contract stage in a release build, and
asked that the record starting the milestone amend CONTRIBUTING's rule
against parallel paths for its duration. No record did; decision 0121
does not mention the preview.

On 2026-12-23 at 08:52 the owner decided **one build**
(D-20261223-0852-2): every program and library is compiled once and
delivered identically in every image; no different builds per image,
device or role. A cargo feature is a second build of the `atomos`
command -- the one that writes images -- and a second `atomos-modules`
inside it: exactly what that rule takes away. The rule does not take away
what an image is *given*: images differ by their configuration, compiled
once.

Two more ways were open: a key of `atomos.yaml`, or a flag of the
commands that build. A key is a setting a person writes and a release
reads, so `atomos build`, `atomos installer write`, `atomos install` and
`atomos publish` would build a preview image for whoever wrote it; a flag
of those commands is the same with fewer words. Research section 10 step
1 wants the opposite: images with the preview exist only in test runs.

## Decision

1. **A parameter only the test world can construct.** The preview is a
   value, `atomos_cli::program::Preview`, whose one field is private to
   the test world's module and which one function makes:
   `Preview::of(&TestArguments)`, from `atomos test`'s argument
   `--network-manager-preview`. The program is a row of the one table of
   programs (`atomos_programs::NETWORK_MANAGER`, decision 0264), carried
   and put beside `atomos` by a release as every program an image may
   carry is, and handed as each of them is. The build is asked for an
   image by `Wanted`: `WhatShips`, or `ATest(Option<Preview>)` -- the
   test daemon laid from where atomos's programs are, as every build of a
   test lays it, and, where the test asks, the `Preview`; `atomos build
   --test` hands none (`ATest(None)`), and only the test world's build of
   a configuration hands a preview.
   `atomos build`, `installer write`, `install` and `publish` have no
   argument it could come from and cannot write one -- the compiler
   refuses it, which two `compile_fail` doc tests of the type hold
   (a literal outside the test world, and `Preview::of` of another
   command's arguments). `atomos build --test` lays the test daemon and
   no preview. An image already built and handed to `atomos test` with
   the preview is refused, not tested as it is. No key of `atomos.yaml`,
   no environment variable, no cargo feature.
2. **One function chooses, every step that differs reads it.** The
   configuration a build reads holds the subsystem the build was asked
   for (`atomos_config::schema::Config::subsystem`,
   `Subsystem::NetworkManager` as it is assembled, or
   `Subsystem::AtomosNetworkManager`), set by the build from what it was
   asked before anything reads it -- the programs its modules run are
   read first, before any passphrase is asked; `Subsystem::of(config)` is
   the one answer. Under the preview:
   - the binding writes the network plan (`atomos_settings::plan_files`:
     the plan at `/etc/atomos/network-plan.json`, mode 0644 since it holds
     names and addresses and no secret, and a `.link` file per card that
     names it) **in place of** NetworkManager's keyfiles, and binds every
     network at the build, since no installer writes a plan;
   - the `networks` module's backend step installs the atomos Network
     Manager -- its account `atomos-network`, its unit, its boot check,
     the bonding driver's option -- **in place of** NetworkManager, its
     keyfiles and `90-atomos.conf`;
   - the claims a test asks follow it: of the kernel over netlink, by
     `ip`, and of the service -- active, so `READY=1`, holding the plan
     whole, its model's socket its group's, NetworkManager no unit of the
     image's -- in place of NetworkManager's profiles; several ways out,
     VLANs, bonds, PPPoE and Wi-Fi are claimed under the preview by the
     rows that build them in the atomos Network Manager (M21.10 on);
   - the `networks` module runs `atomos-network-manager`
     (`Module::programs`, `Module::runs` by `Subsystem::of`), so the build
     reads it with the other programs the modules run and lays it at
     `/usr/lib/atomos/atomos-network-manager`, as the table places it,
     for that machine alone.
   - the memory module keeps the service that owns the links as the
     network that must survive (measurement 0193's survivors): the atomos
     Network Manager's unit under the preview, its budget measured in the
     preview router's QEMU run by 0193's rule, never NetworkManager's,
     which the image does not carry; its step names it only under the
     preview, so that without it the step is today's.
   - a machine with what the preview neither builds nor claims yet is
     refused at its binding, naming it and the row that builds it in the
     atomos Network Manager: an address taken by a lease, and a machine
     that asks whoever answers on its networks -- each learnt by the
     engines' leases (M21.6), and the reconciler learns no resolver before
     them --; a network arriving tagged, a bond, a PPPoE session, a
     wireless network, a `WireGuard` access, a link between sites (Q-274),
     a dynamic name (M21.10 on);
     and a machine whose networks name no socket and which is handed no
     settings. The `networks` module refuses whoever answers itself too,
     for a plan made without the build.
   Never both in one image. Without the parameter nothing changes: the
   image's steps, files and record are today's. `Config::subsystem` is
   a field of the configuration, set in one place, the build's, from
   `Wanted`: the type the compiler holds is `Preview`, the one way a
   command line reaches that place.
3. **The unit, each directive derived from what the program does**
   (decided.md's reconciler section; M21.3 and M21.4's "Left"):
   `Type=notify` with `WatchdogSec=30s`, restarted on failure with a
   doubling delay; `User=atomos-network` with
   `CapabilityBoundingSet=CAP_NET_ADMIN` and `AmbientCapabilities=` the
   same; `RestrictAddressFamilies=AF_UNIX AF_NETLINK`, in the machine's
   network namespace, `IPAddressDeny=any`; `RuntimeDirectory=` its own,
   where its model's socket is, the socket its group's, which a client
   is given; `FileDescriptorStoreMax=2` with `NotifyAccess=main` (the
   model's two memfds, decision 0136, as the program manifest's kept
   descriptors; systemd keeps the store across a restart by its default,
   `FileDescriptorStorePreserve=restart`);
   `After=systemd-udev-trigger.service`; and
   `Requires=`/`After=` the firewall's load (research section 4.13, O3:
   no link up before the policy table), which the firewall module writes
   for whatever brings the networks up, as it does for NetworkManager;
   `Before=network.target network-online.target`. A store of none cannot
   be written (`NonZeroU8`). The
   hardening claims' ceiling (`systemd-analyze security`) holds the unit's
   exposure, so a capability added beyond the list fails the claim.
4. **A card's identity is in the plan** (netcardevents' decision 1, the
   coordinator 2026-12-24): `LinkKind::Ethernet { card }` and
   `LinkKind::Wireless { card }`, `Card::PermanentAddress` or
   `Card::Path` (`pci-DDDD:BB:DD.F`), one definition in
   `atomos-network-plan` that the schema, the settings' checks, the
   keyfiles and the plan all read; a plan naming one card twice is
   refused. **A card's absence is judged by the hardware's own
   enumeration, never by the first look at udev**: once udev's coldplug
   is over (its queue empty and a grace after it), a card of the plan
   that no link of the kernel is named for is *coming* where its bus
   enumerated it -- its path's device is there, or, for an address, a
   link of the kernel has that permanent address under another name or a
   network controller is enumerated without its link yet -- and *absent*
   only where not; coming is said at `notice` and waited for by the
   kernel's announcement of its link, absent at `crit` where a network the machine serves is on it (Q-517).
   A controller bound to a driver that makes no network device --
   `vfio-pci` and its vendors' `<vendor>_vfio_pci` variants, which hand it
   to a virtual machine, and `pci-stub` and `pci-pf-stub` -- brings no
   card: a card at its slot is absent, said with the driver that holds
   it, and it keeps no card known by its address coming (the
   coordinator's ruling of 2026-12-24, option (a) of the review's finding
   5: the hardware's own fact, not a timer). A radio whose driver binds it
   and makes no link without its firmware still keeps an address's card
   coming: sysfs says nothing of a failed firmware load, and no timer
   stands in for it; a row that reads the driver's failed load as the
   kernel's own fault ends it (roadmap M21.1's Left). Every device or link
   that goes while the enumeration reads it is read as gone, never as a
   failure of the read: hotplug is what it is read for.
   The enumeration read is the PCI bus's network controllers (class
   0x02) in sysfs, which is every card of the machines atomos is built
   for today: a card on another bus -- USB -- is judged by its link
   alone until a row reads that bus too, and a controller without its
   link keeps an address's card coming, never absent, the side that
   waits rather than the one that gives up.
5. **The only declared parallel path.** CONTRIBUTING's "One way, no
   relocation" is amended for the duration of M21: two subsystems own
   links in the code base, one at a time per image, chosen by item 2's
   one function. Nothing else may take this exception. **M21.27 removes
   it**: the switch deletes `Subsystem` and `Config::subsystem`,
   `Preview`, the test world's argument, the keyfile writer and
   NetworkManager's module, and every
   image is the atomos Network Manager's.

## Alternatives

- **The cargo feature of research section 10 step 1**: rejected by
  D-20261223-0852-2 -- a second build of `atomos`, the program that
  builds every image; the contract stage's refusal of a release built
  with it would be a check of text guarding what a type can make
  impossible.
- **A key of `atomos.yaml`**: a person-facing setting a release reads,
  so `build`, `install` and `publish` would make preview images.
- **A flag of `atomos build`**: the same, and a second meaning of the
  one command that writes what ships.
- **Both subsystems in one image, one of them stopped**: "never two
  subsystems in one image" (12-netswitch, M21.27).

## Consequences

- `atomos test <configuration> --network-manager-preview` builds and
  boots an image the atomos Network Manager owns; its claims are asked as
  every test's are. Stage 3 of M21.1 to M21.5 runs on such images.
- The release package carries `atomos-network-manager` beside the other
  programs for images (decision 0069), so that an installed `atomos test`
  finds it; no image that ships carries it.
- `atomos-config` and `atomos-modules` depend on `atomos-network-plan`
  (a leaf), for the card's identity and the plan's place.
- M21.27's switch has a short list to delete, all of it named here.

## Amendment (2026-12-30): the service runs under its profile, enforced

The coordinator ruled (2026-12-30) that a new row of `UNPROFILED` is the
owner's alone to grant, and granted none for the atomos Network Manager,
which holds `CAP_NET_ADMIN` and reads what strangers send. So under the
preview its unit's manifest says its `AppArmor` profile is enforced
(roadmap M4.9; `atomos_config::expectations::ENFORCED`), and two things
differ beside those item 2 lists:

- the hardening module's step installs `AppArmor`'s parser, as it does on
  every machine that runs an enforced unit, and the image carries the
  one loader of its enforced profiles, `atomos-apparmor-profiles.service`;
- the unit of item 3 also names its profile (`AppArmorProfile=` without
  `-`), wants and is ordered after that loader, and reads, as its
  trace in QEMU showed and its manifest says (decision 0411), the
  accounts its callers' scopes are by, OpenSSL's configuration,
  `/sys/class/net`, the PCI bus's
  devices and the device tree they lead to, and the ruleset
  `ExplainPacket` evaluates (`ReadOnlyPaths=`).

The claims follow: `hardening:apparmor/enforced/atomos-network-manager`,
its order after its loader, and `every_process_profiled` with no debt row.
