# 0407 -- No NVIDIA graphics in atomos 1.0

**Date:** 2026-12-27 · **Status:** accepted, the record of the owner's
decision D-20261227-1051 (Nick, in chat, 2026-12-27 ~11:00: "Then we do not
support NVIDIA in 1.0, and give very, very good support to Intel and AMD
instead. I will provide a laptop with AMD graphics too, but only next
year."), its details decided by the block nvidiaout ·
**Amends:** D-20261226-1651 as [0113](0113-the-graphics-exception-crate.md)
and [0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
record it (complete support on every modern card: Intel's and AMD's, no
longer NVIDIA's); D-20261223-0556's NVK, as
[0300](0300-the-exit-from-debian.md)'s Q11 records it (NVK kept for NVIDIA
machines: no longer); [0015](0015-coarse-driver-categories.md) (the
category `nvidia_graphics` goes);
[0263](0263-the-hardware-test-harness.md) (the claim
`undriven-graphics`); [0099](0099-hardware-requirements-per-image.md)
(the capability `graphics`, the inventory's cards and the claim
`updates:hardware_graphics`); [0311](0311-no-plugins-and-no-webassembly.md)
and [0275](0275-resources-every-change-a-typed-declaration.md) (NVIDIA
"only with nouveau": not with nouveau either) · **Stands beside:** D-20261223-0653-2 and
Q-072 (no proprietary NVIDIA driver, no foreign kernel modules), which this
leaves as they are but for nouveau · **Paragraphs:** §5c, §12, §12c, §13a · roadmap
M22.666; the study uigpuvendors (~/tcc/offload-logs/uikit/gpuvendors-report.md)

## Context

The owner asked on 2026-12-26 (D-20261226-1651) for excellent graphics
and complete support on every modern card the kernel supports -- Intel's,
AMD's and NVIDIA's, each with its open driver. The study uigpuvendors
read what that takes for NVIDIA, and found four things against it:

- **The desktop does not start on any NVIDIA card.** The compositor needs
  atomic mode setting (`atomos-compositor`'s `kms` module refuses a card
  without it), and nouveau offers it only behind its module parameter
  `atomic`, whose default is 0 in Linux 6.12 and in 7.3, the kernel line
  atomos builds (M24.13; `drivers/gpu/drm/nouveau/nouveau_drm.c`); 7.4
  first chose it by itself. Setting the parameter is a configuration
  nobody can test without a card, on a path whose soundness on Turing and
  newer the study could not establish.
- **Full speed only from Turing (2018) on,** with NVIDIA's GSP firmware:
  nouveau runs Maxwell, Pascal and Volta at their boot clocks.
- **Mesa's GL on Turing and newer is Zink on NVK,** a second translation
  of every program, measured 35-40 % slower to start on Intel; Blackwell
  needs Mesa 26.0 and Linux 6.16.
- **No card to test with:** decision D-20261225-0414-2 rules machines with
  graphics cards out, the test laptop is Intel's, and QEMU makes no PCI
  function of NVIDIA's (its one way to name a vendor, `vfio-pci`'s
  `x-pci-vendor-id`, passes a real device through).

Support that cannot be proven is not support. The owner chose to spend the
effort on Intel and AMD.

## Decision

**atomos 1.0 supports no NVIDIA graphics.** Intel's and AMD's graphics get
the very good support D-20261226-1651 asked of every vendor, with their
open drivers; the owner provides a laptop with AMD graphics in 2027.
Nothing that serves NVIDIA alone is kept and switched off: it goes (the
owner's "no stopgaps", D-20261226-1701).

1. **The configuration has no NVIDIA category.** `hardware:` takes
   `amd_graphics` and `intel_graphics`; `nvidia_graphics` is refused at
   its word with this decision named (`atomos_config::schema::hardware`),
   never read in another's place (0082). No image carries NVIDIA's
   firmware -- the GSP images nouveau loads among it -- and no module of
   the image names one.
2. **The kernel takes no NVIDIA card.** nouveau, nova's core and its DRM
   driver (`nova_core`, `nova`), the two TV encoders only nouveau drives
   (`ch7006`, `sil164`), the USB-C VirtualLink mode of NVIDIA's cards and
   the I2C controller on them that reaches it (`typec_nvidia`,
   `i2c-nvidia-gpu`), and the framebuffer drivers of NVIDIA's cards of
   before 2006 (`nvidiafb`, `rivafb`) are a category of the module
   blocklist (`atomos_config::expectations::blocklist`): not shipped, and
   refused by the kernel by name (`module_blacklist=`). atomos's own kernel
   (roadmap M24.13) is to build none of them -- its configuration the place
   where they are not built, the blocklist the place where they are
   refused --, a cut of its configuration that waits (block 03-kernelcut);
   until it lands, the kernel images ship today builds those of them
   Debian's configuration builds, and the blocklist alone keeps them out.
3. **A machine whose only graphics cards are NVIDIA's runs no desktop and
   no graphical kiosk.** An image that draws a session on the machine's screen -- a
   desktop, and a kiosk on a graphical display alike, which the one
   compositor draws -- needs the capability `graphics`
   (`atomos_hardware::graphics`): a graphics card other than NVIDIA's --
   Intel's, AMD's, a hypervisor's virtual card, a server's management
   controller's -- or no card in PCI at all, where the session draws in
   software on the firmware's framebuffer as it does today (Hyper-V's
   synthetic card on VMBus, QEMU's `ramfb`). Refused is a machine with at
   least one display card in PCI, every one of them NVIDIA's (the
   coordinator's ruling on the review's finding 3, 2026-12-27). The one
   comparison every installation makes before it writes (decision 0099)
   says it in one plain sentence of its own, each card by the model udev's
   hardware database names it by (`ID_MODEL_FROM_DATABASE`) beside its
   identifiers, or by its identifiers alone where udev has not said it
   (the coordinator's ruling on finding 4): "This computer has only an
   NVIDIA graphics card (GeForce RTX 3060 Mobile, 10de:2520). atomos 1.0
   does not support NVIDIA cards, so it cannot show a desktop or a kiosk
   here." `atomos install` refuses so today; atomos Setup reaches the
   comparison once the shared installation of train O (setupinstall2)
   lands, and waits for it. An updater holds a new version to the
   machine's record, which names the cards by their identifiers. Servers
   and routers are untouched: their console stays on the firmware's
   framebuffer, as it is on a machine whose card has no driver
   (REQ-PLANE-30).
4. **Beside Intel or AMD graphics, an NVIDIA card sleeps.** No driver
   takes it; a udev rule lets the kernel's runtime power management have
   its graphics function as it is added
   (`72-atomos-undriven-graphics.rules`, REQ-IMAGE-353) -- unless the
   firmware booted on it (`boot_vga`), whose framebuffer then carries the
   console of a machine with no other card --, the kernel itself lets the
   card's audio, USB and USB-C functions (`quirk_gpu_*`), and the port
   above powers the card off once all of them sleep -- in D3cold only where
   the firmware gives the port the ACPI power resources `_PR0` and `_PR3`,
   as hybrid laptops do. A monitor port wired to the NVIDIA card stays dark,
   said once in the manual (its graphics chapter) and once on Settings'
   Displays page where the machine has an NVIDIA card -- the page the
   library's port of Settings draws (uikit plan row uiportsettings2; today's
   page waits, and is given no sentence before it). The session
   draws on the other card: with NVIDIA's taking no driver, it is the one
   graphics card with a DRM device.
5. **The renderer stays vendor-neutral.** Nothing is written for Intel and
   AMD that shuts a third vendor out later: atomos-graphics asks the driver
   what it can do (EGL, GBM, KMS properties) and never names a vendor.
   NVIDIA's vendor is named only where NVIDIA is refused or left to
   sleep: the list of item 3, for what a person is told before an
   installation; the blocklist's category of item 2; the udev rule of
   item 4; and the hardware harness's claim that reads the card asleep.
6. **Mesa** builds no NVIDIA driver: Gallium's nouveau, Vulkan's (NVK),
   Gallium's tegra and Zink, whose one device-based use in Mesa's loader
   is NVIDIA's (`src/loader/pci_id_driver_map.h`, `loader.c`), leave the
   recipe (block mesarecipe). What AMD needs of the rest, read at
   mesa-26.3.3 and libdrm-2.4.134: libdrm's core and `libdrm_amdgpu`
   2.4.133 or newer (Mesa's `meson.build`, the libdrm table), no
   `libdrm_radeon` or `libdrm_nouveau`; and libelf (elfutils) for radeonsi,
   which Mesa refuses to build without it ("Gallium driver radeonsi
   requires libelf"), RADV needing it for its profiler's captures alone.

**What brings NVIDIA back** -- after 1.0, by a decision of the owner's:
a kernel line whose nouveau offers atomic mode setting by itself (7.4 and
later) or a nova that draws and shows; and a real NVIDIA card in atomos's
tests.

## Alternatives

- **nouveau's `atomic=1` as the lasting configuration of NVIDIA images**
  (the study's G4 (a)): one module option, still right on 7.4 -- but a
  path the study could not show sound on Turing and newer, and no card to
  test it on.
- **A second, legacy mode-setting path in the compositor** (G4 (c)): two
  ways for one thing, against §5c, and never tested.
- **NVIDIA kept until a 7.4-based long-term kernel** (G4 (b)): support in
  name, while every NVIDIA desktop failed to start.
- **NVIDIA's own driver:** ruled out by Q-072 and D-20261223-0653-2, and
  unchanged.

## Consequences

- A project that named `nvidia_graphics` is refused at the word; a laptop
  that has Intel or AMD graphics beside an NVIDIA card names that vendor's
  category.
- On a hybrid laptop the NVIDIA card costs no power where its firmware
  lets the port power it off; an external monitor wired to it does not
  work.
- On a machine whose firmware gives the card's port no `_PR3` -- a
  desktop tower's slot -- the card stays powered at what its firmware set,
  with no driver to lower its clocks: a server or router with an NVIDIA
  card spends that power. nouveau without GSP firmware lowered nothing
  either, and on such a machine it did not power the card off.
- What QEMU can show is claimed on every machine the tests boot: the
  rule as written (`hardening:graphics_device/nvidia_left_to_sleep`), and
  nouveau not shipped and refused (`hardening:not_shipped/nvidia`,
  `hardening:modules/blocked`); udev reads the rule without a complaint
  on the desktop machine's QEMU test (`udevadm verify`). The cards the
  hardware unit records (`updates:hardware_graphics`) are claimed on a
  machine that draws a session and takes updates, which no QEMU test boots
  yet: its derivation and its reader are held by unit tests.
  That the rule suspends an NVIDIA card, and that a card's port reaches
  D3cold, is a claim on a machine with one, which atomos has none of --
  QEMU makes no PCI function of NVIDIA's: the hardware harness's
  `undriven-graphics` reads it where an operator runs it
  ([decision 0263](0263-the-hardware-test-harness.md), amended
  2026-12-27), its breaker the kernel's default `on` left in
  `power/control`.
- A desktop's or graphical kiosk's manifest names the capability
  `graphics`, which an updater of an earlier version does not know: it
  refuses the manifest as unreadable, and a machine of such an image
  installed before this version is installed anew. No compatibility before
  1.0 ([decision 0082](0082-no-compatibility-before-1-0.md)); servers and
  routers, which need no graphics, update as before.
- Roadmap rows that serve NVIDIA alone are closed as not in 1.0; the
  dropped table names this decision.
