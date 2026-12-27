# drivers

## Summary

The hardware a machine has, in four coarse categories, and what each category
needs installed. Whoever writes the configuration does not have the machine in
front of them, so a chipset is not something they can name — and the build
cannot look, because there is nothing to look at. A category says *there is an
AMD card in this machine*; what that means in packages is this module's to know
([decision 0015](../decisions/0015-coarse-driver-categories.md)).

It is [§12c](../../CONTRIBUTING.md#12c-the-minimal-standard-and-only-additions)
in one module: **take the minimal standard and only add.** Nothing is on by
default, and a configuration that names no category gets a machine with
exactly what Debian ships — an image whose configuration names no graphics
category has no Mesa stack in it, because nobody asked for one. What a
category's packages bring stays, but for the one rule and two units of
alsa-utils whose work `audio`'s own rule does, which dpkg leaves out
([below](#sound-cards-set-to-their-initial-state-as-they-appear)).

"Configured" means installed and nothing written beside it, with three
exceptions: `wifi`'s two, the country the radio may transmit in and the
confinement of the supplicant it brings; and `audio`'s one, the
udev rule that sets each sound card to its initial state as it appears. The kernel's own device
matching loads the right driver when the hardware is there, and module loading
is open ([§12](../../CONTRIBUTING.md#module-loading-stays-open--a-guarantee-given-up-on-purpose)),
so there is no list of modules to load early.

All the categories a configuration names are **one build step**, for the reason
[packages](packages.md) gives: apt resolves a set.

## Parameters

| Field | Type | Default | Required | Meaning |
| --- | --- | --- | --- | --- |
| `hardware` | list of categories | empty | no | The kinds of hardware this machine has. Each category at most once; the order does not matter |

The categories, and what each one installs:

| Category | Installs |
| --- | --- |
| `amd_graphics` | `firmware-amd-graphics`, and the graphics stack below. `amdgpu` and `radeon` are in the kernel; Mesa's `radeonsi` and RADV are in the stack |
| `intel_graphics` | `firmware-intel-graphics`, `intel-media-va-driver` (Gen8 and later), `i965-va-driver` (everything before), and the graphics stack |
| `audio` | `alsa-ucm-conf`, `alsa-topology-conf`, `alsa-utils`, `firmware-sof-signed`, `firmware-intel-sound`. The sound server -- PipeWire, the one sound stack -- is the [`media`](media.md) module's, which a sound card brings as a desktop session does ([decision 0220](../decisions/0220-the-media-stack-is-a-module-of-its-own.md)) |
| `wifi` | `firmware-iwlwifi`, `firmware-atheros`, `firmware-realtek`, `firmware-brcm80211`, `firmware-mediatek`, `firmware-ti-connectivity`, `firmware-libertas`, `wpasupplicant`, `wireless-regdb`, `iw`, `rfkill` |

The **graphics stack**, installed once whichever and however many graphics
categories are named: `libgl1-mesa-dri`, `libegl-mesa0`, `libgbm1`,
`libvulkan1`, `mesa-vulkan-drivers`, `mesa-va-drivers`, and the two tools that
answer "does any of this work" at a console without a display server —
`vulkan-tools` (`vulkaninfo`) and, with the video decoding, `vainfo`
(`vainfo --display drm`). Not libglvnd's `libEGL.so.1` (`libegl1`): the
category names Mesa's EGL driver, and a program that draws through EGL
depends on the loader itself.

**Nothing only an X client uses** (roadmap M3.255): atomos runs Wayland
alone, with no X11 in 1.0 (Q-301, amended 2026-12-20), so no category names
Mesa's GLX (`libglx-mesa0`), VDPAU (`mesa-vdpau-drivers`, `vdpauinfo`: its
one device constructor, `vdp_device_create_x11`, takes an X display) or
`mesa-utils`, whose `glxinfo` asks an X server and whose `eglinfo` comes in
the same Debian binary package, `mesa-utils-bin`, which depends on GLX and
libX11 all the same. What of X11 an image still carries comes with a package
that needs it, and an oracle names each member with that package:

| Image | X11 members | Brought by |
| --- | --- | --- |
| A machine with a graphics card alone | 16 packages, 5.0 MiB | Mesa itself (`mesa-libgallium`, `libegl-mesa0`, `mesa-vulkan-drivers` depend on `libx11-xcb1`, seven `libxcb-*` and `libxshmfence1`), and the two console diagnostics: `vulkan-tools` (`libx11-6`, `libxcb1`, for `vulkaninfo`'s and `vkcube`'s X11 surfaces) and `vainfo` (`libva-x11-2`, its X11 display, with `libxext6` and `libxfixes3`). Ten of the sixteen are the diagnostics', and stay with them when Mesa is built without X11 |
| The laptop's atomos Desktop | 49 packages, 10.7 MiB | the above; GTK 4's X11 backend (`libx11-6` and seven X extension libraries); cairo's; Chromium's (`chromium-common` depends on `x11-utils`, which depends on `libgl1`, so GLX stays here, as GStreamer's GL library needs it too); and the media stack's (FFmpeg's `libavutil59` needs `libvdpau1` and `libva-x11-2`, GStreamer's bad set `libxkbcommon-x11-0`) |

The same for each graphics kind. Measured on trixie with `apt-get -s`
(2026-12-24, the oracle's own counts after the cut): on a machine with a
graphics card alone the cut takes 19 packages, 13.3 MiB, out -- GLX, VDPAU,
`mesa-utils` and what only they brought, its X11 members from 24 to 16; on
the desktop 4 packages, 3.2 MiB (`mesa-utils`, `mesa-utils-bin`,
`mesa-vdpau-drivers`, `vdpauinfo`), and no X11 library, since Chromium,
GTK, GStreamer and FFmpeg keep every one. The rest goes only with atomos's
own builds of GTK, Mesa and Chromium (`-Dx11-backend=false`,
`-Dplatforms=wayland -Dglx=disabled`, Ozone's Wayland alone) -- but for
what the two console diagnostics need, which stays as long as they are
Debian's.

What the project's consent decides (`proprietary`, Q-521), as
`atomos_config::proprietary::parts` has it -- the one place that does:
every `firmware-*` package above is the consent's firmware, and the video
decoding -- `mesa-va-drivers`, `vainfo`, and Intel's
`intel-media-va-driver` and `i965-va-driver` -- its codecs;
each is installed only under `proprietary: true`, and the step carries
`firmware` and `codecs`, each `taken` or `left out`, as inputs of its key.
The rest is installed either way. Mesa's Vulkan drivers carry Vulkan
Video's H.264 and H.265 decoding as Debian builds them, and Mesa's shared
library the gallium decoders, under `false` too -- the warning says both
(roadmap M3.77).

Two fields elsewhere reach this module, and only when `wifi` is named, both
the machine's site's, in the project: the wireless country is derived from them
([Q-067](../QUESTIONS.md) as Q-518 amends it,
[the schema](../schema/README.md#which-country-the-radio-is-in)) and written as
`options cfg80211 ieee80211_regdom=<country>` into
`/etc/modprobe.d/90-atomos-wireless.conf`, under a header that says what it was
derived from in the words of `atomos_config::country::of`, which the build log
says too.

| Field | How it decides the country |
| --- | --- |
| `country` of the site | When written, it is the answer: an ISO 3166 code in capitals |
| `timezone` of the site | Otherwise, the one country tzdata's `zone1970.tab` names for the zone: `Europe/Vienna` is Austria |
| — | A zone several countries keep, or one no country does -- `UTC`, which a machine of a project with no sites keeps, among them -- is refused until a site writes its `country`. The locale is never asked |

The country and its reason are inputs of the step only when `wifi` is named, so
a machine with no wireless card is not rebuilt because its site's timezone
moved; the reason names no line of the project file, so a line moved there
rebuilds nothing.

### The interface other modules call

`support(build, &[Hardware], taken, country)` installs and configures a set of
categories, with the proprietary parts the project's consent takes, a wireless
card told `country` (`Option<&Country>`, `atomos_config::country::of`'s answer)
-- refused before anything is installed where a wireless card is asked for
without one -- and `packages(&[Hardware], taken)` answers which packages they
mean. Nothing calls them
yet: the hardware a machine has is something a configuration says, not
something another module works out.

## Prerequisites

It runs after [system-file](system-file.md), which writes the wireless country,
after [systemd-unit](systemd-unit.md), through which it enables the
supplicant, and after [apt](apt.md), which installs every package. `wifi`'s
`wpa_supplicant.service` is this module's line in the image's preset, and is
enabled as its unit's `[Install]` section says: for `multi-user.target` and
under the name the bus starts it by, `dbus-fi.w1.wpa_supplicant1.service`
(Q-398). The firmware lives in
`non-free-firmware`, and each category takes it, with a graphics card's video
decoding, only where the project writes `proprietary: true`
([decision 0118](../decisions/0118-one-consent-for-everything-proprietary.md),
Q-521): Debian builds its VA-API drivers with H.264, HEVC and VC-1
in them. A project that takes nothing proprietary gets each category's free
parts -- Mesa, ALSA's routing, the supplicant, the regulatory database -- and is
told in the warning [`proprietary-left-out`](../warnings/proprietary-left-out.md)
what each category goes without.

### No Bluetooth

There is no category for Bluetooth: atomos 1.0 leaves it out whole, for its
security (the owner, 2026-12-27; [decision 0406](../decisions/0406-bluetooth-leaves-atomos-1-0.md),
which supersedes [0226](../decisions/0226-bluetooth-pairs-only-at-the-person-s-word.md)).
No image carries BlueZ, PipeWire's Bluetooth plugin or a controller's
firmware: of network-manager, dpkg leaves out its Bluetooth plugin, and of
the Wi-Fi firmware and the general firmware the controllers' files --
Intel's `intel/ibt-*`, Realtek's `rtl_bt/`, MediaTek's `BT_RAM_CODE_*` and
its MT7622 and MT7668 patches, Qualcomm's `qca/`, Atheros' `ar3k/` and
`ath3k-1.fw`, TI's `TIInit_*`, Broadcom's `*.hcd` and NXP's `nxp/uart*`,
each a filter of its own in the [apt module](apt.md). A file a Wi-Fi driver
names as well stays: MediaTek's MT7663 patch and Marvell's combined
firmware under `mrvl/`, which one chip's Wi-Fi and Bluetooth both load.
The apt module's test with real dpkg installs Debian's kernel and the
firmware packages and holds, by each Wi-Fi driver's own `.modinfo`, that no
firmware it names is left out and that every such file a package ships is
unpacked. BlueZ's library stays whole in its package: another package may
link it (brltty, for one), and it reaches nothing without the kernel's
family. The kernel's Bluetooth
modules -- the stack and every controller's driver -- are on
[the hardening's blocklist](hardening.md#the-blocklist): not shipped, the
stack refused by the kernel by its name, and every other one with it. A configuration that still
names `bluetooth` is refused at the word. A combined Wi-Fi and Bluetooth chip
keeps its Wi-Fi under `wifi`: its Wi-Fi driver needs nothing of Bluetooth's,
but for Redpine's RS9113 and RS9116, which Debian builds to need it and
which are blocked with it.

### Sound cards: set to their initial state as they appear

`audio` writes one udev rule, `/etc/udev/rules.d/90-atomos-alsa-init.rules`
(roadmap M4.165), in place of alsa-utils' `90-alsa-restore.rules`, which
dpkg leaves out with the package's two units of stored state
([apt](apt.md#what-dpkg-leaves-out)):

| As udev adds | The rule runs | Why |
| --- | --- | --- |
| a card's control device, `controlC<n>` | `alsactl init <n>` | The card's UCM profile's boot sequences where it has one -- its levels and switches, and on a SOF card the DSP's equaliser, dynamic range and beam-forming data -- and otherwise ALSA's own initialisation database. Nothing else sets them: PipeWire runs no boot sequence (1.4.2's ALSA plugin never asks for `_boot`), and sets the elements of a route's path as it opens the card |
| the control device of an AMD ACP digital microphone's card | `alsactl init`, every card | The HD-audio card's UCM profile takes the microphone into its own once the microphone's card exists (alsa-ucm-conf's `HDA-Intel.conf`), so the HD-audio card is initialised again. alsa-utils' rule found it by a note a shell wrote as the HD-audio card appeared, and initialised that card alone; a rule names no other device. So every card present as the microphone's control device is added is initialised again -- an HDMI or a USB card among them, and possibly while the person's sound server holds them, where the microphone's driver probes late or is loaded again. The brief of M4.165 dropped this branch; it stays, a departure, because without it the HD-audio card's profile never runs its boot sequence with the microphone in it. Untested on hardware: no ACP machine is open to the project |

`alsactl` runs as alsa-utils' rule ran it, with `HOME=/run/alsa` and
`XDG_RUNTIME_DIR=/run/alsa/runtime`, so that alsa-lib reads no person's
configuration. alsa-utils' rule ran `alsactl restore`, and its
`alsa-restore.service` ran it again for every card at boot and `alsactl
store` at shutdown: an atomos machine keeps no mixer state across a boot --
its writable layer is memory ([decision 0094](../decisions/0094-one-state-model.md)) --
so every restore found none, said so, and initialised the card as `init`
does. The person's levels are WirePlumber's, kept in its state per person
and set on the card by PipeWire ([media](media.md), decision 0220). On a
card ALSA's database does not name, `alsactl init` initialises it "using a
generic method" and exits 99, which udev says; alsa-utils' rule exited 99
there too (measured on QEMU's HD-audio card). What the card's controls hold with and without the rule, after the
sound server has the card, is [measurement
0405](../measurements/0405-a-sound-card-s-first-sight.md).

## Declared ports

None. A driver opens nothing.

## Hardening

What it holds to:

- **No display server, and nothing that pulls one in**
  ([§12c](../../CONTRIBUTING.md#the-display-server-is-not-ours-to-decide)). A
  graphics category is the video path — firmware, OpenGL through EGL,
  Vulkan, video decoding through VA-API. The Xorg video drivers depend on
  the X server itself, so they are not here, and a desktop that runs only
  Wayland does not arrive with an X server it never asked for. Which display
  server a machine runs is the business of whatever module provides one.
- **Only additions.** No category removes anything; the Debian kernel keeps
  every module it shipped.
- **Only from Debian.** Every name is a package in the official archive, and an
  oracle checks that against a real package index.
- **No early-load list.** It existed only for the module lock, which is gone;
  written down now, it would load `i915` on a machine with an AMD card. Only
  signed modules load at all — that is the [hardening](hardening.md) module's
  and the kernel command line's.
- **A radio is told a country, never guessed one.** The site's `country` or
  the one country its zone names; anything else is refused before the build,
  and a wireless step that lost its country is refused rather than given
  `00`, the world domain: the planner never makes one.

- **The radio's supplicant runs confined.** `wifi` brings `wpa_supplicant`,
  which Debian's unit starts on every boot as root with everything root has —
  `systemd-analyze security` scores it 9.6. A drop-in over it gives it the
  baseline every unit of atomos's carries and on top of it what driving a
  radio takes: `CAP_NET_ADMIN` and `CAP_NET_RAW`, netlink, a packet socket
  for the key exchange, an internet socket for the interface's ioctl, local
  sockets for the bus and its control sockets, and `/dev/rfkill`. That
  scores 2.5 as measured; the running machine is held at the ceiling its drop-in says (`X-AtomosExposure=`, [derived](systemd-unit.md#the-exposure-each-unit-says)) and asked
  (`hardening:confined/wpa_supplicant.service`,
  [measurement 0064](../measurements/0064-a-radio-of-its-own.md)).
- **And as a user of its own**, `atomos-wpa-supplicant` ([decision
  0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md), point 9):
  an account with no home, no shell and no password; the hardening drop-in,
  written through the [unit module](systemd-unit.md)'s `harden`, names the
  user and hands it the two capabilities it keeps (`AmbientCapabilities=`),
  so that the ceiling derived from the drop-in counts the user; its group
  stays Debian's `netdev`, in which its control sockets are made.
- **And called by what drives the radio alone** (decision 0243, point 9,
  amended 2026-12-23): the bus's policy for `fi.w1.wpa_supplicant1` is
  atomos's, whole, in one file,
  `/etc/dbus-1/system.d/atomos-wpa-supplicant.conf`, written by one
  function from the list of what drives the radio in the image. Nobody but
  those it names may hold the name, call it or hear its signals -- which
  tell the networks in range, and so where the machine is; the supplicant's
  user holds the name and asks the bus for nothing else; and NetworkManager,
  which runs as root (Q-120), calls it and hears its signals. Debian's
  policy for the name (`/usr/share/dbus-1/system.d/wpa_supplicant.conf`)
  is never unpacked -- dpkg's filters keep it out, as [apt](apt.md#what-dpkg-leaves-out)
  writes them -- since the bus merges every policy file into one set of
  rules and applies a group's or a user's after the default context's:
  Debian's lets root hold the name and every member of `netdev` call it, a
  group no account of an atomos machine is in, and so a grant nobody
  declared, which would override atomos's denial. On an image without
  `wifi`, where NetworkManager may bring `wpasupplicant` all the same, no
  policy names the supplicant, so nobody may hold or call its name: the
  supplicant runs only where a radio is named. The atomos Network Manager's engine joins the list behind
  `network-manager-preview` (M21.12), and takes NetworkManager's place at
  the switch (M21.27).

## Cut to atomos

**Checked:** 2026-12-21

What was read:

- Debian's `wpasupplicant` 2:2.10-24 in trixie: its unit, its bus policy —
  only root owns `fi.w1.wpa_supplicant1` — and what it opens on a running
  machine;
- [`systemd.exec`](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
  for each directive of the drop-in, and `systemd-analyze security` for what
  each one is worth;
- hostap's [`wpa_supplicant.conf`](https://w1.fi/cgit/hostap/plain/wpa_supplicant/wpa_supplicant.conf)
  for the access point a test stands for.

What was decided: the drop-in above, every grant with its reason; that the
supplicant joins its network as before under it — on the kernel's simulated
radios, through an access point the test stands for — and what that costs,
nothing, is [measurement 0064](../measurements/0064-a-radio-of-its-own.md).

Taken since (2026-12-21, decision 0243): running it as an account of its
own, with a policy of atomos's own that lets the account own its name.

Taken since (2026-12-23, decision 0243 point 9 amended): who may call it.
Debian's bus policy (`2:2.10-24+deb13u2`, read from the package) lets root
own the name, and root and the group `netdev` call it and hear its signals
-- by `send_destination` and by `send_interface` alone, the second a grant to
any destination. atomos's policy says the whole of it, for what drives the
radio alone, and Debian's is left out by dpkg's filters, which [§12a](../../CONTRIBUTING.md#neutralise-never-delete)
counts as no removal; NetworkManager reaches the supplicant as before. **Checked:** 2026-12-23

Taken since (2026-12-25, roadmap M4.165): a sound card's initial state.
Read: Debian's `alsa-utils` 1.2.14-1 in trixie, its udev rule and its two
units, against alsa-utils' own template of the release (Debian's rule
holds `LABEL="alsa_restore_go"` twice and no `alsa_restore_std`, so udev
drops two `GOTO`s and every card falls into the branch of an AMD ACP
microphone); `alsactl`'s `restore` and `init` (`state.c`, `init_ucm.c`),
alsa-lib's UCM (`src/ucm/main.c`, which runs a boot sequence only when
asked for `_boot` or `_fboot`), PipeWire 1.4.2's ALSA plugin (which never
asks), and alsa-ucm-conf 1.2.14's `HDA-Intel.conf` and `sof-hda-dsp.conf`.
Built: the rule above in place of the package's, `init` in place of
`restore` -- there is no state to restore -- and the package's rule and
units left out by dpkg ([measurement
0405](../measurements/0405-a-sound-card-s-first-sight.md)); it lands only
on the owner's word under Q-598, since Debian's rule and units stop
acting. Two departures from the brief of M4.165, named in its row: a rule
of atomos's own name with dpkg leaving the package's out, where the brief
laid a rule over the package's by its name and left the units; and the
branch of an AMD ACP microphone kept, every card, where the brief dropped
it. **Checked:**
2026-12-25

## Tests

`crates/atomos-modules/tests/drivers.rs`, planned and run against a sandbox that
records what it is asked:

| Test | Level | What it proves |
| --- | --- | --- |
| `a_configuration_that_names_no_hardware_gets_none_of_this` | L1 | No Mesa, no PipeWire, no wireless firmware, no X server, and nothing written |
| `a_graphics_category_brings_the_stack_the_vendor_needs_and_the_one_they_share` | L1 | AMD's firmware and the shared stack, and not another vendor's firmware |
| `a_graphics_category_names_its_vendor_s_part_and_the_wayland_stack_and_nothing_else` | L1 | Each graphics category's whole list, exactly: its vendor's part, the EGL, Vulkan and VA-API stack and the two console tools -- so nothing an X client alone uses |
| `no_graphics_category_brings_a_display_server` | L1 | Both graphics categories together name no X server package, and the video path is whole |
| `audio_names_what_recommends_would_have_brought`, `wifi_names_the_two_pieces_the_backend_only_recommends` | L1 | The packages that are only *recommends* elsewhere are named |
| `a_sound_card_is_set_to_its_initial_state_by_alsactl_as_it_appears` | L1 | REQ-IMAGE-341 by its decision table: under the header every file atomos writes has, the rule's lines exactly -- `alsactl init <n>` for a card's control device, `alsactl init` for every card where the device is an AMD ACP digital microphone's -- and no rule on a machine without `audio` |
| `a_project_that_takes_nothing_proprietary_gets_each_category_s_free_parts_alone` | L1 | Under `proprietary: false`, no firmware and no video decoding, every free part, and another key for the step |
| `the_same_categories_in_a_different_order_are_the_same_step` | L1 | Order does not change the key; a different set does |
| `a_wireless_card_is_told_the_country_the_configuration_implies`, `the_file_says_why_in_the_words_that_derived_the_country`, `nothing_is_written_about_a_country_for_a_machine_without_a_wireless_card`, `the_country_reaches_the_key_only_where_it_decides_something`, `a_step_that_lost_its_country_is_refused` | L1 | `Europe/Vienna` becomes `AT`; the file's header says `atomos_config::country::of`'s reason for a written `country`, a zone one country keeps and one several do; no file without `wifi`; the country and its reason in the key; a wireless step without them refused, nothing installed |
| `a_step_that_names_something_that_is_not_a_category_is_refused`, `a_step_with_nothing_in_it_says_so`, `a_tree_that_will_not_take_the_packages_says_so` | L1 | The refusals, each naming what was wrong |
| `the_supplicant_runs_as_a_user_of_its_own_with_two_capabilities` | L1 | Its account has no way in, its unit names the user and the two capabilities its hardening keeps, and its bus policy is held to its golden copy, `tests/golden/drivers/supplicant-policy.txt` (read against dbus-daemon(1)'s grammar and decision 0243): nobody but those named holds, calls or hears it, its user holds the name, NetworkManager as root calls it; nothing of it without a radio |
| `tests/apt.rs`, "the one bus policy that names the supplicant is atomos's" | L2 | Over the network, by real dpkg: the wifi image's whole package set -- every package a step of the laptop example's plan installs, NetworkManager and `wpasupplicant` among them -- installed on a root laid from Debian's packages, and its drivers' step run, leave exactly one file among the bus's policies that names `fi.w1.wpa_supplicant1`, atomos's, and the supplicant with its bus activation file arrived. Run by the `mechanism` stage |
| `desktop_session::a_desktop_session_plays_and_records_sound_through_its_card` (QEMU, `crates/atomos-cli/tests/qemu/desktop_session.rs`) | L3 | REQ-IMAGE-341 as udev reads it, on a desktop whose configuration names `audio`, through `acceptance::sound_cards::the_card_is_initialised_by_the_drivers_rule`: the rule as the booted image holds it is the module's byte for byte, `udevadm verify` passes it, `udevadm test` queues exactly one program as the card's control device is added, `alsactl init 0`, and no `alsactl` as it changes or as a PCM device of the card is added, and the boot's journal says udev ran it. The row of an AMD ACP microphone's card needs that hardware ([media](media.md) has the rest of the test) |
| `desktop_session::a_sound_card_s_first_sight_measured` (QEMU, ignored) | L3, measurement | REQ-IMAGE-341, through `acceptance::sound_cards::the_card_s_first_sight_measured`: [Measurement 0405](../measurements/0405-a-sound-card-s-first-sight.md): the card's controls, WirePlumber's volume and a tone's level at the boot, and after the card is taken from its driver and given back without and with the rules that initialise it |
| `every_package_a_category_names_is_a_package_debian_has` | oracle | Every name has a `Version:` record in a real package index (`apt-cache show`), and none of them depends, recursively, on `xserver-xorg-core` — Debian's own dependency graph asked, so a Mesa package that started depending on the X server is found rather than shipped. Run by the `mechanism` stage |
| `what_a_project_without_consent_takes_is_free_by_debian_s_own_sections` | oracle | Nothing a category takes under `proprietary: false` is of a `non-free` section, what the firmware adds is all `non-free-firmware`, and what the codecs add is each refused without consent by its source or its own name (but `vainfo`): Debian's own records asked |
| `every_x11_member_of_an_image_is_needed_by_a_library_of_it` | oracle | For each graphics kind, the laptop's desktop and a machine with the card alone carry exactly the X11 members their tables name -- X.Org's libraries by their sources, GLX, libva's X11 backend, VDPAU and xkbcommon's X11 keymaps by their names -- each with a package of the image that depends on it directly, every chain of needs ending at a library that is no X11 member. Prints each image's count and size |

The claims, derived from the block and answered on the booted machine:

| Claim | Level | What it asks |
| --- | --- | --- |
| `hardware:<category>/installed` | L2 | The image's list (`/usr/lib/atomos/packages`) names the package the category would be useless without: `firmware-amd-graphics`, `firmware-intel-graphics`, `alsa-ucm-conf`, `wpasupplicant` -- and, under `proprietary: false`, `libgl1-mesa-dri` for each graphics category |
| `hardware:wifi/country` | L3 | `iw reg get` reports `country <XX>:` — the kernel's answer, not the file's, so a database that did not load, a signature the kernel refused or a card that ignored the hint all show as a different answer. It points at the site's `country` when that was written |
| `hardware:wifi/supplicant_callers` | L3 | A process of nobody's in the group `netdev` that calls the supplicant for its interfaces (`busctl`, under `setpriv`) is refused by the bus: `Call failed: Access denied`, on its standard error (the claim kind `command-refused`). The bus judges a caller's groups as the kernel gives them (`SO_PEERGROUPS`), so the policy for the group is what is asked. Broken by Debian's grant to `netdev` written back beside atomos's policy and the bus reloaded, where the call is answered; mended by its removal |

**Deliberately not claimed: that any hardware works.** A configuration names
categories, not cards, and a claim that a card of an unknown chipset works is
one nobody can make true. So what is claimed is what is in the image and
settled about it.

**The scenario** is the radio fixture's acceptance test,
`a_machine_joins_its_wlan_through_an_access_point_the_test_stands_for`: a
machine on a wire that joins a WLAN too, with `wifi` and `audio`, as
[`atomos test`](../../manual/src/concepts/how-a-machine-is-tested.md#a-wlan) tests it. Its radio is one of the kernel's
simulated ones, bound as the image ships; the access point the test stands
for is another, bridged to the prober's wire, letting in with the passphrase
the vault holds. Every claim holds — the radio's country, the supplicant
confined and running, a member of `netdev` refused by the bus when it calls
the supplicant, the network up on its radio with the vault's secret and
joined by SAE, as NetworkManager asks the supplicant over the bus —
and is broken and mended, and asked again after the machine's world was
disturbed: a cable pulled on the WLAN's wire is the access point's uplink
gone, and **the fault injection** is the access point itself off the air for
a minute, after which the machine joins again within twenty seconds
([measurement 0064](../measurements/0064-a-radio-of-its-own.md)).

## Pitfalls

- **A graphics category is not a desktop.** It makes the card usable; it brings
  no display server, no compositor and no session.
- **No NVIDIA graphics in atomos 1.0**
  ([decision 0407](../decisions/0407-no-nvidia-graphics-in-atomos-1-0.md)).
  `nvidia_graphics` is no category, and a file that names it is refused at
  the word, saying why. The kernel refuses nouveau and nova, so an NVIDIA card
  stays without a driver and sleeps -- unless the firmware started on it,
  when it keeps the console. On a laptop with Intel or AMD graphics beside
  it, name that vendor's category: the session draws there, and a monitor
  port wired to the NVIDIA card stays dark. A machine whose graphics cards
  are all NVIDIA's runs no desktop and no graphical kiosk: `atomos install`
  refuses it before anything is written, in one sentence naming each card by
  its model where udev's hardware database knows it. A machine with no
  graphics card in PCI at all draws in software on the firmware's
  framebuffer.
- **A radio needs its site's country.** It is taken from the site's zone
  where tzdata's `zone1970.tab` names one country for it; a zone several
  countries keep -- `Europe/Berlin` is Germany's, Denmark's, Norway's,
  Sweden's and Svalbard's -- or `UTC`, which names none, is refused until the
  site writes its `country`. Never guessed from the locale.
- **A site's `country` is written in capitals.** `de` is refused, because it
  is also a language.
- **A category named twice is refused.** It installs nothing extra, so a repeat
  is usually two lists merged where one of them said something else.
- **There is no category for a chipset or a driver name.** `nvidia`, `gpu` or
  `i915` are not categories; a package the categories do not cover goes under
  [packages](packages.md).

## Example

### Minimal

```yaml
# render01.atomos.yaml
hardware: [amd_graphics]
```

### Realistic

A laptop: Intel graphics, sound and a wireless card, at the Berlin site — so
the radio is told `DE`:

```yaml
# laptop.atomos.yaml
keyboard: de
locale: de_DE.UTF-8

hardware: [intel_graphics, audio, wifi]
```

A laptop with AMD graphics beside an NVIDIA card, which sleeps:

```yaml
# workstation.atomos.yaml
hardware: [amd_graphics, audio]
```

And a kiosk whose clock is kept for Zurich while it stands in Liechtenstein —
the case a site's `country` exists for. The project says where it stands:

```yaml
# atomos.project.yaml
name: lobby
organisation: Example Organisation
title: The office's machines
sites:
  - name: vaduz
    timezone: Europe/Zurich
    people: 8
    country: LI
machines:
  - name: kiosk01
    instances: one
```

and the kiosk's file what it has:

```yaml
# kiosk01.atomos.yaml
hardware: [intel_graphics, wifi]
```

### Refused

A category twice:

```yaml refused hardware
# laptop.atomos.yaml
hardware: [audio, wifi, audio]
```

A country written as a language:

```yaml refused sites.country
# atomos.project.yaml
name: office
sites:
  - name: berlin
    timezone: Europe/Berlin
    people: 8
    country: de
machines:
  - name: laptop
    instances: one
```

## See also

- [apt](apt.md) — installs everything a category names
- [packages](packages.md) — for software no category covers
- [kernel](kernel.md) — the general firmware and the microcode every real machine
  gets without naming a category
- [hardening](hardening.md) — which modules may load, and which never can
- [The schema](../schema/README.md#hardware-in-four-words) — the categories as
  the configuration sees them
- [Decision 0015](../decisions/0015-coarse-driver-categories.md) — why coarse
- [Decision 0406](../decisions/0406-bluetooth-leaves-atomos-1-0.md)
  — why there is no Bluetooth
