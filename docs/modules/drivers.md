# drivers

## Summary

The hardware a machine has, in six coarse categories, and what each category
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

"Configured" means installed and nothing written beside it, with five
exceptions: `wifi`'s two, the country the radio may transmit in and the
confinement of the supplicant it brings; `bluetooth`'s two, BlueZ's
pairing policy and the confinement of its daemon; and `audio`'s one, the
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
| `amd_graphics` | The graphics stack below. `amdgpu` and `radeon` are in the kernel; Mesa's `radeonsi` and RADV are in the stack |
| `intel_graphics` | `intel-media-va-driver-non-free` (Gen8 and later, with Intel's closed media kernels), `i965-va-driver` (everything before), and the graphics stack |
| `audio` | `alsa-ucm-conf`, `alsa-topology-conf`, `alsa-utils`. The sound server -- PipeWire, the one sound stack -- is the [`media`](media.md) module's, which a sound card brings as a desktop session does ([decision 0220](../decisions/0220-the-media-stack-is-a-module-of-its-own.md)) |
| `wifi` | `wpasupplicant`, `wireless-regdb`, `iw`, `rfkill` |
| `bluetooth` | `bluez` |
| `bluetooth` with `audio` | `libspa-0.2-bluetooth`, PipeWire's Bluetooth plugin: the headset profiles, and SBC, mSBC, aptX and aptX HD, LDAC, LC3, Opus and FastStream. Debian builds it without AAC, whose encoder is non-free (DQ-21): a headset that offers AAC is spoken to in another codec |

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

Every image carries what of this is proprietary, where its hardware needs
it ([decision 0118](../decisions/0118-one-consent-for-everything-proprietary.md)
as amended; the owner, 2026-12-29): the video decoding -- `mesa-va-drivers`,
`vainfo`, and Intel's `intel-media-va-driver-non-free` and `i965-va-driver`
-- carries codecs under patent pools, as do Mesa's Vulkan drivers, whose
Vulkan Video decodes H.264 and H.265 as Debian builds them. Nothing
switches them off, and they add no input to the step's key. A category's
firmware is the [kernel](kernel.md) module's (roadmap M24.15).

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

`support(build, &[Hardware], country)` installs and configures a set of
categories, with the proprietary parts they need, a wireless
card told `country` (`Option<&Country>`, `atomos_config::country::of`'s answer)
-- refused before anything is installed where a wireless card is asked for
without one -- and `packages(&[Hardware])` answers which packages they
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
(Q-398). A category's firmware is the
[kernel](kernel.md) module's, laid from linux-firmware's release for the
drivers of its family, and each category takes it, with a graphics card's
video decoding, which this module installs, wherever it is written: Debian
builds its VA-API drivers with H.264, HEVC and VC-1 in them, and whoever
builds the image agrees to the terms of both ([decision
0118](../decisions/0118-one-consent-for-everything-proprietary.md) as
amended; [What is not free in an
image](../../manual/src/concepts/what-is-not-free.md)).

### Bluetooth: pairing only at the person's word

`bluetooth` brings Debian's BlueZ and lays a policy over it, in the two files
its daemon reads -- each read whole, with no directory of fragments beside it,
so atomos's to write whole (§12a). What the controller accepts at all is
this; a person's consent to each pairing is the pairing agent's, in
`atomos-bluetooth`, which the settings daemon runs for the session and
serves to Settings and the shell ([decision 0226](../decisions/0226-bluetooth-pairs-only-at-the-person-s-word.md)).

```text
             what the controller accepts             what the person decides
  /etc/bluetooth/main.conf, input.conf          the agent, atomos-bluetooth
  ------------------------------------          --------------------------
  Secure Connections where both have them       a pairing the person began,
  no Just Works re-pairing                      for that device alone, or the
  private LE addresses                          one phone that asks while the
  visible only when asked, 120 s by default     person made the machine visible
                                                the code compared or typed
                                                every other request refused
  HID from paired devices only
```

| Setting | File | Why |
| --- | --- | --- |
| `SecureConnections = on` | `main.conf` | P-256 and AES-CCM wherever both sides have them. Not `only`: in Secure Connections Only mode the kernel takes a BR/EDR link only with an authenticated P-256 key, and as responder over LE refuses Just Works -- so a headset, earbuds or a speaker, which have no keypad and no display and pair by Just Works alone, could never pair, which is what Bluetooth on a laptop is for (D-10, ME-14). The cost the research gave `only` (peripheral-security Q5), "devices older than Bluetooth 4.1/4.2", was too small: it is every device without input and output. Legacy PIN pairing stays impossible, as the pairing agent refuses every PIN request; against a downgrade of the key's size (KNOB, CVE-2019-9506) or of Secure Connections themselves (BLUFFS, CVE-2023-24023) stand the kernel's checks. The acceptance test pairs a device of no input and no output by Just Works under it |
| `JustWorksRepairing = never` | `main.conf` | A paired device that asks to pair again by Just Works is refused, so nobody near can take over its keys unseen. BlueZ's default, stated so that it stays |
| `Privacy = device` | `main.conf` | Resolvable private addresses over LE, so the machine cannot be followed by its address; device privacy mode still accepts a peer that advertises its identity address (Core Specification, Vol 3, Part C, 10.7) |
| `DiscoverableTimeout = 120` | `main.conf` | Visible to others only when a person asks, for two minutes unless they ask for another time -- `atomos-bluetooth` allows a second up to five minutes -- as Android is; BlueZ's own 180 s, and 0, which is for ever, are not |
| `AlwaysPairable = false` | `main.conf` | Bonding only while an agent is there to ask the person |
| `AutoEnable = true` | `main.conf` | Each controller powered as it appears: neither visible nor, until something is paired, connectable -- the kernel scans for pages only for devices on its accept list |
| `ClassicBondedOnly = true` | `input.conf` | A BR/EDR keyboard or mouse is taken only from a paired device: CVE-2023-45866 let an unpaired one type. Debian's default, stated |

Bluetooth needs no country: it hops in the 2.4 GHz band every country gives
it alike. `bluetooth.service` is enabled for `bluetooth.target`, which udev
pulls in when a controller appears, and under the name the bus starts it by,
`dbus-org.bluez.service`, as the package's script would (Q-398). The
package's script also enables the user unit `mpris-proxy`, which only
mirrors a person's media players to a remote device's display; a headset's
buttons reach the session through `/dev/uinput` without it, and it stays
taken back.

A machine is said to have Bluetooth by naming the category, as every
category is named until roadmap M3.51 derives them from what a
configuration holds (Q-466). A desktop session does not derive it: it is
named as `audio` is, one rule for every hardware category (the coordinator,
2026-12-21, and roadmap M3.51 as amended).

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
  graphics category is the video path — OpenGL through EGL,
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
  [measurement 0064](../measurements/0064-a-radio-of-its-own.md)). The same
  drop-in bounds it ([decision
  0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)
  item 8), each bound with why: `TasksMax=4` -- itself, one thread that
  starts nothing, the `kill` Debian's unit runs beside it for a reload, and
  room -- and `MemoryHigh=16M`, a throttle and never an end: its program,
  and the networks in range it keeps, 200 at most (`bss_max_count`), a few
  kilobytes each. Sized from what it does; no record has read its memory.
  And it keeps its memory where the key of the network it joins, which
  NetworkManager hands it over the bus, would outlive it: `MemorySwapMax=0`,
  `MemoryZSwapMax=0` and `LimitCORE=0`, said why (`systemd::Given::Handed`).
- **And as a user of its own**, `atomos-wpa-supplicant` ([decision
  0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md), point 9):
  an account with no home, no shell and no password; the hardening drop-in,
  written through the [unit module](systemd-unit.md)'s `harden`, names the
  user and hands it the two capabilities it keeps (`AmbientCapabilities=`),
  so that the ceiling derived from the drop-in counts the user; its group
  stays Debian's `netdev`, in which its control sockets are made.
- **And never reloaded.** Debian's unit reloads it by `/bin/kill`, which
  an image without procps does not carry; nothing asks a reload --
  NetworkManager tells it every network over the bus, and it reads no file
  -- so a second drop-in, `20-atomos-no-reload.conf`, empties
  `ExecReload=`, as the health module's does smartmontools'.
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
- **Bluetooth's daemon runs confined.** Debian's unit bounds `bluetoothd`'s
  capabilities to `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE` already but
  leaves it every address family, every device and every system call:
  `systemd-analyze security` scores it 6.0. The drop-in gives it the baseline
  and on top of it the two capabilities -- the kernel's management channel
  and the L2CAP protocol numbers below 0x1001 -- local, Bluetooth and
  kernel-cipher sockets (`AF_ALG`: AES-CMAC for private addresses and signed
  writes), `/dev/rfkill`, `/dev/uhid` for a keyboard's or a mouse's reports
  and `/dev/uinput` for a headset's buttons, and its state directory. That
  scored 2.2 as root; it is held at the ceiling its drop-in says (`X-AtomosExposure=`, [derived](systemd-unit.md#the-exposure-each-unit-says)), asked of the running machine
  (`hardening:confined/bluetooth.service`) -- measured but not asked
  running, since it starts only with a controller; the acceptance test gives
  it two virtual ones and asks it there
  ([measurement 0161](../measurements/0161-bluetoothd-confined.md)). The
  same drop-in bounds it ([decision
  0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)
  item 8), each bound with why: `TasksMax=2` -- its one task, as Debian's
  `LimitNPROC=1` holds it, and the helper systemd's executor forks for its
  state directory as it starts -- and `MemoryHigh=16M`, a throttle and
  never an end: its program, and the controllers, the devices in range and
  the paired devices' services it keeps, a few kilobytes each. Sized from
  what it does; no record has read its memory. And it keeps its memory
  where the link keys of every device paired with it, which it loads from
  `/var/lib/bluetooth` and holds while it runs, would outlive it:
  `MemorySwapMax=0`, `MemoryZSwapMax=0` and `LimitCORE=0`, said why
  (`systemd::Given::Handed`).
- **And as a user of its own**, `atomos-bluetoothd` (roadmap M22.104), as
  ChromeOS runs BlueZ: an account with no home, no shell and no password,
  owner of BlueZ's bonds (`/var/lib/bluetooth`, [decision
  0094](../decisions/0094-one-state-model.md)); the hardening drop-in naming
  the user and handing it the two capabilities it keeps; a bus policy, `/etc/dbus-1/system.d/atomos-bluetoothd.conf`,
  granting that user BlueZ's name and the calls bluez 5.82 makes of what
  registered with it on an atomos machine, and nothing more (roadmap
  M4.179): the pairing agent, PipeWire's media endpoints and headset
  profiles -- interfaces only BlueZ's clients serve, granted to every
  destination, since those clients are known by unique names alone; no
  advertisement, monitor, player or GATT service, which no atomos program
  registers -- `GattProfile1`'s `Release` on WirePlumber's BLE-MIDI
  profile, and `GetManagedObjects` at the exact roots PipeWire and
  WirePlumber register (`/MediaEndpoint`, `/MediaEndpointLE`,
  `/org/freedesktop/pipewire/battery`, `/midi`).
  Debian's policy grants root `org.freedesktop.DBus.Properties` and
  `ObjectManager` on every destination; granted to a user, which overrides
  what another service's policy denies everyone, that would let a
  `bluetoothd` taken over from the radio read every service's object tree
  and rewrite the Wi-Fi networks through `Properties`, as the supplicant
  trusts its bus policy alone. `bluetoothd` sets no property of
  PipeWire's or the agent's, and the one it reads elsewhere, the host
  name's, `hostname1`'s own policy grants everyone. Each grant is held on
  a running `dbus-daemon`: each call passes from the account and is
  refused from one outside it, and another service's properties and object
  tree are refused to the account. WirePlumber's BLE-MIDI server, which
  offers the machine as a Bluetooth MIDI instrument, is made anew at
  `/midiserver<N>` each time the person's session comes back to the front,
  a path no exact grant follows: where a sound server meets Bluetooth,
  `/etc/wireplumber/wireplumber.conf.d/atomos-bluetooth-midi.conf` empties
  its list of servers (`override.monitor.bluez-midi.servers = []`), and its
  device enumeration, `/midi`, stays. That, and `bluetoothctl`'s
  `advertise`, whose callbacks are refused, are known limits the manual
  names until the broker (M22.105). And a udev rule,
  `/etc/udev/rules.d/70-atomos-bluetoothd.rules`, giving its group
  `/dev/uhid` and `/dev/uinput` (each also a static node, which the kernel
  names before its module loads) and write access to `/dev/rfkill`, by
  which BlueZ switches a blocked radio back on when the person powers it;
  the person's own `uaccess` to `/dev/rfkill` stays. Who may call BlueZ
  stays Debian's policy's -- everyone -- until atomos's broker admits the
  person's Settings, the shell and PipeWire alone (roadmap M22.105).

## Cut to atomos

**Checked:** 2026-12-21

What was read:

- Debian's `wpasupplicant` 2:2.10-24 in trixie: its unit, its bus policy —
  only root owns `fi.w1.wpa_supplicant1` — and what it opens on a running
  machine;
- Debian's `bluez` 5.82-1.1 in trixie: its unit, which bounds the
  capabilities and leaves the rest open; its bus policy -- only root owns
  `org.bluez`, and anybody may call it; its `main.conf` and `input.conf`,
  every key; and bluetoothd's sources for what it opens (`src/shared/crypto.c`
  for `AF_ALG`, `profiles/input` and `hog` for `/dev/uhid`, AVRCP for
  `/dev/uinput`, `src/rfkill.c`);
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

Taken since (2026-12-23, roadmap M22.104): running `bluetoothd` as an
account of its own, as the supplicant's -- a policy of atomos's own beside
Debian's for `org.bluez`, whose root grant stays and grants a daemon that no
longer runs as root nothing, and the devices it opens given its group. What
BlueZ does not allow: nothing of what it needs is root's alone once the two
capabilities are ambient -- the kernel's management channel asks
`CAP_NET_ADMIN`, the profiles' L2CAP numbers below 0x1001
`CAP_NET_BIND_SERVICE`, and both are a capability, not a user; Debian's
unit's `LimitNPROC=1`, which never bound root, binds now and is met: the
daemon runs as one task. Its exposure falls from 2.2 to 2.0
([measurement 0161](../measurements/0161-bluetoothd-confined.md)).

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
| `a_graphics_category_brings_the_stack_the_vendor_needs_and_the_one_they_share` | L1 | The shared stack, and no firmware package of Debian's |
| `a_graphics_category_names_its_vendor_s_part_and_the_wayland_stack_and_nothing_else` | L1 | Each graphics category's whole list, exactly: its vendor's part, the EGL, Vulkan and VA-API stack and the two console tools -- so nothing an X client alone uses |
| `no_graphics_category_brings_a_display_server` | L1 | Both graphics categories together name no X server package, and the video path is whole |
| `audio_names_what_recommends_would_have_brought`, `wifi_names_the_two_pieces_the_backend_only_recommends` | L1 | The packages that are only *recommends* elsewhere are named |
| `a_sound_card_is_set_to_its_initial_state_by_alsactl_as_it_appears` | L1 | REQ-IMAGE-341 by its decision table: under the header every file atomos writes has, the rule's lines exactly -- `alsactl init <n>` for a card's control device, `alsactl init` for every card where the device is an AMD ACP digital microphone's -- and no rule on a machine without `audio` |
| `every_category_gets_its_free_parts_and_its_video_decoding_and_no_firmware_package` | L1 | Every category's free parts and a graphics card's video decoding, together, and no package of Debian's firmware |
| `the_same_categories_in_a_different_order_are_the_same_step` | L1 | Order does not change the key; a different set does |
| `a_wireless_card_is_told_the_country_the_configuration_implies`, `the_file_says_why_in_the_words_that_derived_the_country`, `nothing_is_written_about_a_country_for_a_machine_without_a_wireless_card`, `the_country_reaches_the_key_only_where_it_decides_something`, `a_step_that_lost_its_country_is_refused` | L1 | `Europe/Vienna` becomes `AT`; the file's header says `atomos_config::country::of`'s reason for a written `country`, a zone one country keeps and one several do; no file without `wifi`; the country and its reason in the key; a wireless step without them refused, nothing installed |
| `a_step_that_names_something_that_is_not_a_category_is_refused`, `a_step_with_nothing_in_it_says_so`, `a_tree_that_will_not_take_the_packages_says_so` | L1 | The refusals, each naming what was wrong |
| `the_supplicant_runs_as_a_user_of_its_own_with_two_capabilities` | L1 | Its account has no way in, its unit names the user and the two capabilities its hardening keeps, and its bus policy is held to its golden copy, `tests/golden/drivers/supplicant-policy.txt` (read against dbus-daemon(1)'s grammar and decision 0243): nobody but those named holds, calls or hears it, its user holds the name, NetworkManager as root calls it; nothing of it without a radio |
| `tests/apt.rs`, "the one bus policy that names the supplicant is atomos's" | L2 | Over the network, by real dpkg: the wifi image's whole package set -- every package a step of the laptop example's plan installs, NetworkManager and `wpasupplicant` among them -- installed on a root laid from Debian's packages, and its drivers' step run, leave exactly one file among the bus's policies that names `fi.w1.wpa_supplicant1`, atomos's, and the supplicant with its bus activation file arrived. Run by the `mechanism` stage |
| `bluetooth_brings_bluez_and_with_a_sound_server_pipewire_s_plugin`, `bluetooth_takes_bluez_and_no_firmware_package` | L1 | BlueZ alone, PipeWire's plugin only beside `audio`, and no package of firmware |
| `bluetooth_pairs_only_securely_and_is_visible_only_for_a_while`, `bluetooth_s_daemon_starts_with_a_controller_by_its_name_on_the_bus_and_confined`, `a_tree_that_will_not_take_bluez_s_policy_says_which_file`, `a_bluetooth_step_is_run_from_its_category_s_word` | L1 | Every setting of the policy as bluetoothd reads it; the two links and the drop-in; the refusal naming the file, with nothing after it |
| `bluetooth_s_daemon_runs_as_a_user_of_its_own_with_two_capabilities_and_its_devices` | L1 | Its account with no way in and its group; the user's drop-in with the two ambient capabilities; one bus policy, its user's; the udev rule for its three devices; none of it without `bluetooth` |
| `bluetooth_s_daemon_may_make_the_calls_bluez_makes_and_no_other` | L1 | The image's bus policy on a running `dbus-daemon` with Debian's system defaults: BlueZ's name held and each call bluez 5.82 makes of the agent, PipeWire and WirePlumber passing from the account; the same refused to an account outside it; another service's properties and object tree, the BLE-MIDI server's roots, characteristics and descriptors, and the interfaces no atomos program serves refused to the account (M4.179) |
| `where_a_sound_server_meets_bluetooth_wireplumber_makes_no_ble_midi_server` | L1 | With `audio` and `bluetooth`, WirePlumber's fragment empties its BLE-MIDI servers over whatever was read before; with either alone, no fragment (M4.179) |
| `desktop_session::a_desktop_session_plays_and_records_sound_through_its_card` (QEMU, `crates/atomos-cli/tests/qemu/desktop_session.rs`) | L3 | REQ-IMAGE-341 as udev reads it, on a desktop whose configuration names `audio`, through `acceptance::sound_cards::the_card_is_initialised_by_the_drivers_rule`: the rule as the booted image holds it is the module's byte for byte, `udevadm verify` passes it, `udevadm test` queues exactly one program as the card's control device is added, `alsactl init 0`, and no `alsactl` as it changes or as a PCM device of the card is added, and the boot's journal says udev ran it. The row of an AMD ACP microphone's card needs that hardware ([media](media.md) has the rest of the test) |
| `desktop_session::a_sound_card_s_first_sight_measured` (QEMU, ignored) | L3, measurement | REQ-IMAGE-341, through `acceptance::sound_cards::the_card_s_first_sight_measured`: [Measurement 0405](../measurements/0405-a-sound-card-s-first-sight.md): the card's controls, WirePlumber's volume and a tone's level at the boot, and after the card is taken from its driver and given back without and with the rules that initialise it |
| `every_package_a_category_names_is_a_package_debian_has` | oracle | Every name has a `Version:` record in a real package index (`apt-cache show`), and none of them depends, recursively, on `xserver-xorg-core` — Debian's own dependency graph asked, so a Mesa package that started depending on the X server is found rather than shipped. Run by the `mechanism` stage |
| `every_x11_member_of_an_image_is_needed_by_a_library_of_it` | oracle | For each graphics kind, the laptop's desktop and a machine with the card alone carry exactly the X11 members their tables name -- X.Org's libraries by their sources, GLX, libva's X11 backend, VDPAU and xkbcommon's X11 keymaps by their names -- each with a package of the image that depends on it directly, every chain of needs ending at a library that is no X11 member. Prints each image's count and size |

The claims, derived from the block and answered on the booted machine:

| Claim | Level | What it asks |
| --- | --- | --- |
| `hardware:<category>/installed` | L2 | The image's list (`/usr/lib/atomos/packages`) names the package the category would be useless without: `libgl1-mesa-dri` for each graphics category, `alsa-ucm-conf`, `wpasupplicant`, `bluez`; its firmware is claimed by the kernel step's record (`base:firmware`) |
| `hardware:bluetooth/codec-sbc`, `-aptx`, `-ldac`, `-lc3`, `-opus` | L2 | Where `audio` is named too: PipeWire's Bluetooth plugin has each codec's module, `/usr/lib/x86_64-linux-gnu/spa-0.2/bluez5/libspa-codec-bluez5-<codec>.so`, a file (ME-14, DQ-21). Broken by the daemon's moving it aside |
| `hardware:bluetooth/no-aac` | L2 | And none of AAC, whose encoder Debian does not build: the directory's listing, asked of `ls`, never of a shell. Left unbroken: a claim that something is not so |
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

**The Bluetooth scenario** is
`a_machine_with_bluetooth_drives_its_controllers_confined_and_under_its_pairing_policy`:
a machine with `bluetooth` and `audio` whose root loads the kernel's
`hci_vhci` and starts BlueZ's emulator, `btvirt -l2` (from
`bluez-test-tools`, a package of the test's and never the product's), and is
asked: the daemon active under its drop-in and under its ceiling, both
controllers powered and not discoverable, the controller's settings with
Secure Connections and privacy and without discoverable or connectable, and
nothing refused in the daemon's journal or the kernel's; the controller
bondable exactly while an agent is registered, default or not; and the
second controller, standing for a headset of no input and no output,
paired by the first by Just Works over Secure Connections (link key type
0x07), its keys kept
([measurement 0161](../measurements/0161-bluetoothd-confined.md)). Then
`atomos-bluetooth` itself, over the machine's system bus reached by SSH as
`busctl --host` reaches it: the first controller made visible, the second,
standing for a phone, pairs with it by numeric comparison, both showing the
same digits; asking by Just Works it is never put to the person, and the
bond the kernel takes for it is undone; and the invitation ends at its time.
Last, a session's PipeWire is started as a person's, and BlueZ holds its
A2DP and HFP endpoints.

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
- [kernel](kernel.md) — every category's firmware, the network's and
  storage's every real machine gets without naming one, and the microcode
- [hardening](hardening.md) — which modules may load, and which never can
- [The schema](../schema/README.md#hardware-in-six-words) — the categories as
  the configuration sees them
- [Decision 0015](../decisions/0015-coarse-driver-categories.md) — why coarse
- [Decision 0226](../decisions/0226-bluetooth-pairs-only-at-the-person-s-word.md)
  — Bluetooth's pairing agent and its consent
