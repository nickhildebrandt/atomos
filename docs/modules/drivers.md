# drivers

## Summary

The hardware a machine has, in five coarse categories, and what each category
needs installed. Whoever writes the configuration does not have the machine in
front of them, so a chipset is not something they can name — and the build
cannot look, because there is nothing to look at. A category says *there is an
AMD card in this machine*; what that means in packages is this module's to know
([decision 0015](../decisions/0015-coarse-driver-categories.md)).

It is [§12c](../../CONTRIBUTING.md#12c-the-minimal-standard-and-only-additions)
in one module: **take the minimal standard and only add.** Nothing is on by
default, nothing is removed, and a configuration that names no category gets a
machine with exactly what Debian ships — an image whose configuration names no
graphics category has no Mesa stack in it, because nobody asked for one.

"Configured" means installed and nothing written beside it, with two
exceptions, both `wifi`'s: the country the radio may transmit in, and the
confinement of the supplicant it brings. The kernel's own device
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
| `nvidia_graphics` | `firmware-nvidia-graphics` — the signed firmware nouveau needs from Turing onwards — and the graphics stack. **nouveau only**: NVIDIA's own driver is neither built nor offered ([Q-072](../QUESTIONS.md)) |
| `audio` | `alsa-ucm-conf`, `alsa-topology-conf`, `alsa-utils`, `firmware-sof-signed`, `firmware-intel-sound`. The sound server -- PipeWire, the one sound stack -- is the [`media`](media.md) module's, which a sound card brings as a desktop session does ([decision 0220](../decisions/0220-the-media-stack-is-a-module-of-its-own.md)) |
| `wifi` | `firmware-iwlwifi`, `firmware-atheros`, `firmware-realtek`, `firmware-brcm80211`, `firmware-mediatek`, `firmware-ti-connectivity`, `firmware-libertas`, `wpasupplicant`, `wireless-regdb`, `iw`, `rfkill` |

The **graphics stack**, installed once whichever and however many graphics
categories are named: `libgl1-mesa-dri`, `libglx-mesa0`, `libegl-mesa0`,
`libgbm1`, `libvulkan1`, `mesa-vulkan-drivers`, `mesa-va-drivers`,
`mesa-vdpau-drivers`, and the four tools that answer "does any of this work" at
a console — `mesa-utils`, `vainfo`, `vdpauinfo`, `vulkan-tools`.

What the project's consent decides (`proprietary`, Q-521), as
`atomos_config::proprietary::parts` has it -- the one place that does:
every `firmware-*` package above is the consent's firmware, and the video
decoding -- `mesa-va-drivers`, `mesa-vdpau-drivers`, `vainfo`, `vdpauinfo`,
and Intel's `intel-media-va-driver` and `i965-va-driver` -- its codecs;
each is installed only under `proprietary: true`, and the step carries
`firmware` and `codecs`, each `taken` or `left out`, as inputs of its key.
The rest is installed either way. Mesa's Vulkan drivers carry Vulkan
Video's H.264 and H.265 decoding as Debian builds them, and Mesa's shared
library the gallium decoders, under `false` too -- the warning says both
(roadmap M3.77).

Three fields elsewhere reach this module, and only when `wifi` is named — two
of them the machine's site's, in the project: the wireless country is derived
from them ([Q-067](../QUESTIONS.md),
[the schema](../schema/README.md#which-country-the-radio-is-in)) and written as
`options cfg80211 ieee80211_regdom=<country>` into
`/etc/modprobe.d/90-atomos-wireless.conf`.

| Field | How it decides the country |
| --- | --- |
| `country` of the site | When written, it is the answer: an ISO 3166 code in capitals |
| `timezone` of the site | Otherwise, the country tzdata places the zone in: `Europe/Vienna` is Austria |
| `locale` of the machine | Otherwise, the locale's territory: `de_CH.UTF-8` is Switzerland |
| — | When nothing says, `00`, the world domain: the most restrictive there is, and legal everywhere |

The country is an input of the step only when `wifi` is named, so a machine with
no wireless card is not rebuilt because its site's timezone moved.

### The interface other modules call

`support(build, &[Driver], country)` installs and configures a set of categories,
and `packages(&[Driver])` answers which packages they mean. Nothing calls them
yet: the hardware a machine has is something a configuration says, not
something another module works out.

## Prerequisites

It runs after [system-file](system-file.md), which writes the wireless country,
after [systemd-unit](systemd-unit.md), through which it enables the
supplicant, and after [apt](apt.md), which installs every package. `wifi`'s
`wpa_supplicant.service` is enabled by this module, for `multi-user.target`
and under the name the bus starts it by,
`dbus-fi.w1.wpa_supplicant1.service`, as the package's script would: `apt`
takes back what a script enables (Q-398). The firmware lives in
`non-free-firmware`, and each category takes it, with a graphics card's video
decoding, only where the project writes `proprietary: true`
([decision 0118](../decisions/0118-one-consent-for-everything-proprietary.md),
Q-521): Debian builds its VA-API and VDPAU drivers with H.264, HEVC and VC-1
in them. A project that takes nothing proprietary gets each category's free
parts -- Mesa, ALSA's routing, the supplicant, the regulatory database -- and is
told in the warning [`proprietary-left-out`](../warnings/proprietary-left-out.md)
what each category goes without.

## Declared ports

None. A driver opens nothing.

## Hardening

What it holds to:

- **No display server, and nothing that pulls one in**
  ([§12c](../../CONTRIBUTING.md#the-display-server-is-not-ours-to-decide)). A
  graphics category is the video path — firmware, OpenGL, Vulkan, both video
  acceleration interfaces. The Xorg video drivers depend on the X server itself,
  so they are not here, and a desktop that runs only Wayland does not arrive
  with an X server it never asked for. Which display server a machine runs is
  the business of whatever module provides one.
- **Only additions.** No category removes anything; the Debian kernel keeps
  every module it shipped.
- **Only from Debian.** Every name is a package in the official archive, and an
  oracle checks that against a real package index.
- **No early-load list.** It existed only for the module lock, which is gone;
  written down now, it would load `i915` on a machine with an AMD card. Only
  signed modules load at all — that is the [hardening](hardening.md) module's
  and the kernel command line's.
- **The radio is legal by default.** With nothing to derive a country from, the
  card is told `00`.

- **The radio's supplicant runs confined.** `wifi` brings `wpa_supplicant`,
  which Debian's unit starts on every boot as root with everything root has —
  `systemd-analyze security` scores it 9.6. A drop-in over it gives it the
  baseline every unit of atomos's carries and on top of it what driving a
  radio takes: `CAP_NET_ADMIN` and `CAP_NET_RAW`, netlink, a packet socket
  for the key exchange, an internet socket for the interface's ioctl, local
  sockets for the bus and its control sockets, and `/dev/rfkill`. That
  scores 2.5, under a ceiling of 2.8, and the running machine is asked
  (`hardening:confined/wpa_supplicant.service`,
  [measurement 0064](../measurements/0064-a-radio-of-its-own.md)).
- **And as a user of its own**, `atomos-wpa-supplicant` ([decision
  0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md), point 9):
  an account with no home, no shell and no password; a second drop-in,
  written through the [unit module](systemd-unit.md)'s `run_as`, that names
  the user and hands it the two capabilities the hardening keeps
  (`AmbientCapabilities=`), its group staying Debian's `netdev`, in which its
  control sockets are made.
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

**Checked:** 2026-10-23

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

## Tests

`crates/atomos-modules/tests/drivers.rs`, planned and run against a sandbox that
records what it is asked:

| Test | Level | What it proves |
| --- | --- | --- |
| `a_configuration_that_names_no_hardware_gets_none_of_this` | L1 | No Mesa, no PipeWire, no wireless firmware, no X server, and nothing written |
| `a_graphics_category_brings_the_stack_the_vendor_needs_and_the_one_they_share` | L1 | AMD's firmware and the shared stack, and not another vendor's firmware |
| `no_graphics_category_brings_a_display_server` | L1 | All three graphics categories together name no X server package, and the video path is whole |
| `audio_names_what_recommends_would_have_brought`, `wifi_names_the_two_pieces_the_backend_only_recommends` | L1 | The packages that are only *recommends* elsewhere are named |
| `a_project_that_takes_nothing_proprietary_gets_each_category_s_free_parts_alone` | L1 | Under `proprietary: false`, no firmware and no video decoding, every free part, and another key for the step |
| `the_same_categories_in_a_different_order_are_the_same_step` | L1 | Order does not change the key; a different set does |
| `a_wireless_card_is_told_the_country_the_configuration_implies`, `nothing_is_written_about_a_country_for_a_machine_without_a_wireless_card`, `the_country_reaches_the_key_only_where_it_decides_something`, `a_step_that_lost_its_country_falls_back_to_the_world_domain` | L1 | `Europe/Berlin` becomes `DE`; no file without `wifi`; `00` when nothing said |
| `a_step_that_names_something_that_is_not_a_category_is_refused`, `a_step_with_nothing_in_it_says_so`, `a_tree_that_will_not_take_the_packages_says_so` | L1 | The refusals, each naming what was wrong |
| `the_supplicant_runs_as_a_user_of_its_own_with_two_capabilities` | L1 | Its account has no way in, its unit names the user and the two capabilities its hardening keeps, and its bus policy is held to its golden copy, `tests/golden/drivers/supplicant-policy.txt` (read against dbus-daemon(1)'s grammar and decision 0243): nobody but those named holds, calls or hears it, its user holds the name, NetworkManager as root calls it; nothing of it without a radio |
| `tests/apt.rs`, "the one bus policy that names the supplicant is atomos's" | L2 | Over the network, by real dpkg: the wifi image's whole package set -- every package a step of the laptop example's plan installs, NetworkManager and `wpasupplicant` among them -- installed on a root laid from Debian's packages, and its drivers' step run, leave exactly one file among the bus's policies that names `fi.w1.wpa_supplicant1`, atomos's, and the supplicant with its bus activation file arrived. Run by the `mechanism` stage |
| `every_package_a_category_names_is_a_package_debian_has` | oracle | Every name has a `Version:` record in a real package index (`apt-cache show`), and none of them depends, recursively, on `xserver-xorg-core` — Debian's own dependency graph asked, so a Mesa package that started depending on the X server is found rather than shipped. Run by the `mechanism` stage |
| `what_a_project_without_consent_takes_is_free_by_debian_s_own_sections` | oracle | Nothing a category takes under `proprietary: false` is of a `non-free` section, what the firmware adds is all `non-free-firmware`, and what the codecs add is each refused without consent by its source or its own name (but `vainfo` and `vdpauinfo`): Debian's own records asked |

The claims, derived from the block and answered on the booted machine:

| Claim | Level | What it asks |
| --- | --- | --- |
| `hardware:<category>/installed` | L2 | The image's list (`/usr/lib/atomos/packages`) names the package the category would be useless without: `firmware-amd-graphics`, `firmware-intel-graphics`, `firmware-nvidia-graphics`, `alsa-ucm-conf`, `wpasupplicant` -- and, under `proprietary: false`, `libgl1-mesa-dri` for each graphics category |
| `hardware:wifi/country` | L3 | `iw reg get` reports `country <XX>:` — the kernel's answer, not the file's, so a database that did not load, a signature the kernel refused or a card that ignored the hint all show as a different answer. It points at the site's `country` when that was written |
| `hardware:wifi/supplicant_callers` | L3 | A process of nobody's in the group `netdev` that calls the supplicant for its interfaces (`busctl`, under `setpriv`) is refused by the bus: `Call failed: Access denied`, on its standard error (the claim kind `command-refused`). The bus judges a caller's groups as the kernel gives them (`SO_PEERGROUPS`), so the policy for the group is what is asked. Broken by Debian's grant to `netdev` written back beside atomos's policy and the bus reloaded, where the call is answered; mended by its removal |

**Deliberately not claimed: that any hardware works.** A configuration names
categories, not cards, and a claim that a card of an unknown chipset works is
one nobody can make true. So what is claimed is what is in the image and
settled about it.

**The scenario** is the radio fixture's acceptance test,
`a_machine_joins_its_wlan_through_an_access_point_the_test_stands_for`: a
machine on a wire that joins a WLAN too, with `wifi` and `audio`, as
[`atomos test`](../cli.md#a-wlan) tests it. Its radio is one of the kernel's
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
- **`nvidia_graphics` is nouveau.** NVIDIA's own driver is built on the machine
  with DKMS, and the signing key and per-machine firmware enrolment it would
  need under signed-only module loading were judged not worth it.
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

A machine with an NVIDIA card:

```yaml
# workstation.atomos.yaml
hardware: [nvidia_graphics, audio]
```

And a kiosk whose clock is kept for Zurich while it stands in Liechtenstein —
the case a site's `country` exists for. The project says where it stands:

```yaml
# atomos.project.yaml
name: lobby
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
- [The schema](../schema/README.md#hardware-in-five-words) — the categories as
  the configuration sees them
- [Decision 0015](../decisions/0015-coarse-driver-categories.md) — why five, and
  why coarse
