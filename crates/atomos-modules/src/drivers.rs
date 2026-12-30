// SPDX-License-Identifier: Apache-2.0

//! `drivers` — the hardware a machine has, in six coarse categories.
//!
//! §12c in one module: **take the minimal standard and only add.** Nothing here
//! is on by default, and a configuration that names no category gets a
//! machine with exactly what Debian ships. An image that names no category
//! has no Mesa stack in it, because nobody asked for one. What a category's
//! packages bring stays, but for the one rule and two units of alsa-utils
//! whose work `audio`'s own rule does, which dpkg leaves out
//! ([`crate::apt`], §12a).
//!
//! What a category is for is in [the schema](atomos_config::schema::hardware).
//!
//! ## The video path, and no display server
//!
//! A graphics category installs **what makes the card usable**: the firmware,
//! Mesa's drivers for OpenGL through EGL and for Vulkan, and video decoding
//! through VA-API. It installs **no display server**, and nothing that pulls
//! one in (§12c): the Xorg video drivers depend on the X server itself, so
//! they are not here, and a desktop that runs only Wayland does not arrive
//! with an X server it never asked for. Which display server a machine runs
//! is the business of whatever module provides one — an X module would bring
//! its own video driver with it. The oracle checks this against Debian's own
//! dependency graph, so a package that starts depending on the X server is
//! found rather than shipped. What is in it is here, and every package comes
//! from official Debian.
//!
//! ## Nothing that only an X client uses
//!
//! atomos runs Wayland alone, with no X11 in 1.0 (Q-301, amended
//! 2026-12-20), so a category names nothing whose only use is the X
//! protocol: not Mesa's GLX (`libglx-mesa0`), the OpenGL of X clients; not
//! VDPAU (`mesa-vdpau-drivers`, `vdpauinfo`), whose one way to make a
//! device, `vdp_device_create_x11`, takes an X display; and not Mesa's
//! demonstration programs (`mesa-utils`), whose `glxinfo` asks an X server
//! and whose `eglinfo` comes in the same binary package, `mesa-utils-bin`,
//! which depends on GLX and libX11 all the same. What answers "does this
//! work" at a console without a display server is `vulkaninfo`, and
//! `vainfo --display drm` where the project takes the video decoding. What
//! of X11 an image still carries comes with a package that needs it --
//! Mesa's own libraries, GTK's, Chromium's, the media stack's, and the two
//! console diagnostics themselves: `vulkan-tools` depends on libX11 and
//! libxcb for `vulkaninfo`'s and `vkcube`'s X11 surfaces, `vainfo` on
//! libva's X11 display, so on a machine with a card alone ten of its
//! sixteen X11 members are theirs and stay when Mesa is built without
//! X11. The oracle names each member and the packages that need it.
//! Neither does a category name libglvnd's `libEGL.so.1` (`libegl1`): it
//! names Mesa's EGL driver, and a program that draws through EGL depends on
//! the loader itself.
//!
//! ## The project's consent
//!
//! A category's free parts are installed whatever the project says; its
//! firmware -- Debian's `non-free-firmware` -- and the video decoding of a
//! graphics card, whose drivers Debian builds with codecs under patent
//! pools, only where the project writes `proprietary: true` (Q-521): each
//! as [`atomos_config::proprietary::parts`] decides it, which is the one
//! place that does. Without them a card may not start at all, which the
//! project's acknowledgement of `proprietary-left-out` says -- and what
//! stays either way is said there too: Mesa's Vulkan drivers, which every
//! graphics category installs, decode H.264 and H.265 through Vulkan Video
//! ([`atomos_config::proprietary::RESIDUE`]).
//!
//! The names are Debian stable's and nobody else's (§12c): when stable renames
//! a package, this list changes with it, and the oracle that asks a real
//! package index about every name here is what notices.
//!
//! ## What "configured" means here
//!
//! Installed, and nothing written beside it — but for `wifi`: the country
//! its radio may transmit in, and the confinement of the supplicant it
//! brings, which Debian starts as root with nothing taken from it -- and
//! which runs here as a user of its own, `atomos-wpa-supplicant`, keeping of
//! root's power the two capabilities it drives the radio with, and called on
//! the system bus by what drives the radio alone, by atomos's policy in
//! place of Debian's (decision 0243, point 9); for `bluetooth`: BlueZ's pairing policy and the
//! confinement of its daemon; and for `audio`: the udev rule that sets each
//! sound card to its initial state as it appears ([`ALSA_INIT_TEXT`]), in
//! place of alsa-utils' own, which ran a shell line and restored a state no
//! atomos machine keeps. The
//! kernel's own device matching loads the right driver when the hardware is
//! there, and module loading is open (§12) — so there is no list of modules
//! to load early. There used to be
//! one, for the graphics categories, and its only reason was the lock that has
//! since gone: with loading locked after boot, a driver udev had not loaded yet
//! was a driver that never would be. With the lock gone, a written-down list
//! would only load `i915` on a machine with an AMD card.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use atomos_composition::ResourceKind;
use atomos_config::country::Country;
use atomos_config::layers::Layer;
use atomos_config::proprietary::Parts;
use atomos_config::schema::hardware::{
    BLUETOOTH_ACCOUNT, Hardware, SUPPLICANT_ACCOUNT, SUPPLICANT_BUS_NAME, chosen,
};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::declare::Accounts;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{AddressFamily, Capability};

use crate::account;
use crate::apt::{self, Request};
use crate::systemd;
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("drivers");

/// What the step says of a part of what is proprietary the project's
/// consent takes, and of one it does not.
const TAKEN: &str = "taken";
const LEFT_OUT: &str = "left out";

/// The step's input that is the wireless country's code, where the machine
/// has a wireless card.
const COUNTRY: &str = "country";

/// The step's input that is why the country is the one it is, as
/// [`atomos_config::country::of`] says it.
const COUNTRY_BECAUSE: &str = "country_because";

/// What separates the categories in the step's inputs. A category name is
/// `snake_case`, so a space cannot collide with one.
const SEPARATOR: char = ' ';

/// The file of `modprobe.d` a wireless card is told in which country it is
/// in.
///
/// A module option rather than a command at boot: `cfg80211` reads it when it
/// loads, which is when the first wireless card appears, and nothing has to run
/// to apply it (§14b). The database it looks the country up in is
/// `wireless-regdb`, which the category installs and the kernel checks the
/// signature of.
const REGULATORY: &str = "90-atomos-wireless";

/// What `wpa_supplicant` can live with (§12e): Debian's unit starts it as
/// root with everything root has -- `systemd-analyze security` scores it 9.6
/// -- and what it does is talk to the radio. Measured on a simulated one
/// (measurement 0064): confined like this, it scores 2.5 and joins its
/// network as before.
pub(crate) const SUPPLICANT: systemd::Daemon<'static> = systemd::Daemon {
    unit: atomos_config::schema::hardware::SUPPLICANT_UNIT,
    layer: Layer::Network,
    tasks: None,
    because: &[
        "wpa_supplicant joins the wireless network NetworkManager asks it to over the bus.",
        "It drives the radio over netlink and an interface ioctl (CAP_NET_ADMIN, AF_NETLINK,",
        "AF_INET), sends and receives the key exchange as raw frames (CAP_NET_RAW, AF_PACKET),",
        "watches /dev/rfkill for the radio being switched off, and keeps its control",
        "sockets in its runtime directory.",
    ],
    families: &[
        AddressFamily::Unix,
        AddressFamily::Inet,
        AddressFamily::Netlink,
        AddressFamily::Packet,
    ],
    capabilities: &[Capability::ManageNetwork, Capability::RawSocket],
    user: systemd::DaemonUser::Account(SUPPLICANT_ACCOUNT),
    writes: &[],
    runtime: Some("wpa_supplicant"),
    state: None,
    configuration_mode: None,
    devices: &["/dev/rfkill rw"],
    system_calls: &[],
    lifted: &[],
};

/// Where the system bus is told who may hold the supplicant's name and who
/// may call it: atomos's policy for the name, the one the bus reads.
pub const SUPPLICANT_POLICY: &str = "/etc/dbus-1/system.d/atomos-wpa-supplicant.conf";

/// Debian's policy for the same name, which dpkg is told never to unpack
/// ([`crate::apt`]'s filters): it lets root hold the name, and root and every
/// member of `netdev` call it -- a group nobody on an atomos machine is a
/// member of, and so a grant nobody declared. Read beside atomos's, it would
/// widen it whatever atomos's says: the bus merges every policy file into
/// one set of rules and applies a group's or a user's after the default
/// context's, so its grant to `netdev` would override atomos's denial
/// (decision 0243, point 9).
pub(crate) const DEBIAN_S_SUPPLICANT_POLICY: &str =
    "/usr/share/dbus-1/system.d/wpa_supplicant.conf";

/// What drives the radio through the supplicant in an image, and so calls
/// it on the system bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RadioDriver {
    /// NetworkManager, which runs as root (Q-120).
    NetworkManager,
}

impl RadioDriver {
    /// The principal of the bus's policy it calls as.
    const fn principal(self) -> Principal {
        match self {
            Self::NetworkManager => Principal::User("root"),
        }
    }
}

/// Who a `<policy>` element of the bus's configuration is for, as
/// `dbus-daemon(1)` names it: the attribute and its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Principal {
    /// `user="..."`: the processes of one user.
    User(&'static str),
}

impl Principal {
    /// The element's opening tag.
    fn policy(self) -> String {
        match self {
            Self::User(name) => format!("<policy user=\"{name}\">"),
        }
    }
}

/// What drives the radio in every image with one today: NetworkManager.
/// The atomos Network Manager's engine joins this list behind
/// `network-manager-preview` (M21.12), and takes NetworkManager's place at
/// the switch (M21.27).
const RADIO_DRIVERS: &[RadioDriver] = &[RadioDriver::NetworkManager];

/// The supplicant's bus policy, whole: who may hold its name, who may call
/// it, and who hears its signals (decision 0243, point 9).
///
/// - **Nobody but those named below**, in the default context: no other
///   process may hold the name, call it -- by the name or by the unique name
///   of its holder, which the bus matches alike -- nor hear its signals,
///   which tell the networks in range, a machine's whereabouts.
/// - **Its own user holds the name**, and asks the bus for nothing else: its
///   answers are the bus's to pass.
/// - **Each of `drivers`, as the principal it runs as, calls it and hears its
///   signals**: NetworkManager, as root, today.
///
/// `dbus-daemon` applies the default context before any group's or user's,
/// so each grant overrides the denial for its principal alone; atomos's own
/// broker is to compile the same files (decision 0240). No document type:
/// `dbus-daemon` reads none, and it would be a host's address in an image
/// that never fetches it.
fn supplicant_policy(drivers: &[RadioDriver]) -> String {
    let mut policy = format!(
        "<?xml version=\"1.0\"?>\n\
         <!-- Written by atomos: who holds and who calls wpa_supplicant on the system bus \
         (decision 0243, point 9). -->\n\
         <busconfig>\n  \
         <policy context=\"default\">\n    \
         <deny own=\"{SUPPLICANT_BUS_NAME}\"/>\n    \
         <deny send_destination=\"{SUPPLICANT_BUS_NAME}\"/>\n    \
         <deny receive_sender=\"{SUPPLICANT_BUS_NAME}\" receive_type=\"signal\"/>\n  \
         </policy>\n  \
         {}\n    \
         <allow own=\"{SUPPLICANT_BUS_NAME}\"/>\n  \
         </policy>\n",
        Principal::User(SUPPLICANT_ACCOUNT).policy()
    );
    for driver in drivers {
        let _ = write!(
            policy,
            "  {}\n    \
             <allow send_destination=\"{SUPPLICANT_BUS_NAME}\"/>\n    \
             <allow receive_sender=\"{SUPPLICANT_BUS_NAME}\" receive_type=\"signal\"/>\n  \
             </policy>\n",
            driver.principal().policy()
        );
    }
    policy.push_str("</busconfig>\n");
    policy
}

/// What `bluetoothd` can live with (§12e): Debian's unit takes most of
/// root's capabilities away already -- its bounding set is the two below --
/// but leaves it every address family, every device and every system call.
/// Measured offline as the oracle reads the unit and the drop-in, and on a
/// machine with two virtual controllers (measurement 0161).
pub(crate) const BLUEZ: systemd::Daemon<'static> = systemd::Daemon {
    unit: "bluetooth.service",
    // Decision 0152: a unit is the workload's unless the record's table
    // declares it in the base, and it names no Bluetooth unit there.
    layer: Layer::Workload,
    // Its own configuration bounds it to one task: Debian's unit says
    // `LimitNPROC=1`, which binds now that it runs as an account of its
    // own, and it ran as one (measurement 0161, "threads: 1 of 1"). Its
    // drop-in's `TasksMax=` leaves room for the helper systemd's executor
    // forks while it sets up the state directory.
    tasks: Some(1),
    because: &[
        "bluetoothd drives the machine's Bluetooth controllers for the people at it.",
        "It manages them over the kernel's management channel (CAP_NET_ADMIN, AF_BLUETOOTH),",
        "listens on the L2CAP protocol numbers the profiles are reached at, some below",
        "0x1001 (CAP_NET_BIND_SERVICE), answers on the system bus (AF_UNIX), and computes",
        "AES-CMAC for private addresses and signed writes through the kernel's ciphers",
        "(AF_ALG). It watches /dev/rfkill for the radio switched off, hands a keyboard's",
        "or a mouse's reports to the kernel through /dev/uhid, and a headset's buttons",
        "through /dev/uinput. What it pairs, it keeps in its state directory.",
    ],
    families: &[
        AddressFamily::Unix,
        AddressFamily::Bluetooth,
        AddressFamily::Alg,
    ],
    capabilities: &[Capability::ManageNetwork, Capability::BindPrivilegedPort],
    user: systemd::DaemonUser::Account(BLUETOOTH_ACCOUNT),
    writes: &[],
    runtime: None,
    state: Some("bluetooth"),
    // Debian's unit asks 0555 of /etc/bluetooth, which its package lays
    // 0755: systemd said at every start that the two differ (measurement
    // 0161). The package's mode, told.
    configuration_mode: Some(0o755),
    devices: &["/dev/rfkill rw", "/dev/uhid rw", "/dev/uinput rw"],
    system_calls: &[],
    lifted: &[],
};

/// Where the system bus is told that `bluetoothd`'s user may hold BlueZ's
/// name (roadmap M22.104).
pub const BLUEZ_POLICY: &str = "/etc/dbus-1/system.d/atomos-bluetoothd.conf";

/// What `bluetoothd`'s user may do on the system bus, and nothing more
/// (least privilege): hold BlueZ's name, and make the calls bluez 5.82
/// makes of the programs that registered with it. Debian's policy
/// (`/usr/share/dbus-1/system.d/bluetooth.conf`) grants root more, and is
/// left as it is (§12a): it grants a daemon that no longer runs as root
/// nothing.
///
/// - **Each interface `bluetoothd` calls a program registered on an atomos
///   machine on**: the pairing agent's (`Agent1`), and PipeWire's media
///   endpoints (`MediaEndpoint1`) and headset profiles (`Profile1`). Those
///   programs are known by their unique names alone, so these reach every
///   destination -- and only an object serving one of BlueZ's own
///   interfaces answers them.
/// - **`GattProfile1`'s `Release`** on WirePlumber's BLE-MIDI profile
///   (`/midi/profile`), sent as the profile is let go: what lets BlueZ
///   connect a Bluetooth MIDI device in range, which WirePlumber then plays
///   through BlueZ's own objects.
/// - **The object managers**, by `GetManagedObjects` alone, at the roots
///   of what PipeWire and WirePlumber register (PipeWire 1.4, WirePlumber
///   0.5, read 2026-12-24): the media applications (`/MediaEndpoint`,
///   `/MediaEndpointLE`), the battery provider
///   (`/org/freedesktop/pipewire/battery`), and BLE-MIDI's device
///   enumeration (`/midi`). A grant of the interface alone, as Debian's
///   root has it, would read the whole tree of every service on the bus, a
///   user's grant overriding what another service's policy denies everyone;
///   `dbus-daemon` matches a path only whole.
/// - **No BLE-MIDI server**: WirePlumber's, which offers the machine itself
///   as a Bluetooth MIDI instrument, is switched off where it would run
///   ([`MIDI_SERVER`]). It is numbered anew each time the person's session
///   comes back to the front (`/midiserver0`, `/midiserver1`, ...), a path
///   no exact grant can follow, and its characteristics and descriptors are
///   the only GATT objects a program of an atomos machine serves --
///   `GattCharacteristic1` and `GattDescriptor1` are granted no one. So
///   until atomos's broker grants by the registration itself (roadmap
///   M22.105), a known limit the manual names.
/// - **No `org.freedesktop.DBus.Properties`**: `bluetoothd` sets or reads a
///   registered program's properties only where it serves what neither
///   PipeWire nor the agent serves (an advertisement's `TxPower`, a GATT
///   object's `Handle`, a player's loop and shuffle); its one other read,
///   the host name's (`org.freedesktop.hostname1`), that service's own
///   policy grants everyone. Debian's root grant of it reached every
///   service, and would let a `bluetoothd` taken over from the radio
///   rewrite another's state -- the Wi-Fi networks, whose supplicant trusts
///   its bus policy alone.
/// - **No `org.bluez.MediaPlayer1`, and no sending to `org.bluez`**:
///   `bluetoothd` serves the first and calls no other program on it, and
///   never calls itself.
/// - **No advertisements, monitors or players**: no program of an atomos
///   machine registers an LE advertisement or an advertisement monitor,
///   and PipeWire registers its AVRCP player only where it is told to,
///   which atomos does not; `LEAdvertisement1`, `AdvertisementMonitor1`
///   and `org.mpris.MediaPlayer2.Player`, which Debian grants root, are
///   granted no one. An administrator's `bluetoothctl advertise` is
///   refused its callbacks until the broker (M22.105), a known limit the
///   manual names.
///
/// Who may call BlueZ stays Debian's policy's -- everyone -- until atomos's
/// broker admits the person's Settings, the shell and PipeWire alone
/// (roadmap M22.105). No document type: `dbus-daemon` reads none, and it
/// would be a host's address in an image that never fetches it.
const BLUEZ_POLICY_TEXT: &str = "<?xml version=\"1.0\"?>\n\
     <!-- Written by atomos: bluetoothd runs as a user of its own (roadmap M22.104). -->\n\
     <busconfig>\n  \
     <policy user=\"atomos-bluetoothd\">\n    \
     <allow own=\"org.bluez\"/>\n    \
     <allow send_interface=\"org.bluez.Agent1\"/>\n    \
     <allow send_interface=\"org.bluez.MediaEndpoint1\"/>\n    \
     <allow send_interface=\"org.bluez.Profile1\"/>\n    \
     <allow send_interface=\"org.bluez.GattProfile1\" send_member=\"Release\" send_path=\"/midi/profile\"/>\n    \
     <allow send_interface=\"org.freedesktop.DBus.ObjectManager\" send_member=\"GetManagedObjects\" send_path=\"/MediaEndpoint\"/>\n    \
     <allow send_interface=\"org.freedesktop.DBus.ObjectManager\" send_member=\"GetManagedObjects\" send_path=\"/MediaEndpointLE\"/>\n    \
     <allow send_interface=\"org.freedesktop.DBus.ObjectManager\" send_member=\"GetManagedObjects\" send_path=\"/org/freedesktop/pipewire/battery\"/>\n    \
     <allow send_interface=\"org.freedesktop.DBus.ObjectManager\" send_member=\"GetManagedObjects\" send_path=\"/midi\"/>\n  \
     </policy>\n\
     </busconfig>\n";

/// Where WirePlumber is told to make no BLE-MIDI server: a fragment of its
/// configuration in the system's directory, read after the package's.
pub const MIDI_SERVER: &str = "/etc/wireplumber/wireplumber.conf.d/atomos-bluetooth-midi.conf";

/// No BLE-MIDI server ([`BLUEZ_POLICY_TEXT`]): the list of servers
/// WirePlumber makes emptied, whatever a fragment read before it said
/// (`override.`). Its device enumeration (`/midi`) is another part of the
/// same script, and stays: a Bluetooth MIDI device connected to the machine
/// still plays. A person's own fragment that lists a server again gets one
/// `bluetoothd` cannot read, and so cannot register.
const MIDI_SERVER_TEXT: &str = "override.monitor.bluez-midi.servers = []\n";

/// Where udev is told to give `bluetoothd`'s user the devices it needs.
pub const BLUEZ_DEVICES: &str = "/etc/udev/rules.d/70-atomos-bluetoothd.rules";

/// The devices `bluetoothd` opens, given its user's group: `/dev/uhid`, to
/// hand a paired keyboard's or mouse's reports to the kernel, and
/// `/dev/uinput`, a headset's buttons -- each root's alone otherwise, and
/// each a node the kernel's modules name before they load, so also a
/// static node (`static_node=`) --, and `/dev/rfkill`, which it switches
/// the radio back on by when the person powers it, writable to its group
/// and readable as before. The person's own access to `/dev/rfkill`,
/// systemd's `uaccess`, is not touched.
const BLUEZ_DEVICES_TEXT: &str = "\
KERNEL==\"uhid\", GROUP=\"atomos-bluetoothd\", MODE=\"0660\", OPTIONS+=\"static_node=uhid\"
KERNEL==\"uinput\", GROUP=\"atomos-bluetoothd\", MODE=\"0660\", OPTIONS+=\"static_node=uinput\"
KERNEL==\"rfkill\", SUBSYSTEM==\"misc\", GROUP=\"atomos-bluetoothd\", MODE=\"0664\"
";

/// BlueZ's configuration: one file of its daemon's, read whole, with no
/// directory of fragments beside it -- so atomos's to write whole (§12a).
pub const BLUEZ_MAIN: &str = "/etc/bluetooth/main.conf";

/// The configuration of BlueZ's input profile, one file as well.
pub const BLUEZ_INPUT: &str = "/etc/bluetooth/input.conf";

/// The pairing policy (M22.20; peripheral-security P6): visible to others
/// only when a person asks and then for a bounded time, bonding only while
/// an agent can ask the person, private addresses, no silent re-pairing,
/// and Secure Connections wherever both sides have them. A person's consent to each pairing is the
/// agent's (`atomos-bluetooth`); what the controller accepts at all is
/// this.
const BLUEZ_MAIN_CONTENTS: &str = "\
[General]
# Visible to other devices only when a person asks for it, for two minutes
# unless they ask for another time -- five at most, in atomos-bluetooth -- as
# Android is: 0 would be visible until switched off.
DiscoverableTimeout = 120
# Bonding only while an agent is there to ask the person.
AlwaysPairable = false
# Resolvable private addresses over LE, renewed as the specification says, so
# that the machine cannot be followed by its address; device privacy mode,
# which still accepts a peer that advertises its identity address (Core
# Specification, Vol 3, Part C, 10.7).
Privacy = device
# A device already paired that asks to pair again by Just Works is refused:
# otherwise anybody near could take over its keys without a person knowing.
JustWorksRepairing = never
# Secure Connections wherever both sides have them: P-256 keys and
# AES-CCM. Not \"only\": in that mode the kernel takes a BR/EDR link only
# with an authenticated key, which a headset, earbuds or a speaker -- no
# keypad, no display, pairing by Just Works -- can never give. Legacy PIN
# pairing stays impossible, as the pairing agent refuses every PIN request;
# against a downgrade of the key's size (KNOB, CVE-2019-9506) or of Secure
# Connections themselves (BLUFFS, CVE-2023-24023) stand the kernel's checks.
SecureConnections = on

[Policy]
# Every controller powered when it appears: neither visible nor, until a
# device is paired, connectable.
AutoEnable = true
";

/// The input profile's policy.
const BLUEZ_INPUT_CONTENTS: &str = "\
[General]
# A keyboard or a mouse over BR/EDR is taken only from a device that is
# paired: CVE-2023-45866 let an unpaired one type. Debian's default too,
# said here so that it stays.
ClassicBondedOnly = true
";

/// Where udev is told to set each sound card to its initial state as it
/// appears (roadmap M4.165).
pub const ALSA_INIT: &str = "/etc/udev/rules.d/90-atomos-alsa-init.rules";

/// The rule, in place of alsa-utils' `90-alsa-restore.rules`, which dpkg
/// leaves out ([`crate::apt`]'s filters) with the package's two units of
/// stored state (measurement 0405).
///
/// - **Each card, as udev adds its control device, `alsactl init`**: the
///   card's UCM profile's boot sequences where it has one -- the levels and
///   switches, and on a SOF card the DSP's equaliser and dynamic range
///   blobs, which nothing else sets: PipeWire runs no boot sequence -- and
///   otherwise ALSA's own initialisation database. alsa-utils' rule ran
///   `alsactl restore`, which on an atomos machine finds no stored state
///   (the writable layer is memory, decision 0094) and so does the same
///   after an error; the person's levels are WirePlumber's, which PipeWire
///   sets as it opens the card (decision 0220).
/// - **An AMD ACP digital microphone's card: every card.** The HD-audio
///   card's UCM profile takes the microphone into its own once the
///   microphone's card exists (alsa-ucm-conf's `HDA-Intel.conf`), so the
///   HD-audio card is initialised again. alsa-utils' rule found it by a
///   note a shell wrote as the HD-audio card appeared, and initialised that
///   card alone; a rule cannot name another device, so every card present
///   as the microphone's control device is added is initialised again --
///   an HDMI or a USB card among them, and possibly while the person's
///   sound server holds them, where the microphone's driver probes late or
///   is loaded again. A departure from the brief of M4.165, which dropped
///   the branch: without it the HD-audio card's profile would never run
///   its boot sequence with the microphone in it.
///
/// `alsactl` runs as alsa-utils' rule ran it, with the home and runtime
/// directory of a program no person runs, so that alsa-lib reads no
/// person's configuration. No match beyond the control device's addition:
/// `KERNELS!="card*"` in alsa-utils' first line holds for every control
/// device, itself among the devices udev matches a parent's key on.
pub const ALSA_INIT_TEXT: &str = concat!(
    "ACTION!=\"add\", GOTO=\"atomos_alsa_init_end\"\n",
    "SUBSYSTEM!=\"sound\", GOTO=\"atomos_alsa_init_end\"\n",
    "KERNEL!=\"controlC*\", GOTO=\"atomos_alsa_init_end\"\n",
    "TEST==\"device/device/acp3x-dmic-capture\", GOTO=\"atomos_alsa_init_every_card\"\n",
    "TEST==\"device/device/acp6x-dmic-capture\", GOTO=\"atomos_alsa_init_every_card\"\n",
    "TEST==\"device/device/acp63-dmic-capture\", GOTO=\"atomos_alsa_init_every_card\"\n",
    "TEST==\"device/device/acp-dmic-codec\", GOTO=\"atomos_alsa_init_every_card\"\n",
    "RUN+=\"/usr/sbin/alsactl -E HOME=/run/alsa -E XDG_RUNTIME_DIR=/run/alsa/runtime init $attr{device/number}\"\n",
    "GOTO=\"atomos_alsa_init_end\"\n",
    "LABEL=\"atomos_alsa_init_every_card\"\n",
    "RUN+=\"/usr/sbin/alsactl -E HOME=/run/alsa -E XDG_RUNTIME_DIR=/run/alsa/runtime init\"\n",
    "LABEL=\"atomos_alsa_init_end\"\n",
);

/// The units of the packages this module installs that start, as it runs
/// them (Q-398): the supplicant, where a radio is named, and BlueZ, where
/// Bluetooth is. BlueZ's script also enables `mpris-proxy`, a user unit
/// that only mirrors a person's media players to the remote device's
/// display: a headset's buttons reach the session through `/dev/uinput`
/// without it, so it stays taken back.
const UNITS: &[&str] = &[SUPPLICANT.unit, BLUEZ.unit];

/// What every graphics category needs, whoever made the card.
///
/// The vendor decides the kernel driver and the firmware; everything above
/// those is the same stack three times over, so it is named
/// once. `libgl1-mesa-dri` carries the Gallium drivers themselves — `radeonsi`,
/// `iris`, `nouveau` — and the rest are the interfaces something draws through.
/// None of them is GLX, X's own way to OpenGL: OpenGL is reached through
/// EGL, as a Wayland client and the compositor reach it.
const GRAPHICS: &[&str] = &[
    // OpenGL's drivers.
    "libgl1-mesa-dri",
    // Mesa's EGL driver and the buffer manager, for anything drawing without
    // an X server.
    "libegl-mesa0",
    "libgbm1",
    // Vulkan: the loader, and RADV, ANV and NVK behind it.
    "libvulkan1",
    "mesa-vulkan-drivers",
    // And what answers "does any of this work" at a console, which is the same
    // argument that puts the manual pages in the image (Q-055): `vulkaninfo`,
    // which asks the drivers without a display server.
    "vulkan-tools",
];

/// Video decoding by the graphics card through VA-API and Gallium, and what
/// answers whether it works (`vainfo --display drm`) -- where the project
/// consents to codecs under patent pools (Q-521): Debian builds Mesa with
/// `-Dvideo-codecs=all`, so these drivers carry H.264, HEVC and VC-1 beside
/// AV1 and VP9, and no build of them without is Debian's.
const VIDEO: &[&str] = &["mesa-va-drivers", "vainfo"];

/// An Intel card's video decoding: Mesa's, and Intel's two VA-API drivers.
const INTEL_VIDEO: &[&str] = &[
    "mesa-va-drivers",
    "vainfo",
    "intel-media-va-driver",
    "i965-va-driver",
];

/// Install and configure what a category needs: with its firmware and its
/// video decoding where the project's consent takes them (Q-521), and
/// without where it does not; a wireless card told `country`, which it
/// needs and nothing else does. The users its daemons run as are the
/// module's declaration's ([`Drivers`]'s `declare`), which the accounts'
/// composer makes; what is laid here names them alone.
///
/// The interface other modules call (§5a), though nothing does yet: the
/// hardware a machine has is something a configuration says, not something
/// another module works out.
///
/// # Errors
///
/// Whatever the package step, or writing a file of this module's, said; and
/// [`Error::Unsupported`] for a wireless card with no country, before
/// anything is installed.
pub fn support(
    build: &mut Build<'_>,
    hardware: &[Hardware],
    taken: Parts,
    country: Option<&Country>,
) -> Result<(), Error> {
    if hardware.is_empty() {
        return Ok(());
    }
    let country = if wireless_card(hardware) {
        Some(country.ok_or_else(|| {
            Error::Unsupported {
                module: ID,
                problem: "a wireless card with no country to be told, which the planner never \
                      leaves out of a step that has one"
                    .to_owned(),
            }
        })?)
    } else {
        None
    };
    apt::install(build, &Request::of(packages(hardware, taken))?)?;
    if hardware.contains(&Hardware::Audio) {
        audio(build)?;
    }
    if let Some(country) = country {
        wireless(build, country)?;
    }
    if bluetooth_controller(hardware) {
        bluetooth(build)?;
    }
    if bluetooth_sound(hardware) {
        systemfile::install(
            build.image,
            &SystemFile {
                path: MIDI_SERVER.to_owned(),
                contents: MIDI_SERVER_TEXT.to_owned(),
                because: "no BLE-MIDI server, whose objects bluetoothd's bus policy cannot name \
                          (M4.179)"
                    .to_owned(),
            },
        )?;
    }
    Ok(())
}

/// Each sound card set to its initial state as it appears.
fn audio(build: &mut Build<'_>) -> Result<(), Error> {
    systemfile::install(
        build.image,
        &SystemFile {
            path: ALSA_INIT.to_owned(),
            contents: ALSA_INIT_TEXT.to_owned(),
            because: "each sound card set to its initial state as it appears, by alsactl \
                      init, in place of alsa-utils' rule (M4.165)"
                .to_owned(),
        },
    )?;
    Ok(())
}

/// A wireless card's country, and its supplicant started and confined.
///
/// The file says why the country is the one it is in the words that
/// derived it ([`atomos_config::country::of`]), so that what the image says
/// and what the build did cannot part.
fn wireless(build: &mut Build<'_>, country: &Country) -> Result<(), Error> {
    systemfile::install_kernel(
        build.image,
        ID,
        (ResourceKind::KernelModule, REGULATORY),
        &format!(
            "the country a wireless card may transmit in -- {} (Q-067, Q-518)",
            country.because
        ),
        &[systemfile::options(
            ID,
            "cfg80211",
            &format!("ieee80211_regdom={}", country.code),
        )?],
    )?;
    // Started at every boot, a network to join or not, and by its name on
    // the bus -- `dbus-fi.w1.wpa_supplicant1.service`, its unit's `Alias=`,
    // which NetworkManager asks for -- decided here: a service runs only
    // through a module (Q-398).
    systemd::presets::enable(
        build.image,
        ID,
        SUPPLICANT.unit,
        "a wireless network is joined through it, which NetworkManager asks for as it starts",
    )?;
    // Its own user, which the module declares and its hardening runs it as
    // with the two capabilities it keeps, given the name on the bus; its
    // group stays Debian's `netdev`, its control sockets'.
    systemd::harden(build.image, &SUPPLICANT)?;
    systemfile::install_value(
        build.image,
        &SystemFile {
            path: SUPPLICANT_POLICY.to_owned(),
            contents: supplicant_policy(RADIO_DRIVERS),
            because: "the supplicant's user holds its name on the system bus, and what drives \
                      the radio alone calls it (decision 0243)"
                .to_owned(),
        },
    )
}

/// BlueZ's policy, and its daemon started when a controller appears, by its
/// name on the bus, and confined.
fn bluetooth(build: &mut Build<'_>) -> Result<(), Error> {
    for (path, contents, because) in [
        (
            BLUEZ_MAIN,
            BLUEZ_MAIN_CONTENTS,
            "Bluetooth visible only when asked, Secure Connections, private addresses \
             (hardware: bluetooth)",
        ),
        (
            BLUEZ_INPUT,
            BLUEZ_INPUT_CONTENTS,
            "keyboards and mice from paired devices alone (hardware: bluetooth)",
        ),
    ] {
        systemfile::install(
            build.image,
            &SystemFile {
                path: path.to_owned(),
                contents: contents.to_owned(),
                because: because.to_owned(),
            },
        )?;
    }
    // Run through the image's preset, a service only through a module
    // (Q-398): its unit's `[Install]` links it as wanted by
    // `bluetooth.target`, which udev pulls in when a controller appears
    // (`99-systemd.rules`), and as `dbus-org.bluez.service`, the name its
    // bus activation file's `SystemdService=` starts it by.
    systemd::presets::enable(
        build.image,
        ID,
        BLUEZ.unit,
        "a Bluetooth controller found starts it, so that its devices can be paired and used",
    )?;
    // Its own user (roadmap M22.104), as ChromeOS runs BlueZ, which the
    // module declares and its hardening runs it as with the two
    // capabilities it keeps: given BlueZ's name on the bus, and the devices
    // it opens. Its state directory is its user's as systemd starts it, and
    // kept so on the pool (decision 0094).
    systemd::harden(build.image, &BLUEZ)?;
    systemfile::install_value(
        build.image,
        &SystemFile {
            path: BLUEZ_POLICY.to_owned(),
            contents: BLUEZ_POLICY_TEXT.to_owned(),
            because: "bluetoothd's user holds BlueZ's name on the system bus (M22.104)".to_owned(),
        },
    )?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: BLUEZ_DEVICES.to_owned(),
            contents: BLUEZ_DEVICES_TEXT.to_owned(),
            because: "the devices bluetoothd opens, given its user's group (M22.104)".to_owned(),
        },
    )
}

/// Every package these categories need, each one once: their free parts
/// always, their firmware where the project's consent takes it, and their
/// video decoding where it takes codecs under patent pools (Q-521).
///
/// A set rather than a list: the three graphics categories share most of their
/// packages.
#[must_use]
pub fn packages(hardware: &[Hardware], taken: Parts) -> Vec<String> {
    let mut packages: BTreeSet<String> = BTreeSet::new();
    let mut add = |names: &[&str]| packages.extend(names.iter().map(|name| (*name).to_owned()));
    for &driver in hardware {
        if driver.is_graphics() {
            add(GRAPHICS);
        }
        add(free_for(driver));
        if taken.firmware {
            add(firmware_for(driver));
        }
        if taken.codecs {
            add(codecs_for(driver));
        }
    }
    add(together(hardware));
    packages.into_iter().collect()
}

/// What one category needs that the others do not, of what is free.
fn free_for(driver: Hardware) -> &'static [&'static str] {
    match driver {
        // `amdgpu` and `radeon` are in the kernel, Mesa's `radeonsi` and RADV
        // in the shared stack; and nouveau, the open driver, the only NVIDIA
        // one (Q-072) -- in the kernel, with Mesa's OpenGL driver and NVK for
        // Vulkan. Debian builds NVIDIA's own with DKMS on the machine, and
        // the signing key and the per-machine firmware enrolment a module
        // built there needs are not worth what it buys.
        Hardware::AmdGraphics | Hardware::IntelGraphics | Hardware::NvidiaGraphics => &[],
        // `alsa-ucm-conf` and `alsa-topology-conf` are named because they are
        // *recommends* of the sound library and recommends are never installed
        // (§15.5) -- and on a modern laptop the machine has no audio routing at
        // all without them. The sound server, the one sound stack, is the
        // `media` module's, which a sound card brings as a desktop session
        // does (decision 0220).
        Hardware::Audio => &["alsa-ucm-conf", "alsa-topology-conf", "alsa-utils"],
        // The two pieces of userspace the backend needs: `wpasupplicant` is
        // what authenticates, `wireless-regdb` is what tells the kernel which
        // channels are legal here. Both are *recommends* of
        // `network-manager`, so both would otherwise be absent.
        Hardware::Wifi => &[
            "wpasupplicant",
            "wireless-regdb",
            // So that somebody at the console can see what the card thinks it
            // is doing, and unblock a card a firmware switch has blocked.
            "iw",
            "rfkill",
        ],
        // The daemon, its tools (`bluetoothctl`, `btmgmt`) and its bus
        // policy, all in the one package.
        Hardware::Bluetooth => &["bluez"],
    }
}

/// Whether a machine with `hardware` has a wireless card: what its
/// country is told to, and its supplicant run as a user of its own -- the
/// one condition of the step's country and of the supplicant's account
/// (roadmap M3.207).
fn wireless_card(hardware: &[Hardware]) -> bool {
    hardware.contains(&Hardware::Wifi)
}

/// Whether a machine with `hardware` has Bluetooth: BlueZ's daemon run as
/// a user of its own -- the one condition of the daemon's configuration
/// and of its account (roadmap M3.207).
fn bluetooth_controller(hardware: &[Hardware]) -> bool {
    hardware.contains(&Hardware::Bluetooth)
}

/// What two categories need together that neither needs alone: `PipeWire`'s
/// Bluetooth plugin, where a machine has both a sound server and Bluetooth
/// -- the headset's profiles and their codecs, SBC and mSBC, aptX and aptX
/// HD, LDAC, LC3, Opus and `FastStream` as Debian builds them. Debian builds
/// it without AAC, whose encoder is non-free (DQ-21, ME-14): a headset that
/// offers AAC is spoken to in one of the others.
fn together(hardware: &[Hardware]) -> &'static [&'static str] {
    if bluetooth_sound(hardware) {
        return &["libspa-0.2-bluetooth"];
    }
    &[]
}

/// Whether a machine with `hardware` has `PipeWire`'s Bluetooth plugin,
/// which the drivers lay with what two categories need together: a sound
/// card and Bluetooth both. The media module tells
/// WirePlumber the same, so that its Bluetooth monitors run where the plugin
/// is and nowhere else.
#[must_use]
pub fn bluetooth_sound(hardware: &[Hardware]) -> bool {
    hardware.contains(&Hardware::Audio) && hardware.contains(&Hardware::Bluetooth)
}

/// A category's firmware -- every package of Debian's `non-free-firmware`
/// -- where the project's consent takes it.
fn firmware_for(driver: Hardware) -> &'static [&'static str] {
    match driver {
        // The firmware is what makes the difference between a card that
        // initialises and one that does not.
        Hardware::AmdGraphics => &["firmware-amd-graphics"],
        // The GuC, HuC and DMC firmware: without the GuC a current Intel
        // GPU is declared wedged, without the DMC its display never powers
        // down.
        Hardware::IntelGraphics => &["firmware-intel-graphics"],
        // The signed firmware nouveau needs on anything from Turing onwards
        // -- without it a recent card does not come up at all.
        Hardware::NvidiaGraphics => &["firmware-nvidia-graphics"],
        // Almost every machine made since Skylake needs one of these two
        // for its sound card to produce a sound: SOF's firmware and its
        // topologies, and the older SST DSPs'.
        Hardware::Audio => &["firmware-sof-signed", "firmware-intel-sound"],
        // The firmware for every wireless chipset Debian can distribute.
        Hardware::Wifi => &[
            "firmware-iwlwifi",
            "firmware-atheros",
            "firmware-realtek",
            "firmware-brcm80211",
            "firmware-mediatek",
            "firmware-ti-connectivity",
            "firmware-libertas",
        ],
        // The firmware of every Bluetooth controller Debian can distribute:
        // Intel's (`intel/ibt-*`, in the Wi-Fi package of the same cards),
        // Realtek's (`rtl_bt/`), Qualcomm's (`qca/`), MediaTek's (the
        // `BT_RAM_CODE` of the MT7921, MT7922 and MT7925), Broadcom's
        // (`brcm/BCM4343*.hcd`, `BCM4345*.hcd`) and TI's (`TIInit_*`).
        // `firmware-misc-nonfree` is not among them: of Bluetooth it holds
        // two Broadcom dongles' patches of 2009, in a package of every other
        // kind of device.
        Hardware::Bluetooth => &[
            "firmware-iwlwifi",
            "firmware-realtek",
            "firmware-atheros",
            "firmware-mediatek",
            "bluez-firmware",
            "firmware-ti-connectivity",
        ],
    }
}

/// A category's video decoding -- drivers Debian builds with codecs under
/// patent pools in them, each of
/// [`atomos_config::proprietary::PATENT_POOL_SOURCES`] or
/// [`atomos_config::proprietary::PATENT_POOL_BINARIES`] -- where the
/// project's consent takes them.
fn codecs_for(driver: Hardware) -> &'static [&'static str] {
    match driver {
        Hardware::AmdGraphics | Hardware::NvidiaGraphics => VIDEO,
        // Intel's own besides Mesa's, because `intel-media-va-driver`
        // covers Gen8 and later and `i965-va-driver` everything before it;
        // neither is the non-free variant.
        Hardware::IntelGraphics => INTEL_VIDEO,
        Hardware::Audio | Hardware::Wifi | Hardware::Bluetooth => &[],
    }
}

/// The module.
#[derive(Debug)]
pub struct Drivers;

impl Module for Drivers {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn package_units(&self) -> &'static [&'static str] {
        UNITS
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Drivers {
    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        let categories = chosen(&config.hardware);
        if categories.is_empty() {
            return Ok(Vec::new());
        }

        // One step for the whole block, for the reason the package module gives:
        // apt resolves a set, and installing three sets one at a time carries
        // the tree in and out of the sandbox three times.
        let names: Vec<&str> = categories.iter().map(|driver| driver.word()).collect();
        let taken = atomos_config::proprietary::parts(config);
        let step = apt::installing(
            Step::new(
                ID,
                format!("Install and configure hardware: {}", names.join(", ")),
                crate::limits::INSTALLS,
            ),
            packages(&categories, taken),
        )
        .with("categories", names.join(&SEPARATOR.to_string()))
        .with("firmware", said(taken.firmware))
        .with("codecs", said(taken.codecs))
        .declared("hardware", config.hardware.first().map(at));

        // The system bus's policies the step writes, each compiled here by
        // the bus's own compiler, so that the plan fails where the build
        // would (`bus::compiled_policy`).
        if wireless_card(&categories) {
            crate::bus::compiled_policy(ID, SUPPLICANT_POLICY, &supplicant_policy(RADIO_DRIVERS))?;
        }
        if bluetooth_controller(&categories) {
            crate::bus::compiled_policy(ID, BLUEZ_POLICY, BLUEZ_POLICY_TEXT)?;
        }

        // The country is an input only where it decides something, so that a
        // machine without a wireless card is not rebuilt because its timezone
        // moved (§13); and with it the reason the image's file says, which
        // names no line, so that a line moved in the project file rebuilds
        // nothing.
        if wireless_card(&categories) {
            let country = atomos_config::country::of(config);
            return Ok(vec![
                step.with(COUNTRY, country.code)
                    .with(COUNTRY_BECAUSE, country.because),
            ]);
        }
        Ok(vec![step])
    }

    /// The accounts the daemons of the categories chosen run as: the
    /// supplicant's with a wireless card, bluetoothd's with Bluetooth --
    /// where the step lays each daemon (roadmap M3.207).
    fn declare(&self, config: &Config, out: &mut Accounts<'_, '_>) -> Result<(), Error> {
        let categories = chosen(&config.hardware);
        if wireless_card(&categories) {
            account::service(out, &atomos_config::accounts::SUPPLICANT)?;
        }
        if bluetooth_controller(&categories) {
            account::service(out, &atomos_config::accounts::BLUETOOTH)?;
        }
        Ok(())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let Some(categories) = step.inputs.get("categories") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no hardware categories in it, which the planner does not \
                          produce"
                    .to_owned(),
            });
        };

        let mut drivers = Vec::new();
        for name in categories.split(SEPARATOR).filter(|name| !name.is_empty()) {
            drivers.push(from_name(name).ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: format!(
                    "{name:?} is not a hardware category. The configuration cannot say it, so \
                     this step was not made from one"
                ),
            })?);
        }
        // Both or neither: the planner gives a step its country with the
        // reason for it, and a step without a wireless card neither.
        let country = match (step.inputs.get(COUNTRY), step.inputs.get(COUNTRY_BECAUSE)) {
            (Some(code), Some(because)) => Some(Country {
                code: code.clone(),
                because: because.clone(),
                line: None,
            }),
            _ => None,
        };
        let input = |part: &str| step.inputs.get(part).map(String::as_str) == Some(TAKEN);
        let taken = Parts {
            microcode_and_firmware: false,
            firmware: input("firmware"),
            codecs: input("codecs"),
        };
        support(build, &drivers, taken, country.as_ref())
    }
}

/// How a step's input says whether a part is taken.
fn said(taken: bool) -> &'static str {
    if taken { TAKEN } else { LEFT_OUT }
}

/// The category a step's input names.
fn from_name(name: &str) -> Option<Hardware> {
    [
        Hardware::AmdGraphics,
        Hardware::IntelGraphics,
        Hardware::NvidiaGraphics,
        Hardware::Audio,
        Hardware::Wifi,
        Hardware::Bluetooth,
    ]
    .into_iter()
    .find(|driver| driver.word() == name)
}
