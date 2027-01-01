// SPDX-License-Identifier: Apache-2.0

//! `networkmanager` — the one place that owns the network backend.
//!
//! A base module [§5a]: the package, the service and the settings that are
//! true of the machine rather than of any one network. Every module that wants
//! a network brought up goes through here, so that what "the backend" means is
//! decided once (D-31, master prompt section 11).
//!
//! What is **not** here is the profiles -- one keyfile per network under
//! `/etc/NetworkManager/system-connections` -- because a keyfile's connection
//! type and a VLAN's parent both depend on which socket the cable is in,
//! which is the machine's hardware, not what its networks are (Q-034). One
//! pure function binds them, `atomos_settings::profiles`, beside each
//! socket's `.link` file: out of the networks the configuration declares and
//! the sockets the machine's settings name, or a `socket:` the configuration
//! writes where every machine it builds has the same one (Q-119).
//! [`crate::networks`] writes what it makes into the image, for a machine
//! whose wiring the build is given.
//!
//! A stateless image is always bound so: one whose network nobody binds is
//! refused at the build (Q-119). An image to be installed, built without its
//! wiring, carries no profile, and its networks come up nowhere until the
//! machine is bound, which nothing does yet: roadmap M8.2 has `atomos-init`
//! render the binding from the settings on the ESP, as the network plan of
//! the atomos Network Manager (M21.1), which superseded the keyfile Q-052 had
//! the installer write (decision 0121). The build's half is
//! [the network phase](../../../docs/planning/the-network-phase.md)'s
//! candidate D.
//!
//! ## Who writes `/etc/resolv.conf`
//!
//! Derived, never configured, and the two answers are right for two different
//! machines ([Q-053](../../../docs/QUESTIONS.md)):
//!
//! - A machine that **provides** a network runs the resolver, so it asks itself:
//!   `nameserver 127.0.0.1`, written by [`crate::networks`], and
//!   `NetworkManager` is told to keep its hands off the file.
//! - A machine that only **joins** networks has no resolver of its own and takes
//!   what DHCP or `PPPoE` offers, which is `NetworkManager`'s own job and its
//!   default.
//!
//! Both are facts about the configuration — a provider network is a provider
//! network — so neither is a field.
//!
//! ## The two decisions in this file
//!
//! **`NetworkManager` never invents a connection.** Out of the box it makes an
//! in-memory profile for any ethernet device nothing else claims and asks DHCP
//! for an address on it. On a machine whose entire premise is that addressing
//! is declared and checked, a socket nobody assigned getting an address from a
//! server nobody named is the exact opposite of the point — so
//! `no-auto-default=*`.
//!
//! **The keyfile plugin, and only it.** Debian's own configuration also lists
//! `ifupdown`, which reads `/etc/network/interfaces`. The master prompt is
//! explicit that there are no hand-written interface files, and a second place
//! interfaces could come from is a second place to look when one is wrong.
//!
//! ## Where the file goes, and why the number is high
//!
//! `/etc/NetworkManager/conf.d/90-atomos.conf`. `NetworkManager` reads
//! `/usr/lib/NetworkManager/conf.d` first, then its main file, then
//! `/etc/NetworkManager/conf.d` in alphabetical order with **later files
//! overriding earlier ones** — so a low number is a file the distribution's own
//! snippets outrank. 90 is late enough to win and leaves room for something
//! that has to be later still.
//!
//! [§5a]: ../../../CONTRIBUTING.md

use atomos_config::layers::Layer;
use atomos_error::said;
use atomos_modulekit::build::Build;
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_program_manifest::{AddressFamily, Capability, Root};

use crate::apt::{self, Request};
use crate::systemd;
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("networkmanager");

/// What owns the interfaces, and all [`own_the_interfaces`] installs on a
/// machine that dials no `PPPoE` session: and `ip` (iproute2), which shows
/// them, what an administrator reads a network's state with and what the
/// claims about each network ask. Named here, as Debian makes it no part
/// of every system (priority `important`), and a claim must not hold by
/// what another package brings along.
pub(crate) const PACKAGES: &[&str] = &["network-manager", "iproute2"];

/// What a `PPPoE` session needs besides: `pppd`, which `NetworkManager` starts
/// for it (Q-112).
pub(crate) const DIALLING: &[&str] = &["ppp"];

/// Its unit: the name the claims ask it by.
pub(crate) const UNIT: &str = atomos_config::schema::networks::BACKEND_UNIT;

/// The networks' daemon as a check of the boot's assessment (Q-383): the
/// daemon running, never a network reached (decision of 2026-12-23: an
/// update does not check whether the network still works before it is
/// kept). It needs nothing before it that its unit, and the drop-in that
/// orders it after the keyring, do not order it after.
const CHECKED: systemd::BootCheck<'static> = systemd::BootCheck {
    unit: UNIT,
    prerequisites: &[],
    passed: None,
};

/// What makes `network-online.target` mean something: it waits until
/// `NetworkManager` has brought up the networks it was given. Debian's preset
/// enables it with the package; an image built rather than installed says so
/// here. Without it the target is reached at once, and a service that cannot
/// start before its network is up -- the reflectors, which bind and join by
/// their networks' addresses; k3s; a restore order's fetch; a backup's fetch
/// and pull -- would start before it is. Each of those is waited for by no
/// target the boot's assessment waits for (`systemd::online`, and the audit
/// of the finished image): the wait holds them alone, never the boot, and
/// runs only where one of them pulls the target in. Where none answers it
/// fails after its minute; a failure after the boot's assessment is no
/// part of it, and how far the assessment comes before that minute is
/// measured (roadmap M9.98).
pub(crate) const ONLINE: &str = "NetworkManager-wait-online.service";

/// The most tasks NetworkManager's unit holds (decision 0411 item 8): its
/// own threads -- its main loop, GLib's and GDBus's, and GLib's pool for
/// blocking work -- and what it starts in its group -- `pppd` for a `PPPoE`
/// session, `nm-daemon-helper` for each name it looks up, `modprobe`, and
/// `busctl` for a reload --, all of which a restart leaves beside its
/// successor (`KillMode=process`, Debian's unit). A few tens at the most,
/// and twice that for the restart: a thread GLib cannot start ends the
/// daemon (`g_thread_new` aborts), and every network with it.
const TASKS: u32 = 64;

/// What NetworkManager's memory is throttled above (decision 0411 item 8):
/// more than three times the 19,544 kB it held resident on a machine of one
/// network (measurement 0040). That is a reading of its process at rest,
/// never its group's peak, which counts the pages it reads and grows with
/// what it keeps of the kernel's interfaces, addresses and routes -- a
/// router's networks, k3s's for its pods -- and with `pppd` for a `PPPoE`
/// session. No record has read its peak; the claim `memory:within-bounds`
/// reads it against this on every run. The image's requirements count it
/// in the rest of the machine (`atomos_config::requirements::THE_REST`),
/// not by a share of its own.
const THROTTLE: u64 = 64 << 20;

/// What NetworkManager can live with (Q-091). Debian's unit keeps it from
/// little -- `systemd-analyze security` scores it 7.8 -- and it is the one
/// daemon that configures every network the machine is on. What it keeps is
/// Debian's own set of capabilities but loading modules and changing root,
/// which the kernel and nothing else does for it here. The baseline's
/// `ProcSubset=pid` stays: it hides `/proc/sys` -- each interface's IPv6
/// settings, `net.mptcp.enabled`, the boot's identifier, all of which it
/// reads -- and `ProtectKernelTunables=` would keep it from writing there
/// all the same. Measured on a booted machine (the brief procsubset, item
/// 2; `qemu::networks_read`), what it brings up is what it brings up with
/// both lifted, but for the loopback's IPv6, which unconfined it turns on
/// where every machine has IPv6 off; no profile here names the boot in its
/// `stable-id`, and the connectivity check is off.
pub(crate) const HARDENED: systemd::Daemon<'static> = systemd::Daemon {
    unit: UNIT,
    layer: Layer::Network,
    bounds: Some(systemd::Bounds {
        tasks: TASKS,
        throttle: THROTTLE,
        because: &[
            "Its tasks: its own threads -- its main loop, GLib's, GDBus's and GLib's pool for",
            "blocking work -- and what it starts in its group: pppd for a PPPoE session,",
            "nm-daemon-helper for a name it looks up, modprobe, and busctl for a reload, which",
            "a restart leaves beside its successor (KillMode=process); a thread GLib cannot",
            "start ends it, and the network with it. Its memory: 19,544 kB resident on a",
            "machine of one network (measurement 0040), and more for each interface, address",
            "and route of the kernel's it keeps -- a router's networks, k3s's for its pods.",
        ],
    }),
    because: &[
        "NetworkManager brings up every network this machine is on.",
        "It configures interfaces, addresses and routes (CAP_NET_ADMIN), asks DHCP over a",
        "raw socket (CAP_NET_RAW, AF_PACKET), binds a client port below 1024, starts its",
        "helpers as other users and stops them (CAP_SETUID, CAP_SETGID, CAP_KILL), reads",
        "what root reads (CAP_DAC_OVERRIDE) and writes the audit log. It opens /dev/rfkill",
        "for the radios, and writes its profiles, its state and its resolver file.",
    ],
    families: &[
        AddressFamily::Unix,
        AddressFamily::Inet,
        AddressFamily::Inet6,
        AddressFamily::Netlink,
        AddressFamily::Packet,
    ],
    capabilities: &[
        Capability::ManageNetwork,
        Capability::RawSocket,
        Capability::BindPrivilegedPort,
        Capability::SwitchUser,
        Capability::SignalOthers,
        Capability::OverridePermissions,
        Capability::WriteAudit,
    ],
    // The secrets a profile leaves to an agent, which the keyring hands it
    // over the bus: a wireless network's key, a PPPoE session's password
    // (decision 0032). Its memory holds them, and none of it leaves it.
    given: &[systemd::Given::Handed(
        "the secrets of its networks -- a wireless network's key, a PPPoE session's password \
         -- which the keyring hands it over the bus as its secret agent (decision 0032)",
    )],
    user: systemd::DaemonUser::Root(Root::NetworkManager),
    writes: &["/etc/NetworkManager", "/var/lib/NetworkManager"],
    runtime: Some("NetworkManager"),
    alone: atomos_program_manifest::Alone {
        runtime: false,
        state: false,
    },
    state: None,
    configuration_mode: None,
    // Granted for what is built and booted, and nothing ahead of it: a PPPoE
    // session's are `DIALS`', granted with its profile, and a VPN will need
    // /dev/net/tun (Q-017) -- added with the profile that needs it.
    devices: &["/dev/rfkill rw"],
    system_calls: &[],
    lifted: &[(
        "UMask",
        "the resolver file it writes is one every program on the machine reads",
    )],
};

/// The same, on a machine that dials a `PPPoE` session: the `pppd` it starts
/// for the session opens `/dev/ppp` and a socket of the `PPPoE` family, and
/// is granted both with the session's profile and on no other machine
/// (Q-112).
pub(crate) const DIALS: systemd::Daemon<'static> = systemd::Daemon {
    because: &[
        "NetworkManager brings up every network this machine is on.",
        "It configures interfaces, addresses and routes (CAP_NET_ADMIN), asks DHCP over a",
        "raw socket (CAP_NET_RAW, AF_PACKET), binds a client port below 1024, starts its",
        "helpers as other users and stops them (CAP_SETUID, CAP_SETGID, CAP_KILL), reads",
        "what root reads (CAP_DAC_OVERRIDE) and writes the audit log. It opens /dev/rfkill",
        "for the radios, and writes its profiles, its state and its resolver file.",
        "For the PPPoE session it starts pppd, which opens /dev/ppp and a PPPoE socket",
        "(AF_PPPOX).",
    ],
    families: &[
        AddressFamily::Unix,
        AddressFamily::Inet,
        AddressFamily::Inet6,
        AddressFamily::Netlink,
        AddressFamily::Packet,
        AddressFamily::Pppox,
    ],
    devices: &["/dev/rfkill rw", "/dev/ppp rw"],
    ..HARDENED
};

/// Where the settings that are about the machine go.
const CONFIGURATION: &str = "/etc/NetworkManager/conf.d/90-atomos.conf";

/// Who ends up writing `/etc/resolv.conf` on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    /// This machine runs the resolver, so it asks itself and `NetworkManager`
    /// leaves the file alone.
    ThisMachine,
    /// This machine has no resolver of its own, so `NetworkManager` writes what
    /// DHCP or `PPPoE` named.
    WhoeverAnswers,
}

/// Install the backend and settle how it behaves.
///
/// The interface other modules call (§5a): a module that wants a network
/// brought up asks for this rather than installing a package of its own --
/// saying whether a network dials `PPPoE`, which is what `pppd` and its two
/// grants come with.
///
/// # Errors
///
/// [`Error::Tree`] naming the file, or whatever the package step said.
pub fn own_the_interfaces(
    build: &mut Build<'_>,
    backend: &Backend,
    failed: systemd::Failed,
) -> Result<(), Error> {
    let Backend {
        resolution,
        dials,
        wireless,
        ref written,
    } = *backend;
    let extra: &[&str] = if dials { DIALLING } else { &[] };
    apt::install(build, &Request::of(PACKAGES.iter().chain(extra))?)?;
    // Decided here, as the package's script would enable them: a service
    // runs only through a module (Q-398). Its unit's `Also=` enables the
    // wait for the network with it; the script runner it names as well is
    // not in the image (`atomos_config::expectations::DISPATCHER_NOT_UNPACKED`),
    // and `Also=` enables nothing that has no file, as `systemctl` does.
    systemd::presets::enable(
        build.image,
        crate::networks::ID,
        UNIT,
        "every network the machine is on is brought up by it, and an update reaches the \
         machine through one (Q-383)",
    )?;
    // Every network the machine is on, and the way an update reaches it
    // (Q-383): the daemon running, never a network reached.
    systemd::boot_check(build.image, crate::networks::ID, &CHECKED, failed)?;
    systemd::presets::enable(
        build.image,
        crate::networks::ID,
        ONLINE,
        "what waits for the network to be online waits for NetworkManager to say it is",
    )?;
    // The one the package runs beside its daemon stands where it does: the
    // wait for the network (decision 0152), which ends once the network is
    // up (`Type=oneshot`) and so holds nothing to bound.
    systemd::place(build.image, ONLINE, Layer::Network, None, &[])?;
    systemd::harden(build.image, if dials { &DIALS } else { &HARDENED })?;
    // It asks the keyring for a network's secrets (Q-120) once the keyring
    // registered as its agent, and is ordered after nothing above the
    // network (decision 0152 §7): a passphrase nobody types keeps no network
    // down (Q-499). A network it had no secret for is activated again as an
    // agent registers.
    crate::subsystem::no_bond_of_its_own(build)?;

    systemfile::install(
        build.image,
        &SystemFile {
            path: CONFIGURATION.to_owned(),
            contents: settings(
                SETTINGS,
                &atomos_template::Context::new()
                    .with("resolver_is_ours", resolution == Resolution::ThisMachine)
                    .with("wireless", wireless)
                    .with(
                        "written",
                        written
                            .iter()
                            .map(|network| format!("interface-name:{network}"))
                            .collect::<Vec<_>>()
                            .join(","),
                    ),
            )?,
            because: "the network backend is NetworkManager for every network (D-31)".to_owned(),
        },
    )
}

/// NetworkManager's own settings, rendered.
///
/// A function rather than lines inside `own_the_interfaces` so that the
/// failure has a test, as the firewall's ruleset's has: what a rendering error
/// becomes is this module's problem, with the reason and every cause under it.
fn settings(template: &str, context: &atomos_template::Context) -> Result<String, Error> {
    atomos_template::render("networkmanager.conf", template, context).map_err(|source| {
        Error::Unsupported {
            module: ID,
            problem: format!(
                "the backend's own settings could not be rendered: {}",
                said(&source)
            ),
        }
    })
}

/// What the machine is, as far as its network backend is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backend {
    /// Who answers this machine's own questions about names.
    pub resolution: Resolution,
    /// Whether a network dials PPPoE, which brings `pppd`.
    pub dials: bool,
    /// Whether a network is a WLAN; where none is, NetworkManager leaves
    /// every radio alone.
    pub wireless: bool,
    /// The wired networks whose addresses are written here, by their
    /// devices' names: each keeps its address while its cable is out.
    pub written: Vec<String>,
}

/// What the machine settles about its own backend.
///
/// A **template** rather than a string with a hand-rolled substitution in it: it
/// has one thing in it that depends on the machine — who writes the resolver file
/// — and a `replace` with a placeholder nobody checks was how the same idea went
/// wrong in the firewall's baseline
/// ([decision 0014](../../../docs/decisions/0014-minijinja-for-templates.md)).
///
/// Everything else in it is a decision this project makes for every machine, and
/// a field for any of them would be a field for undoing it (§11b).
const SETTINGS: &str = "\
# NetworkManager's own settings. What each network *is* -- its address, its
# VLAN, its SSID -- is one keyfile per network under system-connections, and
# none of it is here.

[main]
# The keyfile plugin and nothing else. There are no hand-written interface
# files on this machine (master prompt section 11), so ifupdown would be a
# second place an interface could come from.
plugins=keyfile
# Never invent a profile for a device nothing claims. Without this, a socket
# nobody assigned asks DHCP for an address, on a machine whose whole premise is
# that addressing is declared.
no-auto-default=*
# Only root drives NetworkManager: the keyring, which answers its
# requests for secrets, and a project administrator who holds `full`
# on this machine, acting as root through run0 -- atomos's authority
# behind run0 is roadmap M4.125, not built yet. Every other account's
# request is refused, and no polkit rule can say otherwise.
auth-polkit=root-only
# The machine's name is the one its configuration gives it. NetworkManager
# neither takes one from DHCP nor looks the machine's address up to find one.
hostname-mode=none
{% if resolver_is_ours %}
# This machine runs the resolver, so it asks itself and this file is not
# NetworkManager's to write (Q-053).
dns=none
rc-manager=unmanaged
{%- else %}
# This machine joins networks and runs no resolver of its own, so the one DHCP
# or PPPoE names is the one it asks (Q-053). Written to a file under /run that
# /etc/resolv.conf is a link to, never into /etc itself.
dns=default
rc-manager=symlink
{%- endif %}

[connectivity]
# No connectivity check. It is an HTTP request to somebody else's server on
# every boot and every carrier change, to answer a question this machine does
# not ask.
enabled=false
{%- if written %}

[device-atomos-written]
# A network whose address is written here keeps it while its cable is out,
# and comes up with it before a cable is in. Otherwise NetworkManager takes
# the address away seconds after the carrier goes, and every server bound to
# it loses its socket: a resolver was seen not to bind again once the cable
# was back. A network that asks for its address asks again: the cable may now
# be in another network.
match-device={{ written }}
ignore-carrier=yes
{%- endif %}
{%- if not wireless %}

[keyfile]
# No network here is a WLAN, so no radio is NetworkManager's: it neither scans
# nor connects with one, and a card with a radio in the machine is left down.
unmanaged-devices=type:wifi
{%- endif %}
";

/// The module.
///
/// It contributes no steps of its own: like the other base modules, it is
/// called by the module that knows there are networks at all. The backend
/// is asked for through [`own_the_interfaces`], by the module that knows
/// which networks there are.
#[derive(Debug)]
pub struct NetworkManager;

impl Module for NetworkManager {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, systemd::ID, apt::ID]
    }
}

#[cfg(test)]
mod tests {
    /// NetworkManager takes logind's delay lock on sleep: its unit is one
    /// the way to sleep's files are derived from (decision 0400).
    #[test]
    fn the_unit_is_among_those_logind_waits_for() {
        assert!(
            atomos_resident_interface::list::DELAYING
                .iter()
                .any(|delaying| delaying.unit == super::UNIT)
        );
    }

    #[test]
    fn a_slot_the_settings_do_not_fill_stops_the_build_saying_so() {
        let error = super::settings("{{ unset }}\n", &atomos_template::Context::new())
            .expect_err("a name nobody set");
        let said = atomos_error::said(&error);
        assert!(
            said.contains("networkmanager")
                && said.contains("the backend's own settings could not be rendered: ")
                && said.contains("unset"),
            "{said}"
        );
    }
}
