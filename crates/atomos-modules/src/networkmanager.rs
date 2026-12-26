// SPDX-License-Identifier: Apache-2.0

//! `networkmanager` — the one place that owns the network backend.
//!
//! A base module [§5a]: the package, the service and the settings that are
//! true of the machine rather than of any one network. Every module that wants
//! a network brought up goes through here, so that what "the backend" means is
//! decided once (D-31, master prompt section 11).
//!
//! What is **not** here yet is the profiles — one keyfile per network — and the
//! reason is worth reading before adding them: a keyfile's connection type and
//! a VLAN's parent both depend on which socket the operator plugged the cable
//! into, which is hardware and comes from outside the configuration (Q-034).
//! The whole design, the three candidates for who writes those keyfiles and the
//! oracle that will check them are in
//! [the network phase](../../../docs/planning/the-network-phase.md).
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

use atomos_config::schema::Config;
use atomos_error::said;
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::step::Step;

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

/// Its unit.
pub(crate) const UNIT: &str = "NetworkManager.service";

/// What makes `network-online.target` mean something: it waits until
/// `NetworkManager` has brought up the networks it was given. Debian's preset
/// enables it with the package; an image built rather than installed says so
/// here. Without it the target is reached at once, and a daemon ordered after
/// it -- Kea, whose unit asks for it -- starts before the socket it serves has
/// its network's name.
pub(crate) const ONLINE: &str = "NetworkManager-wait-online.service";

/// NetworkManager's dispatcher: kept from running, and named among the units
/// whose start the networks module decides, so that a build that leaves it
/// disabled says that module decided it (Q-398). Its unit stays as the
/// package ships it, enabled by nothing, and nothing starts it
/// ([`DISPATCHER_BUS_FILE`]).
pub(crate) const DISPATCHER: &str = "NetworkManager-dispatcher.service";

/// The system bus's file that has the bus start [`DISPATCHER`] for its
/// name, `org.freedesktop.nm_dispatcher`, through systemd: dpkg leaves it
/// out of the package ([`crate::apt`]), so that nothing starts the
/// dispatcher.
///
/// The dispatcher runs, as root, the scripts packages put in
/// `/usr/lib/NetworkManager/dispatcher.d` and `/etc/NetworkManager/dispatcher.d`,
/// and no package the modules install puts one there: on the reference
/// images of 2026-12-23 chrony's two were the only ones, and chrony is gone
/// (roadmap M5.155). A dispatcher script that a package of a
/// configuration's `packages` list brings is not run either: a service runs
/// only through a module (Q-398), and none runs the dispatcher.
/// NetworkManager 1.52 asks the dispatcher at every change of a network all
/// the same, scripts or none (`_dispatcher_call` in its
/// `src/core/nm-dispatcher.c`).
///
/// What follows is read from the sources of the image's versions (dbus
/// 1.16's `bus/activation.c`, systemd 257's `src/core/dbus.c`,
/// NetworkManager 1.52's `src/core/nm-dispatcher.c`), not yet observed on a
/// booted machine (roadmap M21.27 owes that claim). With this file and no
/// unit of the name it gives, the bus would ask systemd to start one at
/// every change and log both the request and its failure; without it, the
/// bus answers at once that no file provides the name
/// (`org.freedesktop.DBus.Error.ServiceUnknown`) and asks systemd nothing.
/// NetworkManager logs that answer at debug level, but for the calls it
/// makes while it quits, when it takes a device or a VPN down and waits for
/// the dispatcher: those it logs as a warning. And a start of the dispatcher is a start of a unit
/// after `sysinit.target`, which pulls the swap in again, one stopped on
/// purpose too (`memory:zram/swap`'s breaker, 2026-12-24 and 2026-12-25).
pub(crate) const DISPATCHER_BUS_FILE: &str =
    "/usr/share/dbus-1/system-services/org.freedesktop.nm_dispatcher.service";

/// What NetworkManager can live with (Q-091). Debian's unit keeps it from
/// little -- `systemd-analyze security` scores it 7.8 -- and it is the one
/// daemon that configures every network the machine is on. What it keeps is
/// Debian's own set of capabilities but loading modules and changing root,
/// which the kernel and nothing else does for it here.
pub(crate) const HARDENED: systemd::Daemon<'static> = systemd::Daemon {
    unit: UNIT,
    because: &[
        "NetworkManager brings up every network this machine is on.",
        "It configures interfaces, addresses and routes (CAP_NET_ADMIN), asks DHCP over a",
        "raw socket (CAP_NET_RAW, AF_PACKET), binds a client port below 1024, starts its",
        "helpers as other users and stops them (CAP_SETUID, CAP_SETGID, CAP_KILL), reads",
        "what root reads (CAP_DAC_OVERRIDE) and writes the audit log. It opens /dev/rfkill",
        "for the radios, and writes its profiles, its state and its resolver file.",
    ],
    families: &["AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK", "AF_PACKET"],
    capabilities: &[
        systemd::Capability::ManageNetwork,
        systemd::Capability::RawSocket,
        systemd::Capability::BindPrivilegedPort,
        systemd::Capability::SwitchUser,
        systemd::Capability::SignalOthers,
        systemd::Capability::OverridePermissions,
        systemd::Capability::WriteAudit,
    ],
    writes: &["/etc/NetworkManager", "/var/lib/NetworkManager"],
    runtime: Some("NetworkManager"),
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
        "AF_UNIX",
        "AF_INET",
        "AF_INET6",
        "AF_NETLINK",
        "AF_PACKET",
        "AF_PPPOX",
    ],
    devices: &["/dev/rfkill rw", "/dev/ppp rw"],
    ..HARDENED
};

/// Where the settings that are about the machine go.
const CONFIGURATION: &str = "/etc/NetworkManager/conf.d/90-atomos.conf";

/// Where the bonding driver is told to make no bond of its own.
///
/// The kernel's `bonding` module makes `max_bonds` bonds when it loads, one
/// by default, and it loads with the first bond made over netlink: a `bond0`
/// nobody declared, or one that stands in the way of a network that is
/// called `bond0`. A module option rather than a command at boot: the module
/// reads it when it loads, and nothing has to run to apply it (§14b).
const BONDING: &str = "/etc/modprobe.d/90-atomos-bonding.conf";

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
    // As the package's script enables them, which the package facility took
    // back: a service runs only through a module (Q-398).
    systemd::enable(build.image, UNIT, "multi-user.target")?;
    // Every network the machine is on, and the way an update reaches it
    // (Q-383): the daemon running, never a network reached.
    systemd::boot_critical(build.image, UNIT, failed)?;
    systemd::enable(build.image, ONLINE, "network-online.target")?;
    // Its dispatcher, which the script enables as well, stays disabled and
    // unstarted: it has no script to run ([`DISPATCHER_BUS_FILE`]).
    systemd::harden(build.image, if dials { &DIALS } else { &HARDENED })?;
    // It asks the keyring for a network's secrets (Q-120): after the
    // keyring, where the machine has one -- nothing, where it has none.
    systemd::change(
        build.image,
        &systemd::Changed {
            unit: UNIT,
            name: "20-atomos-keyring",
            because: &["NetworkManager asks the keyring for a network's secrets (Q-120)."],
            description: None,
            requires: &[],
            after: &[atomos_config::schema::vault::KEYRING_UNIT],
            start: &[],
            then: &[],
            credentials: &[],
            environment: &[],
            groups: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            reloaded: &[],
        },
    )?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: BONDING.to_owned(),
            contents: "options bonding max_bonds=0".to_owned(),
            because: "a bond is made when a network declares one, never when the bonding \
                      driver loads"
                .to_owned(),
        },
    )?;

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
# requests for secrets, and an administrator through sudo. Every other
# account's request is refused, and no polkit rule can say otherwise.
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
/// called by the module that knows there are networks at all.
#[derive(Debug)]
pub struct NetworkManager;

impl Module for NetworkManager {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        Ok(Vec::new())
    }

    fn run(&self, step: &Step, _: &mut Build<'_>) -> Result<(), Error> {
        Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "a step arrived -- {:?} -- and this module contributes none. The backend is \
                 asked for through `networkmanager::own_the_interfaces`, by the module that \
                 knows which networks there are",
                step.summary
            ),
        })
    }
}

#[cfg(test)]
mod tests {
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
