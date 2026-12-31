// SPDX-License-Identifier: Apache-2.0

//! Which subsystem owns a machine's links, addresses and routes, and the
//! atomos Network Manager's part of an image ([decision
//! 0338](../../../docs/decisions/0338-the-network-manager-s-preview-is-a-parameter-of-the-test-world.md)).
//!
//! **One choice, read by every step that differs.** The configuration a
//! build reads says which subsystem owns its networks
//! ([`atomos_config::machine::Subsystem`]): NetworkManager, from its
//! keyfiles, on every image that ships; or the atomos Network Manager, from
//! the network plan, which only `atomos test`'s world asks for until the
//! switch (roadmap M21.27).
//! [`Subsystem::of`](atomos_config::machine::Subsystem::of) is that
//! choice, and what the `networks` module does that differs -- the
//! backend, the resolver's file, the program it runs -- each reads it and
//! nothing else. Never both: no image carries two subsystems.
//!
//! **The atomos Network Manager's unit** ([`unit()`]) is what decided.md's
//! reconciler section and roadmap M21.3 and M21.4 leave to the image, each
//! directive derived from what the program does:
//!
//! - it writes the kernel's links, addresses, routes and rules over route
//!   netlink, and hears udev's events of the cards over netlink:
//!   `CAP_NET_ADMIN`; and it makes the packet socket of each link whose
//!   neighbours are heard, which it hands that link's engine (decision
//!   0139; roadmap M21.6): `CAP_NET_RAW`, which the kernel asks of every
//!   packet socket's maker -- the two, as its bounding set and its
//!   ambient one, run as an account of its own; the socket of its model is
//!   its group's, which a client of it is given;
//! - it opens netlink sockets, local ones -- its model's, the system bus
//!   to `wpa_supplicant` -- and those packet sockets, and nothing over IP:
//!   `AF_NETLINK`, `AF_UNIX` and `AF_PACKET`, in the machine's network
//!   namespace (`Network::KernelUnixAndFrames`);
//! - it tells systemd when the kernel holds the plan (`Type=notify`) and
//!   that it is alive (`WatchdogSec=`), and keeps its model across a
//!   restart in systemd's store, two descriptors at most, kept while it
//!   restarts and let go when it is stopped (decision 0136);
//! - its model's socket is systemd's: its socket unit binds it in a
//!   directory of the socket's own, mode 0660 in its account's group, holds
//!   it while the service starts again and hands it to the service, which
//!   binds none (decision 0136 as amended on 2026-12-29) -- so the service
//!   names no runtime directory, which systemd would take away at each of
//!   its stops while the socket listens on;
//! - it reads its plan; the accounts its callers' scopes are by
//!   (`/etc/passwd`); what the kernel says of the cards -- its links under
//!   `/sys/class/net`, the controllers the PCI bus enumerated, and the
//!   device tree both lead to; OpenSSL's configuration; and the ruleset
//!   `ExplainPacket` reads -- each named here, as its trace in QEMU showed
//!   them (decision 0411);
//! - it holds `CAP_NET_ADMIN` and reads what strangers send, so it runs
//!   under its `AppArmor` profile, enforced, from its first start
//!   (`Enforcement::Enforced`, roadmap M4.9): compiled from this manifest,
//!   loaded by its own loader before it, and never run unconfined --
//!   `AppArmorProfile=` without `-`;
//! - it starts once udev has been told of every card the kernel found
//!   (`After=systemd-udev-trigger.service`), so that a card's name is the
//!   one its `.link` file gives it when it is first seen, or arrives as an
//!   event; and only once the firewall's ruleset is loaded
//!   (`Requires=`/`After=nftables.service`: no link up before the policy
//!   is there, research section 4.13's O3), which the firewall module
//!   writes for whatever brings the networks up; before `network.target` and
//!   `network-online.target`, as NetworkManager is today -- its `READY=1`
//!   is every declared link whose hardware is present made with its static
//!   addresses and routes (O2), which is what a service ordered after
//!   either waits for on a machine whose addresses are written.

use std::num::NonZeroU8;

use atomos_composition::ResourceKind;
use atomos_config::layers::Layer;
use atomos_config::machine::NETWORK_MANAGER_UNIT;
use atomos_modulekit::build::Build;
use atomos_modulekit::module::Error;
use atomos_program_manifest::{
    Alone, Capability, Directories, Enforcement, Kind, Network, ProgramManifest, Recovery, Restart,
    User,
};

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{self, Framing, Listening, Service, Stage};
use crate::systemfile;

/// The account the atomos Network Manager runs as: its own, whose group a
/// client of its model is given.
pub const ACCOUNT: &str = atomos_config::accounts::NETWORK_MANAGER.name;

/// The directory under `/run` its model's socket is in, which the socket
/// unit makes as it listens.
pub(crate) const RUNTIME: &str = "atomos-network-manager";

/// Its model's socket, `de.ts13.atomos.NetworkManager`
/// (`atomos_network_manager::program::SOCKET`), which systemd binds and
/// hands it.
#[must_use]
pub fn socket() -> String {
    format!("/run/{RUNTIME}/de.ts13.atomos.NetworkManager")
}

/// Where the kernel lists its network links (`atomos_network_manager`'s
/// `netlink::DEVICES`): each link's `uevent`, which tells a wireless card,
/// and its `device`, which ties it to its controller.
pub const KERNEL_LINKS: &str = "/sys/class/net";

/// Where the PCI bus lists the devices the hardware enumerated
/// (`atomos_network_manager`'s `program::SYS` and its enumeration): each
/// device's `class`, which tells a network controller. A machine without a
/// PCI bus has none, and the program reads that as no controller.
pub const PCI_DEVICES: &str = "/sys/bus/pci/devices";

/// Where every device the kernel knows lies, which [`KERNEL_LINKS`] and
/// [`PCI_DEVICES`] lead to: `AppArmor` judges the path a link leads to,
/// never the link, so that a device's `class` and a link's `uevent` are
/// read here -- under paths that name the machine's own slots, which no
/// trace of one machine can list for another.
pub const DEVICE_TREE: &str = "/sys/devices";

/// What Debian's libssl reads as OpenSSL starts, which the program links
/// through atomos-cryptography: OpenSSL's configuration
/// (`atomos_cryptography`'s `tls::trust`), as every service's that links it
/// reads it (crates/atomos-modules/data/apparmor-trace.tsv). With `-`: a
/// machine without it starts all the same.
pub const OPENSSL_CONFIGURATION: &str = "/etc/ssl/openssl.cnf";

/// What `ExplainPacket` reads (`atomos_network_manager`'s
/// `explain::packet::load`): the ruleset the image carries, and each file
/// a table of it includes, which the firewall module writes where the
/// machine has what it holds -- the SYN proxy's thresholds, the sets of
/// countries the image's floor fills. Each with `-`: a machine without one
/// starts all the same, and the call says the file is not there.
pub const RULESET_READ: [&str; 3] = [
    atomos_ruleset::FILE,
    atomos_connection_table::HANDSHAKES,
    atomos_feeds::floor::SETS,
];

/// How long it may go without a sign of life: it says one at every half of
/// it, pass or none (`atomos_network_manager::program`), so that a hung
/// loop is started again within half a minute.
const WATCHDOG: &str = "30s";

/// How it is started again after it failed or hung: at once, as a restart
/// changes nothing in the kernel (research section 4.13, O5) and takes its
/// model up from systemd's store, then waits that grow to a minute, for as
/// long as it fails.
const RECOVERY: Recovery = Recovery {
    first: "1s",
    steps: 6,
    last: "1min",
};

/// The descriptors systemd keeps for it: the two sealed memfds its model
/// is kept in by turns, `model-a` and `model-b` (decision 0136): a store
/// of none would fail to compile here.
const KEPT: NonZeroU8 = match NonZeroU8::new(2) {
    Some(kept) => kept,
    None => panic!("the model is kept in two"),
};

/// The atomos Network Manager as a check of the boot's assessment (Q-383),
/// as NetworkManager is on a machine that has it: the daemon running, never
/// a network reached. Its unit orders it on all it needs.
const CHECKED: systemd::BootCheck<'static> = systemd::BootCheck {
    unit: NETWORK_MANAGER_UNIT,
    prerequisites: &[],
    passed: None,
};

/// The atomos Network Manager's unit, as the module above derives each of
/// its directives: in the network's layer, as the links are (decision
/// 0152).
#[must_use]
pub fn unit() -> Service {
    let program = ProgramManifest {
        kind: Kind::Notify,
        user: User::Fixed(ACCOUNT.to_owned()),
        watchdog: Some(WATCHDOG.to_owned()),
        restart: Restart::Recovering(RECOVERY),
        kept_descriptors: Some(KEPT),
        // `CAP_NET_RAW` for one thing alone: the packet socket of each link
        // it hands that link's engine (`hosting`), which the kernel makes
        // for no process without it.
        capabilities: vec![Capability::ManageNetwork, Capability::RawSocket],
        // Its state its own (`atomos_config::state::NETWORK`), which the
        // image's audit knows by the mark, and its alone to enter: the
        // profiles kept there hold their secrets.
        directories: Directories {
            state: vec![
                atomos_config::state::NETWORK
                    .path
                    .trim_start_matches("/var/lib/")
                    .to_owned(),
            ],
            alone: Alone {
                state: true,
                ..Alone::default()
            },
            ..Directories::default()
        },
        // It does not start without its plan, and says a missing one; it
        // reads the accounts its callers' scopes are by (`/etc/passwd`),
        // what the kernel says of the cards -- the paths its trace saw it
        // read, said here, never in its profile alone (decision 0411) --
        // OpenSSL's configuration, the ruleset `ExplainPacket` evaluates a
        // packet against, and on a member of a cluster the pods' own
        // addresses as k3s's unit writes them, which it reads beside the
        // ruleset that includes them -- there only once k3s started.
        readable: [
            atomos_network_plan::PLACE.to_owned(),
            // It starts without it, its callers then of no account's scope.
            format!("-{}", atomos_accounts::Database::Passwd.path()),
            KERNEL_LINKS.to_owned(),
            DEVICE_TREE.to_owned(),
            format!("-{PCI_DEVICES}"),
            format!("-{OPENSSL_CONFIGURATION}"),
        ]
        .into_iter()
        .chain(RULESET_READ.iter().map(|path| format!("-{path}")))
        .chain([format!("-{}", atomos_node::pods::DIRECTORY)])
        .collect(),
        // No device: the kernel's links are reached over netlink.
        private_devices: true,
        // It holds CAP_NET_ADMIN and reads what strangers send: it runs
        // under its profile, enforced, from its first start, never
        // unconfined -- its trace taken over its workflows on the preview's
        // router (roadmap M4.9).
        apparmor: Enforcement::Enforced,
        ..ProgramManifest::new(
            NETWORK_MANAGER_UNIT.trim_end_matches(".service"),
            "Drive the machine's links, addresses and routes towards its network plan",
        )
        // The reconciler by its command's word: its tree takes `reconcile`
        // or `engine` and refuses no word at all (M3.222).
        .program(&atomos_programs::NETWORK_MANAGER, &["reconcile"])
        .reaching(Network::KernelUnixAndFrames)
    };
    let mut service = Service::declared(program).in_layer(Layer::Network);
    // Its model's socket, which systemd binds and hands it by the socket
    // unit's name: its account's and its group's, which a client of it is
    // given.
    service.listening = Some(Listening {
        path: socket(),
        mode: 0o660,
        owner: Some(ACCOUNT.to_owned()),
        framing: Framing::Stream,
    });
    // The firewall's load it waits for, and does not start without, is the
    // firewall module's to write, as for NetworkManager (O3).
    service.after = vec!["systemd-udev-trigger.service".to_owned()];
    service.before = vec![
        "network.target".to_owned(),
        "network-online.target".to_owned(),
    ];
    service.wants = vec!["network.target".to_owned()];
    service.at_boot(
        Stage::MultiUser,
        "every network the machine is on is brought up by it, and an update reaches the \
         machine through one (Q-383)",
    )
}

/// The atomos Network Manager made the owner of the machine's links: its
/// account, its unit, which every boot needs as it needs NetworkManager on
/// a machine that has it, and the bonding driver's option. The program is
/// the build's to put into the image, beside the plan its binding wrote.
///
/// # Errors
///
/// What writing the account, the unit or the option said.
pub(crate) fn own_the_interfaces(
    build: &mut Build<'_>,
    failed: systemd::Failed,
) -> Result<(), Error> {
    apt::install(build, &Request::of(PACKAGES)?)?;
    account::install(
        build.image,
        &Account::service(&atomos_config::accounts::NETWORK_MANAGER),
    )?;
    systemd::install(build.image, crate::networks::ID, &unit())?;
    systemd::boot_check(build.image, crate::networks::ID, &CHECKED, failed)?;
    no_bond_of_its_own(build)
}

/// The one package the atomos Network Manager's image installs for it: `ip`
/// (iproute2), which reads the links it makes over netlink -- what an
/// administrator reads a network's state with and what the claims about
/// each network ask. Named, as under NetworkManager: Debian makes it no part
/// of every system (priority `important`), and the program itself needs
/// no package.
pub(crate) const PACKAGES: &[&str] = &["iproute2"];

/// The file of `modprobe.d` the bonding driver is told in to make no bond
/// of its own.
///
/// The kernel's `bonding` module makes `max_bonds` bonds when it loads, one
/// by default, and it loads with the first bond made over netlink: a `bond0`
/// nobody declared, or one that stands in the way of a network that is
/// called `bond0`. A module option rather than a command at boot: the module
/// reads it when it loads, and nothing has to run to apply it (§14b).
const BONDING: &str = "90-atomos-bonding";

/// The bonding driver told to make no bond of its own, whichever subsystem
/// makes the bonds a machine declares.
///
/// # Errors
///
/// What writing the option said.
pub(crate) fn no_bond_of_its_own(build: &mut Build<'_>) -> Result<(), Error> {
    systemfile::install_kernel(
        build.image,
        crate::networks::ID,
        (ResourceKind::KernelModule, BONDING),
        "a bond is made when a network declares one, never when the bonding driver loads",
        &[systemfile::options(
            crate::networks::ID,
            "bonding",
            "max_bonds=0",
        )?],
    )
}
