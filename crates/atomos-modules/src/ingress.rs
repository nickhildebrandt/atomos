// SPDX-License-Identifier: Apache-2.0

//! `ingress` -- the XDP program in front of the network stack (decision
//! 0086): what the ruleset drops anyway, dropped as the frame arrives, and
//! DHCP held to budgets per client, per port and in total: a client that
//! holds a lease keeps its own share whatever a flood of made-up clients
//! sends, and the flood takes no more leases than the newcomers' budgets
//! let through.
//!
//! Nothing in the configuration names it. Each network the machine is on
//! gets an attachment, and what it does there is derived from the network's
//! role ([`atomos_config::ingress::attachments`]), said with every other
//! decision on the command line (§6a).
//!
//! What the build writes for it:
//!
//! - **The object**, `/usr/lib/atomos/xdp/ingress.o`: the program's C
//!   sources, which `atomos-ingress` carries, compiled by Debian's `clang-19`
//!   in the build facility ([decision 0056]) -- an environment of its own
//!   that never becomes the image, every package of it named by version and
//!   checksum in the result's key. One command, no shell, no header of the
//!   environment's (`-nostdinc`): the same sources and the same compiler
//!   give the same bytes, kept under that key for the next build.
//! - **The account** `atomos-ingress`, which owns what is pinned, and **its
//!   BPF file system** at `/run/atomos-ingress/bpf`, its own (`0750`), where
//!   the program, its tables and its links outlive the runs that made them.
//! - **The units**, each through the unit module and under its baseline, one
//!   job each (decision 0086):
//!   - `atomos-ingress.service` loads the program and pins it: a oneshot
//!     that stays active once it has exited, as `atomos-ingress` holding
//!     `CAP_BPF` and `CAP_NET_ADMIN`, in a network namespace of its own --
//!     loading reaches no interface -- with the `bpf` call beside
//!     `@system-service` ([`Exception::PacketFilter`]). Its stop takes every
//!     pin away, and with the links' pins the program off every port. A
//!     check of the boot: a version whose program does not load falls back.
//!   - `atomos-ingress@<interface>.service`, one for each network, attaches
//!     the program for it and states that it does: the same account and
//!     capabilities, in the machine's network namespace with no address
//!     family, bound to its interface's device -- started once it is there,
//!     stopped whenever it goes -- and started again whenever the interface
//!     appears anew, which its device upholds. Its stop takes the network's
//!     entries and statement away. On a bond it attaches to the bond's
//!     cards, natively where the card's driver can: the kernel hands the
//!     bond a frame its card has taken in, its VLAN tag taken off already.
//!   - `atomos-ingress-card@<socket>.service`, one for each card of a bond
//!     the machine's binding names, judges every network on the bond on
//!     the card: the same account and capabilities, bound to the card's
//!     device, which udev names by the socket ([`NAMING`]) and which
//!     upholds the unit -- started as the card appears, the bond's networks
//!     and their Kea running on, and stopped as it goes, what it made
//!     taken away. Each network on the bond is ordered after its cards'.
//!   - `atomos-ingress-assessment.service` assesses the boot, once every
//!     network's unit and Kea had their start: as the account, with no
//!     capability, reading what the kernel runs. A network whose interface
//!     is there and that the program does not protect is a fault of the
//!     image, and so is a VLAN or a bond NetworkManager did not make on a
//!     card that is there: the assessment fails, and a version on trial
//!     falls back. A network whose card is not there is a fault of the
//!     hardware: said, critically, and the boot goes on.
//!   - `atomos-ingress-clients.service`, where DHCP is limited, tells the
//!     program the clients that hold a lease: a user of the moment with no
//!     capability and no network, in Kea's group to read its leases and in
//!     the account's group to write the one table the file system hands it
//!     ([`Exception::PacketFilterTable`]). It parses what clients sent; it
//!     holds nothing that loads or attaches. It tells systemd it is ready
//!     once it told the program the first time, and that it is alive at
//!     every turn after: one that hangs is started again.
//!
//!   Once the oneshots are done, no process of atomos holds `CAP_BPF`. Each
//!   network's Kea is bound to the network's unit ([`crate::kea`]): it
//!   serves the network while the program protects it, and not otherwise.
//! - **The VLAN offload off**, a drop-in beside each link file of udev's
//!   that a card matches ([`VLAN_OFFLOADS`]): a card that takes a frame's
//!   VLAN tag off in hardware
//!   hands the program the frame without it, and a VLAN's DHCP and storms
//!   would spend its parent's budgets. The kernel's way to read the tag
//!   beside the frame (`bpf_xdp_metadata_rx_vlan_tag`, Linux 6.8) is a
//!   program bound to one device, which igb, e1000e and virtio-net do not
//!   offer; so udev leaves the tag in the frame on every card, and the
//!   kernel takes it off in software, at a cost per frame of a few bytes
//!   moved. udev applies the first link file that matches a card, and no
//!   other: a USB card matches `73-usb-net-by-mac.link` before the default,
//!   so each of the two has the drop-in.
//!
//! The program itself is not written here: it is one of the programs atomos
//! ships for the target, which the build puts into the image.
//!
//! [decision 0056]: ../../../docs/decisions/0056-the-build-sandbox-a-central-facility.md

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_config::schema::Config;
use atomos_ingress::assessment::UNIT as ASSESSMENT;
use atomos_ingress::program::{
    ACCOUNT, CLIENTS, PROGRAM, UNIT, card_alias, card_device, card_instance, device, instance,
};
use atomos_ingress::xdp::layout::{
    COMPILER_ARGUMENTS, OBJECT, OBJECT_SHA256, PINS, SOURCE, SOURCES,
};
use atomos_ingress::xdp::{Attachment, Protection};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::facility::{Facility, Made, Package};
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module, ModuleId, Runs};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_modulekit::written::Written;

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{self, Capability, Exception, Kind, Network, Restart, Service, User};
use crate::systemfile::{self, SystemFile};

/// The drop-ins that leave a VLAN tag in the frame: one beside each link
/// file Debian's udev ships that matches a card -- a USB card, then any --
/// since udev applies the first link file that matches and no other. The
/// rest it ships match virtual interfaces alone (an oracle holds the list
/// to the files).
pub const VLAN_OFFLOADS: [&str; 2] = [
    "/etc/systemd/network/73-usb-net-by-mac.link.d/atomos-ingress.conf",
    "/etc/systemd/network/99-default.link.d/atomos-ingress.conf",
];

/// What it says.
const VLAN_OFFLOAD_TEXT: &str = "\
# Written by atomos: the XDP ingress program reads a frame's VLAN tag in the
# frame (decision 0086), which a card that takes it off in hardware hides.
[Link]
ReceiveVLANCTAGHardwareAcceleration=false
";

/// The rules that name each card of a bond the machine's binding names by
/// its socket, as an alias of its device's unit
/// ([`atomos_ingress::program::card_device`]), which upholds the card's
/// unit: a card plugged in again is judged for the bond's networks by a
/// unit of its own, and nothing of the bond's is started again. They name
/// a device; they run nothing. Written where a bond is.
pub const NAMING: &str = atomos_ingress::program::RULES;

/// How long the clients' teller may go without a sign of life before
/// systemd takes it for hung: it says one at least every half of it.
const WATCHDOG: &str = "1min";

/// How the clients' teller is started again after it failed or hung.
const RECOVERY: systemd::Recovery = systemd::Recovery {
    first: "1s",
    steps: 6,
    last: "1min",
};

/// How a card's unit is started again after a run that failed: at once,
/// and never given up. A bond taking a card gives it the bond's address
/// and opens it -- tens to hundreds of milliseconds on a real card -- before
/// it keeps the card's own (`bond_enslave`, Linux 6.12); a run in that
/// window finds no card by its socket and fails, and the device's
/// upholding alone, which systemd holds to five starts in ten seconds,
/// would leave the card failed and unjudged inside it. The first wait is
/// shorter than any enslave, the waits grow past one, and there is no
/// start limit. A debt until the network manager attaches the program to
/// a card itself before it brings the link up (roadmap M21.20), which
/// retires the card's unit with it.
const CARD_RECOVERY: systemd::Recovery = systemd::Recovery {
    first: "200ms",
    steps: 5,
    last: "30s",
};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("ingress");

/// What the environment is given: Debian's clang, which has BPF's target
/// built in, and nothing else -- the program includes no header but its own.
pub const ENVIRONMENT: &[&str] = &["clang-19"];

/// The compiler, by the name Debian installs it under.
const COMPILER: &str = "clang-19";

/// Where the sources are laid and compiled in the environment.
const WORK: &str = "/usr/src/atomos-xdp";

/// The object's name, in the environment and among the results.
const COMPILED: &str = "ingress.o";

/// How long the step may take: installing the environment and one compile
/// of a few hundred lines, which takes a second. The environment is most of
/// it.
const LIMIT: atomos_modulekit::limit::Limit = atomos_modulekit::limit::Limit::minutes(10);

/// The module.
#[derive(Debug)]
pub struct Ingress;

impl Module for Ingress {
    fn id(&self) -> ModuleId {
        ID
    }

    /// The program's object, compiled in the build facility.
    fn builds_from_source(&self) -> bool {
        true
    }

    fn after(&self) -> &'static [ModuleId] {
        // The environment is laid and given its compiler as an image's
        // packages are, the account made as every account is, and the units
        // written through the unit module.
        &[apt::ID, account::ID, systemd::ID]
    }

    /// `atomos-ingress`, everyone's to run.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::INGRESS,
            mode: 0o755,
        }]
    }

    /// For a machine with an interface to attach the XDP program to
    /// (decision 0086): the condition its units are written on.
    fn runs(&self, config: &Config, _: &atomos_programs::Program) -> bool {
        !atomos_config::ingress::attachments(config).is_empty()
    }

    /// One step, on a machine with an interface to attach to.
    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        let attachments = atomos_config::ingress::attachments(config);
        if attachments.is_empty() {
            return Ok(Vec::new());
        }
        let cards = atomos_config::ingress::cards(config);
        let said: Vec<String> = attachments.iter().map(ToString::to_string).collect();
        let step = systemd::Failed::carried(
            Step::new(
                ID,
                format!(
                    "Compile the XDP ingress program and attach it: {}",
                    said.join(" ")
                ),
                LIMIT,
            ),
            config,
        );
        // The four account files it reads to choose the account's ids and
        // writes its lines into.
        let step = account::DATABASES.iter().fold(step, |step, file| {
            step.reads(Place::path(file)).writes(Place::path(file))
        });
        let step = units(&attachments, &cards)
            .iter()
            .flat_map(systemd::written_by)
            .chain(systemd::written_at_boot(PINS))
            .chain(
                [UNIT, ASSESSMENT]
                    .into_iter()
                    .flat_map(systemd::made_a_boot_check),
            )
            .chain(
                attachments
                    .iter()
                    .map(|attachment| systemd::upholding(&device(&attachment.interface))),
            )
            .chain(
                cards
                    .iter()
                    .map(|socket| systemd::upholding(&card_device(socket))),
            )
            .chain((!cards.is_empty()).then(|| Place::path(NAMING)))
            .fold(step, Step::writes)
            .writes(Place::path(OBJECT))
            .writes(Place::path(VLAN_OFFLOADS[0]))
            .writes(Place::path(VLAN_OFFLOADS[1]))
            .with("attachments", said.join(" "))
            .with("cards", cards.join(" "))
            .with("sources", hex::encode(sources_hash()));
        Ok(vec![step])
    }

    /// The step, its object held to the digest `atomos-ingress` pins.
    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        Self::laid(step, build, OBJECT_SHA256)
    }
}

impl Ingress {
    /// The step run, the object laid only where its SHA-256 is `pinned`:
    /// what the sources were reviewed as, whatever the compiler made of
    /// them. A compile of any other is refused before it is kept, naming
    /// both digests; and the pin is in the key a result is kept under, so
    /// that a kept result is one this pin admitted.
    fn laid(step: &Step, build: &mut Build<'_>, pinned: &str) -> Result<(), Error> {
        let attachments = attachments_of(step)?;
        let cards = cards_of(step, &attachments)?;
        let Some(facility) = build.sandbox.facility() else {
            return Err(unsupported(
                "this build gives no build facility, which the XDP program is compiled in \
                 (decision 0056)"
                    .to_owned(),
            ));
        };
        let named: Vec<String> = ENVIRONMENT.iter().map(|name| (*name).to_owned()).collect();
        let packages = facility.packages(&named).map_err(|refusal| {
            Error::sandboxed(ID, "naming the environment's packages", refusal)
        })?;
        let key = key(crate::epochs::of(ID), &packages, pinned);
        let (results, made) = facility.recipe(("the XDP ingress program", &key), &mut || {
            compiled(facility, (&named, &packages), build, pinned)
        })?;
        let from = match made {
            Made::Kept => "kept",
            Made::Built => "compiled",
        };
        let Some(object) = results.read(&format!("/{COMPILED}")) else {
            return Err(unsupported(format!(
                "the compiler made no {COMPILED}, and nothing else is loaded in its place"
            )));
        };
        let laid = build.image.write(OBJECT, object, 0o644);
        laid.map_err(|error| Error::tree(ID, "the XDP program's object", error))?;
        let said = format!(
            "ingress: the XDP program, {from} ({}), {} bytes, SHA-256 {pinned}",
            hex::encode(key),
            object.len()
        );
        tracing::info!("{said}");
        for path in VLAN_OFFLOADS {
            let laid = build.image.write(path, VLAN_OFFLOAD_TEXT.as_bytes(), 0o644);
            laid.map_err(|error| Error::tree(ID, "the VLAN offload's drop-in", error))?;
        }
        let ids = account::install(build.image, &Account::service(ACCOUNT))?;
        systemd::bpf(
            build.image,
            PINS,
            (ids.uid, ids.gid),
            "The XDP ingress program's pins",
        )?;
        for service in units(&attachments, &cards) {
            systemd::install(build.image, &service)?;
        }
        // Each network's unit upheld by its interface's device: started
        // whenever the device is there and the unit is not.
        for attachment in &attachments {
            systemd::upheld(
                build.image,
                &device(&attachment.interface),
                &instance(&attachment.interface),
                "the ingress program protects a network whenever its interface is there",
            )?;
        }
        // Each card of a bond's unit upheld by the card's device, by the
        // name udev gives it: started whenever the card is there and the
        // unit is not.
        for socket in &cards {
            systemd::upheld(
                build.image,
                &card_device(socket),
                &card_instance(socket),
                "the ingress program judges a card of a bond whenever the card is there",
            )?;
        }
        // The program loaded, and the boot's assessment passed: what a
        // version on trial falls back without.
        let failed = systemd::Failed::declared(step)?;
        for check in [UNIT, ASSESSMENT] {
            systemd::boot_critical(build.image, check, failed)?;
        }
        if cards.is_empty() {
            return Ok(());
        }
        systemfile::install(
            build.image,
            &SystemFile {
                path: NAMING.to_owned(),
                contents: naming(&cards),
                because: "each card of a bond the ingress program judges is named by its socket"
                    .to_owned(),
            },
        )
    }
}

/// That `object` has the SHA-256 `pinned`.
///
/// # Errors
///
/// [`Error::Unsupported`], naming the object's digest and the pinned one.
fn held_to(object: &[u8], pinned: &str) -> Result<(), Error> {
    let mut hasher = atomos_cryptography::digest::Sha256::new();
    hasher.update(object);
    let digest = hex::encode(hasher.finish());
    if digest == pinned {
        return Ok(());
    }
    Err(unsupported(format!(
        "the compiled XDP object has the SHA-256 {digest}, where atomos-ingress pins {pinned}: \
         the sources or the compiler changed, and the object is laid only once its digest is \
         reviewed and pinned anew in atomos-ingress's xdp/layout.rs (decision 0086)"
    )))
}

/// The attachments the step names, as `atomos-ingress` reads them.
fn attachments_of(step: &Step) -> Result<Vec<Attachment>, Error> {
    let Some(said) = step.inputs.get("attachments") else {
        return Err(unsupported(
            "a step with no attachments in it, which the planner does not produce".to_owned(),
        ));
    };
    said.split(' ')
        .map(|word| {
            atomos_ingress::xdp::read(word).map_err(|error| unsupported(atomos_error::said(&error)))
        })
        .collect()
}

/// The cards of bonds the step names, each by its socket: none where the
/// machine has no bond the program is attached for.
///
/// # Errors
///
/// [`Error::Unsupported`] for a step with none said, or a card that is no
/// socket or that no attachment arrives on, which the planner does not
/// produce.
fn cards_of(step: &Step, attachments: &[Attachment]) -> Result<Vec<String>, Error> {
    let Some(said) = step.inputs.get("cards") else {
        return Err(unsupported(
            "a step with no cards in it, not even none, which the planner does not produce"
                .to_owned(),
        ));
    };
    said.split_whitespace()
        .map(|socket| {
            let arrives = attachments
                .iter()
                .any(|attachment| attachment.sockets.iter().any(|on| on == socket));
            if atomos_ingress::xdp::socket_named(socket) && arrives {
                Ok(socket.to_owned())
            } else {
                Err(unsupported(format!(
                    "the card `{socket}`, which is no socket that a network the program is \
                     attached for arrives on: the planner does not produce it"
                )))
            }
        })
        .collect()
}

/// The units of `attachments`: the one that loads the program, one for
/// each network that attaches it, one for each card of a bond of `cards`
/// that judges the bond's networks on it, the one that assesses the boot,
/// and -- where DHCP is limited -- the one that tells it the clients that
/// hold a lease.
#[must_use]
pub fn units(attachments: &[Attachment], cards: &[String]) -> Vec<Service> {
    let served: Vec<&Attachment> = attachments
        .iter()
        .filter(|attachment| attachment.protections.contains(&Protection::Dhcp))
        .collect();
    let mut wanted: Vec<String> = attachments
        .iter()
        .map(|attachment| instance(&attachment.interface))
        .collect();
    if !served.is_empty() {
        wanted.push(CLIENTS.to_owned());
    }
    let mut out = vec![loader(wanted)];
    out.extend(
        attachments
            .iter()
            .map(|attachment| attaching(attachment, cards)),
    );
    out.extend(cards.iter().map(|socket| carding(socket, attachments)));
    out.push(assessing(attachments));
    if !served.is_empty() {
        out.push(clients(&served));
    }
    out
}

/// What a unit of the program's that holds `CAP_BPF` is: a oneshot that
/// stays active once it has exited, as the account that owns the pins,
/// with the capabilities loading and attaching take and the `bpf` call,
/// writing the pins and nothing else of the machine's -- and started once,
/// its failure said and kept.
fn privileged(name: &str, description: &str, argv: &[&str], network: Network) -> Service {
    Service {
        kind: Kind::Standing,
        restart: Restart::Never,
        user: User::Fixed(ACCOUNT.to_owned()),
        capabilities: vec![Capability::LoadPrograms, Capability::ManageNetwork],
        writable: vec![PINS.to_owned()],
        mounts: vec![PINS.to_owned()],
        limits: systemd::Limits {
            memory: Some("64M".to_owned()),
            tasks: Some(4),
            ..systemd::Limits::default()
        },
        ..Service::new(name, description)
            .running(argv)
            .reaching(network)
            .excepted(Exception::PacketFilter)
    }
}

/// The unit that loads the program and pins it, in a network namespace of
/// its own -- loading reaches no interface -- and takes every pin away as
/// it stops; started at boot, with every unit in `wanted`.
fn loader(wanted: Vec<String>) -> Service {
    Service {
        stop_after: vec![vec![PROGRAM.to_owned(), "unload".to_owned()]],
        wants: wanted,
        ..privileged(
            UNIT.trim_end_matches(".service"),
            "Load the XDP ingress program in front of the network stack",
            &[PROGRAM, "load"],
            Network::None,
        )
        .wanted_by("multi-user.target")
    }
}

/// The unit that attaches the program for the network of `attachment`, in
/// the machine's network namespace, once the program is loaded and the
/// network's interface is there -- bound to its device, stopped whenever
/// it goes; its statement in a runtime directory of its own, which systemd
/// takes away with the unit. Stopped and started again with the program's
/// loader. On a bond, after the units of its cards among `cards`: where
/// they start with it, the network is stated, and its Kea started, only
/// once each card's start has ended -- judged, or failed and to be started
/// again; `After=` orders the starts and waits for no run that is to come.
fn attaching(attachment: &Attachment, cards: &[String]) -> Service {
    let said = attachment.to_string();
    let interface = &attachment.interface;
    let name = instance(interface);
    let mut after = vec![UNIT.to_owned(), device(interface)];
    after.extend(
        cards
            .iter()
            .filter(|socket| attachment.sockets.contains(socket))
            .map(|socket| card_instance(socket)),
    );
    Service {
        stop_after: vec![vec![PROGRAM.to_owned(), "detach".to_owned(), said.clone()]],
        directories: systemd::Directories {
            runtime: vec![format!(
                "{}/{interface}",
                atomos_ingress::protected::DIRECTORY.trim_start_matches("/run/")
            )],
            ..systemd::Directories::default()
        },
        requires: vec![UNIT.to_owned()],
        bound_to: vec![device(interface)],
        after,
        part_of: vec![UNIT.to_owned()],
        ..privileged(
            name.trim_end_matches(".service"),
            &format!("Protect {interface} by the XDP ingress program"),
            &[PROGRAM, "attach", &said],
            Network::Interfaces,
        )
    }
}

/// The unit that judges every network of `attachments` on the bond whose
/// card is `socket` on the card, in the machine's network namespace, once
/// the program is loaded and the card is there -- bound to the card's
/// device by the name udev gives it ([`NAMING`]), stopped whenever it
/// goes, what it made taken away as it stops; a run that failed started
/// again ([`CARD_RECOVERY`]). No statement is the card's: the networks'
/// units state theirs. Stopped and started again with the program's
/// loader.
fn carding(socket: &str, attachments: &[Attachment]) -> Service {
    let on: Vec<String> = attachments
        .iter()
        .filter(|attachment| attachment.sockets.iter().any(|named| named == socket))
        .map(ToString::to_string)
        .collect();
    let mut argv = vec![PROGRAM, "attach-card", socket];
    argv.extend(on.iter().map(String::as_str));
    let stop = [PROGRAM, "detach-card", socket]
        .into_iter()
        .map(str::to_owned)
        .chain(on.iter().cloned())
        .collect();
    let name = card_instance(socket);
    Service {
        stop_after: vec![stop],
        requires: vec![UNIT.to_owned()],
        bound_to: vec![card_device(socket)],
        after: vec![UNIT.to_owned(), card_device(socket)],
        part_of: vec![UNIT.to_owned()],
        restart: Restart::Recovering(CARD_RECOVERY),
        ..privileged(
            name.trim_end_matches(".service"),
            &format!(
                "Judge the networks on a bond on its card {socket} by the XDP ingress program"
            ),
            &argv,
            Network::Interfaces,
        )
    }
}

/// The unit that assesses the boot (`atomos-ingress assess`): once every
/// network's unit -- each wanted -- and its Kea had their start, as the account that owns
/// the pins, with no capability, in the machine's network namespace with
/// no address family -- reading what the kernel runs on each interface,
/// with the `bpf` call that opens a pinned table and reads it
/// ([`Exception::PacketFilterTable`]). A oneshot that stays active: its
/// failure is the boot's. Run at every boot, so that a missing card is said
/// at every boot; ordered before `boot-complete.target`, which a version on
/// trial waits for.
fn assessing(attachments: &[Attachment]) -> Service {
    let said: Vec<String> = attachments.iter().map(ToString::to_string).collect();
    let mut argv = vec![PROGRAM, "assess"];
    argv.extend(said.iter().map(String::as_str));
    // Each network's unit wanted, so that the assessment waits for its start
    // -- and for its Kea's, which the unit wants -- or for the device it is
    // bound to not to come: ordered after alone, it would judge a network
    // whose unit udev had not queued yet.
    let wants: Vec<String> = attachments
        .iter()
        .map(|attachment| instance(&attachment.interface))
        .collect();
    let mut after = vec![UNIT.to_owned()];
    for attachment in attachments {
        after.push(instance(&attachment.interface));
        if attachment.protections.contains(&Protection::Dhcp) {
            after.push(atomos_config::expectations::kea_unit(&attachment.interface));
        }
    }
    Service {
        kind: Kind::Standing,
        restart: Restart::Never,
        user: User::Fixed(ACCOUNT.to_owned()),
        wants,
        after,
        before: vec!["boot-complete.target".to_owned()],
        readable: vec![PINS.to_owned()],
        mounts: vec![PINS.to_owned()],
        limits: systemd::Limits {
            memory: Some("64M".to_owned()),
            tasks: Some(4),
            time: Some("5min".to_owned()),
            ..systemd::Limits::default()
        },
        ..Service::new(
            ASSESSMENT.trim_end_matches(".service"),
            "Assess the networks the XDP ingress program protects",
        )
        .running(&argv)
        .reaching(Network::Interfaces)
        .excepted(Exception::PacketFilterTable)
        .wanted_by("multi-user.target")
    }
}

/// The unit that tells the program the clients that hold a lease on the
/// networks of `served`: a user of the moment, with no capability and no
/// network, in Kea's group to read its leases and in the account's to
/// write the one table the pins' file system hands it -- and nothing of
/// Kea's but its leases: its configuration and its runtime hidden. Stopped
/// and started again with the program's loader, without which it has no
/// table. Ready once it told the program the first time, alive at every
/// turn after: hung or failed, started again after a wait that grows.
fn clients(served: &[&Attachment]) -> Service {
    let said: Vec<String> = served.iter().map(ToString::to_string).collect();
    let mut argv = vec![PROGRAM, "clients"];
    argv.extend(said.iter().map(String::as_str));
    Service {
        kind: Kind::Notify,
        watchdog: Some(WATCHDOG.to_owned()),
        restart: Restart::Recovering(RECOVERY),
        groups: vec![ACCOUNT.to_owned(), crate::kea::GROUP.to_owned()],
        hidden: vec!["/etc/kea".to_owned(), "/run/kea".to_owned()],
        requires: vec![UNIT.to_owned()],
        after: vec![UNIT.to_owned()],
        part_of: vec![UNIT.to_owned()],
        limits: systemd::Limits {
            memory: Some("64M".to_owned()),
            tasks: Some(4),
            ..systemd::Limits::default()
        },
        ..Service::new(
            CLIENTS.trim_end_matches(".service"),
            "Tell the XDP ingress program the clients that hold a lease",
        )
        .running(&argv)
        .reaching(Network::Unix)
        .excepted(Exception::PacketFilterTable)
    }
}

/// The rules that name each card of `cards` by its socket, as an alias of
/// its device's unit ([`card_device`]) at every event of the card's but its
/// going: a card on a PCI slot by the slot, an ancestor of its device; one
/// by its hardware address by the address it came with -- the one it has,
/// while no bond holds it, or the one a bond keeps of it
/// (`bonding_slave/perm_hwaddr`), since a bond gives each card it holds the
/// bond's, which is another card's. Only a card is named, an interface with
/// a device beneath it: a bond and a VLAN take a card's address as theirs.
/// A rule of udev's names; none of these runs anything.
fn naming(cards: &[String]) -> String {
    let mut out = String::new();
    for socket in cards {
        let alias = format!("ENV{{SYSTEMD_ALIAS}}+=\"{}\"", card_alias(socket));
        let event = "SUBSYSTEM==\"net\", ACTION!=\"remove\"";
        let _ = match socket.strip_prefix("pci-") {
            Some(slot) => writeln!(
                out,
                "{event}, TEST==\"device\", KERNELS==\"{slot}\", {alias}"
            ),
            None => writeln!(
                out,
                "{event}, TEST==\"device\", TEST!=\"bonding_slave\", \
                 ATTR{{address}}==\"{socket}\", {alias}\n\
                 {event}, TEST==\"device\", ATTR{{bonding_slave/perm_hwaddr}}==\"{socket}\", \
                 {alias}"
            ),
        };
    }
    out
}

/// What the sources hash to: the step says it, so that a change to the
/// program is a change to the step.
fn sources_hash() -> [u8; 32] {
    let mut sources = atomos_cryptography::digest::Framed::new("atomos xdp sources");
    for (name, bytes) in SOURCES {
        sources.field(name.as_bytes()).field(bytes);
    }
    sources.finish()
}

/// What a result is kept under: this module's code, the sources, the
/// compiler's arguments, and every package of the environment -- and
/// nothing else, so that what does not change the object does not miss.
fn key(epoch: u64, packages: &[Package], pinned: &str) -> [u8; 32] {
    let mut key = atomos_cryptography::digest::Framed::new("atomos xdp");
    key.field(&epoch.to_le_bytes()).field(&sources_hash());
    for argument in COMPILER_ARGUMENTS {
        key.field(argument.as_bytes());
    }
    for package in packages {
        key.field(package.line().as_bytes());
    }
    key.field(pinned.as_bytes());
    key.finish()
}

/// The object compiled in an environment of its own -- a root with `named`
/// installed -- held to `packages`, and the object to the digest `pinned`:
/// the results, the object alone.
fn compiled(
    facility: &dyn Facility,
    (named, packages): (&[String], &[Package]),
    build: &Build<'_>,
    pinned: &str,
) -> Result<Rootfs, Error> {
    let mut environment = Rootfs::new();
    {
        let unwritten = Written::default();
        let mut beside = Build {
            image: &mut environment,
            sources: build.sources,
            sandbox: facility.environment(),
            written: &unwritten,
        };
        apt::lay(&mut beside)?;
        apt::install(&mut beside, &Request::of(named)?)?;
    }
    facility
        .holds_only(&environment, packages)
        .map_err(|refusal| Error::sandboxed(ID, "holding the environment to its key", refusal))?;
    for (name, bytes) in SOURCES {
        let laid = environment.write(&format!("{WORK}/{name}"), bytes, 0o644);
        laid.map_err(|error| Error::tree(ID, format!("laying {name} down"), error))?;
    }
    facility
        .run(&mut environment, &commands(), &variables())
        .map_err(|refusal| Error::sandboxed(ID, "compiling the XDP program", refusal))?;
    let Some(object) = environment.read(&format!("{WORK}/{COMPILED}")) else {
        return Err(unsupported(format!(
            "the compiler made no {COMPILED}, and nothing else is loaded in its place"
        )));
    };
    held_to(object, pinned)?;
    let mut results = Rootfs::new();
    let taken = results.write(&format!("/{COMPILED}"), object, 0o644);
    taken.map_err(|error| Error::tree(ID, "taking the object out", error))?;
    Ok(results)
}

/// The recipe's commands: the one compile, in the sources' directory so
/// that the object names its source by its name alone, whatever the
/// directory is.
#[must_use]
pub fn commands() -> Vec<Vec<String>> {
    vec![
        ["env", "-C", WORK, COMPILER]
            .iter()
            .chain(COMPILER_ARGUMENTS)
            .chain(&[SOURCE, "-o", COMPILED])
            .map(|word| (*word).to_owned())
            .collect(),
    ]
}

/// The environment the compile runs in: fixed, whatever the builder's own.
fn variables() -> BTreeMap<String, String> {
    [
        ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
        ("LC_ALL", "C.UTF-8"),
        ("LANG", "C.UTF-8"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect()
}

/// What this module cannot do, said as its own.
fn unsupported(problem: String) -> Error {
    Error::Unsupported {
        module: ID,
        problem,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, PoisonError};

    use atomos_ingress::xdp::layout::{OBJECT, OBJECT_SHA256};
    use atomos_modulekit::build::Build;
    use atomos_modulekit::facility::{Facility, Made, Package, Pinned};
    use atomos_modulekit::module::{Error, Module};
    use atomos_modulekit::packages::{Chosen, Packages};
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox, Wanted};
    use atomos_modulekit::sources::Sources;
    use atomos_modulekit::step::Step;
    use atomos_modulekit::written::Written;

    use super::{COMPILED, ID, Ingress, LIMIT, WORK, commands, key};

    /// What the stand-in compiler makes: no compile of the sources.
    const COMPILED_BYTES: &[u8] = b"\x7fELF compiled";

    /// What says which release a tree is, which apt reads first.
    const OS_RELEASE: &[u8] = b"ID=debian\nVERSION_CODENAME=trixie\n";

    /// A package of `name`, as the stand-ins choose every one.
    fn chosen(name: &str) -> Chosen {
        let file = format!("{name}_1_amd64.deb");
        Chosen {
            name: name.to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
            file: Wanted {
                url: format!("http://deb.debian.org/debian/pool/main/{file}"),
                file,
                size: 0,
            },
        }
    }

    /// The environment's root, standing in: the release, laid by the
    /// extractor, and every package named chosen in one batch.
    struct Root;

    impl Packages for Root {
        fn root(&self) -> Result<atomos_modulekit::packages::Root, Refusal> {
            Ok(atomos_modulekit::packages::Root {
                essential: vec![chosen("base-files")],
                rest: Vec::new(),
            })
        }

        fn resolve(&self, _: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
            Ok(vec![names.iter().map(|name| chosen(name)).collect()])
        }

        fn extract(&self, image: &mut Rootfs, _: &[Chosen]) -> Result<Vec<String>, Refusal> {
            image
                .write("/usr/lib/os-release", OS_RELEASE, 0o644)
                .expect("written");
            Ok(vec!["usr/lib/os-release".to_owned()])
        }
    }

    /// The environment's sandbox: apt's runs are nothing, and the compile
    /// leaves an object -- or nothing, or a refusal.
    #[derive(Default)]
    struct Compiler {
        leaves_nothing: bool,
        refuses: bool,
        asked: Mutex<Vec<Vec<String>>>,
    }

    impl Sandbox for Compiler {
        fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
            let commands = grant.commands();
            let first = commands.first().and_then(|command| command.first());
            if first.map(String::as_str) != Some("env") {
                return Ok(());
            }
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(commands.iter().cloned());
            if self.refuses {
                return Err(Refusal("ingress.c:1: error".to_owned()));
            }
            if !self.leaves_nothing {
                image
                    .write(&format!("{WORK}/{COMPILED}"), COMPILED_BYTES, 0o644)
                    .expect("written");
            }
            Ok(())
        }

        fn packages(&self) -> Option<&dyn Packages> {
            Some(&Root)
        }
    }

    /// The build facility, standing in: it refuses where the case says,
    /// has a result kept where it says, and keeps the keys it is given.
    #[derive(Default)]
    struct Workshop {
        refusing: Option<&'static str>,
        kept: Option<&'static [u8]>,
        compiler: Compiler,
        keys: Mutex<Vec<[u8; 32]>>,
    }

    impl Facility for Workshop {
        fn packages(&self, names: &[String]) -> Result<Vec<Package>, Refusal> {
            if self.refusing == Some("packages") {
                return Err(Refusal("refused at packages".to_owned()));
            }
            Ok(names
                .iter()
                .map(|name| Package {
                    name: name.clone(),
                    version: "1:19.1.7-3".to_owned(),
                    architecture: "amd64".to_owned(),
                    sha256: "ab".repeat(32),
                })
                .collect())
        }

        fn holds_only(&self, _: &Rootfs, _: &[Package]) -> Result<(), Refusal> {
            if self.refusing == Some("holding") {
                return Err(Refusal("refused at holding".to_owned()));
            }
            Ok(())
        }

        fn source(&self, _: &Pinned<'_>) -> Result<Vec<u8>, Refusal> {
            Err(Refusal("the program's sources are atomos's own".to_owned()))
        }

        fn recipe(
            &self,
            (_, key): (&str, &[u8; 32]),
            build: &mut dyn FnMut() -> Result<Rootfs, Error>,
        ) -> Result<(Rootfs, Made), Error> {
            if let Some(kept) = self.kept {
                let mut results = Rootfs::new();
                results
                    .write(&format!("/{COMPILED}"), kept, 0o644)
                    .expect("written");
                return Ok((results, Made::Kept));
            }
            let results = build()?;
            self.keys
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(*key);
            Ok((results, Made::Built))
        }

        fn sign_module(&self, _: &[u8]) -> Result<Vec<u8>, Refusal> {
            Err(Refusal("an object is no kernel module".to_owned()))
        }

        fn environment(&self) -> &dyn Sandbox {
            &self.compiler
        }
    }

    /// The image's sandbox: it runs nothing, and gives the facility, if any.
    struct Machine<'a>(Option<&'a Workshop>);

    impl Sandbox for Machine<'_> {
        fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
            Ok(())
        }

        fn facility(&self) -> Option<&dyn Facility> {
            self.0.map(|facility| facility as &dyn Facility)
        }

        fn packages(&self) -> Option<&dyn Packages> {
            Some(&Root)
        }
    }

    /// A step that attaches as `attachments` says, on a machine with no
    /// bond.
    fn step(attachments: Option<&str>) -> Step {
        let step = bare();
        match attachments {
            Some(attachments) => step.with("attachments", attachments).with("cards", ""),
            None => step,
        }
    }

    /// A step that attaches as `attachments` says, with the cards of bonds
    /// `cards`.
    fn carded(attachments: &str, cards: &str) -> Step {
        bare().with("attachments", attachments).with("cards", cards)
    }

    /// A step as the planner carries it, with nothing said: what a check of
    /// the boot's that fails for good does.
    fn bare() -> Step {
        crate::systemd::Failed::Said.carry(Step::new(ID, "Compile the XDP ingress program", LIMIT))
    }

    /// The bond `trunk` of a card by its address and one by its slot, its
    /// own network and a VLAN on it.
    const TRUNK: &str = "3:trunk+52:54:00:00:00:08+pci-0000:00:09.0=early,storm \
                         4:guests/20+52:54:00:00:00:08+pci-0000:00:09.0=early";

    /// Its cards.
    const TRUNK_CARDS: &str = "52:54:00:00:00:08 pci-0000:00:09.0";

    /// The SHA-256 of `object`, in hexadecimal.
    fn digest(object: &[u8]) -> String {
        let mut hasher = atomos_cryptography::digest::Sha256::new();
        hasher.update(object);
        hex::encode(hasher.finish())
    }

    /// `step` run with `facility`, a compile held to the digest of the
    /// stand-in compiler's object: what it came to, and the image.
    fn ran(facility: Option<&Workshop>, step: &Step) -> (Result<(), Error>, Rootfs) {
        ran_pinned(facility, step, Some(&digest(COMPILED_BYTES)))
    }

    /// `step` run with `facility`, a compile held to `pinned`, or to the
    /// digest `atomos-ingress` pins where that is none: what it came to, and
    /// the image.
    fn ran_pinned(
        facility: Option<&Workshop>,
        step: &Step,
        pinned: Option<&str>,
    ) -> (Result<(), Error>, Rootfs) {
        let mut image = Rootfs::new();
        let (sources, written) = (Sources::new("."), Written::default());
        let mut build = Build {
            image: &mut image,
            sources: &sources,
            sandbox: &Machine(facility),
            written: &written,
        };
        let done = match pinned {
            Some(pinned) => Ingress::laid(step, &mut build, pinned),
            None => Ingress.run(step, &mut build),
        };
        (done, image)
    }

    fn said(result: Result<(), Error>) -> String {
        atomos_error::said(&result.expect_err("refused"))
    }

    #[test]
    fn the_object_is_compiled_once_kept_and_laid_where_the_loader_reads_it() {
        let workshop = Workshop::default();
        let (done, image) = ran(
            Some(&workshop),
            &step(Some(
                "1:lan+pci-0000:00:03.0=early,dhcp@192.168.10.0 \
                 2:voice/30+52:54:00:00:00:07=early",
            )),
        );
        done.expect("the step runs");
        assert_eq!(image.read(OBJECT), Some(COMPILED_BYTES));
        let text = |path: &str| {
            String::from_utf8_lossy(image.read(path).unwrap_or_else(|| panic!("{path}")))
                .into_owned()
        };
        // The loader: the program loaded and pinned, every network's unit
        // and the clients' wanted with it, its pins taken away as it stops.
        let loader = text("/etc/systemd/system/atomos-ingress.service");
        for line in [
            "\nType=oneshot\n",
            "\nRemainAfterExit=yes\n",
            "\nUser=atomos-ingress\n",
            "\nExecStart=/usr/lib/atomos/atomos-ingress load\n",
            "\nExecStopPost=/usr/lib/atomos/atomos-ingress unload\n",
            "\nWants=atomos-ingress@lan.service atomos-ingress@voice.service \
             atomos-ingress-clients.service\n",
            "\nPrivateNetwork=yes\n",
            "\nRequiresMountsFor=/run/atomos-ingress/bpf\n",
        ] {
            assert!(loader.contains(line), "{line:?} in:\n{loader}");
        }
        // Each network's: attached for it, after the program and its
        // interface, bound to the interface, stopped and started again with
        // the program.
        let attaching = text("/etc/systemd/system/atomos-ingress@voice.service");
        for line in [
            "\nExecStart=/usr/lib/atomos/atomos-ingress attach \
             2:voice/30+52:54:00:00:00:07=early\n",
            "\nExecStopPost=/usr/lib/atomos/atomos-ingress detach \
             2:voice/30+52:54:00:00:00:07=early\n",
            "\nRequires=atomos-ingress.service\n",
            "\nBindsTo=sys-subsystem-net-devices-voice.device\n",
            "\nAfter=atomos-ingress.service sys-subsystem-net-devices-voice.device\n",
            "\nPartOf=atomos-ingress.service\n",
            "\nRuntimeDirectory=atomos-ingress/protected/voice\n",
        ] {
            assert!(attaching.contains(line), "{line:?} in:\n{attaching}");
        }
        assert!(!attaching.contains("PrivateNetwork=yes"), "{attaching}");
        // The pins' file system, the account's.
        let mount = text("/etc/systemd/system/run-atomos\\x2dingress-bpf.mount");
        assert!(mount.contains("\nType=bpf\n"), "{mount}");
        assert!(
            text("/etc/passwd")
                .lines()
                .any(|line| line.starts_with("atomos-ingress:")),
            "the account"
        );
        // Its interface's appearance is its device's to answer: the device
        // upholds the unit. No card is a bond's: udev is given no rule.
        assert_eq!(image.read(super::NAMING), None);
        for interface in ["lan", "voice"] {
            let upholding = text(&atomos_ingress::program::upholding(interface));
            assert!(
                upholding.starts_with(
                    "# Written by atomos: the ingress program protects a network whenever its \
                     interface is there.\n"
                ) && upholding
                    .ends_with(&format!("\nUpholds=atomos-ingress@{interface}.service\n")),
                "{upholding}"
            );
        }
        for path in super::VLAN_OFFLOADS {
            assert_eq!(image.read(path), Some(super::VLAN_OFFLOAD_TEXT.as_bytes()));
        }
        let asked = workshop
            .compiler
            .asked
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        assert_eq!(asked, commands());
        assert_eq!(
            workshop
                .keys
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            1
        );
    }

    #[test]
    fn each_card_of_a_bond_is_judged_by_a_unit_of_its_own_that_its_device_upholds() {
        let workshop = Workshop::default();
        let (done, image) = ran(
            Some(&workshop),
            &carded(&format!("1:lan=early {TRUNK}"), TRUNK_CARDS),
        );
        done.expect("the step runs");
        let text = |path: &str| {
            String::from_utf8_lossy(image.read(path).unwrap_or_else(|| panic!("{path}")))
                .into_owned()
        };
        // Each card's: the bond's networks judged on it, bound to the card's
        // device by the name udev gives it, stopped and started again with
        // the program.
        let card = text("/etc/systemd/system/atomos-ingress-card@pci-0000:00:09.0.service");
        let trunk = TRUNK.split_whitespace().collect::<Vec<_>>().join(" ");
        for line in [
            format!(
                "\nExecStart=/usr/lib/atomos/atomos-ingress attach-card pci-0000:00:09.0 {trunk}\n"
            ),
            format!(
                "\nExecStopPost=/usr/lib/atomos/atomos-ingress detach-card pci-0000:00:09.0 \
                 {trunk}\n"
            ),
            "\nType=oneshot\n".to_owned(),
            "\nRemainAfterExit=yes\n".to_owned(),
            "\nUser=atomos-ingress\n".to_owned(),
            "\nRequires=atomos-ingress.service\n".to_owned(),
            "\nBindsTo=sys-subsystem-net-atomos\\x2dcards-pci\\x2d0000:00:09.0.device\n".to_owned(),
            "\nAfter=atomos-ingress.service \
             sys-subsystem-net-atomos\\x2dcards-pci\\x2d0000:00:09.0.device\n"
                .to_owned(),
            "\nPartOf=atomos-ingress.service\n".to_owned(),
            // A run inside a bond's taking of the card, which finds no card
            // by its socket, is started again at once and never given up.
            "\nRestart=on-failure\n".to_owned(),
            "\nRestartSec=200ms\n".to_owned(),
            "\nRestartSteps=5\n".to_owned(),
            "\nRestartMaxDelaySec=30s\n".to_owned(),
            "\nStartLimitIntervalSec=0\n".to_owned(),
        ] {
            assert!(card.contains(&line), "{line:?} in:\n{card}");
        }
        // No statement and no runtime directory is a card's, and the loader
        // does not want it: its device upholds it, where the card is there.
        assert!(!card.contains("RuntimeDirectory="), "{card}");
        let loader = text("/etc/systemd/system/atomos-ingress.service");
        assert!(!loader.contains("atomos-ingress-card@"), "{loader}");
        for socket in ["52:54:00:00:00:08", "pci-0000:00:09.0"] {
            let upholding = text(&atomos_ingress::program::card_upholding(socket));
            assert!(
                upholding.starts_with(
                    "# Written by atomos: the ingress program judges a card of a bond whenever \
                     the card is there.\n"
                ) && upholding
                    .ends_with(&format!("\nUpholds=atomos-ingress-card@{socket}.service\n")),
                "{upholding}"
            );
        }
        // Each network on the bond after its cards' units; one on no bond
        // after none.
        for network in ["trunk", "guests"] {
            let attaching = text(&format!(
                "/etc/systemd/system/atomos-ingress@{network}.service"
            ));
            assert!(
                attaching.contains(&format!(
                    "\nAfter=atomos-ingress.service sys-subsystem-net-devices-{network}.device \
                     atomos-ingress-card@52:54:00:00:00:08.service \
                     atomos-ingress-card@pci-0000:00:09.0.service\n"
                )),
                "{attaching}"
            );
        }
        let lan = text("/etc/systemd/system/atomos-ingress@lan.service");
        assert!(
            lan.contains("\nAfter=atomos-ingress.service sys-subsystem-net-devices-lan.device\n"),
            "{lan}"
        );
        // udev names each card by its socket, and runs nothing: by its slot;
        // by its address, its own while no bond holds it, the one it came
        // with once one does.
        let rules = text(super::NAMING);
        let alias = |socket: &str| {
            format!("ENV{{SYSTEMD_ALIAS}}+=\"/sys/subsystem/net/atomos-cards/{socket}\"")
        };
        assert_eq!(
            rules
                .lines()
                .filter(|line| !line.starts_with('#'))
                .collect::<Vec<_>>(),
            [
                format!(
                    "SUBSYSTEM==\"net\", ACTION!=\"remove\", TEST==\"device\", \
                     TEST!=\"bonding_slave\", ATTR{{address}}==\"52:54:00:00:00:08\", {}",
                    alias("52:54:00:00:00:08")
                ),
                format!(
                    "SUBSYSTEM==\"net\", ACTION!=\"remove\", TEST==\"device\", \
                     ATTR{{bonding_slave/perm_hwaddr}}==\"52:54:00:00:00:08\", {}",
                    alias("52:54:00:00:00:08")
                ),
                format!(
                    "SUBSYSTEM==\"net\", ACTION!=\"remove\", TEST==\"device\", \
                     KERNELS==\"0000:00:09.0\", {}",
                    alias("pci-0000:00:09.0")
                ),
            ],
            "{rules}"
        );
    }

    #[test]
    fn a_step_whose_cards_are_unsaid_or_arrive_nowhere_is_refused() {
        let workshop = Workshop::default();
        let unsaid = bare().with("attachments", "1:lan=early");
        assert!(said(ran(Some(&workshop), &unsaid).0).contains("no cards in it"));
        for card in ["52:54:00:00:00:09", "trunk"] {
            assert!(
                said(ran(Some(&workshop), &carded(TRUNK, card)).0)
                    .contains(&format!("the card `{card}`, which is no socket")),
                "{card}"
            );
        }
    }

    #[test]
    fn the_clients_teller_and_the_boot_s_assessment_are_confined_and_checked() {
        let workshop = Workshop::default();
        let (done, image) = ran(
            Some(&workshop),
            &step(Some(
                "1:lan+pci-0000:00:03.0=early,dhcp@192.168.10.0 \
                 2:voice/30+52:54:00:00:00:07=early",
            )),
        );
        done.expect("the step runs");
        let text = |path: &str| {
            String::from_utf8_lossy(image.read(path).unwrap_or_else(|| panic!("{path}")))
                .into_owned()
        };
        // The clients': no capability, Kea's group and the pins', nothing
        // else of Kea's; ready once it told the program, watched, and
        // started again for as long as it fails.
        let clients = text("/etc/systemd/system/atomos-ingress-clients.service");
        for line in [
            "\nExecStart=/usr/lib/atomos/atomos-ingress clients \
             1:lan+pci-0000:00:03.0=early,dhcp@192.168.10.0\n",
            "\nSupplementaryGroups=atomos-ingress _kea\n",
            "\nDynamicUser=yes\n",
            "\nCapabilityBoundingSet=\n",
            "\nType=notify\n",
            "\nWatchdogSec=1min\n",
            "\nRestart=on-failure\n",
            "\nStartLimitIntervalSec=0\n",
            "\nInaccessiblePaths=-/etc/kea -/run/kea\n",
            "\nRestrictAddressFamilies=AF_UNIX\n",
            "\nAfter=atomos-ingress.service\n",
        ] {
            assert!(clients.contains(line), "{line:?} in:\n{clients}");
        }
        // The boot's assessment: every network's unit and Kea first, as the
        // account with no capability, before the boot is complete -- a
        // check of it, as the loader is.
        let assessing = text("/etc/systemd/system/atomos-ingress-assessment.service");
        for line in [
            "\nExecStart=/usr/lib/atomos/atomos-ingress assess \
             1:lan+pci-0000:00:03.0=early,dhcp@192.168.10.0 \
             2:voice/30+52:54:00:00:00:07=early\n",
            "\nAfter=atomos-ingress.service atomos-ingress@lan.service atomos-kea@lan.service \
             atomos-ingress@voice.service\n",
            "\nWants=atomos-ingress@lan.service atomos-ingress@voice.service\n",
            "\nBefore=boot-complete.target\n",
            "\nUser=atomos-ingress\n",
            "\nCapabilityBoundingSet=\n",
            "\nRestrictAddressFamilies=none\n",
            "\nWantedBy=multi-user.target\n",
        ] {
            assert!(assessing.contains(line), "{line:?} in:\n{assessing}");
        }
        assert!(!assessing.contains("PrivateNetwork=yes"), "{assessing}");
        for check in [
            "atomos-ingress.service",
            "atomos-ingress-assessment.service",
        ] {
            assert!(
                image.exists(&format!(
                    "/etc/systemd/system/boot-complete.target.requires/{check}"
                )),
                "{check} a check of the boot"
            );
            assert!(image.exists(&format!(
                "/etc/systemd/system/{check}.d/10-atomos-boot-check.conf"
            )));
        }
    }

    #[test]
    fn a_kept_object_is_laid_and_nothing_is_compiled() {
        let workshop = Workshop {
            kept: Some(b"\x7fELF kept"),
            ..Workshop::default()
        };
        let (done, image) = ran(Some(&workshop), &step(Some("1:uplink=early")));
        done.expect("the step runs");
        assert_eq!(image.read(OBJECT), Some(&b"\x7fELF kept"[..]));
        // Where no DHCP is limited, nobody is told clients.
        let unit = String::from_utf8_lossy(
            image
                .read("/etc/systemd/system/atomos-ingress.service")
                .expect("the unit"),
        )
        .into_owned();
        assert!(!unit.contains("clients"), "{unit}");
        assert!(!image.exists("/etc/systemd/system/atomos-ingress-clients.service"));
        assert_eq!(
            workshop
                .compiler
                .asked
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner),
            Vec::<Vec<String>>::new()
        );
    }

    #[test]
    fn each_refusal_is_the_step_s_end_and_says_what_it_was_doing() {
        for (workshop, expected) in [
            (
                Workshop {
                    refusing: Some("packages"),
                    ..Workshop::default()
                },
                "naming the environment's packages",
            ),
            (
                Workshop {
                    refusing: Some("holding"),
                    ..Workshop::default()
                },
                "holding the environment to its key",
            ),
            (
                Workshop {
                    compiler: Compiler {
                        refuses: true,
                        ..Compiler::default()
                    },
                    ..Workshop::default()
                },
                "compiling the XDP program",
            ),
            (
                Workshop {
                    compiler: Compiler {
                        leaves_nothing: true,
                        ..Compiler::default()
                    },
                    ..Workshop::default()
                },
                "the compiler made no ingress.o",
            ),
        ] {
            let (done, image) = ran(Some(&workshop), &step(Some("1:lan=early")));
            let said = said(done);
            assert!(said.contains(expected), "{said}");
            assert!(image.read(OBJECT).is_none(), "{said}");
        }
    }

    #[test]
    fn a_compile_of_another_digest_than_the_pinned_one_is_refused_and_never_kept() {
        // The stand-in compiler's object is no compile of the sources: held
        // to the digest atomos-ingress pins, it is refused, naming both
        // digests, and neither laid nor kept.
        let workshop = Workshop::default();
        let (done, image) = ran_pinned(Some(&workshop), &step(Some("1:lan=early")), None);
        let said = said(done);
        assert!(
            said.contains(&format!(
                "the compiled XDP object has the SHA-256 {}, where atomos-ingress pins \
                 {OBJECT_SHA256}",
                digest(COMPILED_BYTES)
            )),
            "{said}"
        );
        assert!(image.read(OBJECT).is_none(), "{said}");
        assert!(
            workshop
                .keys
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty(),
            "{said}"
        );
        // One byte changed in what was pinned is refused all the same.
        let mut changed = COMPILED_BYTES.to_vec();
        changed[1] ^= 1;
        let (done, _) = ran_pinned(
            Some(&Workshop::default()),
            &step(Some("1:lan=early")),
            Some(&digest(&changed)),
        );
        let refused = atomos_error::said(&done.expect_err("refused"));
        assert!(refused.contains(&digest(COMPILED_BYTES)), "{refused}");
        assert!(refused.contains(&digest(&changed)), "{refused}");
    }

    #[test]
    fn a_result_kept_without_its_object_is_refused() {
        struct Emptied(Workshop);
        impl Facility for Emptied {
            fn packages(&self, names: &[String]) -> Result<Vec<Package>, Refusal> {
                self.0.packages(names)
            }
            fn holds_only(&self, root: &Rootfs, named: &[Package]) -> Result<(), Refusal> {
                self.0.holds_only(root, named)
            }
            fn source(&self, pinned: &Pinned<'_>) -> Result<Vec<u8>, Refusal> {
                self.0.source(pinned)
            }
            fn recipe(
                &self,
                _: (&str, &[u8; 32]),
                _: &mut dyn FnMut() -> Result<Rootfs, Error>,
            ) -> Result<(Rootfs, Made), Error> {
                Ok((Rootfs::new(), Made::Kept))
            }
            fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Refusal> {
                self.0.sign_module(module)
            }
            fn environment(&self) -> &dyn Sandbox {
                self.0.environment()
            }
        }
        struct Beside(Emptied);
        impl Sandbox for Beside {
            fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
                Ok(())
            }
            fn facility(&self) -> Option<&dyn Facility> {
                Some(&self.0)
            }
        }
        let emptied = Beside(Emptied(Workshop::default()));
        let facility = emptied.0.0.sign_module(b"").expect_err("no module");
        assert!(facility.0.contains("no kernel module"));
        let source = emptied
            .0
            .source(&Pinned {
                url: "",
                sha256: "",
                size: 0,
                checksums: "",
                key: b"",
                key_sha256: "",
            })
            .expect_err("nothing fetched");
        assert!(source.0.contains("atomos's own"));
        assert!(emptied.packages().is_none());
        let sandbox: &dyn Sandbox = &emptied;
        assert!(
            sandbox
                .dpkg(&mut Rootfs::new(), &[], &BTreeMap::new())
                .is_ok()
        );
        let mut image = Rootfs::new();
        let (sources, written) = (Sources::new("."), Written::default());
        let done = Ingress.run(
            &step(Some("1:lan=early")),
            &mut Build {
                image: &mut image,
                sources: &sources,
                sandbox: &emptied,
                written: &written,
            },
        );
        assert!(said(done).contains("the compiler made no ingress.o"));
    }

    #[test]
    fn a_build_without_a_facility_or_a_step_without_its_attachments_is_refused() {
        assert!(said(ran(None, &step(Some("1:lan=early"))).0).contains("no build facility"));
        let workshop = Workshop::default();
        assert!(said(ran(Some(&workshop), &step(None)).0).contains("no attachments"));
        assert!(said(ran(Some(&workshop), &step(Some("1:lan=boot"))).0).contains("boot"));
    }

    #[test]
    fn the_key_moves_with_every_package_the_module_s_code_and_the_pin() {
        let package = |version: &str| Package {
            name: "clang-19".to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            sha256: "cd".repeat(32),
        };
        let once = key(1, &[package("1")], OBJECT_SHA256);
        assert_eq!(once, key(1, &[package("1")], OBJECT_SHA256));
        assert_ne!(once, key(2, &[package("1")], OBJECT_SHA256));
        assert_ne!(once, key(1, &[package("2")], OBJECT_SHA256));
        // A kept result is one the pin it was kept under admitted.
        assert_ne!(once, key(1, &[package("1")], &"00".repeat(32)));
    }

    #[test]
    fn the_object_is_built_from_source_and_signed_by_nobody() {
        assert!(Ingress.builds_from_source());
        assert!(!Ingress.signs_kernel_modules());
    }

    #[test]
    fn the_compile_is_one_command_in_the_sources_directory() {
        let words = commands().concat().join(" ");
        assert_eq!(
            words,
            "env -C /usr/src/atomos-xdp clang-19 -target bpf -mcpu=v3 -O2 -nostdinc -Wall \
             -Wextra -Werror -mllvm -no-stack-slot-sharing -c ingress.c -o ingress.o"
        );
    }
}
