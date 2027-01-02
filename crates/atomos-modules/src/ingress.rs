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
//!   sources, which `atomos-ingress-definition` carries, compiled in the
//!   build facility ([decision 0056]) by the compiler
//!   `atomos-ingress-definition`'s record names ([`COMPILER`]) -- an
//!   environment of its own that never becomes the image, every package of
//!   it named by version and checksum in the result's key, read-only to the
//!   compiler in the recipe sandbox of the builder's own id (roadmap M24.6).
//!   The environment's compiler is held to the record's release before it
//!   compiles, and the object to the record's digest before it is kept. One
//!   command, no shell, no header of the environment's (`-nostdinc`): the
//!   same sources and the same compiler give the same bytes, kept under that
//!   key for the next build.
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
//!     statement and entries away, but those its bond's cards' units keep:
//!     on every card there, where the bond's cards have units -- its
//!     command line says so (`carded`). On a bond it attaches to the bond's
//!     cards, natively where the card's driver can: the kernel hands the
//!     bond a frame its card has taken in, its VLAN tag taken off already.
//!   - `atomos-ingress-card@<network>-<number>.service`, one for each card
//!     of a bond the machine's binding names -- named by the first network
//!     on the bond and the card's number there, as the configuration knows
//!     them ([`card_name`]), with no escape, the socket looked up by the
//!     program inside -- judges every network on the bond on the card: the
//!     same account and capabilities, bound to the card's device, which
//!     udev finds by the socket and where it was found and names by the
//!     card's name ([`NAMING`])
//!     and which upholds the unit -- started as the card appears, the
//!     bond's networks and their Kea running on, and stopped as it goes,
//!     what it made taken away. Each network on the bond is ordered after
//!     its cards'.
//!   - `atomos-ingress-assessment.service` assesses the boot, once every
//!     network's unit and Kea, and every card's unit queued, had their
//!     start: as the account, with no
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
//!   The loader, the pins' file system, each network's unit and each card's
//!   hold the program on its ports ([`atomos_config::ingress::held`]): each
//!   is kept on while the machine runs ([`systemd::kept_on`]; decision 0086
//!   as amended 2026-12-24) -- a stop by hand refused, root's too, and an
//!   isolation leaving it running. systemd refuses a restart asked from
//!   outside as it does a stop.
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

use atomos_config::layers::Layer;
use atomos_config::schema::Config;
use atomos_ingress_definition::attachment::{Attachment, Protection};
use atomos_ingress_definition::layout::{COMPILER, Compiler, OBJECT, PINS, SOURCE, SOURCES};
use atomos_ingress_definition::protected::CARDS;
use atomos_ingress_definition::units::{
    ACCOUNT, ASSESSMENT, CARD_REFUSED, CLIENTS, NO_CARD_YET, PROGRAM, UNIT, card_alias,
    card_device, card_instance, card_name, device, instance, network_words,
};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::facility::{Facility, Made, Package, Recipe, Source};
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::recipes::XdpIngress;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_network_plan::{ANY_PCI_SLOT, Card, Found};
use atomos_program_manifest::{
    Backoff, Capability, Directories, Exception, Kind, Network, ProgramManifest, Restart, User,
};

use crate::account::{self, Account};
use crate::apt;
use crate::systemd::{self, Service, Stage};
use crate::systemfile::{self, SystemFile};

/// The program loaded, as a check of the boot's assessment (Q-383): its
/// loader runs in a network namespace of its own and reaches no interface
/// ([`loader`]), so it needs nothing before it.
const LOAD_CHECKED: systemd::BootCheck<'static> = systemd::BootCheck {
    unit: UNIT,
    prerequisites: &[],
    passed: None,
};

/// Every network protected, as a check of the boot's assessment (Q-383):
/// its own unit orders it after each network's unit and its Kea, which wait
/// for their interface's device ([`assessing`]) -- a device, never a link
/// up. Kea started is not Kea serving, and so the check waits today inside
/// itself: once a second, for up to a minute
/// ([`atomos_ingress::assessment::PATIENCE`]), for each protected network's
/// Kea to hold its socket. atomos's own DHCP server in place of Kea ends
/// that wait (roadmap M21.41). Beyond it, the check needs nothing more.
const ASSESSMENT_CHECKED: systemd::BootCheck<'static> = systemd::BootCheck {
    unit: ASSESSMENT,
    prerequisites: &[],
    passed: None,
};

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

/// The rules that find each card of a bond the machine's binding names by
/// its socket and name it by the card's name ([`card_name`]), as an alias
/// of its device's unit ([`card_device`]), which upholds the card's
/// unit: a card plugged in again is judged for the bond's networks by a
/// unit of its own, and nothing of the bond's is started again. They name
/// a device; they run nothing. Written where a bond is.
pub const NAMING: &str = atomos_ingress_definition::units::RULES;

/// How long the clients' teller may go without a sign of life before
/// systemd takes it for hung: it says one at least every half of it.
const WATCHDOG: &str = "1min";

/// How the clients' teller is started again after it failed or hung.
const RECOVERY: atomos_program_manifest::Recovery = atomos_program_manifest::Recovery {
    first: "1s",
    steps: 6,
    last: "1min",
};

/// How a card's unit is started again: on its run's finding no card yet
/// alone ([`NO_CARD_YET`]). A bond taking a card gives it the bond's
/// address and opens it -- tens to hundreds of milliseconds on a real card
/// -- before it keeps the card's own (`bond_enslave`, Linux 6.12); a run in
/// that window finds no card by its socket, and runs again 200 ms after,
/// the waits growing to 30 s for a card that stays unfound: within
/// systemd's five starts in ten seconds, and so never given up. Any other
/// end of a run is not run again: a refusal is the unit's done
/// ([`CARD_REFUSED`], `SuccessExitStatus=`), as the device's upholding
/// starts a failed unit again at once, at every turn (decision 0086,
/// measured on systemd 257). A debt until the network manager attaches the
/// program to a card itself before it brings the link up (roadmap M21.20),
/// which retires the card's unit with it.
const CARD_BACKOFF: Backoff = Backoff {
    status: NO_CARD_YET,
    first: "200ms",
    steps: 5,
    last: "30s",
};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("ingress");

/// The object's name, in the output directory and among the results.
const COMPILED: &str = "ingress.o";

/// How long the step may take: installing the environment and one compile
/// of a few hundred lines, which takes a second. The environment is most of
/// it.
const LIMIT: atomos_modulekit::limit::Limit = atomos_modulekit::limit::Limit::minutes(10);

/// How much the step's programs may write, each run of them (Q-308): the
/// largest is the one that installs the environment's compiler, clang and
/// LLVM's libraries, over Debian's root, which held 406 MiB in 5,426 files;
/// the compile writes one object. Five times that, rounded up to a power of
/// two, as the limits are sized (measurement 0382).
const ROOM: atomos_modulekit::room::Room = atomos_modulekit::room::Room::large(
    2048,
    32_768,
    "a compiler's environment installed over Debian's root: clang and LLVM's libraries",
);

/// The module.
#[derive(Debug)]
pub struct Ingress;

impl Module for Ingress {
    fn id(&self) -> ModuleId {
        ID
    }

    /// The program's object, compiled in the build facility.
    fn builds_from_source(&self, _: &Step) -> bool {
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

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Ingress {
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
        let step = systemd::presets::deciding(step);
        let devices = card_devices(&attachments, &cards)?;
        let step = units(&attachments, &cards)?
            .iter()
            .flat_map(systemd::written_by)
            .chain(systemd::written_by_a_mount(PINS).into_iter().flatten())
            .chain(
                [LOAD_CHECKED, ASSESSMENT_CHECKED]
                    .iter()
                    .flat_map(systemd::made_a_boot_check),
            )
            .chain(
                attachments
                    .iter()
                    .map(|attachment| systemd::upholding(&device(&attachment.interface))),
            )
            .chain(
                atomos_config::ingress::held(&attachments, &cards)
                    .iter()
                    .map(|held| systemd::keeping(&held.unit)),
            )
            .chain(devices.iter().map(|device| systemd::upholding(device)))
            .chain((!cards.is_empty()).then(|| Place::path(NAMING)))
            .fold(step, Step::writes)
            .bounded(ROOM)
            .writes(Place::path(OBJECT))
            .writes(Place::path(VLAN_OFFLOADS[0]))
            .writes(Place::path(VLAN_OFFLOADS[1]))
            .with("attachments", said.join(" "))
            .with(
                "cards",
                cards
                    .iter()
                    .filter_map(Card::word)
                    .collect::<Vec<String>>()
                    .join(" "),
            )
            .with("sources", atomos_hexadecimal::encode(sources_hash()));
        Ok(vec![step])
    }

    /// The step, by the compiler `atomos-ingress-definition`'s record names.
    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        Self::laid(step, build, &COMPILER)
    }
}

impl Ingress {
    /// The step run by `compiler`: the environment given its package alone
    /// -- the program includes no header but its own -- and held to its
    /// release, and the object laid only where its SHA-256 is the record's,
    /// what the sources were reviewed as, whatever the compiler made of
    /// them. A compile of any other is refused before it is kept, naming
    /// both digests; and the digest is in the key a result is kept under,
    /// so that a kept result is one this record admitted.
    fn laid(step: &Step, build: &mut Build<'_>, compiler: &Compiler<'_>) -> Result<(), Error> {
        let attachments = attachments_of(step)?;
        let cards = cards_of(step, &attachments)?;
        let Some(facility) = build.sandbox.facility() else {
            return Err(unsupported(
                "this build gives no build facility, which the XDP program is compiled in \
                 (decision 0056)"
                    .to_owned(),
            ));
        };
        let named = vec![compiler.package.to_owned()];
        let packages = facility.packages(&named).map_err(|refusal| {
            Error::sandboxed(ID, "naming the environment's packages", refusal)
        })?;
        released(&packages, compiler)?;
        let pinned = compiler.object_sha256;
        let key = key(&crate::epochs::of(ID), &packages, pinned);
        let (results, made) = facility.recipe(("the XDP ingress program", &key), &mut || {
            compiled(facility, &named, pinned)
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
            atomos_hexadecimal::encode(key),
            object.len()
        );
        atomos_journal::event!(
            Info,
            &atomos_journal::message::build::XDP_PROGRAM_LAID,
            "{said}"
        );
        for path in VLAN_OFFLOADS {
            let laid = build.image.write(path, VLAN_OFFLOAD_TEXT.as_bytes(), 0o644);
            laid.map_err(|error| Error::tree(ID, "the VLAN offload's drop-in", error))?;
        }
        let ids = account::install(
            build.image,
            &Account::service(&atomos_config::accounts::INGRESS),
        )?;
        systemd::bpf(
            build.image,
            ID,
            PINS,
            (ids.uid, ids.gid),
            "The XDP ingress program's pins",
        )?;
        for service in units(&attachments, &cards)? {
            systemd::install(build.image, ID, &service)?;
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
                &card_device_of(&attachments, socket)?,
                &card_instance(&card_name_of(&attachments, socket)?),
                "the ingress program judges a card of a bond whenever the card is there",
            )?;
        }
        // The program loaded, and the boot's assessment passed: what a
        // version on trial falls back without.
        let failed = systemd::Failed::declared(step)?;
        for check in [LOAD_CHECKED, ASSESSMENT_CHECKED] {
            systemd::boot_check(build.image, ID, &check, failed)?;
        }
        // Nobody takes the program off a port while the machine runs: each
        // unit whose stop would is kept on (decision 0086 as amended
        // 2026-12-24).
        for held in atomos_config::ingress::held(&attachments, &cards) {
            systemd::kept_on(build.image, &held.unit)?;
        }
        if cards.is_empty() {
            return Ok(());
        }
        systemfile::install(
            build.image,
            &SystemFile {
                path: NAMING.to_owned(),
                contents: naming(&attachments, &cards)?,
                because: "each card of a bond the ingress program judges is found by its socket \
                          and where it was found, and named by its network and its number"
                    .to_owned(),
            },
        )
    }
}

/// That the environment's package of `compiler` is the release the record
/// names: the object's digest is of what that release makes.
///
/// # Errors
///
/// [`Error::Unsupported`], where `packages` hold none of it, or one of
/// another release, naming both.
fn released(packages: &[Package], compiler: &Compiler<'_>) -> Result<(), Error> {
    let Some(package) = packages
        .iter()
        .find(|package| package.name == compiler.package)
    else {
        return Err(unsupported(format!(
            "the build environment's packages hold no {}, the compiler \
             atomos-ingress-definition's record names",
            compiler.package
        )));
    };
    let version = atomos_debian::version::read(&package.version).map_err(|error| {
        unsupported(format!(
            "the version of the build environment's {}: {}",
            compiler.package,
            atomos_error::said(&error)
        ))
    })?;
    if version.upstream == compiler.release {
        return Ok(());
    }
    Err(unsupported(format!(
        "the build environment's {} is release {} ({}), where atomos-ingress-definition's \
         compiler record names {}: its digest is of the object that release makes, and a \
         compiler of another is recorded only with the digest of its object, reviewed, in \
         atomos-ingress-definition's src/layout.rs (decision 0086)",
        compiler.package, version.upstream, package.version, compiler.release
    )))
}

/// That `object` has the SHA-256 `pinned`.
///
/// # Errors
///
/// [`Error::Unsupported`], naming the object's digest and the pinned one.
fn held_to(object: &[u8], pinned: &str) -> Result<(), Error> {
    let mut hasher = atomos_cryptography::digest::Hashing::content();
    hasher.update(object);
    let digest = atomos_hexadecimal::encode(hasher.finish());
    if digest == pinned {
        return Ok(());
    }
    Err(unsupported(format!(
        "the compiled XDP object has the SHA-256 {digest}, where atomos-ingress-definition's \
         compiler record holds {pinned}: the sources, the compiler's arguments or its package \
         changed, and the object is laid only once its digest is reviewed and recorded anew \
         in atomos-ingress-definition's src/layout.rs (decision 0086)"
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
            atomos_ingress_definition::attachment::read(word)
                .map_err(|error| unsupported(atomos_error::said(&error)))
        })
        .collect()
}

/// The cards of bonds the step names, each by its socket and where it was
/// found (`Card::word`): none where the machine has no bond the program is
/// attached for.
///
/// # Errors
///
/// [`Error::Unsupported`] for a step with none said, or a card that is no
/// socket or that no attachment arrives on, which the planner does not
/// produce.
fn cards_of(step: &Step, attachments: &[Attachment]) -> Result<Vec<Card>, Error> {
    let Some(said) = step.inputs.get("cards") else {
        return Err(unsupported(
            "a step with no cards in it, not even none, which the planner does not produce"
                .to_owned(),
        ));
    };
    said.split_whitespace()
        .map(|socket| {
            let card = Card::of_word(socket).ok().filter(|card| {
                attachments
                    .iter()
                    .any(|attachment| attachment.sockets.contains(card))
            });
            if let Some(card) = card {
                Ok(card)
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
///
/// # Errors
///
/// [`Error::Unsupported`] for a card that is no socket, or that no network
/// of `attachments` arrives on, which names no device ([`card_device`]).
pub fn units(attachments: &[Attachment], cards: &[Card]) -> Result<Vec<Service>, Error> {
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
            .map(|attachment| attaching(attachment, attachments, cards)),
    );
    for socket in cards {
        out.push(carding(socket, attachments)?);
    }
    out.push(assessing(attachments, cards));
    if !served.is_empty() {
        out.push(clients(&served));
    }
    Ok(out)
}

/// What a program of the ingress's that holds `CAP_BPF` is: a oneshot that
/// stays active once it has exited, as the account that owns the pins,
/// with the capabilities loading and attaching take and the `bpf` call,
/// writing the pins and nothing else of the machine's -- and started once,
/// its failure said and kept.
fn privileged(
    name: &str,
    description: &str,
    arguments: &[&str],
    network: Network,
) -> ProgramManifest {
    ProgramManifest {
        kind: Kind::Standing,
        restart: Restart::Never,
        user: User::Fixed(ACCOUNT.to_owned()),
        capabilities: vec![Capability::LoadPrograms, Capability::ManageNetwork],
        writable: vec![PINS.to_owned()],
        limits: atomos_program_manifest::Limits {
            memory: Some("64M".to_owned()),
            tasks: Some(4),
            ..atomos_program_manifest::Limits::default()
        },
        ..ProgramManifest::new(name, description)
            .program(&atomos_programs::INGRESS, arguments)
            .reaching(network)
            .excepted(Exception::PacketFilter)
    }
}

/// The unit of `program`, a program of the ingress's that reaches the pins:
/// started once the pins' file system is mounted, and on nothing else of
/// the machine's start -- early, still waited for by the targets that want
/// it ([`systemd::Ordering::EarlyWaited`]): what it reads is the program
/// the image carries, the pins and its network's interface, never a pool
/// or the vault, so that the program stands in front of the network stack
/// before any address is given and whatever a pool does (decision 0152 §1;
/// Q-499; roadmap M5.284).
fn pinned(program: ProgramManifest) -> Service {
    let mut service = Service::declared(program).in_layer(Layer::Network);
    service.mounts = vec![PINS.to_owned()];
    service.ordering = systemd::Ordering::EarlyWaited;
    service
}

/// The unit that applies the kernel's settings at boot, `/etc/sysctl.d`'s
/// among them, `net.core.bpf_jit_harden` (decision 0086).
const SYSCTL: &str = "systemd-sysctl.service";

/// The unit that loads the program and pins it, in a network namespace of
/// its own -- loading reaches no interface -- and takes every pin away as
/// it stops; started at boot, with every unit in `wanted`, once the
/// kernel's settings are applied ([`SYSCTL`]), so that what it compiles is
/// hardened.
fn loader(wanted: Vec<String>) -> Service {
    let mut service = pinned(ProgramManifest {
        stop_after: vec![vec![PROGRAM.to_owned(), "unload".to_owned()]],
        ..privileged(
            UNIT.trim_end_matches(".service"),
            "Load the XDP ingress program in front of the network stack",
            &["load"],
            Network::None,
        )
    });
    service.wants = wanted;
    // It loads and compiles the program, so once the kernel's settings are
    // applied: `net.core.bpf_jit_harden` (decision 0086) blinds the
    // constants of what is compiled after it alone. The units that attach
    // it compile nothing and follow this one.
    service.after = vec![SYSCTL.to_owned()];
    service.at_boot(
        Stage::MultiUser,
        "the XDP program stands in front of the network stack from the start",
    )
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
/// Where any of them is among its sockets, it is told so as it starts and
/// as it stops ([`network_words`], `carded`), and leaves its entries on
/// every card there to the cards' units -- a card the bond let go among
/// them, until it goes. A failed start fails the unit and leaves its Kea
/// unstarted.
fn attaching(attachment: &Attachment, attachments: &[Attachment], cards: &[Card]) -> Service {
    let interface = &attachment.interface;
    let name = instance(interface);
    let mut after = vec![UNIT.to_owned(), device(interface)];
    after.extend(
        cards
            .iter()
            .filter(|socket| attachment.sockets.contains(socket))
            .filter_map(|socket| card_name(attachments, socket))
            .map(|card| card_instance(&card)),
    );
    let attach = network_words("attach", attachment, cards);
    let argv: Vec<&str> = attach.iter().map(String::as_str).collect();
    let stop = std::iter::once(PROGRAM.to_owned())
        .chain(network_words("detach", attachment, cards))
        .collect();
    let mut service = pinned(ProgramManifest {
        stop_after: vec![stop],
        directories: atomos_program_manifest::Directories {
            runtime: vec![format!(
                "{}/{interface}",
                atomos_ingress_definition::protected::DIRECTORY.trim_start_matches("/run/")
            )],
            ..atomos_program_manifest::Directories::default()
        },
        ..privileged(
            name.trim_end_matches(".service"),
            &format!("Protect {interface} by the XDP ingress program"),
            &argv,
            Network::Interfaces,
        )
    });
    service.requires = vec![UNIT.to_owned()];
    service.bound_to = vec![device(interface)];
    service.after = after;
    service.part_of = vec![UNIT.to_owned()];
    service
}

/// The unit that judges every network of `attachments` on the bond whose
/// card is `socket` on the card, named by the card's name ([`card_name`]),
/// which its program is given and looks the socket up by, in the machine's
/// network namespace, once
/// the program is loaded and the card is there -- bound to the card's
/// device by the name udev gives it ([`NAMING`]), stopped whenever it
/// goes, what it made taken away as it stops; a run that found no card yet
/// started again ([`CARD_BACKOFF`]), and a refused one done, its refusal
/// stated in a runtime directory of its own, which goes with the unit.
/// The networks' units state their protection. Stopped and started again
/// with the program's loader.
fn carding(socket: &Card, attachments: &[Attachment]) -> Result<Service, Error> {
    let on: Vec<String> = attachments
        .iter()
        .filter(|attachment| attachment.sockets.iter().any(|named| named == socket))
        .map(ToString::to_string)
        .collect();
    let card = card_name_of(attachments, socket)?;
    let mut argv = vec!["attach-card", card.as_str()];
    argv.extend(on.iter().map(String::as_str));
    let stop = [PROGRAM, "detach-card", card.as_str()]
        .into_iter()
        .map(str::to_owned)
        .chain(on.iter().cloned())
        .collect();
    let name = card_instance(&card);
    let mut service = pinned(ProgramManifest {
        stop_after: vec![stop],
        restart: Restart::Backing(CARD_BACKOFF),
        declared_status: Some(CARD_REFUSED),
        directories: Directories {
            runtime: vec![format!("{}/{card}", CARDS.trim_start_matches("/run/"))],
            ..Directories::default()
        },
        ..privileged(
            name.trim_end_matches(".service"),
            &format!(
                "Judge the networks on a bond on its card {socket} by the XDP ingress program"
            ),
            &argv,
            Network::Interfaces,
        )
    });
    service.requires = vec![UNIT.to_owned()];
    let device = card_device_of(attachments, socket)?;
    service.bound_to = vec![device.clone()];
    service.after = vec![UNIT.to_owned(), device];
    service.part_of = vec![UNIT.to_owned()];
    Ok(service)
}

/// The units systemd has for the devices of `cards`, in their order
/// ([`card_device_of`]).
///
/// # Errors
///
/// [`Error::Unsupported`] for a card that names no device.
fn card_devices(attachments: &[Attachment], cards: &[Card]) -> Result<Vec<String>, Error> {
    cards
        .iter()
        .map(|socket| card_device_of(attachments, socket))
        .collect()
}

/// The name of the card `socket` among `attachments` ([`card_name`]).
///
/// # Errors
///
/// [`Error::Unsupported`] for a socket that is none, that no network of
/// `attachments` arrives on, or whose first network's name makes no card's
/// name, which the planner does not produce.
fn card_name_of(attachments: &[Attachment], socket: &Card) -> Result<String, Error> {
    card_name(attachments, socket)
        .filter(|name| card_device(name).is_some())
        .ok_or_else(|| {
            unsupported(format!(
                "the card `{socket}`, which is no socket a network the program is attached for \
                 arrives on by a name that makes a card's: the planner does not produce it"
            ))
        })
}

/// The unit systemd has for the device of the card `socket`, by its name
/// among `attachments` ([`card_device`]).
///
/// # Errors
///
/// [`Error::Unsupported`] as [`card_name_of`].
fn card_device_of(attachments: &[Attachment], socket: &Card) -> Result<String, Error> {
    let name = card_name_of(attachments, socket)?;
    card_device(&name).ok_or_else(|| {
        unsupported(format!(
            "the card `{socket}`, whose name `{name}` names no device: the planner does not \
             produce it"
        ))
    })
}

/// The unit that assesses the boot (`atomos-ingress assess`): once every
/// network's unit -- each wanted -- and its Kea had their start, and each
/// unit of a bond's card of `cards` the start queued with it -- not a start
/// again after a run that found no card, which nothing orders: a card that
/// appears late and meets its bond's taking is unjudged until that start,
/// and the assessment can fail then (decision 0086, amended 2026-12-29) --,
/// as the account
/// that owns the pins, with no capability, in the machine's network namespace with
/// no address family -- reading what the kernel runs on each interface,
/// with the `bpf` call that opens a pinned table and reads it
/// ([`Exception::PacketFilterTable`]). A oneshot that stays active: its
/// failure is the boot's. Run at every boot, so that a missing card is said
/// at every boot; a check of `boot-complete.target`, which a version on
/// trial waits for ([`ASSESSMENT_CHECKED`]), ordered before it by the
/// check's drop-in.
fn assessing(attachments: &[Attachment], cards: &[Card]) -> Service {
    let said: Vec<String> = attachments.iter().map(ToString::to_string).collect();
    let mut arguments = vec!["assess"];
    arguments.extend(said.iter().map(String::as_str));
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
    // Each card's unit too, not wanted: its device upholds it where the card
    // is there. A card whose device came after its networks' units had run
    // is ordered after by nothing else, and its unit's start, queued as the
    // device came, ends before the table is read.
    after.extend(
        cards
            .iter()
            .filter_map(|socket| card_name(attachments, socket))
            .map(|card| card_instance(&card)),
    );
    let mut service = pinned(ProgramManifest {
        kind: Kind::Standing,
        restart: Restart::Never,
        user: User::Fixed(ACCOUNT.to_owned()),
        readable: vec![PINS.to_owned()],
        limits: atomos_program_manifest::Limits {
            memory: Some("64M".to_owned()),
            tasks: Some(4),
            time: Some("5min".to_owned()),
            ..atomos_program_manifest::Limits::default()
        },
        ..ProgramManifest::new(
            ASSESSMENT.trim_end_matches(".service"),
            "Assess the networks the XDP ingress program protects",
        )
        .program(&atomos_programs::INGRESS, &arguments)
        .reaching(Network::Interfaces)
        .excepted(Exception::PacketFilterTable)
    });
    service.wants = wants;
    service.after = after;
    service.at_boot(
        Stage::MultiUser,
        "a network the program does not protect is said at every start, which a version on trial \
         waits for",
    )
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
    let mut arguments = vec!["clients"];
    arguments.extend(said.iter().map(String::as_str));
    let mut service = Service::declared(ProgramManifest {
        kind: Kind::Notify,
        watchdog: Some(WATCHDOG.to_owned()),
        restart: Restart::Recovering(RECOVERY),
        groups: vec![ACCOUNT.to_owned(), crate::kea::GROUP.to_owned()],
        hidden: vec!["/etc/kea".to_owned(), "/run/kea".to_owned()],
        limits: atomos_program_manifest::Limits {
            memory: Some("64M".to_owned()),
            tasks: Some(4),
            ..atomos_program_manifest::Limits::default()
        },
        ..ProgramManifest::new(
            CLIENTS.trim_end_matches(".service"),
            "Tell the XDP ingress program the clients that hold a lease",
        )
        .program(&atomos_programs::INGRESS, &arguments)
        .reaching(Network::Unix)
        .excepted(Exception::PacketFilterTable)
    })
    .in_layer(Layer::Network);
    service.requires = vec![UNIT.to_owned()];
    service.after = vec![UNIT.to_owned()];
    service.part_of = vec![UNIT.to_owned()];
    service
}

/// The rules that find each card of `cards` by its socket and where it was
/// found -- as its `.link` file finds it (REQ-NET-888, `Card::link_match`)
/// -- and name it by its name among `attachments` ([`card_name`]), as an
/// alias of its device's unit ([`card_device`]) at every event of the
/// card's but its going. Read after `75-net-description.rules`, which
/// imports a USB device's `ID_BUS`, `ID_VENDOR_ID`, `ID_MODEL_ID` and
/// `ID_SERIAL_SHORT` (`usb_id`), and `80-net-setup-link.rules`, which
/// imports every device's `ID_PATH` (`path_id`): a card in a PCI slot by
/// its `ID_PATH`, the slot and nothing after it; one by its hardware
/// address by the address it came with -- the one it has, while no bond
/// holds it, or the one a bond keeps of it (`bonding_slave/perm_hwaddr`),
/// since a bond gives each card it holds the bond's, which is another
/// card's -- and by where it was found: on PCI, an `ID_PATH` of a slot, any
/// slot ([`ANY_PCI_SLOT`]); on USB, the device's vendor and product, and
/// its serial where one was recorded. An adapter elsewhere that says a
/// card's address is named by none. Only a card is named, an interface with
/// a device beneath it: a bond and a VLAN take a card's address as theirs,
/// and have neither an `ID_PATH` nor a USB device. No value holds a glob's
/// character (`UsbSerial`), so each but [`ANY_PCI_SLOT`] is matched whole. A
/// rule of udev's names; none of these runs anything.
///
/// # Errors
///
/// [`Error::Unsupported`] as [`card_name_of`], and for a card no settings
/// bind, which the planner does not produce.
fn naming(attachments: &[Attachment], cards: &[Card]) -> Result<String, Error> {
    let mut out = String::new();
    for socket in cards {
        let name = card_name_of(attachments, socket)?;
        let alias = format!("ENV{{SYSTEMD_ALIAS}}+=\"{}\"", card_alias(&name));
        let event = "SUBSYSTEM==\"net\", ACTION!=\"remove\", TEST==\"device\"";
        let _ = match socket {
            Card::Path(slot) => writeln!(out, "{event}, ENV{{ID_PATH}}==\"{slot}\", {alias}"),
            Card::PermanentAddress { address, found } => {
                let place = match found {
                    Found::Pci => format!("ENV{{ID_PATH}}==\"{ANY_PCI_SLOT}\""),
                    Found::Usb(device) => format!(
                        "ENV{{ID_BUS}}==\"usb\", ENV{{ID_VENDOR_ID}}==\"{}\", \
                         ENV{{ID_MODEL_ID}}==\"{}\"{}",
                        device.vendor,
                        device.product,
                        device.serial.as_ref().map_or_default(|serial| format!(
                            ", ENV{{ID_SERIAL_SHORT}}==\"{serial}\""
                        ))
                    ),
                };
                writeln!(
                    out,
                    "{event}, TEST!=\"bonding_slave\", ATTR{{address}}==\"{address}\", \
                     {place}, {alias}\n\
                     {event}, ATTR{{bonding_slave/perm_hwaddr}}==\"{address}\", {place}, {alias}"
                )
            }
            Card::Unbound(address) => {
                return Err(unsupported(format!(
                    "the card {address}, which no settings bind: the planner does not produce it"
                )));
            }
        };
    }
    Ok(out)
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
fn key(epoch: &[u8; 32], packages: &[Package], pinned: &str) -> [u8; 32] {
    let mut key = atomos_cryptography::digest::Framed::new("atomos xdp");
    key.field(epoch).field(&sources_hash());
    for argument in XdpIngress::OPTIONS {
        key.field(argument.as_bytes());
    }
    for package in packages {
        key.field(package.line().as_bytes());
    }
    key.field(pinned.as_bytes());
    key.finish()
}

/// The object compiled in an environment of its own -- a root with `named`
/// installed, the one store's ([`Facility::kept_environment`]) -- and the
/// object held to the digest `pinned`: the results, the object alone.
fn compiled(facility: &dyn Facility, named: &[String], pinned: &str) -> Result<Rootfs, Error> {
    let (environment, _) = apt::kept_environment(facility, named)?;
    let sources: Vec<Source<'_>> = SOURCES
        .iter()
        .map(|(name, contents)| Source { name, contents })
        .collect();
    let over = Recipe {
        root: &environment,
        sources: &sources,
        declared: &BTreeMap::new(),
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "the XDP program's recipe is this module's to build (§15.11, §7a rule 17)"
    )]
    let built = recipe().build(facility, &over);
    let output =
        built.map_err(|refusal| Error::sandboxed(ID, "compiling the XDP program", refusal))?;
    let Some(object) = output.read(&format!("/{COMPILED}")) else {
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

/// The XDP program's recipe ([`atomos_modulekit::recipes::XdpIngress`]),
/// as this module gives it: the clang `atomos-ingress-definition`'s record
/// names, by its package's name, told the recipe's options --
/// the ones `atomos-ingress` pins with the sources -- over [`SOURCE`] in the
/// source directory, into `COMPILED` in the destination directory.
#[must_use]
pub fn recipe() -> XdpIngress<'static> {
    XdpIngress {
        compiler: COMPILER.package,
        source: SOURCE,
        object: COMPILED,
    }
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
    use std::sync::{Mutex, PoisonError};

    use atomos_ingress_definition::layout::{COMPILER, OBJECT};
    use atomos_modulekit::build::Build;
    use atomos_modulekit::facility::{Facility, Lay, Made, Package, Recipe};
    use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
    use atomos_modulekit::packages::{Chosen, Packages};
    use atomos_modulekit::recipes;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sandbox::{Grant, Holder, Refusal, Sandbox, Wanted};
    use atomos_modulekit::sources::Sources;
    use atomos_modulekit::step::Step;
    use atomos_modulekit::written::Written;
    use atomos_network_plan::Card;
    use atomos_recipe::source::Source;
    use atomos_recipe::value::Moment;

    use super::{COMPILED, ID, Ingress, LIMIT, key, recipe};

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
                path: format!("debian/pool/main/{file}"),
                file,
                size: 0,
            },
        }
    }

    /// The environment's root, standing in: the release, laid by the
    /// extractor, and every package named chosen in one batch.
    struct Root;

    impl Packages for Root {
        fn root(
            &self,
            variant: atomos_modulekit::packages::Variant,
        ) -> Result<atomos_modulekit::packages::Root, Refusal> {
            assert_eq!(
                variant,
                atomos_modulekit::facility::VARIANT,
                "the variant laid"
            );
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

    /// The environment's sandbox, where apt's runs are nothing; and the
    /// compile, which leaves an object -- or nothing, or a refusal.
    #[derive(Default)]
    struct Compiler {
        leaves_nothing: bool,
        refuses: bool,
        asked: Mutex<Vec<Vec<String>>>,
    }

    impl Sandbox for Compiler {
        fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
            Ok(())
        }

        fn packages(&self) -> Option<&dyn Packages> {
            Some(&Root)
        }

        /// The recipe built, standing in: the program's sources its own,
        /// nothing declared, its commands -- the build facility's, under its
        /// grant -- noted, and the object in the output directory -- or
        /// nothing, or the compiler's refusal.
        fn build(&self, recipe: &Recipe<'_>, grant: &Grant) -> Result<Rootfs, Refusal> {
            assert_eq!(
                grant.holder(),
                Holder::BuildFacility,
                "a recipe's commands are the build facility's"
            );
            let names: Vec<&str> = recipe.sources.iter().map(|source| source.name).collect();
            assert_eq!(names, ["atomos.h", "ingress.c"]);
            assert!(recipe.declared.is_empty(), "an object is no privilege");
            self.asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(grant.commands().iter().cloned());
            if self.refuses {
                return Err(Refusal("ingress.c:1: error".to_owned()));
            }
            let mut output = Rootfs::new();
            if !self.leaves_nothing {
                output
                    .write(&format!("/{COMPILED}"), COMPILED_BYTES, 0o644)
                    .expect("written");
            }
            Ok(output)
        }
    }

    /// The build facility, standing in: it refuses where the case says,
    /// names the compiler's package at the record's release or at the
    /// version the case says, has a result kept where it says, and keeps the
    /// keys it is given.
    #[derive(Default)]
    struct Workshop {
        refusing: Option<&'static str>,
        version: Option<String>,
        kept: Option<&'static [u8]>,
        compiler: Compiler,
        keys: Mutex<Vec<[u8; 32]>>,
    }

    impl Facility for Workshop {
        fn packages(&self, names: &[String]) -> Result<Vec<Package>, Refusal> {
            if self.refusing == Some("packages") {
                return Err(Refusal("refused at packages".to_owned()));
            }
            if self.refusing == Some("naming") {
                return Ok(Vec::new());
            }
            let version = self
                .version
                .clone()
                .unwrap_or_else(|| format!("1:{}-3", COMPILER.release));
            Ok(names
                .iter()
                .map(|name| Package {
                    name: name.clone(),
                    version: version.clone(),
                    architecture: "amd64".to_owned(),
                    sha256: "ab".repeat(32),
                })
                .collect())
        }

        fn kept_environment(
            &self,
            (named, laying): (&[String], &[(ModuleId, [u8; 32])]),
            lay: &Lay<'_>,
        ) -> Result<(Rootfs, Made), Error> {
            // Laid by the package module's code, under its epoch, as the
            // engine keys it.
            assert_eq!(
                laying,
                [(crate::apt::ID, crate::epochs::of(crate::apt::ID))]
            );
            let mut environment = Rootfs::new();
            let (sources, written) = (Sources::new(std::path::PathBuf::new()), Written::default());
            lay(
                &mut Build {
                    image: &mut environment,
                    sources: &sources,
                    sandbox: self.environment(),
                    written: &written,
                },
                atomos_modulekit::facility::VARIANT,
                named,
            )?;
            if self.refusing == Some("holding") {
                let refusal = Refusal("refused at holding".to_owned());
                return Err(Error::sandboxed(
                    ModuleId::new("build"),
                    "the environment",
                    refusal,
                ));
            }
            Ok((environment, Made::Built))
        }

        fn source(&self, _: &Source, _: (&str, &Moment)) -> Result<Vec<u8>, Refusal> {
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
    const TRUNK: &str = "3:trunk+52:54:00:00:00:08~pci+pci-0000:00:09.0=early,storm \
                         4:guests/20+52:54:00:00:00:08~pci+pci-0000:00:09.0=early";

    /// Its cards.
    const TRUNK_CARDS: &str = "52:54:00:00:00:08~pci pci-0000:00:09.0";

    /// The SHA-256 of `object`, in hexadecimal.
    fn digest(object: &[u8]) -> String {
        let mut hasher = atomos_cryptography::digest::Hashing::content();
        hasher.update(object);
        atomos_hexadecimal::encode(hasher.finish())
    }

    /// `step` run with `facility`, a compile held to the digest of the
    /// stand-in compiler's object: what it came to, and the image.
    fn ran(facility: Option<&Workshop>, step: &Step) -> (Result<(), Error>, Rootfs) {
        ran_pinned(facility, step, Some(&digest(COMPILED_BYTES)))
    }

    /// `step` run with `facility`, a compile held to `pinned`, or to the
    /// digest of `atomos-ingress-definition`'s compiler record where that is
    /// none: what it came to, and the image.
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
            Some(pinned) => Ingress::laid(
                step,
                &mut build,
                &atomos_ingress_definition::layout::Compiler {
                    object_sha256: pinned,
                    ..COMPILER
                },
            ),
            None => Ingress.run(step, &mut build),
        };
        (done, image)
    }

    fn said(result: Result<(), Error>) -> String {
        atomos_error::said(&result.expect_err("refused"))
    }

    /// Verifies: REQ-FIREWALL-196, REQ-FIREWALL-197. Technique: partition
    /// of the program's units into those whose stop takes it off a port
    /// and the rest. Oracle: specification (decision 0086 as amended
    /// 2026-12-24).
    #[test]
    fn each_unit_whose_stop_takes_the_program_off_a_port_is_kept_on_and_no_other() {
        let workshop = Workshop::default();
        let (done, image) = ran(
            Some(&workshop),
            &step(Some(
                "1:lan+pci-0000:00:03.0=early,dhcp@192.168.10.0 \
                 2:voice/30+52:54:00:00:00:07~pci=early",
            )),
        );
        done.expect("the step runs");
        // The loader, the pins' file system and each network's -- and
        // neither the clients' teller nor the assessment.
        for unit in [
            "atomos-ingress.service",
            "run-atomos\\x2dingress-bpf.mount",
            "atomos-ingress@lan.service",
            "atomos-ingress@voice.service",
        ] {
            let path = format!("/etc/systemd/system/{unit}.d/10-atomos-kept-on.conf");
            let kept =
                String::from_utf8_lossy(image.read(&path).unwrap_or_else(|| panic!("{path}")))
                    .into_owned();
            assert!(
                kept.starts_with(&format!(
                    "# Written by atomos: {unit} holds a protection of the running machine, \
                     kept on while it runs (decision 0086)"
                )) && kept.ends_with(
                    "\n[Unit]\nDocumentation=file:///etc/systemd/system/%n.d/\
                     10-atomos-kept-on.conf\nRefuseManualStop=yes\nIgnoreOnIsolate=yes\n"
                ),
                "{kept}"
            );
        }
        for unit in [
            "atomos-ingress-clients.service",
            "atomos-ingress-assessment.service",
        ] {
            assert_eq!(
                image.read(&format!(
                    "/etc/systemd/system/{unit}.d/10-atomos-kept-on.conf"
                )),
                None,
                "{unit}"
            );
        }
    }

    #[test]
    fn the_object_is_compiled_once_kept_and_laid_where_the_loader_reads_it() {
        let workshop = Workshop::default();
        let (done, image) = ran(
            Some(&workshop),
            &step(Some(
                "1:lan+pci-0000:00:03.0=early,dhcp@192.168.10.0 \
                 2:voice/30+52:54:00:00:00:07~pci=early",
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
        // the program; no reload.
        let attaching = text("/etc/systemd/system/atomos-ingress@voice.service");
        for line in [
            "\nExecStart=/usr/lib/atomos/atomos-ingress attach \
             2:voice/30+52:54:00:00:00:07~pci=early\n",
            "\nExecStopPost=/usr/lib/atomos/atomos-ingress detach \
             2:voice/30+52:54:00:00:00:07~pci=early\n",
            "\nRequires=atomos-ingress.service\n",
            "\nBindsTo=sys-subsystem-net-devices-voice.device\n",
            "\nAfter=atomos-ingress.service sys-subsystem-net-devices-voice.device\n",
            "\nPartOf=atomos-ingress.service\n",
            "\nRuntimeDirectory=atomos-ingress/protected/voice\n",
            "\nRestrictAddressFamilies=none\n",
        ] {
            assert!(attaching.contains(line), "{line:?} in:\n{attaching}");
        }
        assert!(!attaching.contains("PrivateNetwork=yes"), "{attaching}");
        assert!(!attaching.contains("ExecReload="), "{attaching}");
        // The pins' file system, the account's, under the name the derivation
        // of what holds the program keeps on.
        let mount = text(&format!(
            "/etc/systemd/system/{}",
            atomos_ingress_definition::layout::PINS_MOUNT
        ));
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
            let upholding = text(&atomos_ingress_definition::units::upholding(interface));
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
        let recipe = recipes::Recipe::XdpIngress(recipe());
        assert_eq!(asked, recipe.commands().expect("the compile"));
        assert_eq!(
            workshop
                .keys
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            1
        );
    }

    /// Requirement: the routerfirst block (speed-r4-1; decision 0152 §1,
    /// Q-499) -- the program stands in front of the network stack from
    /// early in the start, on nothing of a pool or the vault: its loader,
    /// each network's unit and each card's drop systemd's default
    /// dependencies -- which would order them after `sysinit.target`, so
    /// after every pool's mounts -- and are ordered after what they read
    /// alone: the pins' file system, the loader, the interface -- the
    /// loader after the kernel's settings, `bpf_jit_harden` among them
    /// (decision 0086), as it compiles the program --; the loader
    /// still waited for by the target that wants it. Technique: equivalence
    /// partitioning over the ingress's units, a bond's among them. Oracle:
    /// systemd.service(5), "Default Dependencies", and systemd.target(5).
    #[test]
    fn the_program_stands_in_front_of_the_network_stack_early_and_on_nothing_of_a_pool() {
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
        let units = [
            (
                "atomos-ingress.service",
                "\nAfter=systemd-sysctl.service\n",
                "\nBefore=multi-user.target shutdown.target\n",
            ),
            (
                "atomos-ingress@lan.service",
                "\nAfter=atomos-ingress.service sys-subsystem-net-devices-lan.device\n",
                "\nBefore=shutdown.target\n",
            ),
            (
                "atomos-ingress-card@trunk-1.service",
                "\nAfter=atomos-ingress.service ",
                "\nBefore=shutdown.target\n",
            ),
        ];
        for (unit, after, before) in units {
            let written = text(&format!("/etc/systemd/system/{unit}"));
            for line in [
                "\nDefaultDependencies=no\n",
                "\nConflicts=shutdown.target\n",
                "\nRequiresMountsFor=/run/atomos-ingress/bpf\n",
                before,
                after,
            ] {
                assert!(written.contains(line), "{line:?} in {unit}:\n{written}");
            }
        }
    }

    /// Verifies: REQ-FIREWALL-219. Technique: partition. Oracle: specification.
    #[test]
    fn each_network_on_a_bond_is_ordered_after_its_cards_units_and_told_they_are_there() {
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
        // Each network on the bond after its cards' units, and told they
        // are there as it starts and stops, so that it leaves what they
        // judge; one on no bond after none, and told nothing beside.
        for (attachment, network) in TRUNK.split_whitespace().zip(["trunk", "guests"]) {
            let attaching = text(&format!(
                "/etc/systemd/system/atomos-ingress@{network}.service"
            ));
            for line in [
                format!(
                    "\nAfter=atomos-ingress.service sys-subsystem-net-devices-{network}.device \
                     atomos-ingress-card@trunk-1.service atomos-ingress-card@trunk-2.service\n"
                ),
                format!("\nExecStart=/usr/lib/atomos/atomos-ingress attach {attachment} carded\n"),
                format!(
                    "\nExecStopPost=/usr/lib/atomos/atomos-ingress detach {attachment} carded\n"
                ),
            ] {
                assert!(attaching.contains(&line), "{line:?} in:\n{attaching}");
            }
        }
        let lan = text("/etc/systemd/system/atomos-ingress@lan.service");
        for line in [
            "\nAfter=atomos-ingress.service sys-subsystem-net-devices-lan.device\n",
            "\nExecStart=/usr/lib/atomos/atomos-ingress attach 1:lan",
        ] {
            assert!(lan.contains(line), "{line:?} in:\n{lan}");
        }
        assert!(
            lan.lines()
                .filter(|line| line.contains("atomos-ingress attach ")
                    || line.contains("atomos-ingress detach "))
                .all(|line| line.split_whitespace().count() == 3),
            "{lan}"
        );
    }

    /// Verifies: REQ-FIREWALL-219. Technique: decision-table. Oracle: specification.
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
        // Each card's, named by the bond's first network and the card's
        // number there: the bond's networks judged on it, bound to the
        // card's device by the name udev gives it, stopped and started
        // again with the program.
        let card = text("/etc/systemd/system/atomos-ingress-card@trunk-2.service");
        let trunk = TRUNK.split_whitespace().collect::<Vec<_>>().join(" ");
        for line in [
            format!("\nExecStart=/usr/lib/atomos/atomos-ingress attach-card trunk-2 {trunk}\n"),
            format!("\nExecStopPost=/usr/lib/atomos/atomos-ingress detach-card trunk-2 {trunk}\n"),
            "\nType=oneshot\n".to_owned(),
            "\nRemainAfterExit=yes\n".to_owned(),
            "\nUser=atomos-ingress\n".to_owned(),
            "\nRequires=atomos-ingress.service\n".to_owned(),
            "\nBindsTo=sys-subsystem-net-atomos\\x2dcards-trunk\\x2d2.device\n".to_owned(),
            "\nAfter=atomos-ingress.service sys-subsystem-net-atomos\\x2dcards-trunk\\x2d2.device\n"
                .to_owned(),
            "\nPartOf=atomos-ingress.service\n".to_owned(),
            // The `bpf` call its one way to the kernel: no address family,
            // netlink none, beside its capabilities (decision 0086).
            "\nRestrictAddressFamilies=none\n".to_owned(),
            // A run inside a bond's taking of the card, which finds no card
            // by its socket, alone is started again, within systemd's limit;
            // a refused one is done, its refusal stated where it lasts as
            // long as the unit.
            "\nRestart=no\n".to_owned(),
            "\nRestartForceExitStatus=75\n".to_owned(),
            "\nRestartSec=200ms\n".to_owned(),
            "\nRestartSteps=5\n".to_owned(),
            "\nRestartMaxDelaySec=30s\n".to_owned(),
            "\nSuccessExitStatus=3\n".to_owned(),
            // Its directory by its name, which needs no escape.
            "\nRuntimeDirectory=atomos-ingress/cards/trunk-2\n".to_owned(),
        ] {
            assert!(card.contains(&line), "{line:?} in:\n{card}");
        }
        // No start limit of its own, and the loader does not want it: its
        // device upholds it, where the card is there.
        assert!(!card.contains("StartLimitIntervalSec="), "{card}");
        let loader = text("/etc/systemd/system/atomos-ingress.service");
        assert!(!loader.contains("atomos-ingress-card@"), "{loader}");
        // The boot's assessment reads the table once each card's start
        // queued with it has ended, as well as each network's: ordered
        // after them, and wanting none, which their devices uphold.
        let assessing = text("/etc/systemd/system/atomos-ingress-assessment.service");
        assert!(
            assessing.contains(
                "\nAfter=atomos-ingress.service atomos-ingress@lan.service \
                 atomos-ingress@trunk.service atomos-ingress@guests.service \
                 atomos-ingress-card@trunk-1.service atomos-ingress-card@trunk-2.service\n"
            ),
            "{assessing}"
        );
        assert!(
            assessing.contains(
                "\nWants=atomos-ingress@lan.service atomos-ingress@trunk.service \
                 atomos-ingress@guests.service\n"
            ),
            "{assessing}"
        );
        for name in ["trunk-1", "trunk-2"] {
            let upholding =
                text(&atomos_ingress_definition::units::card_upholding(name).expect("a name"));
            assert!(
                upholding.starts_with(
                    "# Written by atomos: the ingress program judges a card of a bond whenever \
                     the card is there.\n"
                ) && upholding
                    .ends_with(&format!("\nUpholds=atomos-ingress-card@{name}.service\n")),
                "{upholding}"
            );
            // Its stop takes the program off the card: kept on, as every
            // unit whose stop does (decision 0086 as amended 2026-12-24).
            let kept = text(&format!(
                "/etc/systemd/system/atomos-ingress-card@{name}.service.d/10-atomos-kept-on.conf"
            ));
            assert!(
                kept.ends_with("\nRefuseManualStop=yes\nIgnoreOnIsolate=yes\n"),
                "{kept}"
            );
        }
    }

    /// Verifies: REQ-FIREWALL-219, REQ-NET-888. Technique: partition -- a
    /// bond's card by its address and one by its slot. Oracle: the card's
    /// `.link` file's keys, as udev names them in a rule.
    #[test]
    fn the_rules_name_each_card_of_a_bond_by_its_socket_and_where_it_was_found() {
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
        // udev finds each card by its socket and where it was found, and
        // names it by its name, and runs nothing: by its slot; by its
        // address, its own while no bond holds it, the one it came with once
        // one does, and a PCI slot, any slot (REQ-NET-888).
        let rules = text(super::NAMING);
        let alias = |name: &str| {
            format!("ENV{{SYSTEMD_ALIAS}}+=\"/sys/subsystem/net/atomos-cards/{name}\"")
        };
        assert_eq!(
            rules
                .lines()
                .filter(|line| !line.starts_with('#'))
                .collect::<Vec<_>>(),
            [
                format!(
                    "SUBSYSTEM==\"net\", ACTION!=\"remove\", TEST==\"device\", \
                     TEST!=\"bonding_slave\", ATTR{{address}}==\"52:54:00:00:00:08\", \
                     ENV{{ID_PATH}}==\"pci-????:??:??.?\", {}",
                    alias("trunk-1")
                ),
                format!(
                    "SUBSYSTEM==\"net\", ACTION!=\"remove\", TEST==\"device\", \
                     ATTR{{bonding_slave/perm_hwaddr}}==\"52:54:00:00:00:08\", \
                     ENV{{ID_PATH}}==\"pci-????:??:??.?\", {}",
                    alias("trunk-1")
                ),
                format!(
                    "SUBSYSTEM==\"net\", ACTION!=\"remove\", TEST==\"device\", \
                     ENV{{ID_PATH}}==\"pci-0000:00:09.0\", {}",
                    alias("trunk-2")
                ),
            ],
            "{rules}"
        );
    }

    /// Verifies: REQ-FIREWALL-219. Technique: partition. Oracle: specification.
    #[test]
    fn a_step_whose_cards_are_unsaid_or_arrive_nowhere_is_refused() {
        let workshop = Workshop::default();
        let unsaid = bare().with("attachments", "1:lan=early");
        assert!(said(ran(Some(&workshop), &unsaid).0).contains("no cards in it"));
        // A card of the bond's by its address alone, or found elsewhere, is
        // none of its sockets (REQ-NET-888).
        for card in [
            "52:54:00:00:00:09~pci",
            "trunk",
            "52:54:00:00:00:08",
            "52:54:00:00:00:08~usb~0525~a4a2",
        ] {
            assert!(
                said(ran(Some(&workshop), &carded(TRUNK, card)).0)
                    .contains(&format!("the card `{card}`, which is no socket")),
                "{card}"
            );
        }
        // Nor does what is no socket name a card's device.
        let elsewhere = Card::of_word("52:54:00:00:00:08~usb~0525~a4a2").expect("a card");
        assert!(super::card_device_of(&[], &elsewhere).is_err_and(|error| {
            error
                .to_string()
                .contains("which is no socket a network the program is attached for arrives on")
        }));
    }

    /// Verifies: REQ-NET-888. Technique: partition -- a card of a bond
    /// found on USB with a serial and one without, beside one on PCI.
    /// Oracle: the card's `.link` file's keys (`Card::link_match`), as udev
    /// names them in a rule: `ID_PATH`, and `usb_id`'s `ID_BUS`,
    /// `ID_VENDOR_ID`, `ID_MODEL_ID` and `ID_SERIAL_SHORT`.
    #[test]
    fn a_card_found_on_usb_is_named_by_its_address_and_its_device() {
        let attachments = [atomos_ingress_definition::attachment::read(
            "3:dock+02:5a:7e:13:00:01~usb~0525~a4a2~646f636b2d31+02:5a:7e:13:00:02~usb~0bda~8153\
             +52:54:00:00:00:08~pci=early",
        )
        .expect("an attachment")];
        let rules = super::naming(&attachments, &attachments[0].sockets).expect("the rules");
        let alias = |name: &str| {
            format!("ENV{{SYSTEMD_ALIAS}}+=\"/sys/subsystem/net/atomos-cards/{name}\"")
        };
        let event = "SUBSYSTEM==\"net\", ACTION!=\"remove\", TEST==\"device\"";
        let both = |address: &str, place: &str, name: &str| {
            [
                format!(
                    "{event}, TEST!=\"bonding_slave\", ATTR{{address}}==\"{address}\", {place}, {}",
                    alias(name)
                ),
                format!(
                    "{event}, ATTR{{bonding_slave/perm_hwaddr}}==\"{address}\", {place}, {}",
                    alias(name)
                ),
            ]
        };
        let wanted: Vec<String> = [
            both(
                "02:5a:7e:13:00:01",
                "ENV{ID_BUS}==\"usb\", ENV{ID_VENDOR_ID}==\"0525\", ENV{ID_MODEL_ID}==\"a4a2\", \
                 ENV{ID_SERIAL_SHORT}==\"dock-1\"",
                "dock-1",
            ),
            both(
                "02:5a:7e:13:00:02",
                "ENV{ID_BUS}==\"usb\", ENV{ID_VENDOR_ID}==\"0bda\", ENV{ID_MODEL_ID}==\"8153\"",
                "dock-2",
            ),
            both(
                "52:54:00:00:00:08",
                "ENV{ID_PATH}==\"pci-????:??:??.?\"",
                "dock-3",
            ),
        ]
        .concat();
        assert_eq!(rules.lines().collect::<Vec<_>>(), wanted, "{rules}");
    }

    /// Verifies: REQ-NET-888. Technique: partition. Oracle: specification.
    ///
    /// The class of a card no settings bind: the words give no such card
    /// (`Card::of_word`); the plan's own card of an address alone reaches
    /// the rules only by a planner that made one, and is refused there
    /// rather than named by the address any adapter says.
    #[test]
    fn a_card_no_settings_bind_is_refused_by_the_rules_not_named_by_its_address() {
        let mut attachment =
            atomos_ingress_definition::attachment::read("3:dock+52:54:00:00:00:08~pci=early")
                .expect("an attachment");
        attachment.sockets = vec![Card::Unbound(
            "52:54:00:00:00:08".parse().expect("an address"),
        )];
        let refused = super::naming(std::slice::from_ref(&attachment), &attachment.sockets)
            .expect_err("a card no settings bind");
        assert!(
            matches!(
                &refused,
                Error::Unsupported { module, problem }
                    if *module == ID
                        && problem == "the card 52:54:00:00:00:08, which no settings bind: \
                                       the planner does not produce it"
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn the_clients_teller_and_the_boot_s_assessment_are_confined_and_checked() {
        let workshop = Workshop::default();
        let (done, image) = ran(
            Some(&workshop),
            &step(Some(
                "1:lan+pci-0000:00:03.0=early,dhcp@192.168.10.0 \
                 2:voice/30+52:54:00:00:00:07~pci=early",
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
             2:voice/30+52:54:00:00:00:07~pci=early\n",
            "\nAfter=atomos-ingress.service atomos-ingress@lan.service atomos-kea@lan.service \
             atomos-ingress@voice.service\n",
            "\nWants=atomos-ingress@lan.service atomos-ingress@voice.service\n",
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
            // Ordered before the target, and on nothing its units do not
            // order it after; said where it fails (a machine nobody signs
            // versions for).
            assert_eq!(
                text(&format!(
                    "/etc/systemd/system/{check}.d/10-atomos-boot-check.conf"
                ))
                .split_once("[Unit]\n")
                .map(|(_, body)| body.to_owned()),
                Some("Before=boot-complete.target\n".to_owned()),
            );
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
                "refused at holding",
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

    /// Verifies: REQ-SEC-23. Technique: partition. Oracle: specification
    /// (the digest the compiler record holds).
    #[test]
    fn a_compile_of_another_digest_than_the_pinned_one_is_refused_and_never_kept() {
        // The stand-in compiler's object is no compile of the sources: held
        // to the digest of atomos-ingress-definition's compiler record, it is refused,
        // naming both digests, and neither laid nor kept.
        let workshop = Workshop::default();
        let (done, image) = ran_pinned(Some(&workshop), &step(Some("1:lan=early")), None);
        let said = said(done);
        assert!(
            said.contains(&format!(
                "the compiled XDP object has the SHA-256 {}, where \
                 atomos-ingress-definition's compiler record holds {}",
                digest(COMPILED_BYTES),
                COMPILER.object_sha256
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

    /// Verifies: REQ-SEC-23. Technique: partition. Oracle: specification
    /// (Debian Policy 5.6.12: the upstream version is a version's release,
    /// whatever its epoch and revision).
    #[test]
    fn the_environment_s_compiler_is_held_to_the_record_s_release_before_it_compiles() {
        // Another revision of the record's release, a rebuild among them,
        // compiles.
        for version in [
            format!("1:{}-3+b1", COMPILER.release),
            format!("{}-1", COMPILER.release),
        ] {
            let workshop = Workshop {
                version: Some(version),
                ..Workshop::default()
            };
            let (done, image) = ran(Some(&workshop), &step(Some("1:lan=early")));
            done.expect("the record's release compiles");
            assert_eq!(image.read(OBJECT), Some(COMPILED_BYTES));
        }
        // Another release, a package the environment does not hold, and a
        // version Debian's rule does not read are refused before anything
        // is compiled, laid or kept, each naming what it found.
        for (workshop, expected) in [
            (
                Workshop {
                    version: Some(format!("1:{}.1-1", COMPILER.release)),
                    ..Workshop::default()
                },
                format!(
                    "the build environment's {package} is release {release}.1 \
                     (1:{release}.1-1), where atomos-ingress-definition's compiler record names \
                     {release}: its digest is of the object that release makes",
                    package = COMPILER.package,
                    release = COMPILER.release
                ),
            ),
            (
                Workshop {
                    refusing: Some("naming"),
                    ..Workshop::default()
                },
                format!(
                    "the build environment's packages hold no {}, the compiler \
                     atomos-ingress-definition's record names",
                    COMPILER.package
                ),
            ),
            (
                Workshop {
                    version: Some("1:".to_owned()),
                    ..Workshop::default()
                },
                format!(
                    "the version of the build environment's {}: \"1:\": its upstream \
                     version is empty",
                    COMPILER.package
                ),
            ),
        ] {
            let (done, image) = ran(Some(&workshop), &step(Some("1:lan=early")));
            let said = said(done);
            assert!(said.contains(&expected), "{said}");
            assert!(image.read(OBJECT).is_none(), "{said}");
            assert!(
                workshop
                    .compiler
                    .asked
                    .into_inner()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_empty(),
                "{said}"
            );
            assert!(
                workshop
                    .keys
                    .into_inner()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_empty(),
                "{said}"
            );
        }
    }

    #[test]
    fn a_result_kept_without_its_object_is_refused() {
        struct Emptied(Workshop);
        impl Facility for Emptied {
            fn packages(&self, names: &[String]) -> Result<Vec<Package>, Refusal> {
                self.0.packages(names)
            }
            fn kept_environment(
                &self,
                environment: (&[String], &[(ModuleId, [u8; 32])]),
                lay: &Lay<'_>,
            ) -> Result<(Rootfs, Made), Error> {
                self.0.kept_environment(environment, lay)
            }
            fn source(
                &self,
                pinned: &Source,
                release: (&str, &Moment),
            ) -> Result<Vec<u8>, Refusal> {
                self.0.source(pinned, release)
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
            .source(
                &atomos_yaml::read::<Source>(&format!(
                    "url: https://example.org/a.tar\nsha256: {}\nsize: 0\nunsigned:\n  reason: \
                     a test's\n  announced: https://example.org/news\n",
                    "0".repeat(64)
                ))
                .expect("a source"),
                (
                    "v1",
                    &Moment::try_from("2026-12-01T14:25:36Z".to_owned()).expect("a moment"),
                ),
            )
            .expect_err("nothing fetched");
        assert!(source.0.contains("atomos's own"));
        assert!(emptied.packages().is_none());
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

    /// Verifies: REQ-SEC-23. Technique: partition. Oracle: specification
    /// (a kept result is one the record's digest admitted, CONTRIBUTING
    /// §13's key).
    #[test]
    fn the_key_moves_with_every_package_the_module_s_code_and_the_pin() {
        let package = |version: &str| Package {
            name: COMPILER.package.to_owned(),
            version: version.to_owned(),
            architecture: "amd64".to_owned(),
            sha256: "cd".repeat(32),
        };
        let pinned = COMPILER.object_sha256;
        let once = key(&[1; 32], &[package("1")], pinned);
        assert_eq!(once, key(&[1; 32], &[package("1")], pinned));
        assert_ne!(once, key(&[2; 32], &[package("1")], pinned));
        assert_ne!(once, key(&[1; 32], &[package("2")], pinned));
        // A kept result is one the pin it was kept under admitted.
        assert_ne!(once, key(&[1; 32], &[package("1")], &"00".repeat(32)));
    }

    #[test]
    fn the_object_is_built_from_source_and_signed_by_nobody() {
        let step = Step::new(ID, "Compile the XDP ingress program", LIMIT);
        assert!(Ingress.builds_from_source(&step));
        assert!(!Ingress.signs_kernel_modules());
    }

    /// Verifies: REQ-SEC-23. Technique: partition. Oracle: specification
    /// (the record's compiler by the name its package gives it, the
    /// arguments layout.rs names).
    #[test]
    fn the_compile_is_one_command_in_the_build_directory_into_the_output() {
        let words = (recipes::Recipe::XdpIngress(recipe()).commands())
            .expect("the compile")
            .concat()
            .join(" ");
        assert_eq!(
            words,
            format!(
                "env -C /source {} -target bpf -mcpu=v3 -O2 -nostdinc -Wall -Wextra -Werror \
                 -mllvm -no-stack-slot-sharing -c ingress.c -o /destination/ingress.o",
                COMPILER.package
            )
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-FIREWALL-196. Technique: property over the
        /// attachments. Oracle: the units' own stop commands.
        ///
        /// What holds the program (`atomos_config::ingress::held`) is,
        /// for any networks it is attached for, every unit of the module's
        /// whose stop runs what takes the program off a port -- the
        /// loader's unload, each network's detach, each card's of a bond
        /// `detach-card` -- and the file system
        /// the pins are in, whose unmount takes every pin; no other unit,
        /// and none twice.
        #[test]
        fn what_holds_the_program_is_every_unit_whose_stop_takes_it_away(
            interfaces in proptest::collection::btree_set("[a-z][a-z0-9]{0,8}", 1..6),
            served in proptest::collection::vec(proptest::bool::ANY, 6),
            bonded in proptest::bool::ANY,
        ) {
            // The first network on a bond of two cards, or none.
            let cards: Vec<Card> = if bonded {
                ["52:54:00:00:00:01~pci", "pci-0000:00:09.0"]
                    .map(|word| Card::of_word(word).expect("a card"))
                    .into()
            } else {
                Vec::new()
            };
            let attachments: Vec<atomos_ingress_definition::attachment::Attachment> = interfaces
                .iter()
                .zip(1_u32..)
                .zip(&served)
                .map(|((interface, number), served)| {
                    let dhcp = if *served {
                        format!(",dhcp@192.168.{number}.0")
                    } else {
                        String::new()
                    };
                    let on = if number == 1 {
                        cards
                            .iter()
                            .filter_map(Card::word)
                            .fold(String::new(), |on, socket| on + "+" + &socket)
                    } else {
                        String::new()
                    };
                    let written = format!("{number}:{interface}{on}=early{dhcp}");
                    atomos_ingress_definition::attachment::read(&written).expect("an attachment")
                })
                .collect();
            let held: Vec<String> = atomos_config::ingress::held(&attachments, &cards)
                .into_iter()
                .map(|held| held.unit)
                .collect();
            let mut unique = held.clone();
            unique.sort();
            unique.dedup();
            proptest::prop_assert_eq!(unique.len(), held.len());
            let mut taking: Vec<String> = super::units(&attachments, &cards)
                .expect("the units")
                .into_iter()
                .filter(|service| !service.program.stop_after.is_empty())
                .map(|service| format!("{}.service", service.program.name))
                .collect();
            taking.push(atomos_ingress_definition::layout::PINS_MOUNT.to_owned());
            taking.sort();
            proptest::prop_assert_eq!(unique, taking);
            // Where it is attached nowhere, nothing of it runs to hold.
            proptest::prop_assert!(atomos_config::ingress::held(&[], &[]).is_empty());
        }
    }
}
