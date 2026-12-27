// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz targets `read_bus_controller` and
//! `read_bus_policy`, each held to what is written now; `ATOMOS_BLESS=1
//! cargo test -p atomos-bus --test seeds` writes them again. The
//! controller's are written by the crate's own codec
//! (`atomos_bus::controller`): a seed is its first byte -- even for the
//! launcher's command, odd for the broker's report, as the target reads it
//! -- and the message's bytes: one of every command and report, the
//! activation's among them -- a failure by a name relayed and by one the
//! launcher coins --, and a signal of the controller's interface no member
//! of its set names, so that a run starts at each of the readers' paths.
//! The policy's are a file of every form the compiler takes, and one of
//! each form it refuses -- written here from dbus-daemon(1)'s documented
//! forms, never copied from a package.

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::rc::Rc;

use atomos_bus::broker::{Failed, Instance, Limits, Monitoring, Options, PeerId};
use atomos_bus::controller::{Command, Configuration, INTERFACE, PATH, Report};
use atomos_bus::identity::Identity;
use atomos_bus_policy::{Policy, Scope};
use atomos_dbus::authentication::Guid;
use atomos_dbus::message::Message;
use atomos_dbus::names::ErrorName;
use atomos_dbus::specified::SPAWN_FAILED;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_peer::unit::Placement;
use atomos_testkit::golden;

/// The name the activation's seeds start.
const EXAMPLE: &str = atomos_namespace::reverse_domain!("Example");

/// systemd's refusal of a start of a unit it does not have, as the
/// launcher reads it off the wire to relay it.
fn no_such_unit() -> ErrorName {
    let name =
        ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.NoSuchUnit");
    let answer = Message::error_to(":1.1", NonZeroU32::MIN, name, "refused").expect("an error");
    Message::read(&answer.encode(NonZeroU32::MIN).expect("written"))
        .expect("read")
        .error_name()
        .cloned()
        .expect("its name")
}

/// The first byte of a launcher's command.
const COMMAND: u8 = 0;

/// The first byte of a broker's report.
const REPORT: u8 = 1;

/// `seeds` held to the files of `target`'s corpus by the one
/// compare-or-bless, which `ATOMOS_BLESS=1` writes them by.
fn kept(target: &str, seeds: &[(&str, Vec<u8>)]) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    for (file, seed) in seeds {
        golden::held(directory.join(file), seed);
    }
}

/// `choice` and then `message` as the codec writes it, its first serial.
fn seed(choice: u8, message: &Message) -> Vec<u8> {
    let mut seed = vec![choice];
    seed.extend(message.encode(NonZeroU32::MIN).expect("written"));
    seed
}

/// A descriptor to carry: what it is the bytes do not say.
fn descriptor() -> OwnedFd {
    OwnedFd::from(std::fs::File::open("/dev/null").expect("/dev/null"))
}

/// A system bus's configuration: its policy a file's rules of every kind,
/// monitored by the superuser, and a name it may start, so that the seeds
/// carry the list too.
fn system() -> Configuration {
    let compiled = atomos_bus_policy::compile_text(
        Policy::of(Scope::System),
        "/usr/share/dbus-1/system.d/seed.conf",
        include_str!("../../../fuzz/corpus/read_bus_policy/every-form.conf"),
        &atomos_bus_policy::Accounts::default(),
    )
    .expect("the seed compiles");
    Configuration {
        activatable: BTreeSet::from(["ca.desrt.dconf".to_owned()]),
        ..Configuration::of(&Options::of(
            Scope::System,
            Instance {
                guid: Guid::new([9; 16]),
                machine_id: None,
                own_uid: 0,
                own_pid: 1,
            },
            compiled.policy,
        ))
    }
}

/// The command's message.
fn command(command: Command) -> Message {
    command.message().expect("a command written")
}

/// Requirement: every seed of `read_bus_controller` is what the crate's
/// codec writes (review of block busquotas, finding 6). Technique:
/// golden -- the corpus's files. Oracle: the controller's codec.
#[test]
fn the_controller_s_seeds_are_what_its_codec_writes() {
    let start = command(Command::Start {
        listener: descriptor(),
        guid: Guid::new([0x5a; 16]),
        machine_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
        configuration: system(),
    });
    // A session bus's configuration: monitored by nobody, its policy the
    // session bus's defaults.
    let configure = command(Command::Configure(Configuration {
        monitoring: Monitoring::Refused,
        policy: Policy::of(Scope::Session),
        limits: Limits::session(),
        activatable: BTreeSet::from([EXAMPLE.to_owned()]),
    }));
    let unconfigured = command(Command::Unconfigured("a file does not compile".to_owned()));
    let identified = command(Command::Identified {
        peer: PeerId::new(7),
        identity: Identity {
            unit: Some(Placement {
                slices: vec!["system.slice".to_owned()],
                unit: "atomos-example.service".to_owned(),
            }),
        },
    });
    let unidentified = command(Command::Unidentified {
        peer: PeerId::new(8),
        why: "its process ended while it was judged".to_owned(),
    });
    let connected = Report::Connected {
        peer: PeerId::new(3),
        uid: 1000,
        pidfd: Rc::new(descriptor()),
    }
    .message()
    .expect("a report written");
    let reload_asked = Report::ReloadAsked.message().expect("a report written");
    let activation_asked = Report::ActivationAsked {
        name: EXAMPLE.to_owned(),
    }
    .message()
    .expect("a report written");
    let activation_started = command(Command::ActivationStarted {
        name: EXAMPLE.to_owned(),
    });
    let activation_failed = command(Command::ActivationFailed {
        name: EXAMPLE.to_owned(),
        error: Failed::Relayed(no_such_unit()),
        text: "Unit example@1000.service not found.".to_owned(),
    });
    let activation_failed_coined = command(Command::ActivationFailed {
        name: EXAMPLE.to_owned(),
        error: Failed::Coined(SPAWN_FAILED),
        text: "the start job of example@1000.service ended failed".to_owned(),
    });
    let foreign = Message::signal(PATH, INTERFACE, "Stop").expect("a signal");
    kept(
        "read_bus_controller",
        &[
            ("start.bin", seed(COMMAND, &start)),
            ("configure.bin", seed(COMMAND, &configure)),
            ("unconfigured.bin", seed(COMMAND, &unconfigured)),
            ("identified.bin", seed(COMMAND, &identified)),
            ("unidentified.bin", seed(COMMAND, &unidentified)),
            ("connected.bin", seed(REPORT, &connected)),
            ("reload-asked.bin", seed(REPORT, &reload_asked)),
            ("activation-started.bin", seed(COMMAND, &activation_started)),
            ("activation-failed.bin", seed(COMMAND, &activation_failed)),
            (
                "activation-failed-coined.bin",
                seed(COMMAND, &activation_failed_coined),
            ),
            ("activation-asked.bin", seed(REPORT, &activation_asked)),
            ("foreign-member.bin", seed(COMMAND, &foreign)),
        ],
    );
}

/// Verifies: REQ-PERM-115. Technique: seeds held to their text. Oracle: dbus-daemon(1)'s "CONFIGURATION FILE".
/// The policy's target starts from every form the compiler takes and each it
/// refuses (roadmap M22.37, research §6).
#[test]
fn the_policy_s_seeds_are_every_form_taken_and_each_refused() {
    let refused = |rule: &str| {
        format!(
            "<busconfig>\n  <policy context=\"default\">\n    {rule}\n  </policy>\n</busconfig>\n"
        )
        .into_bytes()
    };
    kept(
        "read_bus_policy",
        &[
            (
                "every-form.conf",
                include_bytes!("../../../fuzz/corpus/read_bus_policy/every-form.conf").to_vec(),
            ),
            (
                "at-console.conf",
                b"<busconfig><policy at_console=\"true\"/></busconfig>\n".to_vec(),
            ),
            (
                "mandatory.conf",
                b"<busconfig><policy context=\"mandatory\"/></busconfig>\n".to_vec(),
            ),
            ("eavesdrop.conf", refused("<allow eavesdrop=\"true\"/>")),
            (
                "reply.conf",
                refused("<deny send_requested_reply=\"true\" send_type=\"method_return\"/>"),
            ),
            ("connect.conf", refused("<allow user=\"*\"/>")),
            (
                "listen.conf",
                b"<busconfig><listen>unix:path=/run/bus</listen></busconfig>\n".to_vec(),
            ),
            (
                "combined.conf",
                refused("<allow own=\"a.b\" send_destination=\"a.b\"/>"),
            ),
        ],
    );
}
