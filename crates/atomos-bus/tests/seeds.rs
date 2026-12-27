// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz target `read_bus_controller`, each written by the
//! crate's own codec (`atomos_bus::controller`) and held to what it writes
//! now; `ATOMOS_BLESS=1 cargo test -p atomos-bus --test seeds` writes them
//! again. A seed is its first byte -- even for the launcher's command, odd
//! for the broker's report, as the target reads it -- and the message's
//! bytes: one of every command and report, the activation's among them,
//! and a signal of the controller's interface no member of its set names,
//! so that a run starts at each of the readers' paths.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::rc::Rc;

use atomos_bus::broker::{Limits, Monitoring, Ownership, PeerId, Unlisted};
use atomos_bus::controller::{Command, INTERFACE, PATH, Policy, Report};
use atomos_bus::identity::Identity;
use atomos_dbus::authentication::Guid;
use atomos_dbus::message::Message;
use atomos_peer::unit::Placement;

/// The name the activation's seeds start.
const EXAMPLE: &str = "de.ts13.atomos.Example";

/// The first byte of a launcher's command.
const COMMAND: u8 = 0;

/// The first byte of a broker's report.
const REPORT: u8 = 1;

/// `seeds` are the files of `target`'s corpus, or with `ATOMOS_BLESS=1`
/// become them.
fn kept(target: &str, seeds: &[(&str, Vec<u8>)]) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    let blessing = std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1");
    for (file, seed) in seeds {
        let path = directory.join(file);
        if blessing {
            std::fs::create_dir_all(&directory).expect("the corpus made");
            std::fs::write(&path, seed).expect("the seed written");
        }
        let kept = std::fs::read(&path).expect("the seed, which ATOMOS_BLESS=1 writes");
        assert!(
            &kept == seed,
            "{} is other than the codec writes; ATOMOS_BLESS=1 writes it again",
            path.display()
        );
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

/// A system bus's policy: monitored by the superuser, a name granted to
/// one user and every other refused.
fn system() -> Policy {
    Policy {
        monitoring: Monitoring::Superuser,
        ownership: Ownership {
            unlisted: Unlisted::Refused,
            grants: BTreeMap::from([("org.atomos.Name".to_owned(), BTreeSet::from([1000]))]),
        },
        limits: Limits::system(),
        activatable: BTreeSet::new(),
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
        policy: system(),
    });
    // A session bus's policy: monitored by nobody, every name permitted.
    let configure = command(Command::Configure(Policy {
        monitoring: Monitoring::Refused,
        ownership: Ownership {
            unlisted: Unlisted::Permitted,
            grants: BTreeMap::new(),
        },
        limits: Limits::session(),
        activatable: BTreeSet::from([EXAMPLE.to_owned()]),
    }));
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
        error: "org.freedesktop.systemd1.NoSuchUnit".to_owned(),
        text: "Unit example@1000.service not found.".to_owned(),
    });
    let foreign = Message::signal(PATH, INTERFACE, "Stop").expect("a signal");
    kept(
        "read_bus_controller",
        &[
            ("start.bin", seed(COMMAND, &start)),
            ("configure.bin", seed(COMMAND, &configure)),
            ("identified.bin", seed(COMMAND, &identified)),
            ("unidentified.bin", seed(COMMAND, &unidentified)),
            ("connected.bin", seed(REPORT, &connected)),
            ("reload-asked.bin", seed(REPORT, &reload_asked)),
            ("activation-started.bin", seed(COMMAND, &activation_started)),
            ("activation-failed.bin", seed(COMMAND, &activation_failed)),
            ("activation-asked.bin", seed(REPORT, &activation_asked)),
            ("foreign-member.bin", seed(COMMAND, &foreign)),
        ],
    );
}
