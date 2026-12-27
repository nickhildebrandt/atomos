// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz targets `read_bus_controller` and
//! `read_bus_policy`, each written by the crate's own writers or for the
//! target, and held to what is written now; `ATOMOS_BLESS=1 cargo test -p
//! atomos-bus --test seeds` writes them again. The controller's are every
//! command and report of its set, and a member of none, each behind the
//! byte that chooses its end; the policy's are a file of every form the
//! compiler takes, and one of each form it refuses -- written here from
//! dbus-daemon(1)'s documented forms, never copied from a package.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::rc::Rc;

use atomos_bus::broker::{Instance, Options, PeerId, Scope};
use atomos_bus::controller::{Command, Configuration, INTERFACE, PATH, Report};
use atomos_bus::identity::Identity;
use atomos_bus::policy::Policy;
use atomos_dbus::authentication::Guid;
use atomos_dbus::message::Message;
use atomos_peer::unit::Placement;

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
            "{} is other than the writer writes; ATOMOS_BLESS=1 writes it again",
            path.display()
        );
    }
}

/// `message`, written, behind the byte `end` that chooses whose it is: even
/// the launcher's, odd the broker's.
fn seed(end: u8, message: &Message) -> Vec<u8> {
    let mut seed = vec![end];
    seed.extend(
        message
            .encode(std::num::NonZeroU32::MIN)
            .expect("a message written"),
    );
    seed
}

/// A descriptor to pass: one end of a pair.
fn descriptor() -> OwnedFd {
    OwnedFd::from(UnixStream::pair().expect("a pair").0)
}

/// The configuration of a system bus with a file's rules of every kind.
fn configuration() -> Configuration {
    let compiled = atomos_bus::policy::compile_text(
        Policy::of(Scope::System),
        "/usr/share/dbus-1/system.d/seed.conf",
        include_str!("../../../fuzz/corpus/read_bus_policy/every-form.conf"),
        &atomos_bus::policy::Accounts::default(),
    )
    .expect("the seed compiles");
    Configuration::of(&Options::of(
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

/// Verifies: M22.37. Technique: seeds held to the writer. Oracle: the controller's writer.
/// The controller's target starts from every message of the set (roadmap
/// M22.37).
#[test]
fn the_controller_s_seeds_are_every_message_of_its_set() {
    let report = |report: &Report| {
        let message = report.message().expect("a report written");
        seed(1, &message)
    };
    let foreign = Message::signal(PATH, INTERFACE, "Unknown").expect("a signal");
    kept(
        "read_bus_controller",
        &[
            (
                "start.bin",
                seed(
                    0,
                    &Command::Start {
                        listener: descriptor(),
                        guid: Guid::new([9; 16]),
                        machine_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
                        configuration: configuration(),
                    }
                    .message()
                    .expect("Start"),
                ),
            ),
            (
                "configure.bin",
                seed(
                    0,
                    &Command::Configure(configuration())
                        .message()
                        .expect("Configure"),
                ),
            ),
            (
                "unconfigured.bin",
                seed(
                    0,
                    &Command::Unconfigured("a file does not compile".to_owned())
                        .message()
                        .expect("Unconfigured"),
                ),
            ),
            (
                "identified.bin",
                seed(
                    0,
                    &Command::Identified {
                        peer: PeerId::new(2),
                        identity: Identity {
                            unit: Some(Placement {
                                slices: vec!["system.slice".to_owned()],
                                unit: "example.service".to_owned(),
                            }),
                        },
                    }
                    .message()
                    .expect("Identified"),
                ),
            ),
            (
                "unidentified.bin",
                seed(
                    0,
                    &Command::Unidentified {
                        peer: PeerId::new(3),
                        why: "gone".to_owned(),
                    }
                    .message()
                    .expect("Unidentified"),
                ),
            ),
            (
                "connected.bin",
                report(&Report::Connected {
                    peer: PeerId::new(4),
                    uid: 1000,
                    pidfd: Rc::new(descriptor()),
                }),
            ),
            ("reload-asked.bin", report(&Report::ReloadAsked)),
            ("foreign-member.bin", seed(0, &foreign)),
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
