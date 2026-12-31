// SPDX-License-Identifier: Apache-2.0

//! The client of the map service against the interface's description and
//! against a service of the test's own that answers as it is told: the call
//! as it reaches a service -- its kind, its extents and the process's pidfd
//! beside it -- a reply of nothing as the map written, each refusal by its
//! name, a reply that names anything, a service gone, and a socket nobody
//! listens on. The service's own judgement is atomos-idmap's; a map written
//! whole is claimed on an image (the workflow suite's `user-namespace`
//! case).

use std::fs;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread::JoinHandle;

use atomos_error::{Side, Sided as _};
use atomos_idmap_interface::client::{Failure, mapped, mapped_over, run};
use atomos_idmap_interface::refusal::{ExtentFault, MapFault, Refusal, Step};
use atomos_idmap_interface::request::{self, Asked};
use atomos_idmap_interface::{DESCRIPTION, Error, INTERFACE, LIMIT, MAP};
use atomos_syscall::event::PollFlags;
use atomos_syscall::process::{PidfdFlags, pidfd_open};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;
use atomos_syscall_process::thread::{Extent, Ids};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::connection::{self, Connection, Descriptors, Filled};
use atomos_varlink::message::Message;

/// What a service of the test's own received: the call read, and the
/// descriptors beside it.
type Heard = (Asked, Vec<OwnedFd>);

/// This process, named by a pidfd.
fn own() -> OwnedFd {
    let pid = Pid::from_raw(i32::try_from(std::process::id()).expect("a pid")).expect("a pid");
    pidfd_open(pid, PidfdFlags::empty()).expect("this process's pidfd")
}

/// A service of the test's own on the other end of a connected pair, and
/// a client on this end: the service reads one call and the descriptors
/// beside it, answers `answer` -- a message without its NUL, or nothing
/// where it is `None`, the connection closed unanswered -- and hands back
/// what it heard.
fn answering(answer: Option<Vec<u8>>) -> (Client, JoinHandle<Heard>) {
    let (ours, stream) = UnixStream::pair().expect("a pair");
    let answering = std::thread::spawn(move || {
        let mut connection = Connection::new(stream, LIMIT, Descriptors::Taken);
        let patience = Timeout::Answer.duration();
        let deadline = std::time::Instant::now() + patience;
        let received = loop {
            if let Some(received) = connection.received().expect("a message") {
                break received;
            }
            match connection.fill().expect("read") {
                Filled::Read => {}
                Filled::Waiting => {
                    atomos_varlink::client::ready(
                        connection.as_fd(),
                        PollFlags::IN,
                        deadline,
                        patience,
                    )
                    .expect("the call within the patience");
                }
                Filled::Ended => panic!("the call"),
            }
        };
        let Message::Call(call) = received.message else {
            panic!("a call");
        };
        assert_eq!(call.method, MAP);
        let asked = request::read(&call).expect("the call as the interface declares it");
        if let Some(answer) = answer {
            connection.send(&answer, Vec::new());
            while !connection.flush().expect("answered") {}
        }
        (asked, received.descriptors)
    });
    (Client::over(ours, LIMIT), answering)
}

/// The map `unshare --map-auto` asks: the caller's own id, and a range.
fn asked() -> [Extent; 2] {
    [
        Extent {
            inside: 0,
            outside: 1000,
            count: 1,
        },
        Extent {
            inside: 1,
            outside: 1_879_048_192,
            count: 65536,
        },
    ]
}

/// Every refusal the interface declares, each once, with its parameters
/// by name.
fn refusals() -> [Refusal; 13] {
    [
        Refusal::Administrator,
        Refusal::Unrecorded {
            place: "/etc/subuid and /etc/subgid".to_owned(),
        },
        Refusal::NoProcess { passed: 0 },
        Refusal::NotAProcess,
        Refusal::Gone,
        Refusal::Unseen,
        Refusal::Stranger {
            ids: Ids::Users,
            real: 1000,
            effective: 1001,
            saved: 1000,
        },
        Refusal::Foreign { owner: 1001 },
        Refusal::Nested,
        Refusal::Mapped,
        Refusal::Extent {
            index: 1,
            fault: ExtentFault::Root,
        },
        Refusal::Map(MapFault::TooLong),
        Refusal::Kernel {
            step: Step::Write,
            errno: Errno::PERM,
        },
    ]
}

/// The errors the description declares, each with its parameters' names
/// in their order: `error Name (a: int, b: string)`.
fn declared_errors() -> Vec<(String, Vec<String>)> {
    DESCRIPTION
        .lines()
        .filter_map(|line| line.strip_prefix("error "))
        .map(|declaration| {
            let (name, parameters) = declaration.split_once(" (").expect("an error's parameters");
            let names = parameters
                .trim_end_matches(')')
                .split(", ")
                .filter(|parameter| !parameter.is_empty())
                .map(|parameter| {
                    parameter
                        .split_once(':')
                        .expect("a typed parameter")
                        .0
                        .to_owned()
                })
                .collect();
            (format!("{INTERFACE}.{name}"), names)
        })
        .collect()
}

/// Verifies: REQ-ENV-30. Technique: exhaustive. Oracle: specification.
///
/// The service and its client name a refusal as the interface declares it
/// (§5d rule 4): every error of the interface's description
/// (`data/de.ts13.atomos.IdMap.varlink`) is exactly a refusal written, each
/// with the parameters it declares, and read back as itself.
#[test]
fn the_refusals_written_are_the_errors_the_description_declares_and_read_back() {
    assert_eq!(INTERFACE, "de.ts13.atomos.IdMap");
    assert_eq!(MAP, format!("{INTERFACE}.Map"));
    assert!(DESCRIPTION.contains("interface de.ts13.atomos.IdMap\n"));
    assert!(DESCRIPTION.contains("method Map(ids: string, extents: []Extent) -> ()\n"));
    let mut written: Vec<(String, Vec<String>)> = refusals()
        .iter()
        .map(|refusal| {
            let reply = refusal.reply();
            assert_eq!(Refusal::of(&reply), *refusal);
            let mut names: Vec<String> = reply.parameters.keys().cloned().collect();
            names.sort();
            (reply.error.clone().expect("a failed reply"), names)
        })
        .collect();
    written.sort();
    let mut declared = declared_errors();
    for (_, names) in &mut declared {
        names.sort();
    }
    declared.sort();
    assert_eq!(written, declared);
}

/// Verifies: REQ-ENV-9. Technique: syntax. Oracle: reference.
///
/// The interface's description is valid Varlink, as systemd's own tooling
/// reads it (decision 0205): the description whole, validated by systemd's
/// `varlinkctl validate-idl`.
#[test]
#[ignore = "an oracle: needs the pinned varlinkctl, and the mechanism stage runs it"]
fn systemd_s_varlinkctl_finds_the_interface_s_description_valid() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/de.ts13.atomos.IdMap.varlink");
    // The image's varlinkctl, Debian's pinned (decision 0077).
    let pinned = atomos_testkit::oracle::words("varlinkctl");
    let output = Run::new(&pinned[0])
        .args(&pinned[1..])
        .args(["validate-idl", path.to_str().expect("a path")])
        .timeout(Timeout::Answer)
        .output()
        .expect("unshare ran");
    assert!(output.status.success(), "{output:?}");
}

/// Verifies: REQ-ENV-9, REQ-ENV-41. Technique: scenario. Oracle: observation.
///
/// The client passes the process as the call's one descriptor, a pidfd,
/// and asks the map as newuidmap(1)'s arguments name it; a reply of nothing
/// is the map written: the one successful exchange, for each kind of ids,
/// held to the call as the service reads it and the kernel's fdinfo of the
/// descriptor received (`Pid:` this process's).
#[test]
fn the_call_carries_the_map_and_the_process_s_pidfd_and_nothing_back_is_written() {
    for ids in [Ids::Users, Ids::Groups] {
        let (client, answering) = answering(Some(b"{\"parameters\":{}}".to_vec()));
        mapped_over(client, own(), ids, &asked()).expect("written");
        let (heard, descriptors) = answering.join().expect("answered");
        assert_eq!(heard.ids, ids);
        assert_eq!(heard.extents, asked());
        assert_eq!(descriptors.len(), 1);
        let fdinfo =
            fs::read_to_string(format!("/proc/self/fdinfo/{}", descriptors[0].as_raw_fd()))
                .expect("its fdinfo");
        assert!(
            fdinfo
                .lines()
                .any(|line| line == format!("Pid:\t{}", std::process::id())),
            "{fdinfo}"
        );
    }
}

/// Verifies: REQ-ENV-9, REQ-ENV-30. Technique: partition. Oracle:
/// specification.
///
/// Each refusal reaches the client as itself, and a reply that names
/// anything is no map written (`Map`'s reply is empty): every refusal the
/// interface declares, another interface's error, and a reply with a
/// parameter.
#[test]
fn each_refusal_is_read_as_itself_and_a_reply_that_names_anything_is_refused() {
    for refusal in refusals() {
        let (client, answering) = answering(Some(refusal.reply().json()));
        let error = mapped_over(client, own(), Ids::Users, &asked()).expect_err("refused");
        assert!(
            matches!(&error, Error::Refused(read) if *read == refusal),
            "{}",
            atomos_error::said(&error)
        );
        answering.join().expect("answered");
    }
    for (answer, refused) in [
        (
            &b"{\"error\":\"org.varlink.service.MethodNotFound\",\"parameters\":{}}"[..],
            "another's",
        ),
        (b"{\"parameters\":{\"written\":true}}", "a parameter"),
    ] {
        let (client, answering) = answering(Some(answer.to_vec()));
        let error = mapped_over(client, own(), Ids::Groups, &asked()).expect_err(refused);
        match refused {
            "another's" => assert!(
                matches!(&error, Error::Refused(Refusal::Other { error: name }) if name == "org.varlink.service.MethodNotFound"),
                "{}",
                atomos_error::said(&error)
            ),
            _ => assert!(
                matches!(error, Error::Answer),
                "{}",
                atomos_error::said(&error)
            ),
        }
        answering.join().expect("answered");
    }
}

/// Verifies: REQ-ENV-41. Technique: fault-injection. Oracle: specification.
///
/// A service gone before it answers, and a socket nobody listens on, are
/// said as what they are, never as a map written: the exchange ended, and
/// the socket's path named.
#[test]
fn a_service_gone_or_not_there_is_said() {
    let place = tempfile::tempdir().expect("a place");
    let (client, answering) = answering(None);
    let error = mapped_over(client, own(), Ids::Users, &asked()).expect_err("gone");
    assert!(
        matches!(error, Error::Varlink(connection::Error::Ended)),
        "{}",
        atomos_error::said(&error)
    );
    answering.join().expect("heard");
    let nowhere = place.path().join("none");
    let error = mapped(&nowhere, own(), Ids::Users, &asked()).expect_err("not there");
    assert!(
        matches!(error, Error::Unreachable { .. }),
        "{}",
        atomos_error::said(&error)
    );
    assert!(atomos_error::said(&error).contains(&nowhere.display().to_string()));
}

/// Verifies: REQ-ENV-41. Technique: example. Oracle: specification.
///
/// The client run with no arguments asks nothing of the service: the
/// arguments are malformed before any socket is sought.
#[test]
fn a_client_run_without_arguments_asks_nothing() {
    let failure = run(Ids::Users, &[]).expect_err("malformed");
    assert!(
        matches!(failure, Failure::Malformed(_)),
        "{}",
        atomos_error::said(&failure)
    );
}

/// Verifies: REQ-ENV-41. Technique: example. Oracle: specification.
///
/// As the client sees it, a service not reached is its own failure; what
/// the service refused, answered amiss or left unsaid is the peer's.
#[test]
fn each_error_of_the_client_is_on_its_side() {
    for (error, side) in [
        (
            Error::Unreachable {
                path: Path::new("/run/none").to_path_buf(),
                source: connection::Error::Ended,
            },
            Side::Own,
        ),
        (Error::Varlink(connection::Error::Ended), Side::Peer),
        (Error::Refused(Refusal::Gone), Side::Peer),
        (Error::Answer, Side::Peer),
    ] {
        assert_eq!(error.side(), side, "{}", atomos_error::said(&error));
    }
}
