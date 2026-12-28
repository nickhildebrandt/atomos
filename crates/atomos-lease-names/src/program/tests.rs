// SPDX-License-Identifier: Apache-2.0

//! The program's rounds, with a stand-in for each of its parts: a source of
//! scripted changes, a resolver that keeps what it is told, systemd as what
//! it was told, and a wait that wakes as the test says.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::time::Duration;

use atomos_hardware_address::HardwareAddress;
use atomos_ingress_definition::leases::Lease;
use atomos_journal::notify::Told;
use atomos_lease_names_definition::{self as names, Member, Names};
use atomos_unbound_control::command::{Command, Data};
use atomos_unbound_control::reply::Reply;

use super::{Context, USAGE, Wait, Woken, network, run, serve};
use crate::sink::Resolver;
use crate::source::{Change, Source};

/// A source that gives what the test scripted, a round's changes each.
struct Scripted {
    descriptor: OwnedFd,
    rounds: VecDeque<Result<Vec<Change>, std::io::Error>>,
    due: Option<u64>,
}

impl Scripted {
    fn of(rounds: Vec<Result<Vec<Change>, std::io::Error>>) -> Self {
        Self {
            descriptor: std::fs::File::open("/dev/null")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                .into(),
            rounds: rounds.into(),
            due: None,
        }
    }
}

impl Source for Scripted {
    fn descriptor(&self) -> BorrowedFd<'_> {
        self.descriptor.as_fd()
    }

    fn changes(&mut self, _: u64) -> Result<Vec<Change>, std::io::Error> {
        self.rounds.pop_front().unwrap_or_else(|| Ok(Vec::new()))
    }

    fn due(&self) -> Option<u64> {
        self.due
    }
}

/// A resolver that keeps what it is told, and answers `refusing` once
/// told it.
#[derive(Default)]
struct Kept {
    commands: Vec<Command>,
    refusing: bool,
}

impl Resolver for Kept {
    fn tell(&mut self, command: &Command) -> Result<Reply, atomos_unbound_control::Error> {
        self.commands.push(command.clone());
        Ok(if self.refusing {
            Reply::Refused("error out of memory\n".to_owned())
        } else {
            Reply::Done
        })
    }
}

/// A wait that wakes as scripted, and then stops; the longest wait it was
/// given each time.
#[derive(Default)]
struct Woke {
    script: VecDeque<Result<Woken, std::io::Error>>,
    longest: Vec<Option<Duration>>,
}

impl Wait for Woke {
    fn wait(&mut self, _: &dyn Source, longest: Option<Duration>) -> Result<Woken, std::io::Error> {
        self.longest.push(longest);
        self.script.pop_front().unwrap_or(Ok(Woken::Stop))
    }
}

fn name(text: &str) -> atomos_dns::name::Name {
    text.parse()
        .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}

/// The office's network, 192.168.10.0/24, subnet 7.
fn office() -> Names {
    Names {
        id: 7,
        first: Ipv4Addr::new(192, 168, 10, 0),
        length: 24,
        domain: name("lan.example.com"),
        refused: vec!["wpad".to_owned()],
        taken: vec![name("gw.lan.example.com")],
        members: vec![Member {
            name: name("desk.lan.example.com"),
            hardware: Some(HardwareAddress([2, 0, 0, 0, 0, 10])),
            aliases: vec![name("desk.example.com")],
        }],
    }
}

fn lease(host: u8, card: u8, hostname: &str) -> Lease {
    Lease {
        address: Ipv4Addr::new(192, 168, 10, host),
        hardware: Some(HardwareAddress([2, 0, 0, 0, 0, card])),
        hostname: hostname.to_owned(),
        subnet: 7,
        start: 0,
        end: u64::MAX,
    }
}

/// A machine laid out in a directory of its own: the office's file of
/// names, and the program's state directory.
struct Machine {
    _directory: tempfile::TempDir,
    context: Context,
}

fn machine() -> Machine {
    let directory =
        tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let context = Context {
        names: directory.path().join("names"),
        kea: directory.path().join("kea"),
        state: directory.path().join("state"),
        socket: directory.path().join("control"),
    };
    for made in [&context.names, &context.state] {
        std::fs::create_dir(made).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    std::fs::write(
        names::file(&context.names, "lan"),
        names::written(&office()),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Machine {
        _directory: directory,
        context,
    }
}

/// What the program said, as text.
fn said(journal: &[u8]) -> String {
    String::from_utf8_lossy(journal).into_owned()
}

#[test]
fn every_name_is_told_at_the_start_and_again_after_a_reload_and_a_refusal_said_once() {
    let machine = machine();
    let mut source = Scripted::of(vec![
        Ok(vec![
            Change::Served(lease(100, 1, "laptop")),
            Change::Served(lease(101, 10, "desk")),
            Change::Served(lease(102, 2, "wpad")),
        ]),
        Ok(Vec::new()),
        Ok(vec![Change::Ended(Ipv4Addr::new(192, 168, 10, 100))]),
    ]);
    let due = now() + 100;
    source.due = Some(due);
    let mut resolver = Kept::default();
    let mut supervisor = Told::default();
    let mut wait = Woke {
        script: [Ok(Woken::Reload), Ok(Woken::Leases)].into(),
        ..Woke::default()
    };
    let mut journal = Vec::new();
    let ended = run(
        &machine.context,
        &["lan".to_owned()],
        (&mut source, &mut resolver, &mut supervisor, &mut wait),
        &mut journal,
        None,
    );
    assert_eq!(ended, 0, "{}", said(&journal));
    // The first round tells every name; the reload, every name again; the
    // lease that ended takes its names back alone.
    let told: Vec<(&str, usize)> = resolver
        .commands
        .iter()
        .map(|command| match command {
            Command::LocalDatas(records) => ("add", records.len()),
            Command::LocalDatasRemove(names) => ("remove", names.len()),
            // None the program gives.
            _ => ("other", 0),
        })
        .collect();
    assert_eq!(told, [("add", 5), ("add", 5), ("remove", 2)]);
    assert_eq!(resolver.commands[0], resolver.commands[1]);
    let Command::LocalDatasRemove(removed) = &resolver.commands[2] else {
        panic!("{:?}", resolver.commands[2]);
    };
    assert_eq!(
        removed,
        &[
            name("100.10.168.192.in-addr.arpa"),
            name("laptop.lan.example.com")
        ]
    );
    // Ready after the first round; reloading, then ready, at the reload.
    let states = supervisor.states();
    assert_eq!(states[0], "READY=1");
    assert!(
        states[1].starts_with("RELOADING=1\nMONOTONIC_USEC="),
        "{states:?}"
    );
    assert!(states[1..].contains(&"READY=1".to_owned()));
    let said = said(&journal);
    assert_eq!(
        said.matches(
            "[lease-name-refused] refused a lease the name its client asked for: a name no \
             client is given"
        )
        .count(),
        1,
        "{said}"
    );
    assert!(
        said.contains("the resolver answers the 2 names of the leases"),
        "{said}"
    );
    // Each wait was bounded by the first lease's end.
    assert_eq!(wait.longest.len(), 3);
    for longest in &wait.longest {
        assert!(
            longest
                .is_some_and(|longest| longest <= Duration::from_secs(100)
                    && longest >= Duration::from_secs(90)),
            "{longest:?}"
        );
    }
    started_again(&machine);
}

/// Started again on `machine`: what it told is read back; the holder of a
/// name keeps it, and a refusal said is not said again.
fn started_again(machine: &Machine) {
    let mut again = Scripted::of(vec![Ok(vec![
        Change::Served(lease(101, 10, "desk")),
        Change::Served(lease(102, 2, "wpad")),
        Change::Served(lease(103, 3, "desk")),
    ])]);
    let mut resolver = Kept::default();
    let mut idle = Woke::default();
    let mut journal = Vec::new();
    assert_eq!(
        run(
            &machine.context,
            &["lan".to_owned()],
            (&mut again, &mut resolver, &mut Told::default(), &mut idle),
            &mut journal,
            None,
        ),
        0
    );
    // No lease of a source with no end to come: idle, it waits for an
    // event alone, never for a while (measurement 0166's wake-ups).
    assert_eq!(idle.longest, [None]);
    let said = self::said(&journal);
    // wpad's refusal said before is not said again; the impostor's is, and
    // its text names nothing of the client.
    assert!(!said.contains("a name no client is given"), "{said}");
    assert!(
        said.contains(
            "[lease-name-refused] refused a lease the name its client asked for: the name \
             of a machine of the project"
        ),
        "{said}"
    );
    assert!(!said.contains("02:00:00:00:00:03"), "{said}");
    let Command::LocalDatas(records) = &resolver.commands[0] else {
        panic!("{:?}", resolver.commands);
    };
    assert!(
        records
            .iter()
            .any(|record| record.name == name("desk.example.com")
                && record.data == Data::A(Ipv4Addr::new(192, 168, 10, 101))),
        "{records:?}"
    );
}

/// Seconds since the epoch, now.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[test]
fn a_file_of_names_that_does_not_read_is_said_once_and_names_nothing() {
    let machine = machine();
    std::fs::write(names::file(&machine.context.names, "lan"), "network\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut source = Scripted::of(vec![Ok(vec![Change::Served(lease(100, 1, "laptop"))])]);
    let mut resolver = Kept::default();
    let mut journal = Vec::new();
    assert_eq!(
        run(
            &machine.context,
            &["lan".to_owned(), "guests".to_owned()],
            (
                &mut source,
                &mut resolver,
                &mut Told::default(),
                &mut Woke {
                    script: [Ok(Woken::Leases)].into(),
                    ..Woke::default()
                }
            ),
            &mut journal,
            None,
        ),
        0
    );
    assert!(resolver.commands.is_empty(), "{:?}", resolver.commands);
    let said = said(&journal);
    assert_eq!(
        said.matches("the leases on lan are named nothing").count(),
        1,
        "{said}"
    );
    assert!(
        said.contains("line 1: its first line is no `network"),
        "{said}"
    );
    assert_eq!(
        said.matches("the leases on guests are named nothing")
            .count(),
        1,
        "{said}"
    );
    // Mended: its leases are named.
    std::fs::write(
        names::file(&machine.context.names, "lan"),
        names::written(&office()),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut source = Scripted::of(vec![Ok(vec![Change::Served(lease(100, 1, "laptop"))])]);
    let mut resolver = Kept::default();
    assert_eq!(
        run(
            &machine.context,
            &["lan".to_owned()],
            (
                &mut source,
                &mut resolver,
                &mut Told::default(),
                &mut Woke::default()
            ),
            &mut Vec::new(),
            Some(1),
        ),
        0
    );
    assert_eq!(resolver.commands.len(), 1);
}

/// A round that fails: what the source gives, whether the resolver refuses,
/// what the wait fails with, and what is said.
type Failing = (
    Result<Vec<Change>, std::io::Error>,
    bool,
    Option<std::io::Error>,
    &'static str,
);

#[test]
fn a_failing_source_resolver_or_wait_ends_it_with_one_and_says_why() {
    let machine = machine();
    let cases: [Failing; 3] = [
        (
            Err(std::io::Error::other("gone")),
            false,
            None,
            "the leases can no longer be followed: gone",
        ),
        (
            Ok(vec![Change::Served(lease(100, 1, "laptop"))]),
            true,
            None,
            "the resolver refused the names of the leases: error out of memory",
        ),
        (
            Ok(Vec::new()),
            false,
            Some(std::io::Error::other("interrupted")),
            "the leases cannot be waited for: interrupted",
        ),
    ];
    for (changes, refusing, waited, why) in cases {
        let mut source = Scripted::of(vec![changes]);
        let mut resolver = Kept {
            refusing,
            ..Kept::default()
        };
        let mut journal = Vec::new();
        let ended = run(
            &machine.context,
            &["lan".to_owned()],
            (
                &mut source,
                &mut resolver,
                &mut Told::default(),
                &mut Woke {
                    script: waited.into_iter().map(Err).collect(),
                    ..Woke::default()
                },
            ),
            &mut journal,
            None,
        );
        assert_eq!(ended, 1, "{why}");
        assert!(said(&journal).contains(why), "{why}: {}", said(&journal));
    }
}

#[test]
fn what_it_told_that_does_not_read_or_cannot_be_kept_is_said_and_forgotten() {
    let machine = machine();
    let kept = machine.context.state.join(crate::told::FILE);
    std::fs::write(&kept, "given\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut source = Scripted::of(vec![Ok(vec![Change::Served(lease(100, 1, "laptop"))])]);
    let mut journal = Vec::new();
    assert_eq!(
        run(
            &machine.context,
            &["lan".to_owned()],
            (
                &mut source,
                &mut Kept::default(),
                &mut Told::default(),
                &mut Woke::default()
            ),
            &mut journal,
            Some(1),
        ),
        0
    );
    let said = said(&journal);
    assert!(
        said.contains("is taken for nothing: line 1 is no line"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(&kept).ok().as_deref(),
        Some("held laptop.lan.example.com 192.168.10.100 02:00:00:00:00:01\n")
    );
    // A state directory gone: what it told is not kept, and it names on.
    let gone = Context {
        state: machine.context.state.join("gone"),
        ..machine.context.clone()
    };
    let mut source = Scripted::of(vec![Ok(vec![Change::Served(lease(100, 1, "laptop"))])]);
    let mut journal = Vec::new();
    assert_eq!(
        run(
            &gone,
            &["lan".to_owned()],
            (
                &mut source,
                &mut Kept::default(),
                &mut Told::default(),
                &mut Woke::default()
            ),
            &mut journal,
            Some(1),
        ),
        0
    );
    assert!(
        self::said(&journal).contains("and is forgotten at its next start"),
        "{}",
        self::said(&journal)
    );
}

#[test]
fn a_network_is_named_as_an_interface_is() {
    for good in ["lan", "guests-2", "a_b", "abcdefghijklmno"] {
        assert!(network(good), "{good}");
    }
    for bad in ["", "abcdefghijklmnop", "a b", "a/b", "a.b"] {
        assert!(!network(bad), "{bad}");
    }
}

/// Unbound's control socket at `socket`, as a test's: `connections`
/// commands answered as Unbound answers one whose every record it took,
/// each request kept. Each connection is accepted as every listener of
/// atomos's accepts one, by atomos-serving (decision 0381).
fn unbound(socket: &std::path::Path, connections: usize) -> std::thread::JoinHandle<Vec<String>> {
    use std::io::{Read as _, Write as _};

    use atomos_serving::accepting::Listener as _;
    let listener = std::os::unix::net::UnixListener::bind(socket)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::thread::spawn(move || {
        let mut told = Vec::new();
        for _ in 0..connections {
            let Ok(Some(mut stream)) = listener.accept_stream() else {
                break;
            };
            let mut request = Vec::new();
            let mut chunk = [0_u8; 4096];
            while !request.ends_with(b"\x04\n") {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => request.extend_from_slice(&chunk[..read]),
                }
            }
            let text = String::from_utf8_lossy(&request).into_owned();
            let records = text.lines().count().saturating_sub(2);
            let answer = if text.starts_with("UBCT1 local_datas\n") {
                format!("added {records} datas\n")
            } else {
                format!("removed {records} datas\n")
            };
            let _ = stream.write_all(answer.as_bytes());
            told.push(text);
        }
        told
    })
}

#[test]
fn the_machine_s_leases_are_followed_in_kea_s_files_and_told_to_unbound_at_its_socket() {
    let machine = machine();
    std::fs::create_dir(&machine.context.kea)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // A lease that ends two seconds from now: the second round is the
    // one its end wakes.
    let ends = now() + 2;
    std::fs::write(
        atomos_ingress_definition::leases::of(&machine.context.kea, "lan"),
        format!(
            "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,\
             hostname,state,user_context,pool_id\n\
             192.168.10.100,02:00:00:00:00:01,,3600,{ends},7,0,0,laptop,0,,0\n"
        ),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let resolver = unbound(&machine.context.socket, 2);
    let mut journal = Vec::new();
    assert_eq!(
        serve(&["lan".to_owned()], &machine.context, &mut journal, Some(2)),
        0,
        "{}",
        said(&journal)
    );
    let told = resolver
        .join()
        .unwrap_or_else(|_| panic!("the resolver's thread"));
    assert_eq!(
        told,
        [
            "UBCT1 local_datas\n\
             100.10.168.192.in-addr.arpa. 300 IN PTR laptop.lan.example.com.\n\
             laptop.lan.example.com. 300 IN A 192.168.10.100\n\x04\n",
            "UBCT1 local_datas_remove\n\
             100.10.168.192.in-addr.arpa.\n\
             laptop.lan.example.com.\n\x04\n",
        ]
    );
}

#[test]
fn asked_wrongly_or_unable_to_watch_it_says_so_and_ends() {
    let machine = machine();
    for (words, why) in [
        (&[][..], USAGE),
        (
            &["lan", "lan"][..],
            "\"lan\" is no network to name the leases of, or one named twice",
        ),
        (&["a.b"][..], "\"a.b\" is no network to name the leases of"),
    ] {
        let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        let mut journal = Vec::new();
        assert_eq!(serve(&words, &machine.context, &mut journal, Some(1)), 2);
        assert!(said(&journal).contains(why), "{}", said(&journal));
    }
    let unwatched = Context {
        kea: machine.context.names.join("none").join("kea"),
        ..machine.context.clone()
    };
    let mut journal = Vec::new();
    assert_eq!(
        serve(&["lan".to_owned()], &unwatched, &mut journal, Some(1)),
        1
    );
    assert!(
        said(&journal).contains("and systemd's signals cannot be waited for"),
        "{}",
        said(&journal)
    );
}
