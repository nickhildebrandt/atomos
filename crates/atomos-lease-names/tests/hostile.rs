// SPDX-License-Identifier: Apache-2.0

//! The program's rounds on a file of leases anybody wrote -- Kea, or what
//! took Kea over -- with the real source of Kea's files, its own state
//! directory and a network's file of names as the build writes the
//! neighbouring router's (`atomos-modules`'s tests/networks.rs holds the
//! image's file to those lines), written by the file's one writer; the
//! resolver, systemd and the wait stood in for.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_dns::name::Name;
use atomos_hardware_address::HardwareAddress;
use atomos_journal::notify::Told;
use atomos_lease_names::policy::{Holder, Named};
use atomos_lease_names::program::{self, Context, Wait, Woken};
use atomos_lease_names::sink::Resolver;
use atomos_lease_names::source::Source;
use atomos_lease_names::source::kea::Kea;
use atomos_lease_names::told;
use atomos_lease_names_definition::{self as names, Member, Names};
use atomos_unbound_control::command::{self, Command, judged};

/// A refusal as the journal kept it: its priority, its text and its fields.
type Refused = (atomos_journal::Priority, String, Vec<(String, String)>);

/// A file of leases of `lan` as an adversary writes it, every lease's card
/// `card` but where it says otherwise: for
/// [`the_names_of_leases_written_by_anybody_are_held_to_what_a_lease_may_be_named`].
fn hostile_leases(card: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let later = now + 3600;
    let id = 0xC0A8_0A00_u32;
    let lease = |(address, card): (&str, &str), name: &str, expire: u64, subnet: u32, state: u8| {
        format!("{address},{card},,43200,{expire},{subnet},0,0,{name},{state},,0\n")
    };
    let desk = "02:00:00:00:00:0a";
    let mut leases = String::from(
        "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,\
         state,user_context,pool_id\n",
    );
    for ((address, card), name, expire, subnet, state) in [
        // Answered: a label, the project's machine's from its card, a whole
        // name in any case, a trailing dot.
        (("192.168.10.100", desk), "desk", later, id, 0),
        (
            ("192.168.10.101", card),
            "Laptop.LAN.office.example.com.",
            later,
            id,
            0,
        ),
        // The same name given twice: the first keeps it -- and where one
        // held it before, that one, though it was given later.
        (("192.168.10.102", card), "printer", later - 60, id, 0),
        (("192.168.10.103", card), "printer", later, id, 0),
        (("192.168.10.104", card), "scanner", later - 60, id, 0),
        (("192.168.10.105", card), "scanner", later, id, 0),
        // Refused and said: never given, in any case; published; the
        // project's machine's from another card, or from no card at all.
        (("192.168.10.106", card), "wpad", later, id, 0),
        (
            ("192.168.10.107", card),
            "ISATAP.lan.office.example.com",
            later,
            id,
            0,
        ),
        (("192.168.10.108", card), "localhost", later, id, 0),
        (("192.168.10.109", card), "desk", later, id, 0),
        (("192.168.10.126", "&#x2c;"), "desk", later, id, 0),
        // Refused, each for one reason.
        (("192.168.10.110", card), "gw", later, id, 0),
        (("192.168.10.111", card), "files", later, id, 0),
        (("192.168.10.112", card), "www.example.org", later, id, 0),
        (
            ("192.168.10.113", card),
            "a.b.lan.office.example.com",
            later,
            id,
            0,
        ),
        (("192.168.10.114", card), "-x", later, id, 0),
        (("192.168.10.115", card), "x-", later, id, 0),
        (("192.168.10.116", card), "a_b", later, id, 0),
        (("192.168.10.117", card), &"a".repeat(64), later, id, 0),
        (
            ("192.168.10.118", card),
            "evil&#x2c 300 IN A 1.2.3.4",
            later,
            id,
            0,
        ),
        (("192.168.10.119", card), "\"quoted\"", later, id, 0),
        (("192.168.10.120", card), "old", now - 1, id, 0),
        (("192.168.10.121", card), "declined", later, id, 1),
        (("192.168.10.122", card), "reclaimed", later, id, 2),
        (("192.168.10.123", card), "elsewhere", later, 7, 0),
        (("10.0.0.1", card), "outside", later, id, 0),
        (("192.168.10.300", card), "nonsense", later, id, 0),
        (("192.168.10", card), "short", later, id, 0),
        (("", card), "empty", later, id, 0),
    ] {
        leases.push_str(&lease((address, card), name, expire, subnet, state));
    }
    // A line of another length than the header's, and a lease of the
    // address the next line takes back.
    leases.push_str("192.168.10.124,02:00:00:00:00:01,,43200\n");
    leases.push_str(&lease(("192.168.10.125", card), "gone", later, id, 0));
    leases.push_str(&lease(("192.168.10.125", card), "", later, id, 2));
    leases
}

/// A resolver that records every command it is told and answers as Unbound
/// answers one it takes whole -- `added <n> datas`, `removed <n> datas` --
/// judged as atomos's client judges Unbound's answer: for
/// [`the_names_of_leases_written_by_anybody_are_held_to_what_a_lease_may_be_named`].
#[derive(Debug, Default)]
struct Recorded(Vec<Command>);

impl Resolver for Recorded {
    fn tell(
        &mut self,
        command: &Command,
    ) -> Result<atomos_unbound_control::reply::Reply, atomos_unbound_control::Error> {
        self.0.push(command.clone());
        let answer = match command {
            Command::LocalDatas(records) => format!("added {} datas\n", records.len()),
            Command::LocalDatasRemove(names) => format!("removed {} datas\n", names.len()),
            // Any other, as Unbound answers what it did with nothing to say.
            _ => "ok\n".to_owned(),
        };
        let reply = atomos_unbound_control::reply::read(answer.as_bytes())
            .unwrap_or_else(|error| panic!("{answer:?}: {}", atomos_error::said(&error)));
        Ok(judged(command, reply))
    }
}

/// The program's wait, as a round of the service ends: the first time,
/// Kea's lease file `file` written again with `leases` -- as Kea writes it
/// whole at its cleanup -- and the program woken for the leases; then the
/// end, as systemd stops it. For
/// [`the_names_of_leases_written_by_anybody_are_held_to_what_a_lease_may_be_named`].
#[derive(Debug)]
struct Rewritten {
    file: PathBuf,
    leases: String,
    woken: usize,
}

impl Wait for Rewritten {
    fn wait(&mut self, _: &dyn Source, _: Option<Duration>) -> Result<Woken, std::io::Error> {
        self.woken += 1;
        if self.woken > 1 {
            return Ok(Woken::Stop);
        }
        std::fs::write(&self.file, &self.leases)?;
        Ok(Woken::Leases)
    }
}

/// The neighbouring router's network `lan` as the build names its leases:
/// the labels never given, the names it publishes, and the desk, a machine
/// of the project's, by its card and by its whole name.
fn neighbouring() -> Names {
    let name = |text: &str| -> Name {
        text.parse()
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
    };
    Names {
        id: 0xC0A8_0A00,
        first: Ipv4Addr::new(192, 168, 10, 0),
        length: 24,
        domain: name("lan.office.example.com"),
        refused: ["wpad", "isatap", "localhost"].map(str::to_owned).to_vec(),
        taken: vec![
            name("files.lan.office.example.com"),
            name("gw.lan.office.example.com"),
        ],
        members: vec![Member {
            name: name("desk.lan.office.example.com"),
            hardware: Some(HardwareAddress([2, 0, 0, 0, 0, 0x0a])),
            aliases: vec![name("desk.office.example.com")],
        }],
    }
}

/// The program's places laid out in `at` for
/// [`the_names_of_leases_written_by_anybody_are_held_to_what_a_lease_may_be_named`]:
/// Kea's state directory, empty; the neighbouring router's file of names of
/// `lan`; and the program's state directory, holding what it told before it
/// was started again -- the scanner's name, held by the later of its two
/// leases, from `card`.
fn hostile_machine(at: &Path, card: &str) -> Context {
    let context = Context {
        names: at.join("names"),
        kea: at.join("kea"),
        state: at.join("state"),
        socket: at.join("control"),
    };
    for made in [&context.names, &context.kea, &context.state] {
        std::fs::create_dir(made)
            .unwrap_or_else(|error| panic!("{}: {}", made.display(), atomos_error::said(&error)));
    }
    std::fs::write(
        names::file(&context.names, "lan"),
        names::written(&neighbouring()),
    )
    .unwrap_or_else(|error| panic!("the network's names: {}", atomos_error::said(&error)));
    let held = Named {
        holders: BTreeMap::from([(
            "scanner.lan.office.example.com".parse().expect("a name"),
            Holder {
                address: Ipv4Addr::new(192, 168, 10, 105),
                hardware: HardwareAddress::read(card).ok(),
            },
        )]),
        ..Named::default()
    };
    std::fs::write(context.state.join(told::FILE), told::written(&held))
        .unwrap_or_else(|error| panic!("what it told: {}", atomos_error::said(&error)));
    context
}

/// What the service that names the leases tells Unbound of a file of
/// leases written by anybody -- Kea, or what took Kea over -- read twice by
/// the program's rounds, on Kea's own lease file followed as Kea's state
/// directory is watched, and on the network's file of names as the build
/// writes it: everything but a lease Kea still holds, under its network's
/// domain, at an address of its network, and named by one label, refused;
/// a name never given, a name published, a machine of the project's name
/// from another card, and a name another lease holds, refused and said
/// once, with the card; the first given, or the one that held it before,
/// keeping a name; and what is told, said in nothing but the grammar of a
/// record.
#[test]
fn the_names_of_leases_written_by_anybody_are_held_to_what_a_lease_may_be_named() {
    // Requirement: decision 0076 -- a name is told the resolver only as the
    // policy gives it, each refusal said to the journal once for as long as
    // it stands, and nothing told again that the resolver holds. Technique:
    // the program's rounds (`program::run`) on a hostile lease file, with
    // the real source of Kea's files, the network's file of names as the
    // build writes it and its own state directory, the resolver, systemd and the wait stood in for:
    // two readings of the file, the second after Kea wrote it again.
    // Oracle: the records of each name the file may give, written out by
    // hand, and each refusal's text, the catalogue's message once.
    let card = "02:00:00:00:00:01";
    let temporary = atomos_testkit::shallow::directory("lease-names-hostile")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let context = hostile_machine(temporary.path(), card);
    let networks = ["lan".to_owned()];
    let file = atomos_ingress_definition::leases::of(&context.kea, "lan");
    let leases = hostile_leases(card);
    std::fs::write(&file, &leases)
        .unwrap_or_else(|error| panic!("Kea's leases: {}", atomos_error::said(&error)));
    let mut source = Kea::on(&context.kea, &networks)
        .unwrap_or_else(|error| panic!("Kea's directory: {}", atomos_error::said(&error)));
    let mut resolver = Recorded::default();
    let mut supervisor = Told::default();
    let mut wait = Rewritten {
        file,
        leases,
        woken: 0,
    };
    let mut journal = atomos_journal::Recording::default();
    let ended = program::run(
        &context,
        &networks,
        (&mut source, &mut resolver, &mut supervisor, &mut wait),
        &mut journal,
        None,
    );
    let said = journal
        .entries
        .iter()
        .map(|entry| entry.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(ended, 0, "{said}");
    assert_eq!(wait.woken, 2, "woken for the leases, then stopped: {said}");
    assert_eq!(supervisor.states(), ["READY=1", "READY=1"], "{said}");
    // Told once, whole, at the first reading -- the scanner's name too,
    // though the resolver held it, as one started anew holds nothing; the
    // second reading changed nothing, and told nothing. Each name's records
    // in DNSSEC's canonical order of names.
    let told: Vec<Vec<String>> = resolver
        .0
        .iter()
        .map(|command| match command {
            Command::LocalDatas(records) => records.iter().map(command::record_line).collect(),
            other => panic!("only names added: {other:?}"),
        })
        .collect();
    assert_eq!(
        told,
        [[
            "100.10.168.192.in-addr.arpa. 300 IN PTR desk.lan.office.example.com.",
            "101.10.168.192.in-addr.arpa. 300 IN PTR laptop.lan.office.example.com.",
            "102.10.168.192.in-addr.arpa. 300 IN PTR printer.lan.office.example.com.",
            "105.10.168.192.in-addr.arpa. 300 IN PTR scanner.lan.office.example.com.",
            "desk.office.example.com. 300 IN A 192.168.10.100",
            "desk.lan.office.example.com. 300 IN A 192.168.10.100",
            "laptop.lan.office.example.com. 300 IN A 192.168.10.101",
            "printer.lan.office.example.com. 300 IN A 192.168.10.102",
            "scanner.lan.office.example.com. 300 IN A 192.168.10.105",
        ]],
        "{said}"
    );
    // Each refusal said once at the journal's warning, as the catalogue's
    // message, though the leases were read twice: what was validated in
    // its fields, the card as `-` where it is none, and the text naming the
    // refusal's kind alone, nothing of the client (coretech-r48 L-10).
    let refused: Vec<Refused> = journal
        .of(&atomos_journal::message::lease_names::LEASE_NAME_REFUSED)
        .into_iter()
        .map(|entry| (entry.priority, entry.text.clone(), entry.fields.clone()))
        .collect();
    let machine = (
        "reserved",
        "the name of a machine of the project, bound to another hardware address or to none",
    );
    let published = ("published", "a name the network publishes already");
    let never = ("never", "a name no client is given");
    let held = ("held", "held by another lease while it lasts");
    let expected: Vec<Refused> = [
        ("desk", "-", 126, machine),
        ("desk", card, 109, machine),
        ("files", card, 111, published),
        ("gw", card, 110, published),
        ("isatap", card, 107, never),
        ("localhost", card, 108, never),
        ("printer", card, 103, held),
        ("scanner", card, 104, held),
        ("wpad", card, 106, never),
    ]
    .iter()
    .map(|(label, card, host, (word, why))| {
        (
            atomos_journal::Priority::Warning,
            format!("refused a lease the name its client asked for: {why}"),
            vec![
                (
                    "ATOMOS_LEASE_NAME".to_owned(),
                    format!("{label}.lan.office.example.com"),
                ),
                ("ATOMOS_PEER_HARDWARE_ADDRESS".into(), (*card).into()),
                ("ATOMOS_PEER_ADDRESS".into(), format!("192.168.10.{host}")),
                ("ATOMOS_REASON".to_owned(), (*word).to_owned()),
            ],
        )
    })
    .collect();
    assert_eq!(refused, expected, "{said}");
}
