// SPDX-License-Identifier: Apache-2.0

//! Within a network whose clients are kept apart (decision 0284, review
//! finding 3), on a switch whose ports are kept apart in network
//! namespaces: what one client asks, by multicast DNS and by SSDP, reaches
//! the network's server alone, by unicast from the router, and the server's
//! answer that client alone; another client of the network hears neither
//! the question nor its target nor the answer.

use std::net::Ipv4Addr;

use atomos_dns::message::{CLASS_IN, Data, Flag, Flags, Message, Question, Record, TYPE_PTR};
use atomos_interface_name::InterfaceName;
use atomos_reflect::table::{Network, Pair, Port, Ports, Reach, Table, Transport};
use atomos_testkit::timeout::Timeout;

/// The cache-flush bit of a record's class (RFC 6762 section 10.2).
const FLUSH: u16 = 0x8000;

/// The router's address on the network.
const ROUTER: &str = "192.168.10.1";

/// What the asker searches for by SSDP: a type of no real device's.
const TARGET: &str = "urn:atomos-test:device:Within:1";

/// A record of `owner`, its class's top bit set where `unique`.
fn record(owner: &str, unique: bool, ttl: u32, data: Data) -> Record {
    Record {
        name: owner.parse().expect("a name"),
        class: if unique { CLASS_IN | FLUSH } else { CLASS_IN },
        ttl,
        data,
    }
}

/// The reflectors' table: the network `private`, the router at its first
/// address, and the pair within it that reaches the server's web port.
fn table() -> Table {
    Table {
        search_port: 61_900,
        networks: vec![Network {
            name: InterfaceName::new("private"),
            address: Ipv4Addr::new(192, 168, 10, 1),
            prefix: 24,
            routers: Vec::new(),
        }],
        pairs: vec![Pair {
            announcer: "private".to_owned(),
            listener: "private".to_owned(),
            reach: vec![Reach {
                host: Some(Ipv4Addr::new(192, 168, 10, 20)),
                ports: Ports::Listed(
                    [Port {
                        transport: Transport::Tcp,
                        number: 80,
                    }]
                    .into(),
                ),
            }],
        }],
    }
}

/// The asker's question by multicast DNS, and the server's answer: its web
/// service, `Web._http._tcp.local` at `web.local`, port 80 (RFC 6763).
fn multicast_dns() -> (Vec<u8>, Vec<u8>) {
    let question = Message {
        questions: vec![Question {
            name: "_http._tcp.local".parse().expect("a name"),
            kind: TYPE_PTR,
            class: CLASS_IN,
        }],
        ..Message::default()
    };
    let answer = Message {
        flags: Flags::default()
            .with(Flag::Response, true)
            .with(Flag::Authoritative, true),
        answers: vec![
            record(
                "_http._tcp.local",
                false,
                4_500,
                Data::Pointer("Web._http._tcp.local".parse().expect("a name")),
            ),
            record(
                "Web._http._tcp.local",
                true,
                120,
                Data::Service {
                    priority: 0,
                    weight: 0,
                    port: 80,
                    target: "web.local".parse().expect("a name"),
                },
            ),
            record(
                "Web._http._tcp.local",
                true,
                4_500,
                Data::Text(vec![b"path=/".to_vec()]),
            ),
            record(
                "web.local",
                true,
                120,
                Data::Address4(Ipv4Addr::new(192, 168, 10, 20)),
            ),
        ],
        ..Message::default()
    };
    (
        question.bytes().expect("a question"),
        answer.bytes().expect("an answer"),
    )
}

/// The asker's search by SSDP, and the server's answer (UDA 2.0 sections
/// 1.3.2 and 1.3.3).
fn ssdp() -> (Vec<u8>, Vec<u8>) {
    (
        format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: \
             1\r\nST: {TARGET}\r\n\r\n"
        )
        .into_bytes(),
        format!(
            "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: \
             http://192.168.10.20:80/d.xml\r\nST: {TARGET}\r\nUSN: \
             uuid:00000000-0000-0000-0000-000000000020::{TARGET}\r\n\r\n"
        )
        .into_bytes(),
    )
}

/// Whether `datagram`, in hexadecimal, holds `bytes`, without regard to
/// case.
fn holds(datagram: &str, bytes: &[u8]) -> bool {
    atomos_hexadecimal::decode_either_case::<Vec<u8>>(datagram)
        .expect("hexadecimal")
        .windows(bytes.len())
        .any(|window| window.eq_ignore_ascii_case(bytes))
}

/// What `who` said in `told`, a line each, as its words.
fn words_of(told: &str, who: &str) -> Vec<Vec<String>> {
    told.lines()
        .filter_map(|line| line.strip_prefix(&format!("{who}: ")))
        .map(|line| line.split(' ').map(str::to_owned).collect())
        .collect()
}

/// The datagrams a listener heard, `<kind> <address> <port> <hex>` each,
/// but the control.
fn heard_beside_the_control(heard: Vec<Vec<String>>) -> Vec<Vec<String>> {
    let control = atomos_hexadecimal::encode(b"control");
    heard
        .into_iter()
        .filter(|words| words[3] != control)
        .collect()
}

/// The control, which the router sends to both groups, heard by each
/// listener in `told` by both protocols: neither is deaf.
fn the_control_is_heard(told: &str) {
    let control = atomos_hexadecimal::encode(b"control");
    for who in ["server", "other"] {
        for kind in ["mdns", "ssdp"] {
            assert!(
                words_of(told, who)
                    .iter()
                    .any(|words| words[0] == kind && words[1] == ROUTER && words[3] == control),
                "{who} heard no control by {kind}: {told}"
            );
        }
    }
}

/// The test run again as root of a user and network namespace of its own,
/// where the switch's ports are in its own network, which it waits on.
fn namespaced() {
    let ran = atomos_testkit::run::command("timeout")
        .arg(Timeout::Scenario.duration().as_secs().to_string())
        .args(["unshare", "--map-root-user", "--net"])
        .arg(std::env::current_exe().expect("the test's own binary"))
        .args([
            "--exact",
            NAME,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INSIDE, "1")
        .output()
        .expect("timeout and unshare are installed");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(ran.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
}

/// What the script says, run in `work` with the table, the questions and the
/// answers, and ended well.
fn told_by_the_script(work: &std::path::Path) -> String {
    let written = work.join("table.json");
    std::fs::write(&written, table().json()).expect("the table written");
    let said = work.join("said");
    std::fs::create_dir(&said).expect("a directory for what is said");
    let (question, mdns_answer) = multicast_dns();
    let (search, ssdp_answer) = ssdp();
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/isolation/within.sh"
    );
    // The switch's ports are in the test's own network, inside its
    // namespaces: the script asks it to wait until they transmit
    // (`atomos_testkit::card::scripted`).
    let ran = atomos_testkit::card::scripted(
        atomos_testkit::run::command("timeout")
            .arg(Timeout::Start.duration().as_secs().to_string())
            .args(["sh", script])
            .args([&written, &said])
            .args([
                env!("CARGO_BIN_EXE_atomos-reflect").to_owned(),
                atomos_hexadecimal::encode(&question),
                atomos_hexadecimal::encode(&mdns_answer),
                atomos_hexadecimal::encode(&search),
                atomos_hexadecimal::encode(&ssdp_answer),
            ]),
    )
    .unwrap_or_else(|error| panic!("the script: {}", atomos_error::said(&error)));
    let told = format!(
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(ran.status.success(), "{}: {told}", ran.status);
    told
}

/// Set where the test runs itself again inside its namespaces.
const INSIDE: &str = "ATOMOS_REFLECT_WITHIN_INSIDE";

/// The test's name, which it runs itself again by.
const NAME: &str = "a_client_s_question_within_an_isolated_network_reaches_the_server_alone_and_its_answer_the_client_alone";

#[test]
#[ignore = "an oracle: needs unshare, nsenter, ip, timeout and python3, and the mechanism stage runs it"]
fn a_client_s_question_within_an_isolated_network_reaches_the_server_alone_and_its_answer_the_client_alone()
 {
    if std::env::var_os(INSIDE).is_none() {
        namespaced();
        return;
    }
    // Technique: a system test of both reflectors over a switch whose ports
    // are kept apart, three devices in namespaces of their own. Oracle:
    // decision 0284 (review finding 3) -- the question asked of the server
    // alone, by unicast from the router, the unicast-response bit set for
    // multicast DNS (RFC 6762 section 5.4) and a unicast search for SSDP
    // (UDA 2.0 section 1.3.2); the answers to the asker alone; and the
    // other client, which isolation keeps from the asker's own multicast,
    // hearing neither what was asked nor what was answered.
    let work = tempfile::Builder::new()
        .prefix("reflect-within-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let told = told_by_the_script(work.path());
    the_control_is_heard(&told);
    let lines = |who: &str| words_of(&told, who);
    // The server: each question from the router alone, by unicast.
    let server: Vec<Vec<String>> = heard_beside_the_control(lines("server"));
    let asked_by = |kind: &str| {
        server
            .iter()
            .filter(|words| words[0] == kind)
            .collect::<Vec<_>>()
    };
    let mdns_asked = asked_by("mdns");
    assert!(!mdns_asked.is_empty(), "the server was asked: {told}");
    for words in &mdns_asked {
        assert_eq!(
            (words[1].as_str(), words[2].as_str()),
            (ROUTER, "5353"),
            "{told}"
        );
        let asked =
            atomos_hexadecimal::decode_either_case::<Vec<u8>>(&words[3]).expect("hexadecimal");
        let read = atomos_mdns::message::read(&asked).expect("a question");
        assert!(
            read.questions
                .iter()
                .all(|question| question.class & FLUSH != 0),
            "its answer asked for by unicast: {told}"
        );
    }
    let ssdp_asked = asked_by("ssdp");
    assert!(!ssdp_asked.is_empty(), "the server was searched: {told}");
    for words in &ssdp_asked {
        assert_eq!(
            (words[1].as_str(), words[2].as_str()),
            (ROUTER, "61900"),
            "{told}"
        );
        assert!(
            holds(&words[3], b"HOST: 192.168.10.20:1900"),
            "a unicast search of the server: {told}"
        );
    }
    // The asker: each answer, from the router.
    let asker = lines("asker");
    for (kind, answered) in [
        ("mdns", &b"Web"[..]),
        ("ssdp", b"LOCATION: http://192.168.10.20"),
    ] {
        let words = asker
            .iter()
            .find(|words| words[0] == kind)
            .unwrap_or_else(|| panic!("the asker said nothing of {kind}: {told}"));
        assert_eq!(words[1], ROUTER, "{kind} answered: {told}");
        assert!(holds(&words[2], answered), "{kind}: {told}");
    }
    // The other client: neither the question, its target nor the answer.
    for words in heard_beside_the_control(lines("other")) {
        for secret in [
            &b"_http"[..],
            b"web.local",
            TARGET.as_bytes(),
            b"192.168.10.20:80",
        ] {
            assert!(
                !holds(&words[3], secret),
                "the other client heard {}: {told}",
                String::from_utf8_lossy(secret)
            );
        }
    }
}
