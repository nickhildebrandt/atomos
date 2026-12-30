// SPDX-License-Identifier: Apache-2.0

//! A rule's flows read back from their frames: each carries the buffer the
//! rule inspects, held to the documentation's meaning by the evaluator, and
//! what the generator cannot satisfy is named.

use atomos_http::Head as _;
use atomos_intrusion_rules::{Classifications, Context, Rule, Variables, rules};
use atomos_packet::frame::{self, Network, Transport};
use proptest::prelude::*;

use super::{Case, Unsatisfied, Verdict, meaning, synthesise, synthesise_with};

/// The context every rule here is read in: a household's network.
fn context() -> Context {
    Context {
        variables: Variables::new()
            .address("HOME_NET", "[192.168.0.0/16]")
            .address("EXTERNAL_NET", "!$HOME_NET")
            .port("HTTP_PORTS", "80"),
        classifications: Classifications::read("").expect("no classification"),
    }
}

/// The one rule `text` writes.
fn rule(text: &str) -> Rule {
    let read = rules(text, &context());
    assert!(read.refusals.is_empty(), "{:?}", read.refusals);
    read.rules[0].rule.clone()
}

/// The data each end sent in `case`'s TCP segments or UDP datagrams, in
/// order: the client's first, then the server's (by the lower port of the
/// first frame's being the server's is not assumed: by the first frame's
/// source, the client).
fn data(case: &Case) -> (Vec<u8>, Vec<u8>) {
    let mut client_port = None;
    let (mut client, mut server) = (Vec::new(), Vec::new());
    for one in case.capture.frames() {
        let walked = frame::walk(&one.bytes).expect("a frame");
        let (source, bytes) = match walked.network {
            Network::Ipv4(_, Transport::Tcp(segment))
            | Network::Ipv6(_, Transport::Tcp(segment)) => {
                (segment.header.source_port, segment.data)
            }
            Network::Ipv4(_, Transport::Udp(datagram))
            | Network::Ipv6(_, Transport::Udp(datagram)) => {
                (datagram.header.source_port, datagram.data)
            }
            other => panic!("no transport: {other:?}"),
        };
        let first = *client_port.get_or_insert(source);
        if source == first {
            client.extend_from_slice(bytes);
        } else {
            server.extend_from_slice(bytes);
        }
    }
    (client, server)
}

/// Verifies: REQ-IDS-36. Technique: example. Oracle: specification
/// (Suricata 8, "Payload Keywords" and "Flow Keywords": the positive
/// flow's payload holds the contents where their modifiers say; each near
/// miss's does not or breaks the header or the flow).
#[test]
fn a_payload_rule_s_flow_raises_it_and_each_near_miss_breaks_one_condition() {
    let rule = rule(
        r#"alert tcp $HOME_NET any -> $EXTERNAL_NET 4444 (msg:"a beacon"; flow:established,to_server; content:"beacon"; depth:10; content:"|00 01|"; distance:2; within:4; sid:1000001; rev:1;)"#,
    );
    let synthesis = synthesise(&rule, 11).expect("satisfied");
    assert_eq!(synthesis.positive.expected, Verdict::Alert);
    let inspection = &rule.inspections[0];
    let (client, server) = data(&synthesis.positive);
    assert_eq!(
        meaning::holds(&inspection.transforms, &inspection.matches, &client),
        Ok(true),
        "{client:?}"
    );
    assert_eq!(server, b"");
    let names: Vec<&str> = synthesis
        .near_misses
        .iter()
        .map(|case| case.name.as_str())
        .collect();
    for expected in [
        "pkt_data-changed-0",
        "pkt_data-moved-0",
        "pkt_data-changed-1",
        "pkt_data-moved-1",
        "destination-port",
        "source-address",
        "destination-address",
        "direction",
        "unestablished",
    ] {
        assert!(names.contains(&expected), "{expected} among {names:?}");
    }
    for case in &synthesis.near_misses {
        assert_eq!(case.expected, Verdict::Silent, "{}", case.name);
        if case.name.starts_with("pkt_data-") {
            let (client, _) = data(case);
            assert_eq!(
                meaning::holds(&inspection.transforms, &inspection.matches, &client),
                Ok(false),
                "{}",
                case.name
            );
        }
    }
    let split = &synthesis.variants[0];
    assert_eq!(
        (split.name.as_str(), split.expected),
        ("split", Verdict::Alert)
    );
}

/// Verifies: REQ-IDS-36. Technique: example. Oracle: specification
/// (Suricata 8, "Flow Keywords", flowbits: `isset` holds where a rule
/// that matched before on the flow set the bit, `noalert` or not; unset,
/// it does not).
#[test]
fn a_bit_tested_is_set_first_by_the_rule_s_partner() {
    let partner = rule(
        r#"alert tcp any 4444 -> any any (msg:"hello"; flow:established,to_client; content:"HELLO"; startswith; flowbits:set,atomos.hello; flowbits:noalert; sid:1000020; rev:1;)"#,
    );
    let tested = rule(
        r#"alert tcp any any -> any 4444 (msg:"beacon"; flow:established,to_server; flowbits:isset,atomos.hello; content:"beacon"; sid:1000021; rev:1;)"#,
    );
    let set = [partner.clone(), tested.clone()];
    let synthesis = synthesise_with(&tested, &set, 9).expect("satisfied");
    let (client, server) = data(&synthesis.positive);
    let theirs = &partner.inspections[0];
    assert_eq!(
        meaning::holds(&theirs.transforms, &theirs.matches, &server),
        Ok(true),
        "{server:?}"
    );
    let ours = &tested.inspections[0];
    assert_eq!(
        meaning::holds(&ours.transforms, &ours.matches, &client),
        Ok(true)
    );
    let unset = synthesis
        .near_misses
        .iter()
        .find(|case| case.name == "unset")
        .expect("the bit left unset");
    let (client_alone, server_alone) = data(unset);
    assert_eq!((client_alone, server_alone), (client, Vec::new()));
    // Every other near miss carries the partner's transaction too.
    for case in &synthesis.near_misses {
        if case.name != "unset" {
            assert!(!data(case).1.is_empty(), "{}", case.name);
        }
    }
    // Alone, or with a partner on the same side of the stream, refused.
    assert_eq!(
        synthesise(&tested, 9).expect_err("no partner").word(),
        "keyword flowbits:isset"
    );
    let same_side = rule(
        r#"alert tcp any any -> any 4444 (msg:"hello"; flow:established,to_server; content:"HELLO"; flowbits:set,atomos.hello; sid:1000022; rev:1;)"#,
    );
    assert!(synthesise_with(&tested, &[same_side], 9).is_err());
}

/// Verifies: REQ-IDS-36. Technique: partition. Oracle: specification
/// (Suricata 8, "Flow Keywords": a UDP flow is established once both ends
/// sent): a partner sending from the other end establishes the flow, so no
/// near miss leaves it unestablished; one from the same end does not.
#[test]
fn a_udp_flow_answered_by_its_partner_has_no_unestablished_near_miss() {
    let tested = rule(
        r#"alert udp any any -> any 5353 (msg:"beacon"; flow:established,to_server; flowbits:isset,atomos.answered; content:"beacon"; sid:1000024; rev:1;)"#,
    );
    let names = |partner: &Rule| -> Vec<String> {
        let set = [partner.clone(), tested.clone()];
        let synthesis = synthesise_with(&tested, &set, 6).expect("satisfied");
        assert_eq!(synthesis.positive.expected, Verdict::Alert);
        synthesis
            .near_misses
            .iter()
            .map(|case| case.name.clone())
            .collect()
    };
    let answering = rule(
        r#"alert udp any 5353 -> any any (msg:"answer"; flow:to_client; content:"ANSWER"; flowbits:set,atomos.answered; flowbits:noalert; sid:1000025; rev:1;)"#,
    );
    let answered = names(&answering);
    assert!(answered.iter().any(|name| name == "unset"), "{answered:?}");
    assert!(
        !answered.iter().any(|name| name == "unestablished"),
        "{answered:?}"
    );
    let asking = rule(
        r#"alert udp any any -> any 5353 (msg:"ask"; flow:to_server; content:"ASK"; flowbits:set,atomos.answered; flowbits:noalert; sid:1000026; rev:1;)"#,
    );
    let asked = names(&asking);
    assert!(
        asked.iter().any(|name| name == "unestablished"),
        "{asked:?}"
    );
}

/// The source and destination addresses of `case`'s first frame.
fn ends(case: &Case) -> (std::net::IpAddr, std::net::IpAddr) {
    let first = &case.capture.frames()[0];
    match frame::walk(&first.bytes).expect("a frame").network {
        Network::Ipv4(packet, _) => (
            packet.header.source.into(),
            packet.header.destination.into(),
        ),
        Network::Ipv6(packet, _) => (
            packet.header.source.into(),
            packet.header.destination.into(),
        ),
        other => panic!("no network: {other:?}"),
    }
}

/// Verifies: REQ-IDS-36. Technique: boundary. Oracle: specification
/// (RFC 919: a network's first and last IPv4 addresses are its own and its
/// broadcast, no host's; RFC 4291 section 2.6.1: an IPv6 prefix's first
/// address is its Subnet-Router anycast address; RFC 3021: in a /31 both
/// are hosts').
#[test]
fn a_prefix_without_a_candidate_lends_its_first_host() {
    let cases = [
        ("10.1.2.0/24", "10.1.2.1"),
        ("10.1.2.77/24", "10.1.2.1"),
        ("10.1.2.6/31", "10.1.2.6"),
        ("10.1.2.7/32", "10.1.2.7"),
        ("[2001:db8:5::/48]", "2001:db8:5::1"),
    ];
    for (prefix, host) in cases {
        let rule = rule(&format!(
            r#"alert tcp {prefix} any -> any 4444 (msg:"a host"; content:"probe"; sid:1000030; rev:1;)"#
        ));
        let synthesis = synthesise(&rule, 3).expect("satisfied");
        let (source, _) = ends(&synthesis.positive);
        assert_eq!(
            source,
            host.parse::<std::net::IpAddr>().expect("an address"),
            "{prefix}"
        );
    }
}

/// Verifies: REQ-IDS-36. Technique: example. Oracle: specification
/// (Suricata 8, `byte_test`: a number read after the match and compared;
/// its near miss a number it does not hold for).
#[test]
fn a_byte_test_s_number_is_written_and_broken() {
    let tested = rule(
        r#"alert tcp any any -> any 9000 (msg:"length"; content:"LEN"; startswith; byte_test:2,>,1000,0,relative; sid:1000023; rev:1;)"#,
    );
    let synthesis = synthesise(&tested, 4).expect("satisfied");
    let inspection = &tested.inspections[0];
    let (client, _) = data(&synthesis.positive);
    assert_eq!(client.get(..5), Some(&b"LEN\x03\xe9"[..]));
    let broken = synthesis
        .near_misses
        .iter()
        .find(|case| case.name == "pkt_data-tested-1")
        .expect("the number broken");
    let (client, _) = data(broken);
    assert_eq!(
        meaning::holds(&inspection.transforms, &inspection.matches, &client),
        Ok(false)
    );
}

/// Verifies: REQ-IDS-36. Technique: partition. Oracle: specification
/// (Suricata 8, "Protocol Keywords": `tcp-pkt` inspects packets alone, so
/// a content cut over two segments is not raised; `dsize` the packet's
/// payload size).
#[test]
fn a_packet_rule_s_content_cut_over_two_segments_is_not_raised() {
    let rule = rule(
        r#"alert tcp-pkt any any -> any any (msg:"a packet"; content:"probe"; dsize:>10; sid:1000002; rev:1;)"#,
    );
    let synthesis = synthesise(&rule, 3).expect("satisfied");
    let (client, _) = data(&synthesis.positive);
    assert!(client.len() > 10, "{client:?}");
    let split = &synthesis.variants[0];
    assert_eq!(split.expected, Verdict::Silent);
    assert!(
        synthesis
            .near_misses
            .iter()
            .any(|case| case.name == "pkt_data-size-1"),
        "dsize broken"
    );
}

/// Verifies: REQ-IDS-36. Technique: example. Oracle: specification
/// (Suricata 8, "HTTP Keywords": `http.uri`, `http.host` and
/// `http.user_agent` are the request's target, Host and User-Agent;
/// RFC 9112 section 3: the request line).
#[test]
fn an_http_rule_s_flow_carries_its_buffers_in_the_request() {
    let rule = rule(
        r#"alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"a tool"; flow:established,to_server; http.uri; content:"/gate.php"; http.host; content:"evil.example"; http.user_agent; content:"Tool/1"; startswith; sid:1000003; rev:1;)"#,
    );
    let synthesis = synthesise(&rule, 5).expect("satisfied");
    let (request, response) = data(&synthesis.positive);
    let head = atomos_http::Request::read(&request, &atomos_http::Limits::STANDARD)
        .expect("a request")
        .expect("whole");
    let read = head.head;
    assert!(read.target().starts_with('/'));
    assert!(read.target().contains("/gate.php"), "{}", read.target());
    let fields = read.fields();
    let host = fields.get("Host").expect("a Host");
    assert!(host.windows(12).any(|window| window == b"evil.example"));
    let agent = fields.get("User-Agent").expect("a User-Agent");
    assert!(agent.starts_with(b"Tool/1"));
    assert!(response.starts_with(b"HTTP/1.1 200"));
    assert!(
        synthesis
            .near_misses
            .iter()
            .any(|case| case.name == "http.user_agent-elsewhere"),
        "{:?}",
        synthesis
            .near_misses
            .iter()
            .map(|case| &case.name)
            .collect::<Vec<_>>()
    );
}

/// Verifies: REQ-IDS-36. Technique: example. Oracle: specification
/// (Suricata 8, "DNS Keywords" and "Transformations": dns.query is the
/// question's name; dotprefix and endswith match the name and every name
/// below it).
#[test]
fn a_dns_rule_s_flow_asks_the_name_and_a_near_miss_another() {
    let rule = rule(
        r#"alert dns $HOME_NET any -> any any (msg:"a known name"; dns.query; dotprefix; content:".bad.example"; nocase; endswith; sid:1000004; rev:1;)"#,
    );
    let synthesis = synthesise(&rule, 9).expect("satisfied");
    let (query, _) = data(&synthesis.positive);
    let read = atomos_dns::message::read(&query).expect("a query");
    let name = read.questions[0].name.to_string();
    assert!(
        name.trim_end_matches('.').ends_with("bad.example"),
        "{name}"
    );
    let changed = synthesis
        .near_misses
        .iter()
        .find(|case| case.name == "dns.query-changed-0")
        .expect("a changed name");
    let (query, _) = data(changed);
    let read = atomos_dns::message::read(&query).expect("a query");
    assert!(
        !read.questions[0]
            .name
            .to_string()
            .trim_end_matches('.')
            .ends_with("bad.example")
    );
}

/// Verifies: REQ-IDS-36. Technique: example. Oracle: specification
/// (Suricata 8, "TLS Keywords": `tls.sni` is the `ClientHello`'s server name;
/// RFC 6066 section 3).
#[test]
fn a_tls_rule_s_flow_names_the_server_in_its_hello() {
    let rule = rule(
        r#"alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"a known server"; flow:established,to_server; tls.sni; content:"c2.example"; endswith; sid:1000005; rev:1;)"#,
    );
    let synthesis = synthesise(&rule, 13).expect("satisfied");
    let (hello, answer) = data(&synthesis.positive);
    assert_eq!(hello.first(), Some(&22), "a handshake record");
    assert!(hello.windows(10).any(|window| window == b"c2.example"));
    assert_eq!(answer.first(), Some(&22));
}

/// Verifies: REQ-IDS-36. Technique: partition. Oracle: specification
/// (what the generator makes no flow for is said by its word).
#[test]
fn what_the_generator_cannot_satisfy_is_named_by_its_word() {
    for (text, word) in [
        (
            r#"alert smb any any -> any any (msg:"m"; content:"x"; sid:1000006; rev:1;)"#,
            "protocol smb",
        ),
        (
            r#"alert tcp any any -> any any (msg:"m"; content:"x"; pcre:"/x/"; sid:1000007; rev:1;)"#,
            "keyword pcre",
        ),
        (
            r#"alert tcp any any -> any any (msg:"m"; flowbits:isset,a; content:"x"; sid:1000008; rev:1;)"#,
            "keyword flowbits:isset",
        ),
        (
            r#"alert tls any any -> any any (msg:"m"; tls.cert_serial; content:"01:02"; sid:1000009; rev:1;)"#,
            "buffer tls.cert_serial",
        ),
        (
            r#"alert tcp any any -> any any (msg:"m"; content:"ab"; startswith; content:"cd"; startswith; sid:1000010; rev:1;)"#,
            "conflicting conditions",
        ),
        (
            r#"alert tcp any any -> any any (msg:"m"; flow:not_established; content:"x"; sid:1000011; rev:1;)"#,
            "keyword flow:not_established",
        ),
    ] {
        let refused = synthesise(&rule(text), 1).expect_err(text);
        assert_eq!(refused.word(), word, "{text}");
        assert_ne!(refused.to_string(), "");
    }
    assert_eq!(
        Unsatisfied::Addresses("source").to_string(),
        "the header's source addresses hold no address of one family with the other's"
    );
}

/// Verifies: REQ-IDS-33. Technique: example. Oracle: invariant (a rule's
/// cases come from its seed alone).
#[test]
fn the_same_seed_writes_the_same_cases_and_another_seed_other_numbers() {
    let rule = rule(
        r#"alert tcp any any -> any 80 (msg:"m"; flow:to_server; content:"x"; sid:1000012; rev:1;)"#,
    );
    let first = synthesise(&rule, 21).expect("satisfied");
    let again = synthesise(&rule, 21).expect("satisfied");
    let other = synthesise(&rule, 22).expect("satisfied");
    assert_eq!(first, again);
    assert_ne!(
        first.positive.capture.written().expect("written"),
        other.positive.capture.written().expect("written")
    );
    assert_eq!(
        first.cases().count(),
        1 + first.near_misses.len() + first.variants.len()
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-IDS-36. Technique: property. Oracle: specification
    /// (Suricata 8, "Payload Keywords": for any content and any offset and
    /// depth that admit it, the positive flow's payload holds the rule and
    /// no near miss of the payload does).
    #[test]
    fn any_bounded_content_is_carried_and_broken_as_the_documentation_reads_it(
        pattern in "[a-z0-9]{2,12}",
        offset in 0u16..20,
        slack in 0u16..10,
        nocase in any::<bool>(),
    ) {
        let depth = pattern.len() + usize::from(slack);
        let case = if nocase { " nocase;" } else { "" };
        let text = format!(
            "alert tcp any any -> any any (msg:\"m\"; content:\"{pattern}\";{case} offset:{offset}; depth:{depth}; sid:1000013; rev:1;)"
        );
        let rule = rule(&text);
        let inspection = &rule.inspections[0];
        let synthesis = synthesise(&rule, 1).expect("satisfied");
        let (client, _) = data(&synthesis.positive);
        prop_assert_eq!(meaning::holds(&inspection.transforms, &inspection.matches, &client), Ok(true));
        for case in synthesis.near_misses.iter().filter(|case| case.name.starts_with("pkt_data-")) {
            let (client, _) = data(case);
            prop_assert_eq!(meaning::holds(&inspection.transforms, &inspection.matches, &client), Ok(false));
        }
    }
}
