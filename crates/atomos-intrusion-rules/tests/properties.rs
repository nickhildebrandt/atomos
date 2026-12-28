// SPDX-License-Identifier: Apache-2.0

//! The reader held to its two relations over generated text (decision
//! 0402 §3): a rule in its normal form, written, reads back as itself;
//! and any text is read -- each rule carried or refused whole -- never a
//! panic.

use std::fmt::Write as _;

use atomos_intrusion_rules::{Classifications, Context, Rule, Variables, rules};
use proptest::prelude::{
    Just, Strategy, any, prop, prop_assert, prop_assert_eq, prop_oneof, proptest,
};

/// The context of the generated rules: the groups and the class their
/// headers and options name.
fn generated_context() -> Context {
    Context {
        variables: Variables::new()
            .address("HOME_NET", "[10.0.0.0/8,192.168.0.0/16]")
            .address("EXTERNAL_NET", "!$HOME_NET")
            .port("HTTP_PORTS", "[80,8080]"),
        classifications: Classifications::read(
            "config classification: trojan-activity,A Network Trojan was detected,1\n",
        )
        .expect("the class"),
    }
}

/// One of `words`.
fn one_of(words: &'static [&'static str]) -> impl Strategy<Value = &'static str> {
    prop::sample::select(words)
}

/// A content of any bytes, written in hexadecimal, with the modifiers a
/// content may have alone: case, a negation, and either absolute or
/// relative places.
fn generated_content() -> impl Strategy<Value = String> {
    (
        prop::collection::vec(any::<u8>(), 1..12),
        any::<bool>(),
        any::<bool>(),
        0u8..3,
        0u16..300,
        1u16..300,
    )
        .prop_map(|(bytes, nocase, negated, place, from, length)| {
            let mut out = String::from("content:");
            if negated {
                out.push('!');
            }
            out.push_str("\"|");
            for byte in &bytes {
                let _ = write!(out, "{byte:02x} ");
            }
            out.push_str("|\"; ");
            if nocase {
                out.push_str("nocase; ");
            }
            // A depth or a within no shorter than the content, as Suricata
            // refuses a shorter one at load.
            let reach = bytes.len() + usize::from(length);
            match place {
                1 => {
                    let _ = write!(out, "offset:{from}; depth:{reach}; ");
                }
                2 => {
                    let _ = write!(out, "distance:{from}; within:{reach}; ");
                }
                _ => {}
            }
            out
        })
}

/// The conditions of a rule of an application protocol: none of the
/// packet's, which go with no flow's buffer (REQ-IDS-5).
const FLOW_CONDITIONS: &[&str] = &[
    "",
    "flow:established,to_server; ",
    "flowbits:isset,seen; stream_size:server,<,5; ",
];

/// The protocols of a rule's header, the buffers it inspects and its
/// conditions, by one application protocol each, as a rule inspects one,
/// or by the packet's alone (REQ-IDS-5).
type Family = (
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
);

/// Every family of the generated rules.
const FAMILIES: [Family; 4] = [
    (
        &["tcp", "udp", "ip", "http"],
        &[
            "pkt_data",
            "http.uri",
            "http.header",
            "http.host",
            "http.request_body",
            "http.response_body",
            "file.data",
            "http.request_header",
        ],
        FLOW_CONDITIONS,
    ),
    (
        &["tcp", "udp", "ip", "dns"],
        &["pkt_data", "dns.query"],
        FLOW_CONDITIONS,
    ),
    (
        &["tcp", "ip", "tls"],
        &["pkt_data", "tls.sni"],
        FLOW_CONDITIONS,
    ),
    (
        &["ip"],
        &["pkt_data"],
        &["", "dsize:>10; ", "flags:S; ip_proto:6; "],
    ),
];

/// A buffer's inspection: a sticky buffer of `buffers`, a transform or
/// none, and its contents.
fn inspection(buffers: &'static [&'static str]) -> impl Strategy<Value = String> {
    (
        one_of(buffers),
        one_of(&["", "to_lowercase; ", "strip_whitespace; ", "url_decode; "]),
        prop::collection::vec(generated_content(), 1..4),
    )
        .prop_map(|(buffer, transform, contents)| {
            let transform = if buffer == "pkt_data" { "" } else { transform };
            format!("{buffer}; {transform}{}", contents.concat())
        })
}

/// A rule of the carried set: a header of sets and variables, a message
/// with escapes, conditions, inspections and identity.
fn rule() -> impl Strategy<Value = String> {
    prop::sample::select(FAMILIES.to_vec()).prop_flat_map(|(protocols, buffers, conditions)| {
        family_rule(protocols, buffers, conditions)
    })
}

/// A rule of the carried set of one family's protocols, buffers and
/// conditions.
fn family_rule(
    protocols: &'static [&'static str],
    buffers: &'static [&'static str],
    conditions: &'static [&'static str],
) -> impl Strategy<Value = String> {
    (
        one_of(protocols),
        one_of(&["any", "$HOME_NET", "!$HOME_NET", "[10.0.0.0/8,!10.1.0.0/16]", "192.168.1.1"]),
        one_of(&["any", "80", "[80,443]", "!22", "1024:", "$HTTP_PORTS"]),
        one_of(&["->", "<>"]),
        "[a-z ;\"\\\\]{0,16}",
        one_of(conditions),
        prop::collection::vec(inspection(buffers), 0..4),
        1u32..4_000_000,
        one_of(&["", "classtype:trojan-activity; ", "reference:url,example.org; "]),
    )
        .prop_map(
            |(protocol, address, ports, direction, message, conditions, inspections, sid, meta)| {
                let mut escaped = String::new();
                for character in message.chars() {
                    if matches!(character, '"' | ';' | '\\') {
                        escaped.push('\\');
                    }
                    escaped.push(character);
                }
                format!(
                    "alert {protocol} {address} {ports} {direction} any any (msg:\"{escaped}\"; {conditions}{}{meta}sid:{sid}; rev:1;)",
                    inspections.concat()
                )
            },
        )
}

/// Text that looks like rules: words of the rule language strung in any
/// order, with the characters that end and quote them.
fn rule_like() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            one_of(&[
                "alert ",
                "tcp ",
                "http ",
                "any ",
                "-> ",
                "<> ",
                "$HOME_NET ",
                "(",
                ")",
                ";",
                ":",
                "\"",
                "\\",
                "|",
                "!",
                "[",
                "]",
                ",",
                "\n",
                "#",
                "content:",
                "sid:1;",
                "msg:\"m\";",
                "http.uri;",
                "nocase;",
                "depth:3;",
                "distance:-1;",
                "within:0;",
                "pcre:\"/a/U\";",
                "bsize:<3;",
                "fast_pattern:only;",
                "byte_test:1,>,3,0;",
                "flowbits:noalert;",
                "to_lowercase;",
                "http_uri;",
                "file.data;",
                "threshold:type limit,track by_src,count 1,seconds 1;",
                "0",
                "65536",
                "-1",
                "4294967296",
            ])
            .prop_map(str::to_owned),
            "[ -~]{0,6}",
            Just(String::from("\u{e9}")),
        ],
        0..40,
    )
    .prop_map(|words| words.concat())
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-IDS-8, REQ-IDS-4. Technique: property. Oracle: relation.
    /// A generated rule of the carried set reads; written in its normal
    /// form it reads back as itself, and its writing is a fixed point.
    #[test]
    fn a_rule_written_reads_back_as_itself(text in rule()) {
        let context = generated_context();
        let read = Rule::read(&text, &context);
        prop_assert!(read.is_ok(), "{text}: {:?}", read.as_ref().err().map(ToString::to_string));
        let Ok(read) = read else { return Ok(()) };
        let written = read.to_string();
        let again = Rule::read(&written, &context);
        prop_assert_eq!(again.as_ref(), Ok(&read), "{}", written);
        if let Ok(again) = again {
            prop_assert_eq!(again.to_string(), written);
        }
    }

    /// Verifies: REQ-IDS-8, REQ-IDS-1. Technique: property. Oracle: invariant.
    /// Any text, and any text made of the rule language's words, is read
    /// without a panic: every rule carried or refused, no more refusals
    /// than lines, and every rule carried written reads back as itself.
    #[test]
    fn any_text_is_read_whole_without_a_panic(
        text in prop_oneof![any::<String>(), rule_like()],
    ) {
        let context = generated_context();
        let reading = rules(&text, &context);
        prop_assert!(reading.rules.len() + reading.refusals.len() <= text.split('\n').count());
        // A line ends as a place counts it: a line feed, a carriage
        // return and a line feed, or a carriage return alone.
        let bytes = text.as_bytes();
        let breaks = bytes
            .iter()
            .enumerate()
            .filter(|(at, byte)| {
                **byte == b'\n' || (**byte == b'\r' && bytes.get(at + 1) != Some(&b'\n'))
            })
            .count();
        for refusal in &reading.refusals {
            prop_assert!(refusal.at.line() >= 1);
            prop_assert!(refusal.at.line() <= u64::try_from(breaks).unwrap_or(u64::MAX) + 1);
        }
        for carried in &reading.rules {
            let written = carried.rule.to_string();
            let again = Rule::read(&written, &context);
            prop_assert_eq!(again.as_ref(), Ok(&carried.rule), "{}", written);
        }
    }
}
