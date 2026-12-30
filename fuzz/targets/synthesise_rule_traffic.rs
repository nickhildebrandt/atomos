// SPDX-License-Identifier: Apache-2.0

//! The traffic generator's flows made from any rule (roadmap M5.255; §7:
//! every builder over arbitrary input): the bytes are read as a rule file
//! in Suricata 8's rule language, and each rule carried is handed to
//! `atomos-traffic-synthesis` with the others as its partners, which
//! satisfies it or says why not, never panics. A rule satisfied has one positive case to raise it, near misses
//! not to, every capture written as pcap whose every frame
//! `atomos-packet` walks, and the same cases from the same seed. Its seeds
//! are a rule of each carrier the generator makes -- the payload over TCP
//! and UDP, HTTP's request and answer, DNS's name, TLS's server name --
//! and of what it refuses; its dictionary is `read_intrusion_rules`'.
//!
//! Verifies: REQ-IDS-36. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none.

use atomos_intrusion_rules::Rule;
use atomos_intrusion_rules::{Classifications, Context, Variables, rules};
use atomos_traffic_synthesis::rule::{Verdict, synthesise_with};

/// One run: the first eight bytes the seed, the rest the rule file.
fn exercise(data: &[u8]) {
    let (seed, text) = data.split_at(data.len().min(8));
    let mut eight = [0u8; 8];
    eight[..seed.len()].copy_from_slice(seed);
    let seed = u64::from_le_bytes(eight);
    let context = Context {
        variables: Variables::suricata(),
        classifications: Classifications::read("").expect("no class"),
    };
    let reading = rules(&String::from_utf8_lossy(text), &context);
    let set: Vec<Rule> = reading
        .rules
        .iter()
        .take(4)
        .map(|carried| carried.rule.clone())
        .collect();
    for rule in &set {
        let made = synthesise_with(rule, &set, seed);
        let again = synthesise_with(rule, &set, seed);
        assert_eq!(made, again, "the same seed, the same cases");
        let synthesis = match made {
            Ok(synthesis) => synthesis,
            Err(why) => {
                assert!(!why.word().is_empty() && !why.to_string().is_empty());
                continue;
            }
        };
        assert_eq!(synthesis.positive.expected, Verdict::Alert);
        assert!(
            synthesis
                .near_misses
                .iter()
                .all(|case| case.expected == Verdict::Silent)
        );
        for case in synthesis.cases() {
            let written = case.capture.written().expect("a capture of pcap");
            let read = atomos_packet::capture::read(&written).expect("read back");
            assert_eq!(read.records().count(), case.capture.frames().len());
            for frame in case.capture.frames() {
                assert!(
                    atomos_packet::frame::walk(&frame.bytes).is_some(),
                    "{}",
                    case.name
                );
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
