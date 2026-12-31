// SPDX-License-Identifier: Apache-2.0

//! The pinned ET Open set read whole (decision 0402 §2): how many of its
//! enabled rules are carried and refused, by protocol and by keyword, each
//! refusal with its sid, place and reason, and each carried rule's fast
//! pattern -- held to golden files, blessed with `ATOMOS_BLESS=1`. The
//! number of refused rules is the block's result, not a failure: the
//! goldens say each.
//!
//! The set read whole is the reader's absolute budget too (§5d rule 45):
//! its processor time, one thread's, held to the limit measured on a build
//! machine, the least of nine reads alone on their core; its breaker the
//! set read twice.

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::Duration;

use atomos_intrusion_rules::{Classifications, Context, Reading, Subject, Variables, rules};
use atomos_testkit_programs::budget::held::{self, Count};
use atomos_testkit_programs::budget::{Absolute, Statistic};

use common::et_open;

/// The variables ET Open's headers name, as Suricata 8's own
/// `suricata.yaml` gives them.
fn variables() -> Variables {
    let mut variables = Variables::new()
        .address("HOME_NET", "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]")
        .address("EXTERNAL_NET", "!$HOME_NET")
        .address("AIM_SERVERS", "$EXTERNAL_NET");
    for name in [
        "HTTP_SERVERS",
        "SMTP_SERVERS",
        "SQL_SERVERS",
        "DNS_SERVERS",
        "TELNET_SERVERS",
        "DC_SERVERS",
        "DNP3_SERVER",
        "DNP3_CLIENT",
        "MODBUS_CLIENT",
        "MODBUS_SERVER",
        "ENIP_CLIENT",
        "ENIP_SERVER",
    ] {
        variables = variables.address(name, "$HOME_NET");
    }
    for (name, ports) in [
        ("HTTP_PORTS", "80"),
        ("SHELLCODE_PORTS", "!80"),
        ("ORACLE_PORTS", "1521"),
        ("SSH_PORTS", "22"),
        ("DNP3_PORTS", "20000"),
        ("MODBUS_PORTS", "502"),
        ("FILE_DATA_PORTS", "[$HTTP_PORTS,110,143]"),
        ("FTP_PORTS", "21"),
        ("GENEVE_PORTS", "6081"),
        ("VXLAN_PORTS", "4789"),
        ("TEREDO_PORTS", "3544"),
    ] {
        variables = variables.port(name, ports);
    }
    variables
}

/// The set's rule files, by name, and the context they are read
/// against: ET's variables and its own classes.
fn set() -> (Vec<(String, String)>, Context) {
    let members = et_open::members();
    let context = Context {
        variables: variables(),
        classifications: Classifications::read(&et_open::member(&members, "classification.config"))
            .expect("ET's classes"),
    };
    let files = members
        .into_iter()
        .filter(|(name, _)| {
            std::path::Path::new(name)
                .extension()
                .is_some_and(|extension| extension == "rules")
        })
        .collect();
    (files, context)
}

/// Every rule file of the set read, by its name, against the set's own
/// classes.
fn readings() -> Vec<(String, Reading)> {
    let (files, context) = set();
    files
        .iter()
        .map(|(name, text)| (name.clone(), rules(text, &context)))
        .collect()
}

/// The options of a rule written in its normal form, by name: its text
/// between the parentheses cut at each `;` no backslash escapes.
fn option_names(written: &str) -> Vec<String> {
    let body = &written[written.find('(').map_or(0, |open| open + 1)..written.len() - 1];
    let mut names = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (offset, byte) in body.bytes().enumerate() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b';' => {
                let option = body[start..offset].trim();
                names.push(option.split(':').next().unwrap_or(option).to_owned());
                start = offset + 1;
            }
            _ => {}
        }
    }
    names
}

/// The census as text: totals, then per protocol and per keyword.
fn census(readings: &[(String, Reading)]) -> String {
    let mut protocols: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut keywords: BTreeMap<String, usize> = BTreeMap::new();
    let mut refused: BTreeMap<String, usize> = BTreeMap::new();
    let (mut carried, mut refusals) = (0, 0);
    for (_, reading) in readings {
        carried += reading.rules.len();
        refusals += reading.refusals.len();
        for read in &reading.rules {
            protocols
                .entry(read.rule.protocol.to_string())
                .or_default()
                .0 += 1;
            let mut names = option_names(&read.rule.to_string());
            names.sort();
            names.dedup();
            for name in names {
                *keywords.entry(name).or_default() += 1;
            }
        }
        for refusal in &reading.refusals {
            if let Subject::Protocol(protocol) = &refusal.subject {
                protocols.entry(protocol.clone()).or_default().1 += 1;
            }
            *refused.entry(refusal.subject.to_string()).or_default() += 1;
        }
    }
    let mut out = String::from(
        "# The pinned ET Open set read whole: its enabled rules carried and refused, by\n\
         # protocol, by keyword of the normal form, and by what refused them.\n",
    );
    let _ = writeln!(
        out,
        "rules\t{}\ncarried\t{carried}\nrefused\t{refusals}",
        carried + refusals
    );
    for (protocol, (carried, refused)) in protocols {
        let _ = writeln!(out, "protocol\t{protocol}\t{carried}\t{refused}");
    }
    for (keyword, count) in keywords {
        let _ = writeln!(out, "keyword\t{keyword}\t{count}");
    }
    for (subject, count) in refused {
        let _ = writeln!(out, "refused by\t{subject}\t{count}");
    }
    out
}

/// Every refusal: its file, sid, place, subject and reason.
fn refusals(readings: &[(String, Reading)]) -> String {
    let mut out = String::from("# file\tsid\tline\tcolumn\tsubject\treason\n");
    for (name, reading) in readings {
        for refusal in &reading.refusals {
            let _ = writeln!(
                out,
                "{name}\t{}\t{}\t{}\t{}\t{}",
                refusal.sid.map_or_else(String::new, |sid| sid.to_string()),
                refusal.at.line(),
                refusal.at.column(),
                refusal.subject,
                refusal.reason
            );
        }
    }
    out
}

/// Every carried rule's fast pattern: its sid, buffer, case, whether the
/// rule named it, and its bytes in hexadecimal; a rule with none says so.
fn fast_patterns(readings: &[(String, Reading)]) -> String {
    let mut out = String::from("# sid\tbuffer\tnocase\texplicit\tpattern\n");
    for (_, reading) in readings {
        for read in &reading.rules {
            let sid = read.rule.sid;
            match &read.rule.fast_pattern {
                Some(fast) => {
                    let hex = atomos_hexadecimal::encode(&fast.pattern);
                    let _ = writeln!(
                        out,
                        "{sid}\t{}\t{}\t{}\t{hex}",
                        fast.buffer,
                        u8::from(fast.nocase),
                        u8::from(fast.explicit)
                    );
                }
                None => {
                    let _ = writeln!(out, "{sid}\t-\t-\t-\t-");
                }
            }
        }
    }
    out
}

/// The golden file `name` of the census.
fn golden(name: &str) -> PathBuf {
    [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "golden",
        "census",
        name,
    ]
    .iter()
    .collect()
}

/// Verifies: REQ-IDS-10, REQ-IDS-1. Technique: scenario. Oracle: approved.
/// The pinned ET Open set read whole: its census, every refusal and every
/// fast pattern held to their goldens, and every rule accounted for --
/// carried or refused, none dropped.
#[test]
fn the_pinned_et_open_set_is_read_whole_into_its_census() {
    let readings = readings();
    let enabled: usize = et_open::members()
        .iter()
        .filter(|(name, _)| {
            std::path::Path::new(name)
                .extension()
                .is_some_and(|extension| extension == "rules")
        })
        .map(|(_, text)| {
            text.lines()
                .filter(|line| {
                    let line = line.trim_start();
                    !line.is_empty() && !line.starts_with('#')
                })
                .count()
        })
        .sum();
    let read: usize = readings
        .iter()
        .map(|(_, reading)| reading.rules.len() + reading.refusals.len())
        .sum();
    assert_eq!(read, enabled);
    atomos_testkit::golden::held(golden("census.tsv"), census(&readings));
    atomos_testkit::golden::held(golden("refusals.tsv"), refusals(&readings));
    atomos_testkit::golden::held(golden("fast-patterns.tsv"), fast_patterns(&readings));
}

/// Verifies: REQ-IDS-8. Technique: scenario. Oracle: relation.
/// Every carried rule of the pinned set written in its normal form reads
/// back as itself.
#[test]
fn every_carried_rule_of_the_set_written_reads_back_as_itself() {
    let (_, context) = set();
    for (_, reading) in readings() {
        for read in reading.rules {
            let written = read.rule.to_string();
            let again = atomos_intrusion_rules::Rule::read(&written, &context)
                .unwrap_or_else(|refusal| panic!("{written}: {}", atomos_error::said(&refusal)));
            assert_eq!(again, read.rule, "{written}");
        }
    }
}

/// Verifies: REQ-IDS-10. Technique: scenario. Oracle: specification.
/// Every enabled rule of the pinned set has a sid of ET Open's
/// BSD-licensed range, 2000000 to 2799999 (Emerging Threats' `LICENSE`):
/// no rule of another licence is in the census, the tests or the fuzz
/// seeds (decision 0402 §7).
#[test]
fn every_enabled_rule_is_et_open_s_bsd_licensed() {
    let (files, _) = set();
    let sids: Vec<u64> = files
        .iter()
        .flat_map(|(_, text)| text.lines())
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .flat_map(|line| line.split([';', '(']))
        .filter_map(|option| option.trim().strip_prefix("sid:"))
        .map(|sid| sid.trim().parse::<u64>().expect("a sid"))
        .collect();
    assert_eq!(sids.len(), 53_291);
    let outside: Vec<u64> = sids
        .into_iter()
        .filter(|sid| !(2_000_000..=2_799_999).contains(sid))
        .collect();
    assert_eq!(outside, Vec::<u64>::new());
}

/// Verifies: REQ-IDS-10. Technique: scenario. Oracle: specification.
/// The vendored archive is the one its pin names, by its SHA-256.
#[test]
fn the_vendored_archive_is_the_pinned_one() {
    assert_eq!(et_open::PIN.declared(&et_open::pin()), Ok(()));
    let digest =
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(&et_open::archive()));
    assert_eq!(digest, et_open::pinned("sha256"));
}

/// The limit of the set read whole: half as much again as the least of
/// 19 reads in a test build on a shared build machine, 2.84 s
/// (`atomos-build7`, 2026-12-27), where Suricata 8.0.9 took 20.4 s of
/// processor time to load the same set (the comparison lab).
const READ: Duration = Duration::from_millis(4_300);

/// The set's absolute budget, judged as every absolute budget is
/// (`atomos_testkit_programs::budget`, §5d rule 45): the least of nine reads alone
/// on their core, of 27 at the most, and strictly on a machine reserved
/// for the budgets.
const READ_BUDGET: Absolute = Absolute {
    test: "the_pinned_set_is_read_within_its_budget",
    what: "the pinned set read whole",
    limit: READ,
    statistic: Statistic::Least,
    count: Count { alone: 9, most: 27 },
};

/// The processor time of this thread `work` takes, in nanoseconds.
fn spent(work: impl FnOnce()) -> u64 {
    let before = held::thread_time();
    work();
    u64::try_from(held::thread_time().saturating_sub(before).as_nanos()).unwrap_or(u64::MAX)
}

/// Every rule file of `files` read against `context`, `times` times.
fn read_whole(files: &[(String, String)], context: &Context, times: usize) {
    for _ in 0..times {
        for (_, text) in files {
            std::hint::black_box(rules(std::hint::black_box(text), context));
        }
    }
}

/// Verifies: REQ-IDS-10. Technique: scenario. Oracle: specification.
/// The pinned set read whole, single-threaded, within its budget of
/// processor time; its breaker, the set read twice, counted beyond it.
#[test]
#[cfg_attr(
    coverage,
    ignore = "a performance budget: judged in a build not measured for coverage"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_pinned_set_is_read_within_its_budget() {
    let since = held::counts();
    let runs = READ_BUDGET.runs(since, set, |(files, context)| {
        spent(|| read_whole(files, context, 1))
    });
    let judged = READ_BUDGET
        .judged(&runs)
        .unwrap_or_else(|broken| panic!("{}", atomos_error::said(&broken)));
    eprintln!("{judged}");
    let (files, context) = set();
    let twice = spent(|| read_whole(&files, &context, 2));
    assert!(
        twice > READ_BUDGET.nanoseconds(),
        "the set read twice was counted {twice} ns, within the limit of one read"
    );
}
