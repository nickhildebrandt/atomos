// SPDX-License-Identifier: Apache-2.0

//! Rule files as atomos's intrusion detection reads them (Suricata 8's
//! rule language; §7: every parser boundary; decision 0402): any bytes
//! are read whole -- each rule carried or refused at a line and a column
//! within them, never a panic -- and every rule carried, written in its
//! normal form, reads back as itself. The same bytes are read as
//! `classification.config` and `reference.config` too. Its seeds are
//! rules of the pinned ET Open set, its dictionary the rule language's
//! keywords, so that the inputs keep the rules' structure; one seed is a
//! rule file of each kind of buffer and keyword. The rules come from
//! whoever publishes a rule set atomos takes, or a rule file a person
//! writes.
//!
//! Verifies: REQ-IDS-1, REQ-IDS-8, REQ-IDS-9. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none.

use atomos_intrusion_rules::{Classifications, Context, References, Rule, Variables, rules};

/// ET Open's `classification.config`, its classes as the seeds'
/// `classtype`s name them, each with its own priority (1 to 4), so that a
/// `classtype` without a `priority` takes its class's.
const CLASSES: &str = "\
config classification: not-suspicious,Not Suspicious Traffic,3
config classification: unknown,Unknown Traffic,3
config classification: bad-unknown,Potentially Bad Traffic, 2
config classification: attempted-recon,Attempted Information Leak,2
config classification: successful-recon-limited,Information Leak,2
config classification: successful-recon-largescale,Large Scale Information Leak,2
config classification: attempted-dos,Attempted Denial of Service,2
config classification: successful-dos,Denial of Service,2
config classification: attempted-user,Attempted User Privilege Gain,1
config classification: unsuccessful-user,Unsuccessful User Privilege Gain,1
config classification: successful-user,Successful User Privilege Gain,1
config classification: attempted-admin,Attempted Administrator Privilege Gain,1
config classification: successful-admin,Successful Administrator Privilege Gain,1
config classification: rpc-portmap-decode,Decode of an RPC Query,2
config classification: shellcode-detect,Executable code was detected,1
config classification: string-detect,A suspicious string was detected,3
config classification: suspicious-filename-detect,A suspicious filename was detected,2
config classification: suspicious-login,An attempted login using a suspicious username was detected,2
config classification: system-call-detect,A system call was detected,2
config classification: tcp-connection,A TCP connection was detected,4
config classification: trojan-activity,A Network Trojan was detected, 1
config classification: unusual-client-port-connection,A client was using an unusual port,2
config classification: network-scan,Detection of a Network Scan,3
config classification: denial-of-service,Detection of a Denial of Service Attack,2
config classification: non-standard-protocol,Detection of a non-standard protocol or event,2
config classification: protocol-command-decode,Generic Protocol Command Decode,3
config classification: web-application-activity,access to a potentially vulnerable web application,2
config classification: web-application-attack,Web Application Attack,1
config classification: misc-activity,Misc activity,3
config classification: misc-attack,Misc Attack,2
config classification: icmp-event,Generic ICMP event,3
config classification: policy-violation,Potential Corporate Privacy Violation,1
config classification: default-login-attempt,Attempt to login by a default username and password,2
config classification: targeted-activity,Targeted Malicious Activity was Detected,1
config classification: exploit-kit,Exploit Kit Activity Detected,1
config classification: external-ip-check,Device Retrieving External IP Address Detected,2
config classification: domain-c2,Domain Observed Used for C2 Detected,1
config classification: pup-activity,Possibly Unwanted Program Detected,2
config classification: credential-theft,Successful Credential Theft Detected,1
config classification: social-engineering,Possible Social Engineering Attempted,2
config classification: coin-mining,Crypto Currency Mining Activity Detected,2
config classification: command-and-control,Malware Command and Control Activity Detected,1
";

/// The context the rules are read against: the groups ET Open's headers
/// name, and its classes.
fn context() -> Context {
    Context {
        variables: Variables::new()
            .address("HOME_NET", "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]")
            .address("EXTERNAL_NET", "!$HOME_NET")
            .address("HTTP_SERVERS", "$HOME_NET")
            .address("SMTP_SERVERS", "$HOME_NET")
            .address("DNS_SERVERS", "$HOME_NET")
            .address("SQL_SERVERS", "$HOME_NET")
            .port("HTTP_PORTS", "80")
            .port("SHELLCODE_PORTS", "!80")
            .port("ORACLE_PORTS", "1521")
            .port("SSH_PORTS", "22")
            .port("FILE_DATA_PORTS", "[$HTTP_PORTS,110,143]"),
        classifications: Classifications::read(CLASSES).expect("ET Open's classes"),
    }
}

/// One run.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let context = context();
    let reading = rules(&text, &context);
    // A line ends as a place counts it: a line feed, a carriage return
    // and a line feed, or a carriage return alone.
    let bytes = text.as_bytes();
    let breaks = bytes
        .iter()
        .enumerate()
        .filter(|(at, byte)| {
            **byte == b'\n' || (**byte == b'\r' && bytes.get(at + 1) != Some(&b'\n'))
        })
        .count();
    let lines = u64::try_from(breaks).expect("a count") + 1;
    for refusal in &reading.refusals {
        assert!((1..=lines).contains(&refusal.at.line()), "{refusal}");
    }
    for carried in &reading.rules {
        assert!((1..=lines).contains(&carried.at.line()));
        let written = carried.rule.to_string();
        assert_eq!(
            Rule::read(&written, &context).as_ref(),
            Ok(&carried.rule),
            "{written}"
        );
    }
    for refused in [
        Classifications::read(&text).err(),
        References::read(&text).err(),
    ]
    .into_iter()
    .flatten()
    {
        assert!((1..=lines).contains(&refused.at.line()), "{refused}");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
