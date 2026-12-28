// SPDX-License-Identifier: Apache-2.0

//! A measurement of foldtrainn's (2026-12-28), never landed: a quick series
//! of logins to one machine through slirp, each timed, every SYN to port 22
//! traced through the machine's firewall (`nft monitor trace` from a table
//! of its own ahead of every other) and captured on its card as slirp hands
//! it over (the card's pcap), sshd's listener and limits read beside them.

use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atomos_testkit::qemu::workspace;

use crate::acceptance::login::{a_machine_to_log_in_to, logged_in_as};

/// How many logins the series makes at most.
const LOGINS: usize = 60;

/// The seconds since the epoch, as the pcap and the journal say them.
fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |since| since.as_secs_f64())
}

/// `script` run by root, printed with its status.
fn as_root(port: u16, root: &Path, what: &str, script: &str) -> String {
    let (ran, said) = logged_in_as("root", port, root, script);
    println!("PROOF {what} (ran: {ran}):\n{said}\nPROOF end of {what}");
    said
}

/// Every TCP segment to or from port 22 in the pcap file `file` with its
/// SYN flag set: its time, its direction and its ports, its flags.
fn syns(file: &Path) -> Vec<String> {
    let Ok(bytes) = std::fs::read(file) else {
        return vec![format!("no capture at {}", file.display())];
    };
    let mut said = Vec::new();
    let mut at = 24;
    while at + 16 <= bytes.len() {
        let word = |from: usize| {
            u32::from_le_bytes([
                bytes[from],
                bytes[from + 1],
                bytes[from + 2],
                bytes[from + 3],
            ])
        };
        let (seconds, micros, kept) = (word(at), word(at + 4), word(at + 8) as usize);
        let frame = &bytes[at + 16..(at + 16 + kept).min(bytes.len())];
        at += 16 + kept;
        if frame.len() < 14 + 20 || frame[12..14] != [0x08, 0x00] || frame[14 + 9] != 6 {
            continue;
        }
        let header = usize::from(frame[14] & 0x0f) * 4;
        let tcp = &frame[14 + header..];
        if tcp.len() < 14 {
            continue;
        }
        let (from, to) = (
            u16::from_be_bytes([tcp[0], tcp[1]]),
            u16::from_be_bytes([tcp[2], tcp[3]]),
        );
        let flags = tcp[13];
        if (from == 22 || to == 22) && flags & 0x02 != 0 {
            said.push(format!(
                "{seconds}.{micros:06} {}.{}.{}.{}:{from} -> {}.{}.{}.{}:{to} flags {flags:#04x}",
                frame[26],
                frame[27],
                frame[28],
                frame[29],
                frame[30],
                frame[31],
                frame[32],
                frame[33]
            ));
        }
    }
    said
}

#[test]
#[ignore = "a measurement of foldtrainn's, 2026-12-28, never landed"]
fn a_quick_series_of_logins_is_traced_through_the_firewall() {
    let at = workspace();
    let (_machine, port, key) = a_machine_to_log_in_to(&at);
    let root = at.join("keys/ssh-root");
    as_root(port, &root, "ruleset", "nft -a list ruleset");
    as_root(
        port,
        &root,
        "sshd limits",
        "sshd -T | grep -iE '^(maxstartups|persourcepenalties|persourcemaxstartups|loginGraceTime) '; ss -ltn",
    );
    as_root(
        port,
        &root,
        "trace laid",
        "nft add table inet proof && \
         nft add chain inet proof trace '{ type filter hook prerouting priority -400; }' && \
         nft add rule inet proof trace tcp dport 22 tcp flags syn counter meta nftrace set 1 && \
         systemd-run --unit=proof-trace nft monitor trace && sleep 1 && \
         systemctl is-active proof-trace",
    );
    series(port, &key, "rest");
    as_root(
        port,
        &root,
        "busy laid",
        "systemd-run --unit=proof-busy sh -c 'while :; do dd if=/dev/urandom of=/var/tmp/proof-busy bs=1M count=32 oflag=direct status=none; done' && \
         sleep 2 && systemctl is-active proof-busy",
    );
    series(port, &key, "busy");
    as_root(
        port,
        &root,
        "busy ended",
        "systemctl stop proof-busy; rm -f /var/tmp/proof-busy",
    );
    as_root(
        port,
        &root,
        "after",
        "sleep 2; nft list table inet proof; nft list sets; nft list set inet atomos atomos_new 2>&1 | head -20; \
         ss -ltn; journalctl --sync; \
         journalctl -b -q --no-pager -o short-unix SYSLOG_IDENTIFIER=sshd-session | grep -E 'Connection from|srclimit|penalt|drop|MaxStartups'; \
         journalctl -b -q --no-pager -o short-unix SYSLOG_IDENTIFIER=sshd | tail -20; \
         journalctl -b -q --no-pager -o short-unix -u proof-trace | grep -vE '^$' | tail -400",
    );
    println!("PROOF pcap SYNs on the card:");
    let mut first: std::collections::BTreeMap<String, f64> = std::collections::BTreeMap::new();
    for syn in syns(&at.join("card.pcap")) {
        println!("PROOF syn {syn}");
        let words: Vec<&str> = syn.split_whitespace().collect();
        if let [time, from, "->", to, "flags", "0x02"] = words.as_slice()
            && to.ends_with(":22")
            && let Ok(time) = time.parse::<f64>()
        {
            match first.get(*from) {
                Some(began) => println!("PROOF repeat {from} after {:.3} s", time - began),
                None => {
                    first.insert((*from).to_owned(), time);
                }
            }
        }
    }
}

/// A quick series of `LOGINS` logins of ada's, each timed, `what` naming it.
fn series(port: u16, key: &Path, what: &str) {
    let mut slow = 0;
    for login in 1..=LOGINS {
        let (began, clock) = (now(), Instant::now());
        let (ran, said) = logged_in_as("ada", port, key, "true");
        let took = clock.elapsed();
        println!(
            "PROOF {what} login {login} began {began:.3} took {:.3} s ran {ran}{}",
            took.as_secs_f64(),
            if ran {
                String::new()
            } else {
                format!(": {said}")
            }
        );
        if took > Duration::from_secs(4) {
            slow += 1;
        }
        if took > Duration::from_secs(10) {
            break;
        }
    }
    println!("PROOF {what}: {slow} login(s) over 4 s");
}
