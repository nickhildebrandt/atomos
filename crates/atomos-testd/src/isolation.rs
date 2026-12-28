// SPDX-License-Identifier: Apache-2.0

//! Whether the machine says an isolation leak (research network-isolation
//! §6.5, roadmap M5.74): `isolation-leak-said <network> <provider>`, asked
//! of the machine itself, of a network it is a client of whose provider
//! keeps its clients apart.
//!
//! A device that reaches the machine directly there leaves an entry in the
//! machine's neighbour table under its own hardware address, as a frame of
//! its own reached the machine past the provider. The daemon writes such an
//! entry itself -- [`PEER`] under [`PEER_HARDWARE`], stale, as the kernel
//! holds a neighbour that asked for the machine's address -- since no device
//! on the test's wire is bound to reach the machine before the claim is
//! asked, and has the provider's own address resolved, by an empty datagram
//! to its discard port, which the rule judges every other entry by -- empty,
//! so that it says nothing in the clear for the capture of what the machine
//! sends to hold against it (`traffic:encrypted`). Then it reads
//! the journal of the observer's present run -- its unit's lines this boot
//! of its main process, which goes on, never of the run's invocation, which
//! a stream journald takes up once a run has ended does not carry (decision
//! 0256 §1) -- for the catalogue's `isolation-leak` naming the network: said in this run,
//! for this peer or any other -- one finding for a network however many
//! devices prove it (Q-338) -- and explained by `journalctl --catalog` with
//! the catalogue's subject, which the image's compiled catalogue alone
//! gives it (decision 0256), the claim holds, and the entry is taken away
//! again. The observer reads the table at the kernel's announcement, within
//! a second, so the claim waits for its word -- its run's `isolation-leak`
//! of the network after the entry was written -- [`SAID_WITHIN`] at most,
//! rather than reading once and leaving the rest to the daemon's next pass
//! ([`crate::settling`]), which held it only as it asked again (QA's
//! protection matrix on 1e482aeb1c7). A claim that fails leaves the entry,
//! and the machine's finding open, beside the failure it says.

use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

use atomos_hardware_address::HardwareAddress;
use atomos_journal::identity::{self, Read};
use atomos_journal::message::node::{is_isolation_leak, isolation_leak_id, isolation_leak_subject};

use crate::answer::{Answer, PATIENCE, output_within, shorten};
use crate::journal::{self, JOURNALCTL, Line};

/// The observer's unit.
pub(crate) const UNIT: &str = "atomos-node-isolation.service";

/// The peer the daemon writes: of TEST-NET-1 (RFC 5737), which no device on
/// any network holds.
pub(crate) const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 74);

/// Its hardware address: locally administered and unicast, which no card
/// was made with.
pub(crate) const PEER_HARDWARE: HardwareAddress =
    HardwareAddress([0x02, 0x00, 0x5e, 0x00, 0x53, 0x4a]);

/// How long the claim waits for the observer's word once the entry is
/// written: the observer reads the table at the kernel's announcement,
/// within a second, and says what it found at once.
const SAID_WITHIN: Duration = Duration::from_secs(5);

/// The answer to a claim of the isolation leak, or none for a claim of
/// another kind.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    Some(match (kind, fields) {
        ("isolation-leak-said", [network, provider]) => said(network, provider),
        ("isolation-leak-said", _) => Answer::Failed(format!(
            "isolation-leak-said takes a network and its provider's address, not {fields:?}"
        )),
        _ => return None,
    })
}

/// Whether the observer, running, said the leak of `network` in its run,
/// with a peer written where it reaches the machine directly.
fn said(network: &str, provider: &str) -> Answer {
    let process = match running() {
        Ok(process) => process,
        Err(unanswered) => return unanswered,
    };
    if let Err(why) = resolved(provider) {
        return Answer::Failed(why);
    }
    let peer = PEER.to_string();
    let peer_hardware = PEER_HARDWARE.to_string();
    let before = match journal::cursor(JOURNALCTL, PATIENCE) {
        Ok(cursor) => cursor,
        Err(why) => return Answer::Failed(why),
    };
    if let Err(why) = run(&[
        "ip",
        "neigh",
        "replace",
        &peer,
        "lladdr",
        &peer_hardware,
        "nud",
        "stale",
        "dev",
        network,
    ]) {
        return Answer::Failed(why);
    }
    // Its verdict, the catalogue's `isolation-leak` of the network, or
    // none within the wait: the entries read after say which, so the
    // wait's own answer is not needed.
    let _ = journal::says(
        JOURNALCTL,
        &[
            "--quiet",
            "--boot",
            "--output=cat",
            &format!("--after-cursor={before}"),
            &format!("MESSAGE_ID={}", isolation_leak_id()),
            &format!("ATOMOS_NETWORK={network}"),
            &format!("_SYSTEMD_UNIT={UNIT}"),
            &format!("_PID={process}"),
        ],
        &Line::Holding(Vec::new()),
        SAID_WITHIN,
        PATIENCE,
    );
    let found = match leaks_said(&process, network) {
        Ok(found) => found,
        Err(why) => return Answer::Failed(why),
    };
    let Some(first) = found.first() else {
        return Answer::Failed(format!(
            "{UNIT} said no isolation-leak of {network} in its run, its process {process}, with \
             {peer} written there under {PEER_HARDWARE}: {}",
            table(network)
        ));
    };
    let explained = match journal(&process, network, &["--catalog", "--output=short"]) {
        Ok(explained) => explained,
        Err(why) => return Answer::Failed(why),
    };
    if !explains(&explained) {
        return Answer::Failed(format!(
            "said ({}), but journalctl --catalog explains it without {:?}: {}",
            shorten(first),
            isolation_leak_subject(),
            shorten(explained.trim())
        ));
    }
    if let Err(why) = run(&["ip", "neigh", "del", &peer, "dev", network]) {
        return Answer::Failed(format!("said ({}), and {why}", shorten(first)));
    }
    // The evidence: the entry the observer said.
    Answer::Ok(crate::answer::value(first))
}

/// The observer's present run: its main process, where it is active and
/// the process runs -- else a stopped unit (M3.226), or why systemd was not
/// asked.
fn running() -> Result<String, Answer> {
    let shown = run(&[
        "systemctl",
        "show",
        "--property=ActiveState",
        "--property=MainPID",
        UNIT,
    ])
    .map_err(Answer::Failed)?;
    process_of(&shown)
        .ok_or_else(|| Answer::Stopped(format!("{UNIT} is not running: {}", shown.trim())))
}

/// The main process `systemctl show` names, where it says the unit is
/// active and names one: `MainPID` 0 is none.
fn process_of(shown: &str) -> Option<String> {
    let mut active = false;
    let mut process = None;
    for line in shown.lines() {
        match line.split_once('=') {
            Some(("ActiveState", "active")) => active = true,
            Some(("MainPID", pid)) if pid.parse::<u32>().is_ok_and(|pid| pid > 0) => {
                process = Some(pid.to_owned());
            }
            _ => {}
        }
    }
    process.filter(|_| active)
}

/// The provider's address resolved: an empty datagram sent to its discard
/// port, which the kernel resolves the address for first, and which the
/// provider drops.
fn resolved(provider: &str) -> Result<(), String> {
    let address: Ipv4Addr = provider
        .parse()
        .map_err(|_| format!("{provider:?} is no IPv4 address"))?;
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|error| {
        format!(
            "a socket to reach {provider}: {}",
            atomos_error::said(&error)
        )
    })?;
    socket.send_to(&[], (address, 9)).map_err(|error| {
        format!(
            "an empty datagram to {provider}: {}",
            atomos_error::said(&error)
        )
    })?;
    Ok(())
}

/// The entries of the catalogue's `isolation-leak` naming `network` that
/// the observer's present run, its main process `process`, said, their texts: each entry's message
/// found by the journal's one function ([`atomos_journal::identity`]), by
/// its `MESSAGE_ID` or by the name at the head of its text.
fn leaks_said(process: &str, network: &str) -> Result<Vec<String>, String> {
    journal(
        process,
        network,
        &[
            "--output=json",
            "--output-fields=MESSAGE,MESSAGE_ID,SYSLOG_IDENTIFIER",
        ],
    )?
    .lines()
    .filter(|line| !line.trim().is_empty())
    .map(|line| {
        atomos_json::from_str::<atomos_json::Value>(line).map_err(|error| {
            format!(
                "journalctl wrote no JSON: {}: {}",
                atomos_error::said(&error),
                shorten(line)
            )
        })
    })
    .filter_map(|entry| entry.map(|entry| leak(&entry)).transpose())
    .collect()
}

/// The text of `entry`, a line of `journalctl --output=json`, where it is
/// an instance of `isolation-leak` ([`atomos_journal::identity`]).
fn leak(entry: &atomos_json::Value) -> Option<String> {
    let field = |name: &str| entry.get(name).and_then(atomos_json::Value::as_str);
    let found = identity::identity(&Read {
        id: field("MESSAGE_ID"),
        identifier: field("SYSLOG_IDENTIFIER"),
        text: field("MESSAGE").unwrap_or_default(),
    })?;
    is_isolation_leak(found.message).then(|| found.text.to_owned())
}

/// What `journalctl`, with `shown` saying how, prints of the entries naming
/// `network` that the observer's present run said, this boot's of its unit
/// and its main process `process`: which are the catalogue's
/// `isolation-leak` its reader judges ([`leak`]), the field they name the
/// network by being the entry's own. The run goes on, so journald finds its
/// unit in the process as it reads each line, which says it natively.
fn journal(process: &str, network: &str, shown: &[&str]) -> Result<String, String> {
    let named = format!("ATOMOS_NETWORK={network}");
    let unit = format!("_SYSTEMD_UNIT={UNIT}");
    let run = format!("_PID={process}");
    let mut argv = vec!["journalctl", "--quiet", "--boot"];
    argv.extend_from_slice(shown);
    argv.extend([named.as_str(), unit.as_str(), run.as_str()]);
    let ran = output_within(&argv, PATIENCE)?;
    if !ran.worked || !ran.whole {
        return Err(format!(
            "{} could not be read whole: {}",
            argv.join(" "),
            shorten(ran.said.trim())
        ));
    }
    Ok(ran.printed)
}

/// Whether `journalctl --catalog` printed the catalogue's explanation of
/// the isolation leak: its subject, on a line of an explanation, which
/// journalctl writes from the compiled catalogue, never from the entry, and
/// begins with two light shades, or two dashes where it may not write them
/// (systemd's `print_catalog`).
fn explains(printed: &str) -> bool {
    let subject = isolation_leak_subject();
    printed.lines().any(|line| {
        ["\u{2591}\u{2591} ", "-- "]
            .iter()
            .any(|shade| line.strip_prefix(shade) == Some(subject.as_str()))
    })
}

/// What the neighbour table holds on `network`, for a failure to show.
fn table(network: &str) -> String {
    run(&["ip", "neigh", "show", "dev", network]).map_or_else(
        |why| why,
        |shown| format!("the table holds {}", shorten(shown.trim())),
    )
}

/// `argv` run, its output where it worked.
fn run(argv: &[&str]) -> Result<String, String> {
    let ran = output_within(argv, PATIENCE)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!(
            "{} exited with {}: {}",
            argv.join(" "),
            ran.status(),
            shorten(ran.said.trim())
        ))
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::message::node::ISOLATION_LEAK;

    use super::{PEER, PEER_HARDWARE, UNIT, about, explains, leak, process_of};
    use crate::answer::Answer;

    /// Verifies: the observer's run is the main process of an active unit,
    /// and none where it is not active or names none. Technique: partition
    /// over systemd's states. Oracle: `systemctl show`'s properties.
    #[test]
    fn the_observer_s_run_is_an_active_unit_s_main_process() {
        assert_eq!(
            process_of("ActiveState=active\nMainPID=812\n"),
            Some("812".to_owned())
        );
        for shown in [
            "ActiveState=inactive\nMainPID=812\n",
            "ActiveState=active\nMainPID=0\n",
            "ActiveState=active\nMainPID=\n",
            "ActiveState=active\nMainPID=x\n",
            "ActiveState=failed\n",
            "",
        ] {
            assert_eq!(process_of(shown), None, "{shown:?}");
        }
    }

    /// Verifies: the claim's kind is this module's, its fields a network
    /// and an address, and no other kind is. Technique: partition over
    /// kinds and field counts. Oracle: docs/boot/testd.md's table.
    #[test]
    fn the_claim_takes_a_network_and_its_provider_s_address() {
        assert!(about("journal", &["u.service"]).is_none());
        assert!(matches!(
            about("isolation-leak-said", &["lan"]),
            Some(Answer::Failed(why)) if why.contains("a network and its provider's address")
        ));
        assert_eq!(UNIT, atomos_config::schema::networks::OBSERVER_UNIT);
    }

    /// Verifies: the peer written is no device's: an address of TEST-NET-1
    /// and a locally administered unicast hardware address. Technique:
    /// boundary over the address's block and the address's two bits.
    /// Oracle: RFC 5737; IEEE 802's U/L and I/G bits.
    #[test]
    fn the_peer_written_is_no_device_s() {
        assert_eq!(PEER.octets()[..3], [192, 0, 2]);
        let [first, ..] = PEER_HARDWARE.0;
        assert_eq!(PEER_HARDWARE.to_string(), "02:00:5e:00:53:4a");
        assert_eq!(first & 0b10, 0b10, "locally administered");
        assert_eq!(first & 0b1, 0, "unicast");
    }

    /// Verifies: the claim holds only where journalctl explained the leak
    /// from the catalogue -- its subject on a line of an explanation, in
    /// either of the shades journalctl writes -- and not on the entry
    /// alone, on another message's subject, or on the subject inside the
    /// entry's own text. Technique: partition over what journalctl prints.
    /// Oracle: the catalogue's subject as roadmap M5.74's review names it
    /// and systemd's `print_catalog`.
    #[test]
    fn the_leak_is_explained_only_by_the_catalogue_s_subject() {
        let entry = "Dec 25 10:00:00 files atomos-node[812]: isolation leak on lan";
        let subject = "Subject: A device reaches this machine directly on a network kept apart";
        for shade in ["\u{2591}\u{2591} ", "-- "] {
            let explained = format!("{entry}\n{shade}{subject}\n{shade}Defined-By: atomos\n");
            assert!(explains(&explained), "{explained}");
        }
        for printed in [
            String::new(),
            format!("{entry}\n"),
            format!(
                "{entry}\n-- Subject: No device reaches this machine directly on a network kept \
                 apart\n"
            ),
            format!("{entry} {subject}\n"),
        ] {
            assert!(!explains(&printed), "{printed}");
        }
    }

    /// Requirement (decision 0256 as amended 2026-12-27): an entry is the
    /// leak's where the journal's one function finds it an instance of
    /// `isolation-leak` -- by its `MESSAGE_ID`, or by the name the observer
    /// wrote at the head of its text -- and its text is the leak's without
    /// that name; another message's entry, and a foreign program's
    /// bracketed text, are not. Technique: partition of the form by the
    /// sayer. Oracle: the catalogue, through `atomos_journal::identity`.
    #[test]
    fn a_leak_is_found_by_its_field_or_by_the_observer_s_text() {
        let id = atomos_journal::message::id(&ISOLATION_LEAK);
        let entry =
            |fields: &str| -> atomos_json::Value { atomos_json::from_str(fields).expect("JSON") };
        assert_eq!(
            leak(&entry(&format!(
                r#"{{"MESSAGE":"lan: 02:00:5e:00:53:4a reaches it","MESSAGE_ID":"{id}","SYSLOG_IDENTIFIER":"atomos-node"}}"#
            ))),
            Some("lan: 02:00:5e:00:53:4a reaches it".to_owned())
        );
        assert_eq!(
            leak(&entry(
                r#"{"MESSAGE":"[isolation-leak] lan: 02:00:5e:00:53:4a reaches it","SYSLOG_IDENTIFIER":"atomos-node"}"#
            )),
            Some("lan: 02:00:5e:00:53:4a reaches it".to_owned())
        );
        for other in [
            r#"{"MESSAGE":"[isolation-leak] lan","SYSLOG_IDENTIFIER":"dnsmasq"}"#,
            r#"{"MESSAGE":"[entries-left-out] 3 left out","SYSLOG_IDENTIFIER":"atomos-node"}"#,
            r#"{"MESSAGE":"isolation leak on lan","SYSLOG_IDENTIFIER":"atomos-node"}"#,
        ] {
            assert_eq!(leak(&entry(other)), None, "{other}");
        }
    }
}
