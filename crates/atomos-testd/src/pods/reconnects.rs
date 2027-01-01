// SPDX-License-Identifier: Apache-2.0

//! The connections a member of a cluster begins to the API servers' port,
//! 6443, and those that arrive at its own, counted over a while its line
//! says (`reconnects start`, then `reconnects read <seconds>`): what the
//! disturbances that stop another member, restart this one's k3s and
//! reboot it read -- a measurement, said and judged by nobody
//! (`atomos_config::openings::MEMBER_RECONNECTS`, the block podbridge).
//!
//! Counted in a table of nftables' of the daemon's own, `ip
//! atomos_test_reconnects`, at a priority before every hook of the
//! machine's own firewall (-500; its earliest is -450), on every card but
//! loopback: every SYN without ACK to port 6443 the member sends (`output`)
//! and every one that arrives for an address of its own (`prerouting`, `fib
//! daddr type local`), so that one a hook of the firewall drops is counted
//! too. A retransmitted SYN is counted as often as it is sent, as another
//! member's admission counts it: the connection is new to its conntrack
//! until it is answered. Each SYN is counted by the address at the other
//! end and the second it was counted in (`meta hour`), in a set whose
//! elements count, and each connection once, by that address and its
//! source port, in a set of them; read as nft writes the table in JSON, and
//! the table taken away, at the end.

use std::collections::BTreeMap;
use std::time::Duration;

use atomos_json::Value;

/// The program the table is laid, read and taken away by.
const NFT: &str = "/usr/sbin/nft";

/// The daemon's table, of the family `ip`.
const TABLE: &str = "atomos_test_reconnects";

/// The daemon's own table: begun again from none, it counts every SYN to an
/// API server's port that the member sends and that arrives for it.
const COUNTING: &str = "add table ip atomos_test_reconnects\n\
delete table ip atomos_test_reconnects\n\
table ip atomos_test_reconnects {\n\
\tset sent {\n\
\t\ttypeof ip daddr . meta hour\n\
\t\tsize 65535\n\
\t\tflags dynamic\n\
\t}\n\
\tset sent_connections {\n\
\t\ttypeof ip daddr . tcp sport\n\
\t\tsize 65535\n\
\t\tflags dynamic\n\
\t}\n\
\tset received {\n\
\t\ttypeof ip saddr . meta hour\n\
\t\tsize 65535\n\
\t\tflags dynamic\n\
\t}\n\
\tset received_connections {\n\
\t\ttypeof ip saddr . tcp sport\n\
\t\tsize 65535\n\
\t\tflags dynamic\n\
\t}\n\
\tchain sending {\n\
\t\ttype filter hook output priority -500; policy accept;\n\
\t\toifname != \"lo\" tcp dport 6443 tcp flags & (syn | ack) == syn counter \
update @sent { ip daddr . meta hour counter } update @sent_connections { ip daddr . tcp sport }\n\
\t}\n\
\tchain arriving {\n\
\t\ttype filter hook prerouting priority -500; policy accept;\n\
\t\tiifname != \"lo\" tcp dport 6443 tcp flags & (syn | ack) == syn fib daddr type local \
counter update @received { ip saddr . meta hour counter } update @received_connections \
{ ip saddr . tcp sport }\n\
\t}\n\
}\n";

/// How long nft is given each time.
const PATIENCE: Duration = Duration::from_secs(30);

/// The seconds of a day, which `meta hour` counts from midnight.
const DAY: u32 = 86_400;

/// How many seconds one after another the busiest stretch of SYNs is
/// counted over, beside the busiest second.
const STRETCH: u32 = 10;

/// What the line asks of the count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reconnects {
    /// `reconnects start`: the count begun, from none.
    Start,
    /// `reconnects read <seconds>`: the count read and taken away, said as
    /// made over that many seconds.
    Read(u64),
}

impl Reconnects {
    /// What `words`, the line's after `reconnects`, ask, if anything.
    pub(crate) fn asked(words: &str) -> Option<Self> {
        match words.split_once(' ') {
            None if words == "start" => Some(Self::Start),
            Some(("read", seconds)) => seconds.parse().ok().map(Self::Read),
            _ => None,
        }
    }
}

/// Which way the SYNs counted went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// Sent by the member, at the output hook.
    Sent,
    /// Arrived for the member, at the prerouting hook.
    Received,
}

impl Way {
    /// Both, in the order they are said.
    const BOTH: [Self; 2] = [Self::Sent, Self::Received];

    /// The table's chain that counts them all.
    const fn chain(self) -> &'static str {
        match self {
            Self::Sent => "sending",
            Self::Received => "arriving",
        }
    }

    /// The table's set that counts them by address and second.
    const fn by_second(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Received => "received",
        }
    }

    /// The table's set of their connections, by address and source port.
    const fn connections(self) -> &'static str {
        match self {
            Self::Sent => "sent_connections",
            Self::Received => "received_connections",
        }
    }

    /// Its SYNs of `address`, the other end, as a line says them -- or of
    /// every address, where none is named.
    fn said(self, address: Option<&str>) -> String {
        match (self, address) {
            (Self::Sent, Some(address)) => format!("SYNs sent to {address}:6443"),
            (Self::Sent, None) => "SYNs sent to port 6443 of any address".to_owned(),
            (Self::Received, Some(address)) => format!("SYNs received at port 6443 from {address}"),
            (Self::Received, None) => "SYNs received at port 6443 from any address".to_owned(),
        }
    }
}

/// What was counted of one address at the other end, one way.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Counted {
    /// Each second of the day SYNs were counted in, and how many.
    by_second: Vec<(u32, u64)>,
    /// How many connections those SYNs were of.
    connections: u64,
}

/// What runs nft: its arguments and what it reads, to what it printed, or
/// why it failed.
pub(crate) type Run<'r> = &'r dyn Fn(&[&str], Option<&[u8]>) -> Result<String, String>;

/// nft run on the machine.
///
/// # Errors
///
/// Where it could not be run, or failed: how, and what it said.
pub(crate) fn nft(arguments: &[&str], input: Option<&[u8]>) -> Result<String, String> {
    let argv: Vec<&str> = std::iter::once(NFT)
        .chain(arguments.iter().copied())
        .collect();
    let ran = crate::answer::ran_fed(&argv, (&[], input), PATIENCE)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!("{} {}", ran.status(), ran.said.trim()))
    }
}

/// The lines the daemon says for `asked`, nft run by `run`: at `start`,
/// `TESTD reconnects start` once the table counts, or after a tab why it
/// does not; at `read`, each count first -- each way, a line for each
/// address at the other end, its SYNs, the connections they were of, and
/// the most in a second and in ten seconds, and one line for every address
/// (docs/boot/testd.md) -- then `TESTD reconnects read`, or after a tab
/// why nothing was read. The table is taken away once read, whatever came
/// of the read.
pub(crate) fn answered(asked: Reconnects, run: Run<'_>) -> Vec<String> {
    match asked {
        Reconnects::Start => vec![match run(&["-f", "-"], Some(COUNTING.as_bytes())) {
            Ok(_) => "TESTD reconnects start".to_owned(),
            Err(why) => format!("TESTD reconnects start\t{why}"),
        }],
        Reconnects::Read(seconds) => {
            let listed = run(&["-j", "list", "table", "ip", TABLE], None);
            let taken = run(&["delete", "table", "ip", TABLE], None);
            match listed.and_then(|listed| counts(&listed)) {
                Ok(counted) => {
                    let mut lines = said(&counted, seconds);
                    lines.push(match taken {
                        Ok(_) => "TESTD reconnects read".to_owned(),
                        Err(why) => format!("TESTD reconnects read\tthe table kept: {why}"),
                    });
                    lines
                }
                Err(why) => vec![format!("TESTD reconnects read\t{why}")],
            }
        }
    }
}

/// What each way counted, as [`counts`] read it.
type Ways = Vec<(Way, u64, BTreeMap<String, Counted>)>;

/// The lines `counted` is said in, over `seconds`.
fn said(counted: &Ways, seconds: u64) -> Vec<String> {
    let mut lines = Vec::new();
    for (way, all, by_address) in counted {
        for (address, counted) in by_address {
            let syns: u64 = counted.by_second.iter().map(|(_, count)| count).sum();
            let (second, stretch) = busiest(&counted.by_second);
            lines.push(format!(
                "TESTD podbridge: {} within {seconds} s: {syns}, of {} connections; at most \
                 {second} in a second, {stretch} in ten seconds",
                way.said(Some(address)),
                counted.connections
            ));
        }
        lines.push(format!(
            "TESTD podbridge: {} within {seconds} s: {all}",
            way.said(None)
        ));
    }
    lines
}

/// Each way's count in `listed`, the table as `nft -j` lists it: the
/// chain's counter of them all, and by each address at the other end its
/// SYNs by second and its connections.
///
/// # Errors
///
/// A listing that is no JSON, or holds no counter of a way's chain, or an
/// element of a set that is not of the form the table counts in.
fn counts(listed: &str) -> Result<Ways, String> {
    let listed: Value = atomos_json::from_str(listed)
        .map_err(|error| format!("nft's listing: {}", atomos_error::said(&error)))?;
    let entries = listed
        .get("nftables")
        .and_then(Value::as_array)
        .map_or_default(Vec::as_slice);
    Way::BOTH
        .into_iter()
        .map(|way| {
            let all = entries
                .iter()
                .filter_map(|entry| entry.get("rule"))
                .filter(|rule| rule.get("chain").and_then(Value::as_str) == Some(way.chain()))
                .flat_map(|rule| {
                    rule.get("expr")
                        .and_then(Value::as_array)
                        .map_or_default(Vec::as_slice)
                })
                .find_map(|expression| expression.get("counter")?.get("packets")?.as_u64())
                .ok_or_else(|| format!("no count of the chain {} in the table", way.chain()))?;
            let mut by_address: BTreeMap<String, Counted> = BTreeMap::new();
            for element in elements(entries, way.by_second()) {
                let (address, second, count) = counted_second(element)?;
                by_address
                    .entry(address)
                    .or_default()
                    .by_second
                    .push((second, count));
            }
            for element in elements(entries, way.connections()) {
                let (address, _) = pair(element)?;
                by_address.entry(address).or_default().connections += 1;
            }
            Ok((way, all, by_address))
        })
        .collect()
}

/// The elements of the set `name` among `entries`: none where it has none.
fn elements<'v>(entries: &'v [Value], name: &str) -> &'v [Value] {
    entries
        .iter()
        .filter_map(|entry| entry.get("set"))
        .find(|set| set.get("name").and_then(Value::as_str) == Some(name))
        .and_then(|set| set.get("elem"))
        .and_then(Value::as_array)
        .map_or_default(Vec::as_slice)
}

/// The two parts of an element's key -- an address, and what it is joined
/// to -- as nft writes a concatenation, alone or with the element's own
/// statements beside it (`{"elem": {"val": ...}}`).
fn pair(element: &Value) -> Result<(String, &Value), String> {
    let key = element
        .get("elem")
        .and_then(|element| element.get("val"))
        .unwrap_or(element);
    match key
        .get("concat")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
    {
        Some([address, joined]) => address
            .as_str()
            .map(|address| (address.to_owned(), joined))
            .ok_or_else(|| format!("an element of no address: {element}")),
        _ => Err(format!(
            "an element of no address and second or port: {element}"
        )),
    }
}

/// An element of a set by address and second: the address, the second of
/// the day, and its counter's packets.
fn counted_second(element: &Value) -> Result<(String, u32, u64), String> {
    let (address, hour) = pair(element)?;
    let second = hour
        .as_str()
        .and_then(second_of_day)
        .ok_or_else(|| format!("an element of no second of the day: {element}"))?;
    let count = element
        .get("elem")
        .and_then(|element| element.get("counter"))
        .and_then(|counter| counter.get("packets"))
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("an element with no count: {element}"))?;
    Ok((address, second, count))
}

/// The second of the day `hour` names, as nft writes a `meta hour`:
/// `HH:MM`, and `:SS` after it where the seconds are not nought.
fn second_of_day(hour: &str) -> Option<u32> {
    let mut parts = hour.split(':').map(|part| {
        if part.len() == 2 && part.bytes().all(|byte| byte.is_ascii_digit()) {
            part.parse::<u32>().ok()
        } else {
            None
        }
    });
    let (hours, minutes) = (parts.next()??, parts.next()??);
    let seconds = parts.next().unwrap_or(Some(0))?;
    (parts.next().is_none() && hours < 24 && minutes < 60 && seconds < 60)
        .then_some(hours * 3600 + minutes * 60 + seconds)
}

/// The most SYNs `by_second` -- each second of the day with its count --
/// holds in one second, and in any [`STRETCH`] seconds one after another:
/// a count that passes midnight read on into the next day.
fn busiest(by_second: &[(u32, u64)]) -> (u64, u64) {
    let passes_midnight = by_second.iter().any(|(second, _)| *second < DAY / 2)
        && by_second.iter().any(|(second, _)| *second >= DAY / 2)
        && by_second
            .iter()
            .map(|(second, _)| second)
            .max()
            .zip(by_second.iter().map(|(second, _)| second).min())
            .is_some_and(|(last, first)| last - first > DAY / 2);
    let mut seconds: Vec<(u32, u64)> = by_second
        .iter()
        .map(|&(second, count)| {
            if passes_midnight && second < DAY / 2 {
                (second + DAY, count)
            } else {
                (second, count)
            }
        })
        .collect();
    seconds.sort_unstable();
    let most = seconds.iter().map(|(_, count)| *count).max().unwrap_or(0);
    let (mut stretch, mut held, mut first) = (0, 0, 0);
    for &(second, count) in &seconds {
        held += count;
        while seconds
            .get(first)
            .is_some_and(|(earliest, _)| second - earliest >= STRETCH)
        {
            held -= seconds.get(first).map_or(0, |(_, count)| *count);
            first += 1;
        }
        stretch = stretch.max(held);
    }
    (most, stretch)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::{COUNTING, Reconnects, answered, busiest, nft, second_of_day};

    /// What nft 1.1.3 printed of the table (`nft -j list table ip
    /// atomos_test_reconnects`) in two network namespaces of a build
    /// machine, joined by a pair of virtual cards: SYNs sent to 10.9.8.2,
    /// which refused, and 10.9.8.9, which nobody holds, and two received
    /// from 10.9.8.2 -- one to 127.0.0.1 on loopback counted by neither
    /// chain. Elements and counts only, the rules' matches cut.
    const LISTED: &str = r#"{"nftables": [{"metainfo": {"version": "1.1.3", "release_name": "Commodore Bullmoose #4", "json_schema_version": 1}}, {"table": {"family": "ip", "name": "atomos_test_reconnects", "handle": 4}}, {"chain": {"family": "ip", "table": "atomos_test_reconnects", "name": "sending", "handle": 1, "type": "filter", "hook": "output", "prio": -500, "policy": "accept"}}, {"set": {"family": "ip", "name": "sent", "table": "atomos_test_reconnects", "handle": 3, "size": 65535, "flags": ["dynamic"], "elem": [{"elem": {"val": {"concat": ["10.9.8.2", "20:32:12"]}, "counter": {"packets": 1, "bytes": 60}}}, {"elem": {"val": {"concat": ["10.9.8.9", "20:32:12"]}, "counter": {"packets": 1, "bytes": 60}}}]}}, {"set": {"family": "ip", "name": "sent_connections", "table": "atomos_test_reconnects", "handle": 4, "size": 65535, "flags": ["dynamic"], "elem": [{"concat": ["10.9.8.2", 38454]}, {"concat": ["10.9.8.9", 33980]}]}}, {"set": {"family": "ip", "name": "received", "table": "atomos_test_reconnects", "handle": 5, "size": 65535, "flags": ["dynamic"], "elem": [{"elem": {"val": {"concat": ["10.9.8.2", "20:32:15"]}, "counter": {"packets": 2, "bytes": 120}}}]}}, {"set": {"family": "ip", "name": "received_connections", "table": "atomos_test_reconnects", "handle": 6, "size": 65535, "flags": ["dynamic"], "elem": [{"concat": ["10.9.8.2", 59568]}, {"concat": ["10.9.8.2", 59578]}]}}, {"rule": {"family": "ip", "table": "atomos_test_reconnects", "chain": "sending", "handle": 7, "expr": [{"counter": {"packets": 2, "bytes": 120}}, {"set": {"op": "update", "set": "@sent", "stmt": [{"counter": null}]}}]}}, {"rule": {"family": "ip", "table": "atomos_test_reconnects", "chain": "arriving", "handle": 8, "expr": [{"counter": {"packets": 2, "bytes": 120}}, {"set": {"op": "update", "set": "@received", "stmt": [{"counter": null}]}}]}}]}"#;

    /// Verifies: M5.157. Technique: partition. Oracle: observation.
    ///
    /// nft run on the machine says what it printed where it ended well.
    /// Inputs: its version, which it says to any user. Decided by: nft(8).
    #[test]
    fn nft_that_ended_well_says_what_it_printed() {
        assert!(
            nft(&["--version"], None).is_ok_and(|said| said.starts_with("nftables v")),
            "its version"
        );
    }

    /// Verifies: M5.157. Technique: partition. Oracle: specification.
    /// Inputs: the line's words. Decided by: docs/boot/testd.md, "Asked on
    /// its line".
    #[test]
    fn the_line_asks_a_start_or_a_read_of_so_many_seconds() {
        assert_eq!(Reconnects::asked("start"), Some(Reconnects::Start));
        assert_eq!(Reconnects::asked("read 60"), Some(Reconnects::Read(60)));
        for not in ["", "start 1", "read", "read sixty", "stop"] {
            assert_eq!(Reconnects::asked(not), None, "{not}");
        }
    }

    /// Verifies: M5.157. Technique: state-transition. Oracle: reference.
    /// Inputs: the table's start and its read, nft by a stand-in answering
    /// what nft 1.1.3 printed on a build machine. Decided by: nft(8)'s JSON
    /// listing of a table (libnftables-json(5)): a rule's counter, a set's
    /// elements with theirs.
    #[test]
    fn the_count_is_begun_from_none_and_said_by_address_and_way_once_read() {
        let asked = RefCell::new(Vec::new());
        let run = |arguments: &[&str], input: Option<&[u8]>| -> Result<String, String> {
            asked.borrow_mut().push((
                arguments.join(" "),
                input.map(|input| String::from_utf8_lossy(input).into_owned()),
            ));
            Ok(if arguments.first() == Some(&"-j") {
                LISTED.to_owned()
            } else {
                String::new()
            })
        };
        assert_eq!(
            answered(Reconnects::Start, &run),
            ["TESTD reconnects start"]
        );
        assert_eq!(
            answered(Reconnects::Read(60), &run),
            [
                "TESTD podbridge: SYNs sent to 10.9.8.2:6443 within 60 s: 1, of 1 connections; \
                 at most 1 in a second, 1 in ten seconds",
                "TESTD podbridge: SYNs sent to 10.9.8.9:6443 within 60 s: 1, of 1 connections; \
                 at most 1 in a second, 1 in ten seconds",
                "TESTD podbridge: SYNs sent to port 6443 of any address within 60 s: 2",
                "TESTD podbridge: SYNs received at port 6443 from 10.9.8.2 within 60 s: 2, of 2 \
                 connections; at most 2 in a second, 2 in ten seconds",
                "TESTD podbridge: SYNs received at port 6443 from any address within 60 s: 2",
                "TESTD reconnects read",
            ]
        );
        assert_eq!(
            asked.into_inner(),
            [
                ("-f -".to_owned(), Some(COUNTING.to_owned())),
                ("-j list table ip atomos_test_reconnects".to_owned(), None),
                ("delete table ip atomos_test_reconnects".to_owned(), None),
            ]
        );
        assert!(COUNTING.starts_with(
            "add table ip atomos_test_reconnects\ndelete table ip atomos_test_reconnects\n"
        ));
    }

    /// Verifies: M5.157. Technique: fault-injection. Oracle: specification.
    /// Inputs: nft refusing each step, and listings that are not the table's
    /// form. Decided by: docs/boot/testd.md: what could not be done is said
    /// after a tab, and a table not taken away said beside what was read.
    #[test]
    fn what_nft_refuses_or_lists_otherwise_is_said() {
        let failing =
            |_: &[&str], _: Option<&[u8]>| -> Result<String, String> { Err("not run".to_owned()) };
        assert_eq!(
            answered(Reconnects::Start, &failing),
            ["TESTD reconnects start\tnot run"]
        );
        assert_eq!(
            answered(Reconnects::Read(60), &failing),
            ["TESTD reconnects read\tnot run"]
        );
        let both = r#"{"nftables": [{"rule": {"chain": "sending", "expr": [{"counter": {"packets": 0}}]}}, {"rule": {"chain": "arriving", "expr": [{"counter": {"packets": 3}}]}}]}"#;
        assert_eq!(
            answered(Reconnects::Read(9), &listing(both.to_owned())),
            [
                "TESTD podbridge: SYNs sent to port 6443 of any address within 9 s: 0",
                "TESTD podbridge: SYNs received at port 6443 from any address within 9 s: 3",
                "TESTD reconnects read\tthe table kept: exit status: 1 no such table",
            ]
        );
        let counted = |set: &str, element: &str| {
            format!(
                r#"{{"nftables": [{{"rule": {{"chain": "sending", "expr": [{{"counter": {{"packets": 1}}}}]}}}}, {{"rule": {{"chain": "arriving", "expr": [{{"counter": {{"packets": 1}}}}]}}}}, {{"set": {{"name": "{set}", "elem": [{element}]}}}}]}}"#
            )
        };
        let refused: [(&str, &str); 6] = [
            ("[", "nft's listing: "),
            (
                r#"{"nftables": [{"rule": {"chain": "sending", "expr": [{"counter": {"packets": 1}}]}}]}"#,
                "no count of the chain arriving in the table",
            ),
            (
                &counted(
                    "sent",
                    r#"{"elem": {"val": {"concat": ["10.9.8.2", "25:00"]}, "counter": {"packets": 1}}}"#,
                ),
                "an element of no second of the day: ",
            ),
            (
                &counted(
                    "sent",
                    r#"{"elem": {"val": {"concat": ["10.9.8.2", "20:00"]}}}"#,
                ),
                "an element with no count: ",
            ),
            (
                &counted("received_connections", r#"{"concat": [7, 80]}"#),
                "an element of no address: ",
            ),
            (
                &counted("sent_connections", r#"{"concat": ["10.9.8.2"]}"#),
                "an element of no address and second or port: ",
            ),
        ];
        for (listed, why) in refused {
            let said = answered(Reconnects::Read(1), &listing(listed.to_owned()));
            assert!(
                matches!(said.as_slice(), [only] if only.starts_with(&format!("TESTD reconnects read\t{why}"))),
                "{listed}: {said:?}"
            );
        }
    }

    /// nft as a stand-in that lists `listed` and refuses to take the table
    /// away.
    fn listing(listed: String) -> impl Fn(&[&str], Option<&[u8]>) -> Result<String, String> {
        move |arguments: &[&str], _: Option<&[u8]>| match arguments.first() {
            Some(&"-j") => Ok(listed.clone()),
            _ => Err("exit status: 1 no such table".to_owned()),
        }
    }

    /// Verifies: M5.157. Technique: boundary. Oracle: reference.
    /// Inputs: nft's form of a `meta hour` and over the busiest
    /// stretch -- ten seconds one after another, the eleventh outside it, a
    /// count that passes midnight. Decided by: nft's `hour_type_print`
    /// (`HH:MM`, `:SS` where not nought) and arithmetic by hand.
    #[test]
    fn a_second_of_the_day_is_read_and_the_busiest_second_and_ten_seconds_found() {
        assert_eq!(second_of_day("00:00"), Some(0));
        assert_eq!(second_of_day("20:32:15"), Some(73_935));
        assert_eq!(second_of_day("23:59:59"), Some(86_399));
        for not in [
            "",
            "20",
            "24:00",
            "20:60",
            "20:00:60",
            "2:00",
            "20:00:00:00",
            "aa:00",
        ] {
            assert_eq!(second_of_day(not), None, "{not}");
        }
        assert_eq!(busiest(&[]), (0, 0));
        // Ten seconds, 100 to 109, hold 3 + 4 + 2; the eleventh, 110, is
        // outside them with 100.
        assert_eq!(busiest(&[(100, 3), (105, 4), (109, 2), (110, 5)]), (5, 11));
        assert_eq!(busiest(&[(110, 5), (100, 3), (120, 1)]), (5, 5));
        // Across midnight: 86 398 and 86 399, then 0 and 1, are four
        // seconds one after another.
        assert_eq!(
            busiest(&[(1, 1), (86_398, 2), (0, 3), (86_399, 4)]),
            (4, 10)
        );
        // Far apart, nothing joined.
        assert_eq!(busiest(&[(10, 1), (50_000, 2)]), (2, 2));
    }
}
