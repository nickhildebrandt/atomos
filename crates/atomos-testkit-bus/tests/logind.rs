// SPDX-License-Identifier: Apache-2.0

//! The logind stand-in's interface held to systemd's: every member
//! `atomos_testkit_bus::logind::INTERFACE` lists is in `org.freedesktop.login1(5)`
//! of the systemd package the images install -- pinned with the oracles
//! (decision 0077) -- with the same signature. The manual is read as
//! systemd writes it: its listing of each object, in the form of D-Bus
//! introspection, set in roff.

use std::collections::BTreeSet;
use std::path::Path;

use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
use atomos_archive_methods::Gzip;
use atomos_testkit_bus::logind::{INTERFACE, Member};

/// A member as the manual lists it: its interface, its kind, its name and
/// its signatures -- a method's arguments and answer, a signal's body, a
/// property's value.
type Listed = (String, &'static str, String, String, String);

/// The members `manual` lists, from its listings of objects.
fn members_listed(manual: &str) -> BTreeSet<Listed> {
    let mut members = BTreeSet::new();
    let mut interface = String::new();
    let mut section = "";
    let mut pending = String::new();
    let mut listing = false;
    for line in manual.lines() {
        let line = line
            .replace("\\&", "")
            .replace("\\*(Aq", "'")
            .replace("\\-", "-");
        let line = line.trim();
        if line.starts_with("node ") {
            listing = true;
            continue;
        }
        if line == ".fi" {
            listing = false;
            continue;
        }
        if !listing || line.starts_with('@') || line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("interface ") {
            rest.split_whitespace()
                .next()
                .unwrap_or_default()
                .clone_into(&mut interface);
            continue;
        }
        if let Some(kind) = ["methods:", "signals:", "properties:"]
            .into_iter()
            .find(|kind| line == *kind)
        {
            section = kind;
            continue;
        }
        if line.starts_with("};") {
            continue;
        }
        pending.push_str(line);
        pending.push(' ');
        if !line.ends_with(';') {
            continue;
        }
        let entry = std::mem::take(&mut pending);
        if let Some(member) = member(&interface, section, entry.trim()) {
            members.insert(member);
        }
    }
    members
}

/// The member `entry` of `interface` says, in the manual's `section`.
fn member(interface: &str, section: &str, entry: &str) -> Option<Listed> {
    if section == "properties:" {
        // `readonly b Name = ...;`
        let mut words = entry.split_whitespace().skip(1);
        let signature = words.next()?.to_owned();
        let name = words.next()?.to_owned();
        return Some((
            interface.to_owned(),
            "property",
            name,
            signature,
            String::new(),
        ));
    }
    // `Name(in  s a, out o b);` or `Name(s a, o b);`
    let (name, arguments) = entry.split_once('(')?;
    let arguments = arguments
        .trim_end_matches(';')
        .trim_end()
        .trim_end_matches(')');
    let (mut input, mut output) = (String::new(), String::new());
    for argument in arguments
        .split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty())
    {
        let words: Vec<&str> = argument.split_whitespace().collect();
        match words.as_slice() {
            ["out", signature, ..] => output.push_str(signature),
            ["in", signature, ..] | [signature, ..] => input.push_str(signature),
            [] => {}
        }
    }
    let kind = if section == "signals:" {
        "signal"
    } else {
        "method"
    };
    Some((
        interface.to_owned(),
        kind,
        name.trim().to_owned(),
        input,
        output,
    ))
}

/// The stand-in's members, as [`members_listed`] says them.
fn modelled() -> Vec<Listed> {
    INTERFACE
        .iter()
        .map(|member| match *member {
            Member::Method {
                interface,
                name,
                input,
                output,
            } => (
                interface.to_owned(),
                "method",
                name.to_owned(),
                input.to_owned(),
                output.to_owned(),
            ),
            Member::Signal {
                interface,
                name,
                signature,
            } => (
                interface.to_owned(),
                "signal",
                name.to_owned(),
                signature.to_owned(),
                String::new(),
            ),
            Member::Property {
                interface,
                name,
                signature,
            } => (
                interface.to_owned(),
                "property",
                name.to_owned(),
                signature.to_owned(),
                String::new(),
            ),
        })
        .collect()
}

/// Verifies: the manual's listing is read member by member -- a method's
/// arguments and answer apart, a signal's body, a property's type, an
/// annotation and an interface of no members passed over. Technique:
/// partition over the listing's forms. Oracle: the listing's own words,
/// in the roff systemd 257's manual sets it in.
#[test]
fn the_manual_s_listing_is_read_member_by_member() {
    let manual = r".SH NAME
.nf
node /org/freedesktop/login1 {
  interface org\&.freedesktop\&.login1\&.Manager {
    methods:
      GetSession(in  s session_id,
                 out o object_path);
      ListInhibitors(out a(ssssuu) inhibitors);
      @org\&.freedesktop\&.systemd1\&.Privileged(\(dqtrue\(dq)
      Suspend(in  b interactive);
      Reload();
    signals:
      SessionNew(s session_id,
                 o object_path);
      Lock();
    properties:
      @org\&.freedesktop\&.DBus\&.Property\&.EmitsChangedSignal(\(dqfalse\(dq)
      readwrite s WallMessage = \*(Aq\&.\&.\&.\*(Aq;
      readonly b Docked = \&.\&.\&.;
  };
  interface org\&.freedesktop\&.DBus\&.Peer { \&.\&.\&. };
};
.fi
methods:
      NotListed();
";
    let read = members_listed(manual);
    let manager = "org.freedesktop.login1.Manager".to_owned();
    let expected: BTreeSet<Listed> = [
        ("method", "GetSession", "s", "o"),
        ("method", "ListInhibitors", "", "a(ssssuu)"),
        ("method", "Suspend", "b", ""),
        ("method", "Reload", "", ""),
        ("signal", "SessionNew", "so", ""),
        ("signal", "Lock", "", ""),
        ("property", "WallMessage", "s", ""),
        ("property", "Docked", "b", ""),
    ]
    .into_iter()
    .map(|(kind, name, first, second)| {
        (
            manager.clone(),
            kind,
            name.to_owned(),
            first.to_owned(),
            second.to_owned(),
        )
    })
    .collect();
    assert_eq!(read, expected);
}

/// Verifies: every member the stand-in answers or sends is one systemd's
/// logind has, with the same signature. Technique: oracle comparison,
/// every member of the table. Oracle: `org.freedesktop.login1(5)` of the
/// pinned systemd package (decision 0077).
#[test]
#[ignore = "an oracle: needs the pinned systemd's manual, and the mechanism stage runs it"]
fn the_stand_in_s_interface_is_systemd_s() {
    let laid = std::env::var_os(atomos_testkit_oracles::oracle::ENVIRONMENT).unwrap_or_else(|| {
        panic!(
            "{} names no environment laid out: run `cargo xtask build oracles`",
            atomos_testkit_oracles::oracle::ENVIRONMENT
        )
    });
    let page = Path::new(&laid).join("usr/share/man/man5/org.freedesktop.login1.5.gz");
    let compressed = std::fs::read(&page)
        .unwrap_or_else(|error| panic!("{}: {}", page.display(), atomos_error::said(&error)));
    let everything = Bounds {
        expanded_bytes: u64::MAX,
        memory_bytes: PRESET_MEMORY,
    };
    let manual =
        decode(Gzip::default(), &compressed, everything).expect("the manual, decompressed");
    let manual = String::from_utf8(manual).expect("the manual, UTF-8");
    let systemd_s = members_listed(&manual);
    assert!(
        systemd_s.len() > 100,
        "the manual lists {} members: not read",
        systemd_s.len()
    );
    let missing: Vec<Listed> = modelled()
        .into_iter()
        .filter(|member| !systemd_s.contains(member))
        .collect();
    assert!(
        missing.is_empty(),
        "members the stand-in has and systemd's logind has not so: {missing:?}"
    );
}
