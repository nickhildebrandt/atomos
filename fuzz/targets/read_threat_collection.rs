// SPDX-License-Identifier: Apache-2.0

//! What `atomos-feeds` reads of the project's own TAXII 2.1 collection
//! (§7: every parser boundary, roadmap M5.175): a page of it as its server
//! answers, an envelope of STIX 2.1 objects, and a collection's URL as the
//! settings and the configuration name it.
//!
//! The first byte says which. A page read is judged at a moment the next
//! eight bytes say; every indicator it takes names what a feed may list --
//! a name that reads as itself, an address the internet routes, a network
//! no wider than a `/12` -- and is written into a zone the resolver loads; a
//! pattern it compares reads as the same comparison written again. A URL
//! read asks for its objects at a URL under itself, and reads again as the
//! same collection, its pages asked by `next` or `added_after` at URLs of
//! ASCII alone. A STIX timestamp, as a page or a server's header says one,
//! reads as a moment of the years up to 9999 or as none, whatever its
//! bytes.
//!
//! Checksums: none.

use atomos_feeds::stix::{self, Observable};
use atomos_feeds::zone::{Action, Trigger, written};
use atomos_feeds::{addresses, collection, name};

/// One run: read the rest as what the first byte says it is.
fn exercise(data: &[u8]) {
    let Some((&which, rest)) = data.split_first() else {
        return;
    };
    match which % 4 {
        0 => {
            let (moment, text) = rest.split_at(rest.len().min(8));
            let mut now = [0; 8];
            now[..moment.len()].copy_from_slice(moment);
            let Ok(text) = std::str::from_utf8(text) else {
                return;
            };
            page(text, u64::from_be_bytes(now));
        }
        1 => {
            let Ok(text) = std::str::from_utf8(rest) else {
                return;
            };
            if let Some((object_type, value)) = stix::compared(text) {
                let escaped = value.replace('\\', "\\\\").replace('\'', "\\'");
                assert_eq!(
                    stix::compared(&format!("[{object_type}:value = '{escaped}']")),
                    Some((object_type, value))
                );
            }
        }
        2 => {
            let Ok(text) = std::str::from_utf8(rest) else {
                return;
            };
            if let Ok(read) = collection::read(text) {
                for continued in [
                    collection::Continued::Next(text.to_owned()),
                    collection::Continued::AddedAfter(text.to_owned()),
                ] {
                    let asked = read.objects(Some(&continued));
                    assert!(asked.starts_with(read.url()));
                    assert!(asked.is_ascii() && !asked.contains(' '), "{asked}");
                }
                assert_eq!(collection::read(read.url()).ok(), Some(read));
            }
        }
        _ => {
            let Ok(text) = std::str::from_utf8(rest) else {
                return;
            };
            if let Some(moment) = stix::timestamp(text) {
                // 9999-12-31T23:59:60Z, a leap second, at the most.
                assert!(moment <= 253_402_300_800, "{text}: {moment}");
            }
        }
    }
}

/// `text` read as a page at `now`, and what it takes written as a zone.
fn page(text: &str, now: u64) {
    let Ok(read) = stix::read(text, now) else {
        return;
    };
    if let Some(next) = &read.next {
        assert!(!next.is_empty() && next.len() <= stix::LONGEST_NEXT);
    }
    let mut triggers = Vec::new();
    for taken in &read.taken {
        assert!(taken.until.is_none_or(|until| now < until), "{taken:?}");
        triggers.push(match &taken.observable {
            Observable::Name(listed) => {
                assert_eq!(name::read(listed.as_text()).as_ref(), Ok(listed));
                Trigger::Name(listed.clone())
            }
            Observable::Address(address) => {
                assert!(addresses::routed(*address), "{address}");
                Trigger::Address(*address)
            }
            Observable::Network(network) => {
                assert!(network.length() >= stix::WIDEST);
                Trigger::Network(*network)
            }
        });
    }
    let _ = written(
        "collection.threats.atomos.ts13.de",
        &[],
        Action::Blocked,
        &triggers,
    );
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_threat_collection: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
