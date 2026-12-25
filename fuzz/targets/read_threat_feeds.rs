// SPDX-License-Identifier: Apache-2.0

//! What `atomos-feeds` reads (§7: every parser boundary, decision 0089):
//! a provider's response policy zone and a list of addresses, as a feed's
//! publisher serves them over the network, with the `Retry-After` it
//! answers; and the fetcher's settings and what it kept of a feed, as its
//! own files say them; and a resolver's answer, as `atomos dns why` reads
//! it off the network. One target for the six, each a few lines of parsing.
//!
//! The first byte says which; the rest is the text, or the answer's bytes.
//! What reads is written again as a zone the resolver loads, which has to
//! be one: every name in it read back as a name, every address reversed
//! into a trigger. An answer's texts are printable, whatever its bytes.

use atomos_feeds::zone::{Action, Trigger, written};
use atomos_feeds::{addresses, asked, kept, name, rpz, settings};

/// One run: read the rest as what the first byte says it is.
fn exercise(data: &[u8]) {
    let Some((&which, rest)) = data.split_first() else {
        return;
    };
    let text = std::str::from_utf8(rest).ok();
    match (which % 6, text) {
        (0, Some(text)) => {
            if let Ok(names) = rpz::read(text) {
                for listed in &names {
                    assert!(name::read(listed.as_text()).is_ok(), "{listed}");
                }
                let triggers: Vec<Trigger> = names.into_iter().map(Trigger::Name).collect();
                let _ = written(
                    "urlhaus.threats.atomos.ts13.de",
                    &[],
                    Action::Blocked,
                    &triggers,
                );
            }
        }
        (1, Some(text)) => {
            if let Ok(listed) = addresses::read(text) {
                assert!(listed.iter().all(|address| addresses::routed(*address)));
                let triggers: Vec<Trigger> = listed.into_iter().map(Trigger::Address).collect();
                let _ = written(
                    "feodo.threats.atomos.ts13.de",
                    &[],
                    Action::Blocked,
                    &triggers,
                );
            }
        }
        (2, Some(text)) => {
            // What reads is written again as it was read.
            if let Ok(read) = settings::read(text.as_bytes()) {
                let written = read.written().expect("settings read are written");
                assert_eq!(settings::read(written.as_bytes()).ok(), Some(read));
            }
            // And as what the names never refused resolve to, as the loader
            // reads it from what the fetcher kept, within the most one name
            // may resolve to: never more lines than that.
            let (most, _) = settings::resolved_most(1);
            if let Ok(needed) = settings::needed(text.as_bytes(), most) {
                assert!(needed.len() <= most);
                let written =
                    settings::written_needed(&[], &needed).expect("addresses read are written");
                assert_eq!(
                    settings::needed(written.as_bytes(), most).ok(),
                    Some(needed)
                );
            }
        }
        (3, Some(text)) => {
            // Seconds are what they say; a date is never past the year 9999.
            if let Some(seconds) = atomos_https::retry_after(text, 1_797_292_800) {
                match text.trim().parse::<u64>() {
                    Ok(said) => assert_eq!(seconds, said),
                    Err(_) => assert!(seconds < 253_402_300_800, "{text:?}"),
                }
            }
        }
        (4, Some(text)) => {
            if let Ok(read) = kept::read(text) {
                assert_eq!(kept::read(&read.to_string()).ok(), Some(read));
            }
        }
        (5, _) => {
            // Read as the answer to the question of its own id: an answer
            // to any other is refused, and every text it says is printable.
            let id = rest
                .get(..2)
                .map_or(0, |bytes| u16::from_be_bytes([bytes[0], bytes[1]]));
            if let Ok(answer) = asked::read(id, rest) {
                assert!(asked::read(id ^ 1, rest).is_err());
                for said in &answer.texts {
                    assert!(
                        said.bytes()
                            .all(|byte| byte == b' ' || byte.is_ascii_graphic()),
                        "{said:?}"
                    );
                }
            }
        }
        // Text that is no UTF-8, for a reader of text.
        _ => {}
    }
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
        eprintln!("read_threat_feeds: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
