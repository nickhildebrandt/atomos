// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PERM-270, REQ-PERM-271, REQ-PERM-273. Technique: fuzz. Oracle: invariant.
//! An app's profile (Q-591) as the one reader of it reads one
//! (`atomos_app_profile::read`), for the app the sandbox, the bus's
//! launcher or the firewall asks it for: read or refused, never a panic,
//! the same each time; a profile read is the app's it was read for, begins
//! with the format's name, and is written again by the build's writer as
//! a text the reader reads back to the same profile. The first byte
//! chooses the app it is read for; the rest is the text. Its seeds are the
//! documented forms: the build's, every key's spellings YAML has for it,
//! and the refusals the reference names -- another format's first line, a
//! key of a section still to come, another app's ID.

use atomos_app_profile::{HEADER, read};
use atomos_app_id::AppId;

/// The apps a text may be read for: the Clocks, which the seeds name, and
/// an app whose ID begins with a `-`, which a reader of YAML may take for
/// a list item where it is not written in quotes.
const APPS: [&str; 2] = ["de.ts13.atomos.Clocks", "-a.b"];

/// One run: the first byte the app, the rest the text.
fn exercise(data: &[u8]) {
    let Some((choice, rest)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(rest);
    let Ok(asked) = APPS[usize::from(*choice) % APPS.len()].parse::<AppId>() else {
        return;
    };
    let first = read(&text, &asked);
    assert_eq!(
        first,
        read(&text, &asked),
        "read, or refused, the same each time"
    );
    let Ok(profile) = first else {
        return;
    };
    assert_eq!(profile.app, asked, "a profile is the app's it was read for");
    assert_eq!(text.split('\n').next(), Some(HEADER));
    let written = profile.text();
    assert_eq!(read(&written, &asked).as_ref(), Ok(&profile), "{written}");
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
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
        eprintln!("read_app_profile: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
