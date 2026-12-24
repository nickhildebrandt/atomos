// SPDX-License-Identifier: Apache-2.0

//! Technique: property. Oracle: invariant -- no input panics or hangs the
//! reader, and what it reads is written to replies it reads as the same
//! families.
//! A provider's replies to `io.systemd.Metrics` as atomos reads them
//! (roadmap M7.2): `Describe`'s, then `List`'s, each message ended by its
//! NUL -- the record a provider keeps between its runs, and the replies
//! `atomos-node` reads from every provider's socket, by one reader --
//! read or refused, and what is read written again as replies that read as
//! the same families. The bytes are whatever came: a provider's, or what
//! anyone who could answer at its socket said.

/// One run: the bytes as a provider's replies, under `de.ts13.atomos.Fuzz`.
fn exercise(data: &[u8]) {
    match atomos_metrics::record::read("de.ts13.atomos.Fuzz", data) {
        Ok(read) => {
            let again = atomos_metrics::record::written(&read.families);
            assert_eq!(
                atomos_metrics::record::read("de.ts13.atomos.Fuzz", &again)
                    .map(|again| again.families)
                    .ok()
                    .as_ref(),
                Some(&read.families),
                "what was read, written again, reads as itself"
            );
        }
        Err(unreadable) => {
            let _ = unreadable.to_string();
        }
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
        eprintln!("read_metrics_record: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
