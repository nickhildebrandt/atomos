// SPDX-License-Identifier: Apache-2.0

//! V8's coverage as `atomos-code-coverage` reads it: the JSON Node.js
//! writes into `NODE_V8_COVERAGE` when a person's service ends, which the
//! test daemon turns into lines inside the machine (decision 0277 §9,
//! roadmap M3.155; §7: every parser boundary). Whatever the file holds --
//! members missing, ranges that end before they start, offsets past any
//! source, ranges that do not nest -- the reading ends in the scripts or a
//! refusal, never in a panic; and each script's ranges laid over a source --
//! the input itself, read as text -- count only lines the source has, each
//! by a count a range gave. Its seeds are a file of the form Node.js writes,
//! of a service after one request, and nested ranges of one function.

/// One run: the input read as V8's coverage, and laid over itself as the
/// source.
fn exercise(data: &[u8]) {
    match atomos_code_coverage::v8::read(data) {
        Ok(profile) => {
            let source = String::from_utf8_lossy(data);
            // ECMAScript's lines: a line feed, a carriage return, a line or
            // a paragraph separator ends one, a carriage return and a line
            // feed together one.
            let mut lines = 1;
            let mut characters = source.chars().peekable();
            while let Some(character) = characters.next() {
                if matches!(character, '\n' | '\r' | '\u{2028}' | '\u{2029}') {
                    if character == '\r' && characters.peek() == Some(&'\n') {
                        characters.next();
                    }
                    lines += 1;
                }
            }
            for script in &profile.scripts {
                let _ = atomos_code_coverage::v8::path(&script.url);
                let Ok(file) = atomos_code_coverage::v8::file(script, &source) else {
                    continue;
                };
                for (line, count) in &file.lines {
                    assert!(usize::try_from(line.get()).is_ok_and(|line| line <= lines));
                    assert!(
                        script.functions.iter().any(|function| function
                            .ranges
                            .iter()
                            .any(|range| range.count == *count))
                    );
                }
            }
        }
        Err(error) => {
            let _ = error.to_string();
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
        eprintln!("read_v8_coverage: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
