// SPDX-License-Identifier: GPL-3.0-or-later

//! A desktop entry's `Exec` key, read by `atomos-files-model` and made into
//! the command lines an app is started with, as GLib makes them for GNOME
//! Files 52 (CONTRIBUTING.md 7: every parser boundary; a desktop entry in
//! the person's data folder is anybody's to write). What is checked, and
//! nothing more:
//!
//! - the bytes, where they are UTF-8, are read into a key or refused with
//!   an error, never a panic, and the error says itself;
//! - a key read makes, for none to three files, command lines or a
//!   refusal: at least one line and no more than one a file, each of at
//!   least one word and no more than `MOST_ARGUMENTS`, no longer than
//!   `LONGEST_COMMAND_LINE`.

use std::path::{Path, PathBuf};

use atomos_files_model::launch::{
    self, LONGEST_COMMAND_LINE, MOST_ARGUMENTS, Target,
};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let exec = match launch::read(input) {
        Ok(exec) => exec,
        Err(error) => {
            assert!(!error.to_string().is_empty(), "an error says itself");
            return;
        }
    };
    let paths: Vec<PathBuf> = ["/home/ann/a b.txt", "/tmp/it's", "/x#y"]
        .iter()
        .map(PathBuf::from)
        .collect();
    let uris = ["file:///home/ann/a%20b.txt", "file:///tmp/it's", "file:///x#y"];
    for count in 0..=paths.len() {
        let targets: Vec<Target<'_>> = paths[..count]
            .iter()
            .zip(uris)
            .map(|(path, uri)| Target { path, uri })
            .collect();
        let desktop = Path::new("/usr/share/applications/app.desktop");
        if let Ok(lines) = exec.command_lines(&targets, "App", Some("app"), Some(desktop)) {
            assert!(!lines.is_empty(), "a key makes a line");
            assert!(lines.len() <= count.max(1), "no more lines than files");
            for line in &lines {
                assert!(!line.is_empty(), "a line has a program");
                assert!(line.len() <= MOST_ARGUMENTS, "no more arguments than the bound");
                let length: usize = line.iter().map(|word| word.len() + 1).sum();
                assert!(length <= LONGEST_COMMAND_LINE, "no longer than the bound");
            }
        }
    }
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
        eprintln!("read_desktop_exec: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
