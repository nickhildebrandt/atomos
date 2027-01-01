// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Sound Recorder's command line, GNOME Sound Recorder's: the program
//! alone, with `--help` and `--version` -- its tree in
//! `atomos-arguments`' model (the owner, 2026-12-23, D-20261223-0659-4).
//! Upstream's `-v` goes: the version is GNU's `--version` in every program
//! of atomos.
//!
//! Every launch the tree takes asks one thing of the one instance, an
//! activation, which shows the window: there is nothing to map from an
//! invocation. The program reads by the tree once the own application
//! library takes the hand-over to the first instance (uiapplication1);
//! until then GLib reads the command line.

use atomos_arguments::{APP_SERVICE, Command, FAILURE, Program, SUCCESS, USAGE};

/// The Sound Recorder's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the Sound Recorder ends with: shown and closed, its settings not
/// installed, or its command line refused.
static EXITS: [&atomos_arguments::Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Records sound from a microphone, and plays, renames and deletes the \
                  recordings. A second start shows the window of the first.",
    flags: &[&APP_SERVICE],
    exits: &EXITS,
    ..Command::named(
        "atomos-sound-recorder",
        "Record sound via the microphone and play it back",
    )
};

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use atomos_arguments::{Asked, Environment, faults, read};

    use super::COMMAND_LINE;

    /// What `words` ask of the Sound Recorder, or why they are refused.
    fn asked(words: &[&str]) -> Result<Asked, String> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        read(&COMMAND_LINE, &words, &Environment::default())
            .map_err(|error| String::from_utf8_lossy(&error.refusal.text()).into_owned())
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- no word, the help,
    /// the version, upstream's `-v`, an operand. Oracle: specification
    /// (GNOME Sound Recorder's command line, its version GNU's
    /// `--version`; the tree has no fault, REQ-ARG-8).
    #[test]
    fn the_sound_recorder_takes_no_word_but_the_help_and_the_version() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
        assert!(matches!(asked(&[]), Ok(Asked::Run(_))));
        assert!(matches!(asked(&["--help"]), Ok(Asked::Help(_))));
        assert!(matches!(asked(&["--version"]), Ok(Asked::Version)));
        assert_eq!(
            asked(&["-v"]).err().as_deref(),
            Some("invalid option -- 'v'")
        );
        assert_eq!(
            asked(&["recording.ogg"]).err().as_deref(),
            Some("extra operand 'recording.ogg'")
        );
    }
}
