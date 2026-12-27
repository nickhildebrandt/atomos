// SPDX-License-Identifier: GPL-3.0-or-later

//! The Weather's command line, GNOME Weather's: the program alone, with
//! `--help` and `--version`, or started by the session bus with
//! `--gapplication-service` -- its tree in `atomos-arguments`' model (the
//! owner, 2026-12-23, D-20261223-0659-4) -- and what a launch asks of the
//! Weather's one instance ([`launch`]), toolkit-free. The program reads by
//! the tree once the own application library takes the hand-over to the
//! first instance (uiapplication1); until then GLib reads the command line.
//!
//! `--gapplication-service` is `GApplication`'s own option, which GLib reads
//! for the Weather: the bus starts the Weather with it -- its service
//! file's `Exec` -- for the shell's search and date menu. The tree declares
//! it under GNOME's name, as GLib will no longer read it. Upstream's `-v`
//! goes: the version is GNU's `--version` in every program of atomos.

use atomos_arguments::{Command, FAILURE, Flag, Invocation, Program, SUCCESS, USAGE};

/// The Weather's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the Weather ends with: shown and closed, or served and done; its
/// settings not installed; or its command line refused.
static EXITS: [&atomos_arguments::Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// `--gapplication-service`: a start by the session bus, with no window.
static SERVICE: Flag = Flag::long(
    "gapplication-service",
    "start as the session bus's service, with no window, for the search and the date menu",
);

/// The program.
static ROOT: Command = Command {
    description: "Shows the weather and the forecast of the places kept. A second start shows \
                  the window of the first. Started as the session bus's service, the Weather \
                  answers the shell's search and date menu, and ends once their calls have \
                  ended.",
    flags: &[&SERVICE],
    exits: &EXITS,
    ..Command::named("atomos-weather", "Show weather conditions and forecast")
};

/// What a launch asks of the Weather's one instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Launch {
    /// Whether it starts the Weather as the session bus's service only
    /// (`--gapplication-service`, `G_APPLICATION_IS_SERVICE`): no window
    /// and no activation, the instance waiting for the calls it was
    /// started for and ending once they have ended. Where it does not, the
    /// launch is an activation, which shows the window -- the one open, or
    /// a new one.
    pub service: bool,
}

/// What `invocation`, read by [`COMMAND_LINE`], asks of the Weather's one
/// instance.
#[must_use]
pub fn launch(invocation: &Invocation) -> Launch {
    Launch {
        service: invocation.flag(&SERVICE),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use atomos_arguments::{Asked, Environment, faults, read};

    use super::{COMMAND_LINE, Launch, launch};

    /// What `words` ask of the Weather, or why they are refused.
    fn asked(words: &[&str]) -> Result<Asked, String> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        read(&COMMAND_LINE, &words, &Environment::default())
            .map_err(|error| String::from_utf8_lossy(&error.refusal.text()).into_owned())
    }

    /// The launch `words` ask; none where they ask for something else or
    /// are refused.
    fn launched(words: &[&str]) -> Option<Launch> {
        match asked(words) {
            Ok(Asked::Run(invocation)) => Some(launch(&invocation)),
            _ => None,
        }
    }

    /// An activation.
    const ACTIVATION: Launch = Launch { service: false };

    /// A start as the bus's service.
    const SERVICE: Launch = Launch { service: true };

    /// Verifies: REQ-ARG-16. Technique: partition -- no word, the service
    /// switch whole, by a prefix and given twice, the help, the version,
    /// upstream's `-v`, the switch given an argument, an operand. Oracle:
    /// specification (GNOME Weather's command line and `GApplication`'s
    /// `--gapplication-service`, read as `getopt_long` reads a long switch;
    /// the version GNU's `--version`; the tree has no fault, REQ-ARG-8).
    #[test]
    fn the_weather_is_activated_or_started_as_the_bus_s_service() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
        assert_eq!(launched(&[]), Some(ACTIVATION));
        assert_eq!(launched(&["--gapplication-service"]), Some(SERVICE));
        assert_eq!(launched(&["--gapplication"]), Some(SERVICE));
        assert_eq!(
            launched(&["--gapplication-service", "--gapplication-service"]),
            Some(SERVICE)
        );
        assert!(matches!(asked(&["--help"]), Ok(Asked::Help(_))));
        assert!(matches!(asked(&["--version"]), Ok(Asked::Version)));
        assert_eq!(
            asked(&["-v"]).err().as_deref(),
            Some("invalid option -- 'v'")
        );
        assert_eq!(
            asked(&["--gapplication-service=yes"]).err().as_deref(),
            Some("option '--gapplication-service' doesn't allow an argument")
        );
        assert_eq!(
            asked(&["Oslo"]).err().as_deref(),
            Some("extra operand 'Oslo'")
        );
    }
}
