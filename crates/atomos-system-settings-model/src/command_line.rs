// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Settings' command line, GNOME Settings' (`shell/cc-application.c`)
//! less what the port has no use for: the panel to show, a search, or the
//! panels' words listed, declared as its tree in `atomos-arguments`' model
//! (the owner, 2026-12-23, D-20261223-0659-4).
//! Upstream's names, letters and meanings are kept; its `--verbose` is the
//! journal's levels here, and the version is GNU's `--version`, as in every
//! program of atomos. A panel is one of the panels' words
//! ([`Panel::word`]); a word that names none is refused in GNU's words,
//! listing them. Upstream's further arguments after the panel, which no
//! panel of the port reads, are refused as extra operands.
//!
//! What the words ask is a [`Launch`]: the panels' words, which the
//! launching process prints and ends with, or the window shown -- by the
//! one instance -- at the panel named, searching, each handed to it as an
//! action of the app's. The tree is what the program will
//! read its words by once the desktop's own application library takes the
//! hand-over to the one instance; until then GLib reads them.

use atomos_arguments::{
    APP_SERVICE, Argument, Arity, Choice, Command, FAILURE, Flag, Invocation, Kind, Operand,
    Program, SUCCESS, USAGE,
};

use crate::panel::{ALL, Panel};

/// The Settings' command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the Settings end with: shown and closed or the panels listed,
/// their settings or the desktop's not installed, or their command line
/// refused.
static EXITS: [&atomos_arguments::Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// `-l, --list`.
static LIST: Flag = Flag::long("list", "list every panel's word, one a line, and exit").short(b'l');

/// `-s, --search=SEARCH`.
static SEARCH_FLAG: Flag = Flag::long("search", "search the panels for SEARCH")
    .short(b's')
    .takes(Argument::new("SEARCH", Kind::Text).read_as::<String>());

/// The program.
static ROOT: Command = Command {
    description: "Shows the Settings' window, at the panel PANEL where it is named. A later \
                  start shows the window of the first, at the panel it names and searching \
                  what it asks.",
    flags: &[&LIST, &SEARCH_FLAG, &APP_SERVICE],
    operands: &[Operand::new(
        Argument::choice::<Panel>("PANEL"),
        Arity::Optional,
        "the panel to show",
    )],
    exits: &EXITS,
    ..Command::named("atomos-system-settings", "Configure your system")
};

/// The panels by their words, each the panel's own ([`Panel::word`]), in
/// the sidebar's order.
impl Choice for Panel {
    const NAMES: &'static [&'static [&'static str]] = &[
        &[ALL[0].word()],
        &[ALL[1].word()],
        &[ALL[2].word()],
        &[ALL[3].word()],
        &[ALL[4].word()],
        &[ALL[5].word()],
        &[ALL[6].word()],
        &[ALL[7].word()],
        &[ALL[8].word()],
        &[ALL[9].word()],
        &[ALL[10].word()],
    ];
    const VALUES: &'static [Self] = &ALL;
}

/// What a start of the Settings asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Launch {
    /// `--list`: every panel's word, printed by the launching process,
    /// which then ends -- before anything else, as upstream lists them.
    List,
    /// The window shown at `panel`, by its word ([`Panel::word`]) as the
    /// window's own `win.show-panel` takes it, then searching `search`, one
    /// of them at least named.
    Show {
        /// `PANEL`: the panel shown.
        panel: Option<Panel>,
        /// `--search`: what the search holds.
        search: Option<String>,
    },
    /// Neither: an activation, the window shown.
    Activation,
}

/// What `invocation`, read by [`COMMAND_LINE`], asks. The tree reads each
/// argument as the type read here where it stands, so that every word
/// given is read.
#[must_use]
pub fn launch(invocation: &Invocation) -> Launch {
    if invocation.flag(&LIST) {
        return Launch::List;
    }
    let panel = invocation
        .operand::<Panel>(0)
        .ok()
        .and_then(|panels| panels.first().copied());
    let search = invocation.value::<String>(&SEARCH_FLAG).ok().flatten();
    if panel.is_none() && search.is_none() {
        return Launch::Activation;
    }
    Launch::Show { panel, search }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use atomos_arguments::{Asked, Environment, faults, read};

    use super::{COMMAND_LINE, Launch, launch};
    use crate::panel::{ALL, Panel};

    /// What `words` ask of the Settings, or why they ask nothing: the
    /// reader's refusal, or the help or the version asked.
    fn asked(words: &[&str]) -> Result<Launch, String> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        match read(&COMMAND_LINE, &words, &Environment::default()) {
            Ok(Asked::Run(invocation)) => Ok(launch(&invocation)),
            Ok(Asked::Help(_)) => Err("help".to_owned()),
            Ok(Asked::Version) => Err("version".to_owned()),
            Err(error) => Err(String::from_utf8_lossy(&error.refusal.text()).into_owned()),
        }
    }

    /// What `panel` and `search` ask: the window shown.
    fn shown(panel: Option<Panel>, search: Option<&str>) -> Launch {
        Launch::Show {
            panel,
            search: search.map(str::to_owned),
        }
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- no word, every
    /// panel's word, a panel by a prefix, a search by its name and its
    /// letter, both in either order, `--list` beside the others, a word of
    /// no panel, a prefix of two, a second operand, upstream's `-v`, the
    /// help and the version. Oracle: specification (GNOME Settings'
    /// options, `shell/cc-application.c`, `--list` answered before the
    /// rest; `getopt_long`'s reading; gnulib's `argmatch` for a panel's
    /// word; the tree has no fault, REQ-ARG-8).
    #[test]
    fn the_settings_read_a_panel_a_search_and_the_list() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
        assert_eq!(asked(&[]), Ok(Launch::Activation));
        for panel in ALL {
            assert_eq!(asked(&[panel.word()]), Ok(shown(Some(panel), None)));
        }
        assert_eq!(asked(&["blue"]), Ok(shown(Some(Panel::Bluetooth), None)));
        assert_eq!(
            asked(&["--search", "batt", "power"]),
            Ok(shown(Some(Panel::Power), Some("batt")))
        );
        assert_eq!(
            asked(&["keyboard", "-sxkb"]),
            Ok(shown(Some(Panel::Keyboard), Some("xkb")))
        );
        assert_eq!(asked(&["--search="]), Ok(shown(None, Some(""))));
        assert_eq!(asked(&["-l"]), Ok(Launch::List));
        assert_eq!(asked(&["sound", "--list", "-s", "x"]), Ok(Launch::List));
        assert_eq!(
            asked(&["nightlight"]).err().as_deref(),
            Some(
                "invalid argument 'nightlight' for 'PANEL'\nValid arguments are:\n  - 'wifi'\n  \
                 - 'network'\n  - 'bluetooth'\n  - 'display'\n  - 'sound'\n  - 'power'\n  - \
                 'keyboard'\n  - 'system'\n  - 'datetime'\n  - 'users'\n  - 'about'"
            )
        );
        assert!(
            asked(&["d"])
                .err()
                .is_some_and(|why| why.starts_with("ambiguous argument 'd' for 'PANEL'")),
            "a prefix of display and datetime names neither"
        );
        assert_eq!(
            asked(&["power", "battery"]).err().as_deref(),
            Some("extra operand 'battery'")
        );
        assert_eq!(
            asked(&["-v"]).err().as_deref(),
            Some("invalid option -- 'v'")
        );
        assert_eq!(asked(&["--help"]).err().as_deref(), Some("help"));
        assert_eq!(asked(&["--version"]).err().as_deref(), Some("version"));
    }
}
