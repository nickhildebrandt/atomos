// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The Calculator's command line, GNOME Calculator's
//! (`src/gnome-calculator.vala`): a view and an equation to open a tab
//! with, or an equation to answer without a window, declared as its tree
//! in `atomos-arguments`' model (the owner, 2026-12-23,
//! D-20261223-0659-4). Upstream's names, letters and meanings
//! are kept -- its `--mode` is the port's `--view`, `-m` still, its words
//! the views' ([`View::word`]); its `-v` goes, the version being GNU's
//! `--version` in every program of atomos. A word that names no view is
//! refused in GNU's words, where the port took it for the basic view.
//!
//! What the words ask is a [`Launch`]: an answer, which the launching
//! process prints and ends with, or the windows shown -- by the one
//! instance that keeps them -- with a tab in the view and with the
//! equation named, handed to it as one action of the app's. The tree is
//! what the program will read its words by once the desktop's own
//! application library takes the hand-over to the one instance; until
//! then GLib reads them.

use atomos_arguments::{
    APP_SERVICE, Argument, Choice, Command, FAILURE, Flag, Invocation, Kind, Program, SUCCESS,
    USAGE,
};

use crate::workspace::view::View;

/// The Calculator's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the Calculator ends with: shown and closed or the equation
/// answered, the settings not installed or the equation without an
/// answer, or its command line refused.
static EXITS: [&atomos_arguments::Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// `-m, --view=VIEW`: upstream's `--mode`, its words the views'.
static VIEW: Flag = Flag::long("view", "open a tab in the view VIEW")
    .short(b'm')
    .takes(Argument::choice::<View>("VIEW"));

/// `-s, --solve=EQUATION`.
static SOLVE: Flag = Flag::long(
    "solve",
    "print the answer of EQUATION, or why it has none, and exit, without a window",
)
.short(b's')
.takes(Argument::new("EQUATION", Kind::Text).read_as::<String>());

/// `-e, --equation=EQUATION`.
static EQUATION: Flag = Flag::long("equation", "open a tab with EQUATION entered")
    .short(b'e')
    .takes(Argument::new("EQUATION", Kind::Text).read_as::<String>());

/// The program.
static ROOT: Command = Command {
    description: "Shows the windows the session kept, or a new one. A later start shows them \
                  in the first start's process, a new tab opened there in the view and with \
                  the equation it names. With --solve, prints the answer in this process, \
                  without a window, and ends.",
    flags: &[&VIEW, &SOLVE, &EQUATION, &APP_SERVICE],
    exits: &EXITS,
    ..Command::named(
        "atomos-calculator",
        "Perform arithmetic, scientific or financial calculations",
    )
};

/// The views by their words, each the view's own ([`View::word`]), in the
/// picker's order.
impl Choice for View {
    const NAMES: &'static [&'static [&'static str]] = &[
        &[Self::ALL[0].word()],
        &[Self::ALL[1].word()],
        &[Self::ALL[2].word()],
        &[Self::ALL[3].word()],
        &[Self::ALL[4].word()],
    ];
    const VALUES: &'static [Self] = &Self::ALL;
}

/// What a start of the Calculator asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Launch {
    /// `--solve`: the equation's answer, printed by the launching process,
    /// which then ends -- before any other option, as upstream answers it.
    Solve(String),
    /// The windows shown, with a tab in `view` and with `equation`, one of
    /// them at least named: both handed to the one instance as one action's
    /// parameter, each maybe, the view by its word ([`View::word`]).
    OpenTab {
        /// `--view`: the view of the tab.
        view: Option<View>,
        /// `--equation`: the equation entered in the tab.
        equation: Option<String>,
    },
    /// Neither: an activation, the windows shown.
    Activation,
}

/// What `invocation`, read by [`COMMAND_LINE`], asks. The tree reads each
/// argument as the type read here where it stands, so that every word
/// given is read.
#[must_use]
pub fn launch(invocation: &Invocation) -> Launch {
    if let Some(equation) = invocation.value::<String>(&SOLVE).ok().flatten() {
        return Launch::Solve(equation);
    }
    let view = invocation.value::<View>(&VIEW).ok().flatten();
    let equation = invocation.value::<String>(&EQUATION).ok().flatten();
    if view.is_none() && equation.is_none() {
        return Launch::Activation;
    }
    Launch::OpenTab { view, equation }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use atomos_arguments::{Asked, Environment, faults, read};

    use super::{COMMAND_LINE, Launch, launch};
    use crate::workspace::view::View;

    /// What `words` ask of the Calculator, or why they ask nothing: the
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

    /// The tab `view` and `equation` ask.
    fn tab(view: Option<View>, equation: Option<&str>) -> Launch {
        Launch::OpenTab {
            view,
            equation: equation.map(str::to_owned),
        }
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- no word, each option
    /// by its name and its letter, a view by a prefix, `--solve` beside
    /// the others, an empty equation, a word of no view, upstream's `-v`,
    /// an operand, the help and the version. Oracle: specification (GNOME
    /// Calculator 51.1's options, `src/gnome-calculator.vala`, `--solve`
    /// answered before the rest; `getopt_long`'s reading; gnulib's
    /// `argmatch` for a view's word; the tree has no fault, REQ-ARG-8).
    #[test]
    fn the_calculator_reads_a_view_an_equation_and_an_equation_to_solve() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
        assert_eq!(asked(&[]), Ok(Launch::Activation));
        assert_eq!(
            asked(&["--view", "scientific", "--equation", "1+2"]),
            Ok(tab(Some(View::Scientific), Some("1+2")))
        );
        assert_eq!(
            asked(&["-m", "prog", "-e2*3"]),
            Ok(tab(Some(View::Programming), Some("2*3")))
        );
        assert_eq!(
            asked(&["--view=conversion"]),
            Ok(tab(Some(View::Conversion), None))
        );
        assert_eq!(asked(&["-e", ""]), Ok(tab(None, Some(""))));
        for view in View::ALL {
            assert_eq!(asked(&["-m", view.word()]), Ok(tab(Some(view), None)));
        }
        assert_eq!(
            asked(&["--view", "basic", "--solve", "2+3", "-e", "1"]),
            Ok(Launch::Solve("2+3".to_owned()))
        );
        assert_eq!(asked(&["-s", ""]), Ok(Launch::Solve(String::new())));
        assert_eq!(
            asked(&["--view", "keyboard"]).err().as_deref(),
            Some(
                "invalid argument 'keyboard' for '--view'\nValid arguments are:\n  - \
                 'basic'\n  - 'scientific'\n  - 'programming'\n  - 'financial'\n  - \
                 'conversion'"
            )
        );
        assert_eq!(
            asked(&["--solve"]).err().as_deref(),
            Some("option '--solve' requires an argument")
        );
        assert_eq!(
            asked(&["-v"]).err().as_deref(),
            Some("invalid option -- 'v'")
        );
        assert_eq!(
            asked(&["1+2"]).err().as_deref(),
            Some("extra operand '1+2'")
        );
        assert_eq!(asked(&["--help"]).err().as_deref(), Some("help"));
        assert_eq!(asked(&["--version"]).err().as_deref(), Some("version"));
    }
}
