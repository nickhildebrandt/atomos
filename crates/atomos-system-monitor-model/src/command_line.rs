// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The System Monitor's command line, GNOME System Monitor's
//! (`src/application.cpp`): the page to show, declared as its tree in
//! `atomos-arguments`' model (the owner, 2026-12-23, D-20261223-0659-4). Upstream's names, letters and meanings
//! are kept; the port's own `-v` goes, the version being GNU's
//! `--version` alone in every program of atomos.
//!
//! What the words ask is a [`Launch`]: a page, handed to the one instance
//! as an action of the app's, which shows its window at that page, or an
//! activation. The tree is what the program will read its words by once
//! the desktop's own application library takes the hand-over to the one
//! instance; until then GLib reads them.

use atomos_arguments::{
    APP_SERVICE, Command, FAILURE, Flag, Invocation, Letter, Program, SUCCESS, USAGE,
};

/// The System Monitor's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// What the System Monitor ends with: shown and closed, its settings not
/// installed, or its command line refused.
static EXITS: [&atomos_arguments::Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// `-p, --show-processes-tab`.
static PROCESSES: Flag = Flag::long("show-processes-tab", "show the Processes tab").short(b'p');

/// `-r, --show-resources-tab`.
static RESOURCES: Flag = Flag::long("show-resources-tab", "show the Resources tab").short(b'r');

/// `-f, --show-file-systems-tab`.
static FILE_SYSTEMS: Flag =
    Flag::long("show-file-systems-tab", "show the File Systems tab").short(b'f');

/// The program.
static ROOT: Command = Command {
    description: "Shows the processes, the resources and the file systems of the machine. A \
                  later start shows the window of the first, at the tab it names; of several, \
                  Processes comes before Resources before File Systems. The tab named is \
                  shown, not kept as the one to open at next.",
    flags: &[&PROCESSES, &RESOURCES, &FILE_SYSTEMS, &APP_SERVICE],
    exits: &EXITS,
    ..Command::named(
        "atomos-system-monitor",
        "View current processes and monitor system state",
    )
};

/// The pages a start names, each by its switch and by the window's name of
/// the page, in the order upstream reads them: Processes before Resources
/// before File Systems.
static PAGES: [(&Flag, &str); 3] = [
    (&PROCESSES, "processes"),
    (&RESOURCES, "resources"),
    (&FILE_SYSTEMS, "disks"),
];

/// Each page's switch as the tree declares it -- its long name and its
/// letter (0 for none) -- with the window's name of the page, in the
/// order upstream reads them: what GLib's option parser registers and
/// reads until the own application library reads the tree
/// (05-uiapplication1), so that the two readers take one set of switches.
pub fn switches() -> impl Iterator<Item = (&'static str, u8, &'static str)> {
    PAGES.iter().map(|(flag, page)| {
        (
            flag.long.unwrap_or_default(),
            flag.short.map_or(0, Letter::byte),
            *page,
        )
    })
}

/// What a start of the System Monitor asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Launch {
    /// The window shown at the page of this name, once -- not kept as the
    /// page to open at next: the window's name of the page, as its own
    /// `win.show-page` takes it, handed to the one instance.
    ShowPage(&'static str),
    /// No page named: an activation, the window shown.
    Activation,
}

/// What `invocation`, read by [`COMMAND_LINE`], asks: the first page it
/// names in upstream's order, or an activation where it names none.
#[must_use]
pub fn launch(invocation: &Invocation) -> Launch {
    PAGES
        .iter()
        .find(|(flag, _)| invocation.flag(flag))
        .map_or(Launch::Activation, |(_, name)| Launch::ShowPage(name))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use atomos_arguments::{Asked, Environment, faults, read};

    use super::{COMMAND_LINE, Launch, launch, switches};

    /// What `words` ask of the System Monitor, or why they ask nothing:
    /// the reader's refusal, or the help or the version asked.
    fn asked(words: &[&str]) -> Result<Launch, String> {
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        match read(&COMMAND_LINE, &words, &Environment::default()) {
            Ok(Asked::Run(invocation)) => Ok(launch(&invocation)),
            Ok(Asked::Help(_)) => Err("help".to_owned()),
            Ok(Asked::Version) => Err("version".to_owned()),
            Err(error) => Err(String::from_utf8_lossy(&error.refusal.text()).into_owned()),
        }
    }

    /// The page of the window's name `name` shown.
    fn page(name: &'static str) -> Launch {
        Launch::ShowPage(name)
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- no word, each switch
    /// by its letter and its name, a name's prefix, two and three switches
    /// in either order, clustered letters, upstream's `-v`, an operand,
    /// the help and the version. Oracle: specification (GNOME System
    /// Monitor's options, `src/application.cpp`, its page chosen
    /// Processes before Resources before File Systems; `getopt_long`'s
    /// reading; the tree has no fault, REQ-ARG-8).
    #[test]
    fn each_switch_names_its_page_and_upstream_s_order_chooses_among_several() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
        assert_eq!(asked(&[]), Ok(Launch::Activation));
        assert_eq!(asked(&["-p"]), Ok(page("processes")));
        assert_eq!(asked(&["--show-processes-tab"]), Ok(page("processes")));
        assert_eq!(asked(&["-r"]), Ok(page("resources")));
        assert_eq!(asked(&["--show-resources-tab"]), Ok(page("resources")));
        assert_eq!(asked(&["-f"]), Ok(page("disks")));
        assert_eq!(asked(&["--show-file-systems-tab"]), Ok(page("disks")));
        assert_eq!(asked(&["--show-f"]), Ok(page("disks")));
        assert_eq!(asked(&["-f", "-r"]), Ok(page("resources")));
        assert_eq!(asked(&["-r", "-f"]), Ok(page("resources")));
        assert_eq!(asked(&["-r", "-p"]), Ok(page("processes")));
        assert_eq!(asked(&["-fpr"]), Ok(page("processes")));
        assert_eq!(
            asked(&["--show"]).err().as_deref(),
            Some(
                "option '--show' is ambiguous; possibilities: '--show-processes-tab' \
                 '--show-resources-tab' '--show-file-systems-tab'"
            )
        );
        assert_eq!(
            asked(&["-v"]).err().as_deref(),
            Some("invalid option -- 'v'")
        );
        assert_eq!(
            asked(&["processes"]).err().as_deref(),
            Some("extra operand 'processes'")
        );
        assert_eq!(asked(&["--help"]).err().as_deref(), Some("help"));
        assert_eq!(asked(&["--version"]).err().as_deref(), Some("version"));
    }

    /// Verifies: REQ-ARG-16. Technique: partition -- each page's switch.
    /// Oracle: specification (GNOME System Monitor's options,
    /// `src/application.cpp`: `-p`, `-r`, `-f` by their long names, in the
    /// order a start reads them; the window's names of its pages).
    #[test]
    fn the_switches_are_the_tree_s_in_upstream_s_order() {
        assert_eq!(
            switches().collect::<Vec<_>>(),
            [
                ("show-processes-tab", b'p', "processes"),
                ("show-resources-tab", b'r', "resources"),
                ("show-file-systems-tab", b'f', "disks"),
            ]
        );
    }
}
