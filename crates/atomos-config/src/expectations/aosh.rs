// SPDX-License-Identifier: Apache-2.0

//! The atomos Shell, claimed on every machine (D-20261223-0301, roadmap
//! M24.47): the standard interactive shell of every image, whatever its
//! configuration, laid by the build where atomos's table of programs places
//! it -- the program at `/usr/bin/aosh`, the language's data at
//! `/usr/share/aosh`, the system's configuration at `/etc/aosh`
//! ([`atomos_programs::AOSH`], the one statement of each place, which the
//! build lays from and every claim here asks by).
//!
//! **Where the Shell finds its vendor directories**: the vendor directories
//! of functions, completions and configuration snippets are named by the
//! absolute entries of `XDG_DATA_DIRS` alone, a relative or empty entry
//! naming none, and by `/usr/local/share/aosh` and `/usr/share/aosh` where
//! no entry is absolute or the variable is empty (REQ-SHELL-498). What a
//! login's `XDG_DATA_DIRS` holds is the login's, which no claim here asks.
//!
//! Three claims, each asked of the running machine by the Shell itself:
//! it answers its version line (REQ-SHELL-191); it names
//! `/usr/share/aosh` as the language's data directory and reads the files
//! there (REQ-SHELL-291, REQ-SHELL-403, REQ-SHELL-126); and its system's
//! configuration place and its function and completion paths are its own,
//! none of fish's (REQ-SHELL-295, for those alone). The regular expressions the Shell's language offers
//! are claimed once the library they link is on the image (03-aoshu4b).

use atomos_programs::AOSH;

use super::{Breaker, Check, Expectation, Level, Origin};

/// What every machine claims of its Shell.
pub(super) fn derive() -> Vec<Expectation> {
    vec![version(), language(), own_places()]
}

/// The Shell's data directory, where the build lays the language's data.
fn share() -> String {
    AOSH.share().unwrap_or_default()
}

/// The Shell's configuration of the whole system, where the build lays it.
fn configuration() -> String {
    AOSH.configuration().unwrap_or_default()
}

/// The language's own configuration in its data directory, which the
/// Shell sources first whenever it starts (REQ-SHELL-296).
fn language_s_configuration() -> String {
    format!("{}/config.fish", share())
}

/// A wildcard pattern every place below a directory of fish's matches
/// (REQ-SHELL-295), and none of the Shell's own.
const FISH_PLACE: &str = "*/fish*";

/// A place of fish's the breaker makes the Shell look for functions in.
const FISH_FUNCTIONS: &str = "/usr/share/fish/functions";

/// Where the breaker keeps the language's configuration it binds over the
/// laid one.
const BROKEN_CONFIGURATION: &str = "/run/atomos-broken-aosh-config.fish";

/// The Shell given one command, `script`, as a person's `-c` gives it.
fn running(script: String) -> Vec<String> {
    vec![AOSH.path.to_owned(), "-c".to_owned(), script]
}

/// The Shell says its version line (REQ-SHELL-191): `aosh`, atomos's
/// version, and in brackets the commit it was built from and its day, as
/// every program of atomos says it (decision 0068). The commit is the
/// release's, which the configuration does not know, so the claim asks the
/// line's beginning, to the bracket. Broken by coreutils' `true` bound
/// over the program, which says its own version line instead.
fn version() -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("mount --bind /usr/bin/true {}", AOSH.path),
            mends: format!("umount {}", AOSH.path),
        },
        id: "aosh:version".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("aosh"),
        check: Check::CommandOutputContains {
            argv: vec![AOSH.path.to_owned(), "--version".to_owned()],
            needle: format!("{} {} (", AOSH.name, crate::os_release::VERSION),
        },
    }
}

/// The language's data is where the build laid it, and the Shell reads it
/// there: it names `/usr/share/aosh` as its data directory, set to the
/// place it found (REQ-SHELL-403, REQ-SHELL-291), and lists the language's
/// own `config.fish` among the files below it (REQ-SHELL-126), each on a
/// line of its own. Broken by the tree moved aside, which leaves the Shell
/// no file to list -- it warns that it cannot read the language's
/// `config.fish` (REQ-SHELL-296).
fn language() -> Expectation {
    let share = share();
    let aside = format!("{share}-atomos-broken");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("mv {share} {aside}"),
            mends: format!("mv {aside} {share}"),
        },
        id: "aosh:language".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("aosh"),
        check: Check::CommandOutputContains {
            argv: running("echo $__fish_data_dir; status list-files config.fish".to_owned()),
            needle: format!("{share}\nconfig.fish\n"),
        },
    }
}

/// The system's configuration place and the function and completion paths
/// are the Shell's own, none of fish's: its configuration of the whole
/// system is `/etc/aosh` and its data `/usr/share/aosh` (REQ-SHELL-403),
/// asked by the Shell's own `test` (REQ-SHELL-81, REQ-SHELL-84,
/// REQ-SHELL-88), and no directory it looks for functions or completions
/// in lies below a place of fish's, its `string match` finding none
/// (REQ-SHELL-147) -- REQ-SHELL-295 for the system's configuration place
/// and those paths alone. A person's places, and the history and universal
/// variables the row names besides, are a home's, which no claim of the
/// machine asks: the Shell's own tests hold them. The claim asks the Shell
/// where it reads, not whether a place of fish's is on the machine: a
/// Debian package the configuration installs may lay one, which the Shell
/// never reads. Broken by the language's configuration bound over with a
/// copy that adds fish's functions to the places the Shell looks in.
fn own_places() -> Expectation {
    let laid = language_s_configuration();
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "cp {laid} {BROKEN_CONFIGURATION} \
                 && printf 'set -g fish_function_path $fish_function_path {FISH_FUNCTIONS}\\n' \
                 >> {BROKEN_CONFIGURATION} && mount --bind {BROKEN_CONFIGURATION} {laid}"
            ),
            mends: format!("umount {laid} && rm {BROKEN_CONFIGURATION}"),
        },
        id: "aosh:own_places".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("aosh"),
        check: Check::CommandSucceeds {
            argv: running(format!(
                "test \"$__fish_sysconf_dir\" = {} -a \"$__fish_data_dir\" = {}; \
                 and not string match -- '{FISH_PLACE}' $fish_function_path $fish_complete_path",
                configuration(),
                share()
            )),
        },
    }
}
