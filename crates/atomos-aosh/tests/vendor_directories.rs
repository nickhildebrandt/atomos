// SPDX-License-Identifier: GPL-2.0-only

//! The vendor directories -- where a package lays functions, completions
//! and configuration snippets for the Shell -- as the Shell's own
//! `share/config.fish` names them from `XDG_DATA_DIRS`, read by the
//! Shell's parser in this process: only an absolute entry names one, as
//! the XDG Base Directory Specification says. A relative entry would name
//! a directory below whichever one is current, whose `ls.fish` the next
//! `ls` would run (security review S2's S2-07). A test binary of its own,
//! since the process is set up once, on the thread of its one test, as the
//! program sets itself up.

use std::path::Path;

use atomos_aosh::env::{EnvMode, EnvSetMode, EnvStack, Environment};
use atomos_aosh::io::IoChain;
use atomos_aosh::parser::{CancelBehaviour, Parser};
use atomos_aosh_widestring::{L, WString};

/// The variables `share/config.fish` names the vendor directories in, of
/// functions, completions and configuration snippets.
const VENDOR_VARIABLES: [(&str, &str); 3] = [
    ("__fish_vendor_functionsdirs", "vendor_functions.d"),
    ("__fish_vendor_completionsdirs", "vendor_completions.d"),
    ("__fish_vendor_confdirs", "vendor_conf.d"),
];

/// The vendor directories of `kind` below each of `data_directories`.
fn below(data_directories: &[&str], kind: &str) -> Vec<String> {
    data_directories
        .iter()
        .map(|directory| format!("{directory}/{kind}"))
        .collect()
}

/// What each of [`VENDOR_VARIABLES`] holds once `parser` has read the
/// crate's `share/config.fish` with `XDG_DATA_DIRS` set to `data_dirs`.
fn vendor_directories(parser: &mut Parser, data_dirs: &str) -> Vec<(String, Vec<String>)> {
    let global = EnvSetMode::new(EnvMode::GLOBAL_EXPORTED, false);
    let configuration = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("share")
        .join("config.fish");
    let configuration = configuration.to_str().expect("the crate's path is text");
    for (name, value) in [
        ("XDG_DATA_DIRS", data_dirs),
        // A locale of its own, so that the file looks for none in the
        // machine's files.
        ("LANG", "C.UTF-8"),
        ("configuration", configuration),
    ] {
        parser
            .vars()
            .set_one(&WString::from(name), global, WString::from(value));
    }
    parser.eval(L!("source $configuration"), &IoChain::new());
    VENDOR_VARIABLES
        .iter()
        .map(|(name, _)| {
            let value = parser
                .vars()
                .get(&WString::from(*name))
                .unwrap_or_else(|| panic!("config.fish sets {name}"));
            let directories = value.as_list().iter().map(ToString::to_string).collect();
            ((*name).to_owned(), directories)
        })
        .collect()
}

/// Verifies: REQ-SHELL-498.
/// Technique: partition of `XDG_DATA_DIRS` -- absolute entries only,
/// absolute entries among a relative and an empty one, relative entries
/// only, the variable empty. Oracle: the XDG Base Directory Specification (a relative entry is
/// ignored; where the variable names no directory, `/usr/local/share` and
/// `/usr/share` hold) with the Shell's own place `aosh` below each.
#[test]
fn only_an_absolute_entry_of_xdg_data_dirs_names_a_vendor_directory() {
    atomos_aosh::topic_monitor::init();
    atomos_aosh::threads::init();
    atomos_aosh::proc::proc_init();
    let mut parser = Parser::new(EnvStack::new(), CancelBehaviour::default());
    for (data_dirs, named) in [
        (
            "/opt/share:/usr/share/",
            ["/opt/share/aosh", "/usr/share/aosh"],
        ),
        (
            "relative::/opt/share:./also/relative:/usr/share/",
            ["/opt/share/aosh", "/usr/share/aosh"],
        ),
        (
            "relative:./also/relative",
            ["/usr/local/share/aosh", "/usr/share/aosh"],
        ),
        ("", ["/usr/local/share/aosh", "/usr/share/aosh"]),
    ] {
        let expected: Vec<(String, Vec<String>)> = VENDOR_VARIABLES
            .iter()
            .map(|(name, kind)| ((*name).to_owned(), below(&named, kind)))
            .collect();
        assert_eq!(
            vendor_directories(&mut parser, data_dirs),
            expected,
            "XDG_DATA_DIRS={data_dirs}"
        );
    }
}
