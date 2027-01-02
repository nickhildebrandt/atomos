// SPDX-License-Identifier: Apache-2.0

//! The program as it is started: `--version` answered, a command line its
//! tree refuses refused with status 2, and each mode on a machine that carries
//! none of the backup's settings ended with status 1 -- `serve` with no
//! connection systemd accepted, `ask` with no endpoint it reaches -- each
//! said on its standard error, which is the journal's, as an error of its
//! message.

use atomos_journal::message::backup_endpoint::{ASK_FAILED, ENDPOINT_FAILED};
use atomos_journal::message::journal::COMMAND_LINE_REFUSED;
use atomos_testkit::run::Run;

/// The program run with `arguments`, its standard input empty and no
/// credentials or journal handed: its status, and what it wrote to its
/// standard output and its standard error.
fn started(arguments: &[&str]) -> (Option<i32>, String, String) {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-backup-endpoint"))
        .args(arguments)
        .env_remove("CREDENTIALS_DIRECTORY")
        .env_remove("JOURNAL_STREAM")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Whether `said` is one error of the message whose identifier is `id`.
fn one_error_of(said: &str, id: &str) -> bool {
    said.starts_with(&format!("<3>[{id}] ")) && said.lines().count() == 1
}

/// Verifies: REQ-BACKUP-216. Technique: partition. Oracle: specification
/// -- each start ends as the program's ends say: answered, refused,
/// failed.
#[test]
fn each_start_ends_as_its_mode_and_the_machine_s_settings_say() {
    let (status, out, _) = started(&["--version"]);
    assert_eq!(status, Some(0));
    assert!(out.starts_with("atomos-backup-endpoint "), "{out}");
    let (status, out, said) = started(&["listen"]);
    assert_eq!((status, out.as_str()), (Some(2), ""));
    assert!(
        said.starts_with(&format!("<3>[{}] ", COMMAND_LINE_REFUSED.id)),
        "{said}"
    );
    let (status, out, said) = started(&["serve"]);
    assert_eq!((status, out.as_str()), (Some(1), ""));
    assert!(one_error_of(&said, ENDPOINT_FAILED.id), "{said}");
    let (status, out, said) = started(&["ask", "files", "list"]);
    assert_eq!((status, out.as_str()), (Some(1), ""));
    assert!(one_error_of(&said, ASK_FAILED.id), "{said}");
}
