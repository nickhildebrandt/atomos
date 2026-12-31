// SPDX-License-Identifier: Apache-2.0

//! `atomos-newgidmap`, linked at `/usr/bin/newgidmap`: newgidmap(1)'s
//! interface on an atomos image, which every rootless tool executes by
//! name -- util-linux's `unshare --map-auto`, a container tool, the
//! engine's sandbox laying a Debian environment. It holds no set-ID bit
//! and no capability (decision 0325): it opens the process's pidfd itself
//! and asks the map service, which judges and writes the groups map
//! (`gid_map`) of the process's user namespace
//! (`atomos_idmap_interface::client::run`).

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::process::ExitCode;

use atomos_journal::Priority;
use atomos_journal::message::map_clients::MAP_NOT_WRITTEN;
use atomos_syscall_process::thread::Ids;

fn main() -> ExitCode {
    // Its one line goes to standard error, the stream the tool that
    // executed it reads.
    let _ = atomos_journal::keep_the_stream();
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let words: Vec<String> = arguments
        .iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    match atomos_idmap_interface::client::run(Ids::Groups, &arguments) {
        Ok(()) => ExitCode::SUCCESS,
        // Why, as every atomos program says its last word: an entry of
        // the journal's catalogue on standard error, which the tool that
        // executed the command reads and shows.
        Err(failure) => {
            atomos_journal::say(
                Priority::Error,
                &MAP_NOT_WRITTEN,
                atomos_idmap_interface::client::said(Ids::Groups, &failure),
            );
            ExitCode::FAILURE
        }
    }
}
