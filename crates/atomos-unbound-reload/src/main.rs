// SPDX-License-Identifier: Apache-2.0

//! `atomos-unbound-reload`: Unbound's reload, as its unit's `ExecReload=`
//! runs it ([`atomos_unbound_reload`]). It takes no arguments, says what
//! it did in the journal, and exits 0 once the resolver answers again with
//! its configuration read anew; 1 where it did not; 2 asked wrongly.

#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    // Which atomos made it, its one argument `--version` (decision 0068).
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return std::process::ExitCode::from(status);
    }
    let mut journal = atomos_journal::Process;
    std::process::ExitCode::from(atomos_unbound_reload::run(
        &words,
        std::path::Path::new(atomos_unbound_control::SOCKET),
        atomos_unbound_reload::WITHIN,
        &mut journal,
    ))
}
