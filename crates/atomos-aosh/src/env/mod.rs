// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/env/mod.rs`; the locked `setenv` and `unsetenv`
//! cut; the process's own environment never changed.
//!
//! The Shell's variables: their scopes, their values and flags, the
//! variables the Shell computes, the places the start finds
//! ([`config_paths`]). The process's own environment is never changed: an
//! exported variable reaches a child through `execve`'s `envp` (the
//! coordinator's ruling 3 of 2026-12-29 on aoshm7). fish's documentation of
//! them is fish 4.10.0's manual, the language page ("Shell variables") and
//! `doc_src/cmds/set.rst`.

pub mod config_paths;
mod environment;
mod r#impl;
mod var;

use std::sync::atomic::AtomicUsize;

pub use environment::*;
pub use r#impl::is_read_only;
pub use var::*;

/// Limit `read` to 1 GiB (bytes, not wide chars) by default. This can be overridden with the
/// `fish_read_limit` variable.
pub const DEFAULT_READ_BYTE_LIMIT: usize = 1024 * 1024 * 1024;

/// The actual `read` limit in effect, defaulting to [`DEFAULT_READ_BYTE_LIMIT`] but overridable
/// with `$fish_read_limit`.
pub static READ_BYTE_LIMIT: AtomicUsize = AtomicUsize::new(DEFAULT_READ_BYTE_LIMIT);

#[cfg(test)]
mod tests {
    mod process_environment {
        use std::ffi::OsString;

        use crate::env::{EnvMode, EnvSetMode, EnvStack};
        use crate::prelude::*;
        use crate::tests::prelude::{serial, test_init};

        /// The process environment's entries `names` hold, in order.
        fn entries(names: &[&str]) -> Vec<Option<OsString>> {
            names.iter().map(std::env::var_os).collect()
        }

        /// Verifies: REQ-SHELL-320. Technique: state-transition. Oracle:
        /// the coordinator's ruling 3 of 2026-12-29 on aoshm7 (the Shell
        /// never calls `setenv` or `unsetenv`; its exported variables reach
        /// a child through `execve`'s `envp`) and POSIX `execve`.
        #[test]
        fn a_variable_set_reaches_a_child_s_environment_and_never_the_shell_s_own() {
            let _serial = serial();
            test_init();
            let names = ["TZ", "LC_ALL", "AOSH_TEST_EXPORTED"];
            let values = [L!("UTC-5"), L!("C.UTF-8"), L!("1")];
            let before = entries(&names);
            let vars = EnvStack::globals().create_child(true);
            let exported = EnvSetMode::new(EnvMode::GLOBAL_EXPORTED, false);
            for (name, value) in names.iter().zip(values) {
                _ = vars.set_one(&WString::from(*name), exported, value.to_owned());
            }
            let handed_on: Vec<String> = vars
                .export_array()
                .iter()
                .map(|entry| entry.to_string_lossy().into_owned())
                .collect();
            let after = entries(&names);
            for name in names {
                _ = vars.remove(&WString::from(name), exported);
            }
            assert!(handed_on.contains(&"TZ=UTC-5".to_owned()), "{handed_on:?}");
            assert!(
                handed_on.contains(&"AOSH_TEST_EXPORTED=1".to_owned()),
                "{handed_on:?}"
            );
            assert_eq!(after, before);
        }
    }
}
