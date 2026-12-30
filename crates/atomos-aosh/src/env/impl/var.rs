// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/env/impl/var.rs`; its names by atomos's rules,
//! its items documented and tests added.
//!
//! The electric variables: the ones the Shell computes or keeps itself
//! (`status`, `pipestatus`, `PWD`, `umask`, `history`, the `__fish_*_dir`
//! places, ...), which the person cannot set, or only in the global scope
//! (fish 4.10.0's manual, the language page, "Special variables"). A table of their own, by
//! name, so that reading, setting and listing a variable ask it alike.

use atomos_aosh_widestring::wstr;

use crate::env::{
    EnvVar,
    r#impl::environment::{EnvLockGuard, EnvScopedImpl},
};

pub(super) use electric_values::ELECTRIC_VARIABLES;

/// Whether `name` is an electric variable, which the Shell computes or
/// keeps itself; the start imports no such variable from its environment.
pub(in crate::env) fn is_electric_var(name: &wstr) -> bool {
    ElectricVar::for_name(name).is_some()
}

/// Check if a variable may not be set using the set command.
pub fn is_read_only(name: &wstr) -> bool {
    ElectricVar::for_name(name).is_some_and(ElectricVar::readonly)
}

/// How a computed variable's value is read, under the environment's lock.
type Getter = fn(&EnvScopedImpl, &EnvLockGuard) -> EnvVar;

/// Where an electric variable's value comes from.
pub(super) enum ElectricValue {
    /// A variable kept in the global scope like any other, set by the
    /// Shell alone.
    Regular,
    /// A variable computed each time it is read.
    Computed(Getter),
}

/// One electric variable: its name, whether the person may set it, whether
/// it is exported, and where its value comes from.
pub(super) struct ElectricVar {
    /// The variable's name.
    pub(super) name: &'static wstr,
    /// Whether the person may not set it.
    readonly: bool,
    /// Whether it is exported to the Shell's children.
    exported: bool,
    /// Where its value comes from.
    value: ElectricValue,
}

impl ElectricVar {
    /// Return the `ElectricVar` with the given name, if any.
    pub(super) fn for_name(name: &wstr) -> Option<&'static ElectricVar> {
        ELECTRIC_VARIABLES
            .binary_search_by(|electric| electric.name.cmp(name))
            .ok()
            .map(|index| &ELECTRIC_VARIABLES[index])
    }

    /// Whether the person may not set it.
    pub(super) fn readonly(&self) -> bool {
        self.readonly
    }

    /// Its value, where the Shell computes it each time; `None` for a
    /// variable kept in the global scope.
    pub(super) fn compute(&self, env: &EnvScopedImpl, lock: &EnvLockGuard) -> Option<EnvVar> {
        match self.value {
            ElectricValue::Regular => None,
            ElectricValue::Computed(getter) => Some(getter(env, lock)),
        }
    }

    /// Whether it is exported to the Shell's children.
    pub(super) fn exports(&self) -> bool {
        self.exported
    }

    /// A read-only variable the Shell does not export.
    const fn new_default(name: &'static wstr, value: ElectricValue) -> ElectricVar {
        ElectricVar {
            name,
            readonly: true,
            exported: false,
            value,
        }
    }

    /// A read-only variable the Shell exports.
    const fn new_exported(name: &'static wstr, value: ElectricValue) -> ElectricVar {
        ElectricVar {
            name,
            readonly: true,
            exported: true,
            value,
        }
    }

    /// A variable the person may set, in the global scope only.
    const fn new_writable(name: &'static wstr, value: ElectricValue) -> ElectricVar {
        ElectricVar {
            name,
            readonly: false,
            exported: false,
            value,
        }
    }
}

/// The table of electric variables and the getters of the computed ones.
mod electric_values {
    use atomos_aosh_common::assert_sorted_by_name;
    use atomos_aosh_widestring::{L, ToWString, wstr};
    use nix::sys::stat::{Mode, umask};

    use super::{
        ElectricValue::{self, Computed, Regular},
        ElectricVar, Getter,
    };
    use crate::{
        env::r#impl::environment::{EnvLockGuard, EnvScopedImpl},
        env::{
            EnvMode, EnvVar, EnvVarFlags, FISH_BIN_DIR, FISH_CACHE_DIR, FISH_CONFIG_DIR,
            FISH_DATADIR_VAR, FISH_HELPDIR_VAR, FISH_MANDIR_VAR, FISH_SYSCONFDIR_VAR,
            FISH_TERMINAL_COLOUR_THEME_VAR, FISH_USER_DATA_DIR,
        },
        history::{History, history_id_from_var},
        kill::kill_entries,
        reader::{commandline_get_state, reader_status_count},
        sprintf,
        threads::is_main_thread,
    };

    /// A read-only variable the Shell does not export.
    const fn var(name: &'static wstr, value: ElectricValue) -> ElectricVar {
        ElectricVar::new_default(name, value)
    }
    /// A read-only variable the Shell exports.
    const fn exported_var(name: &'static wstr, value: ElectricValue) -> ElectricVar {
        ElectricVar::new_exported(name, value)
    }
    /// A variable the person may set, in the global scope only.
    const fn writable_var(name: &'static wstr, value: ElectricValue) -> ElectricVar {
        ElectricVar::new_writable(name, value)
    }

    /// The electric variables, sorted by name (held below), so that a name
    /// is found by binary search.
    pub(in crate::env) const ELECTRIC_VARIABLES: &[ElectricVar] = &[
        var(L!("FISH_VERSION"), Regular),
        exported_var(L!("PWD"), Computed(GET_PWD)),
        exported_var(L!("SHLVL"), Regular),
        var(L!("_"), Regular),
        var(FISH_BIN_DIR, Regular),
        var(FISH_CACHE_DIR, Regular),
        var(FISH_CONFIG_DIR, Regular),
        var(FISH_DATADIR_VAR, Regular),
        var(FISH_HELPDIR_VAR, Regular),
        var(FISH_MANDIR_VAR, Regular),
        var(FISH_SYSCONFDIR_VAR, Regular),
        var(FISH_USER_DATA_DIR, Regular),
        var(L!("fish_kill_signal"), Computed(GET_FISH_KILL_SIGNAL)),
        var(L!("fish_killring"), Computed(GET_FISH_KILLRING)),
        var(L!("fish_pid"), Regular),
        var(FISH_TERMINAL_COLOUR_THEME_VAR, Regular),
        var(L!("history"), Computed(GET_HISTORY)),
        var(L!("hostname"), Regular),
        var(L!("pipestatus"), Computed(GET_PIPESTATUS)),
        var(L!("status"), Computed(GET_STATUS)),
        var(L!("status_generation"), Computed(GET_STATUS_GENERATION)),
        writable_var(L!("umask"), Computed(GET_UMASK)),
        var(L!("version"), Regular),
    ];
    assert_sorted_by_name!(ELECTRIC_VARIABLES);

    /// `$PWD`: the scope's working directory, exported.
    const GET_PWD: Getter = |env, _lock| {
        EnvVar::new(
            env.perproc_data.pwd.clone(),
            EnvVarFlags {
                exported: true,
                ..EnvVarFlags::default()
            },
        )
    };
    /// `$fish_kill_signal`: the signal that ended the last job, or 0.
    const GET_FISH_KILL_SIGNAL: Getter = |env, _lock| {
        let statuses = &env.perproc_data.statuses;
        let signal = statuses.kill_signal.map_or(0, |signal| signal.code());
        EnvVar::new_from_name(L!("fish_kill_signal"), signal.to_wstring())
    };
    /// `$fish_killring`: the kill ring's entries, newest first.
    const GET_FISH_KILLRING: Getter =
        |_env, _lock| EnvVar::new_from_name_vec(L!("fish_killring"), kill_entries());
    /// `$history`: the session's history, newest first; empty off the main
    /// thread, where the history is not read.
    const GET_HISTORY: Getter = |env, lock| {
        if is_main_thread() {
            session_history(env, lock)
        } else {
            EnvVar::new_from_name_vec(L!("history"), vec![])
        }
    };

    /// The history of the session `$fish_history` names (or of the command
    /// line being edited), newest first. History may ask for an environment
    /// variable, so it is read under the lock the caller holds, never one
    /// taken here.
    pub(in crate::env) fn session_history(env: &EnvScopedImpl, lock: &EnvLockGuard) -> EnvVar {
        let history = commandline_get_state(true).history.unwrap_or_else(|| {
            let fish_history_var = env.getf(lock, L!("fish_history"), EnvMode::default());
            let history_id = history_id_from_var(fish_history_var);
            History::new(history_id)
        });
        EnvVar::new_from_name_vec(L!("history"), history.get_history())
    }

    /// `$pipestatus`: the status of each process of the last job.
    const GET_PIPESTATUS: Getter = |env, _lock| {
        let statuses = &env.perproc_data.statuses;
        let result = statuses
            .pipestatus
            .iter()
            .map(ToWString::to_wstring)
            .collect();
        EnvVar::new_from_name_vec(L!("pipestatus"), result)
    };
    /// `$status`: the last job's status.
    const GET_STATUS: Getter = |env, _lock| {
        let statuses = &env.perproc_data.statuses;
        EnvVar::new_from_name(L!("status"), statuses.status.to_wstring())
    };
    /// `$status_generation`: how many interactive commands' statuses were
    /// read.
    const GET_STATUS_GENERATION: Getter = |_env, _lock| {
        EnvVar::new_from_name(L!("status_generation"), reader_status_count().to_wstring())
    };
    /// `$umask`: the process's file mode creation mask, in octal.
    const GET_UMASK: Getter = |_env, _lock| {
        // note umask() is an absurd API: you call it to set the value and it returns the old
        // value. Thus we have to call it twice, to reset the value. The env_lock protects
        // against races. Guess what the umask is; if we guess right we don't need to reset it.
        let guess = Mode::S_IWGRP | Mode::S_IWOTH;
        let mask = umask(guess);
        if mask != guess {
            umask(mask);
        }
        EnvVar::new_from_name(L!("umask"), sprintf!("0%0.3o", mask.bits()))
    };
}

#[cfg(test)]
mod tests {
    mod table {
        use crate::env::r#impl::var::{ELECTRIC_VARIABLES, ElectricVar, is_electric_var};
        use crate::env::is_read_only;
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-318. Technique: partition. Oracle:
        /// fish 4.10.0's manual, the language page ("Special variables": `status`, `PWD`,
        /// `version` and the `__fish_*_dir` places are read-only; `umask` is
        /// set like any variable).
        #[test]
        fn a_computed_or_kept_variable_is_read_only_but_umask() {
            for name in [
                L!("status"),
                L!("PWD"),
                L!("version"),
                L!("__fish_data_dir"),
            ] {
                assert!(is_electric_var(name), "{name}");
                assert!(is_read_only(name), "{name}");
            }
            assert!(is_electric_var(L!("umask")));
            assert!(!is_read_only(L!("umask")));
            assert!(!is_electric_var(L!("PATH")));
            assert!(!is_read_only(L!("PATH")));
        }

        /// Verifies: REQ-SHELL-318. Technique: partition. Oracle:
        /// fish 4.10.0's manual, the language page (`PWD` and `SHLVL` are exported, `status`
        /// is not).
        #[test]
        fn pwd_and_shlvl_alone_are_exported() {
            let exported: Vec<&wstr> = ELECTRIC_VARIABLES
                .iter()
                .filter(|electric| electric.exports())
                .map(|electric| electric.name)
                .collect();
            assert_eq!(exported, [L!("PWD"), L!("SHLVL")]);
            assert!(
                ElectricVar::for_name(L!("status")).is_some_and(|electric| !electric.exports())
            );
        }

        /// Verifies: REQ-SHELL-318. Technique: property. Oracle: invariant:
        /// the binary search finds every name of the table, and no name
        /// between or beside two of them.
        #[test]
        fn every_name_of_the_table_is_found_and_no_other() {
            for electric in ELECTRIC_VARIABLES {
                let found = ElectricVar::for_name(electric.name).map(|found| found.name);
                assert_eq!(found, Some(electric.name));
                let mut beside = electric.name.to_owned();
                beside.push('~');
                assert!(ElectricVar::for_name(&beside).is_none(), "{beside}");
            }
            assert!(ElectricVar::for_name(L!("")).is_none());
        }
    }

    mod computed {
        use atomos_aosh_widestring::str2wcstring;

        use crate::env::r#impl::var::electric_values::session_history;
        use crate::env::{EnvMode, EnvSetMode, EnvStack, Environment as _, Statuses};
        use crate::prelude::*;
        use crate::signal::RawSignal;
        use crate::tests::prelude::{serial, test_init};

        /// Verifies: REQ-SHELL-318. Technique: partition. Oracle:
        /// fish 4.10.0's manual, the language page (`$status`, `$pipestatus`,
        /// `$fish_kill_signal` of the last job).
        #[test]
        fn the_statuses_read_back_as_the_last_job_left_them() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::new();
            vars.set_last_statuses(Statuses {
                status: 2,
                kill_signal: Some(RawSignal::new(libc::SIGTERM)),
                pipestatus: vec![1, 2],
            });
            let read = |name: &wstr| vars.get(name).map(|var| var.as_list().to_vec());
            assert_eq!(read(L!("status")), Some(vec![L!("2").to_owned()]));
            assert_eq!(
                read(L!("pipestatus")),
                Some(vec![L!("1").to_owned(), L!("2").to_owned()])
            );
            assert_eq!(
                read(L!("fish_kill_signal")),
                Some(vec![libc::SIGTERM.to_wstring()])
            );
            vars.set_last_statuses(Statuses::just(0));
            assert_eq!(read(L!("fish_kill_signal")), Some(vec![L!("0").to_owned()]));
            assert!(read(L!("status_generation")).is_some_and(|values| values.len() == 1));
            assert!(read(L!("fish_killring")).is_some());
        }

        /// Verifies: REQ-SHELL-318. Technique: state-transition. Oracle:
        /// fish 4.10.0's manual, the language page (`umask`: the file mode creation mask in
        /// octal) and POSIX `umask`.
        #[test]
        fn umask_reads_the_mask_set_in_octal() {
            let _serial = serial();
            test_init();
            let _kept = crate::env::r#impl::environment::tests::KeptUmask::now();
            let vars = EnvStack::new();
            let mode = EnvSetMode::new(EnvMode::GLOBAL, false);
            for (written, read) in [("077", "0077"), ("022", "0022")] {
                vars.set_one(L!("umask"), mode, str2wcstring(written));
                assert_eq!(
                    vars.get(L!("umask")).map(|var| var.as_string()),
                    Some(str2wcstring(read))
                );
            }
        }

        /// Verifies: REQ-SHELL-318. Technique: partition. Oracle:
        /// fish 4.10.0's manual, the language page (`$history` is empty where no history is
        /// read; the Shell reads it on its main thread alone).
        #[test]
        fn history_off_the_main_thread_is_empty() {
            let _serial = serial();
            test_init();
            let read = std::thread::spawn(|| {
                let vars = EnvStack::new();
                vars.get(L!("history")).map(|var| var.as_list().len())
            })
            .join();
            assert_eq!(read.ok(), Some(Some(0)));
        }

        /// Verifies: REQ-SHELL-318. Technique: partition. Oracle:
        /// `doc_src/cmds/history.rst` and fish 4.10.0's manual, the language page
        /// (`fish_history` names the session whose history `$history` is; a
        /// session never used has none).
        #[test]
        fn the_history_of_a_session_never_used_is_empty() {
            let _serial = serial();
            test_init();
            let vars = EnvStack::new();
            vars.set_one(
                L!("fish_history"),
                EnvSetMode::new(EnvMode::LOCAL, false),
                L!("aosh_test_never_used").to_owned(),
            );
            let history = vars.with_scoped_impl(session_history);
            assert_eq!(history.as_list().len(), 0);
            assert!(history.is_read_only());
        }
    }
}
