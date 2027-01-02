// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/env/var.rs`; its names by atomos's rules, its
//! items documented and its tests named by what they show.
//!
//! A variable's value and flags, and the modes a variable is read and set
//! in: the scopes and the flags of `set` (`doc_src/cmds/set.rst`), kept
//! apart from the stack of scopes that holds the variables.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};

use atomos_aosh_wcstringutil::join_strings;
use atomos_aosh_widestring::{L, WString, wstr};
use libc::c_int;

use crate::env::r#impl::is_read_only;
use crate::signal::RawSignal;

/// The character a path variable's elements are joined with, in exporting
/// and in string expansion (fish 4.10.0's manual, the language page, "PATH variables").
pub const PATH_ARRAY_SEP: char = ':';
/// The character any other variable's elements are joined with, in
/// exporting and in string expansion (fish 4.10.0's manual, the language page, "Lists").
pub const NONPATH_ARRAY_SEP: char = ' ';

/// The scopes and flags a variable is read or set with: `set`'s options
/// `--local`, `--function`, `--global`, `--universal`, `--export`,
/// `--unexport`, `--path` and `--unpath` (`doc_src/cmds/set.rst`). No scope
/// means each, from the innermost out.
#[derive(Debug, Clone, Copy, PartialEq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one of `set`'s independent scope options, which any combination of names"
)]
pub struct EnvMode {
    /// Flag for local (to the current block) variable.
    pub local: bool,
    /// Flag for the variable of the function's outermost block (or the
    /// outermost local scope where no function runs).
    pub function: bool,
    /// Flag for global variable.
    pub global: bool,
    /// Flag for universal variable.
    pub universal: bool,
    /// Whether to export or unexport this variable.
    pub export: Option<bool>,
    /// Whether to mark/unmark this variable as a path variable.
    pub pathvar: Option<bool>,
}

impl Default for EnvMode {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl EnvMode {
    const DEFAULT: Self = Self {
        local: false,
        function: false,
        global: false,
        universal: false,
        export: None,
        pathvar: None,
    };

    /// Any scope, exported.
    pub const EXPORTED: Self = Self {
        export: Some(true),
        ..Self::DEFAULT
    };

    /// Any scope, not exported.
    pub const UNEXPORT: Self = Self {
        export: Some(false),
        ..Self::DEFAULT
    };

    /// The innermost local scope.
    pub const LOCAL: Self = Self {
        local: true,
        ..Self::DEFAULT
    };

    /// The innermost local scope, exported.
    pub const LOCAL_EXPORTED: Self = Self {
        export: Some(true),
        ..Self::LOCAL
    };

    /// The global scope.
    pub const GLOBAL: Self = Self {
        global: true,
        ..Self::DEFAULT
    };

    /// The global scope, exported.
    pub const GLOBAL_EXPORTED: Self = Self {
        export: Some(true),
        ..Self::GLOBAL
    };

    /// The universal scope, shared by every Shell of the person.
    pub const UNIVERSAL: Self = Self {
        universal: true,
        ..Self::DEFAULT
    };
}

/// How a variable is set: its [`EnvMode`], whether the person asked for
/// it, and whether the prompt is being drawn again meanwhile.
#[derive(Debug, Clone, Copy, Default)]
pub struct EnvSetMode {
    /// The scopes and flags the variable is set with.
    pub mode: EnvMode,

    /// Flag for variable update request from the user. All variable changes that are made directly
    /// by the user, such as those from the `read` and `set` builtin must have this flag set. It
    /// serves to indicate that an error should be returned if the user is attempting to modify
    /// a var that should not be modified by direct user action; e.g., a read-only var.
    pub user: bool,

    /// Whether the change comes while the prompt is drawn again, so that a
    /// change it dispatches does not draw it once more.
    pub is_repainting: bool,
}

impl EnvSetMode {
    /// A change the Shell makes itself, not the person.
    #[must_use]
    pub fn new(mode: EnvMode, is_repainting: bool) -> Self {
        Self::new_with(mode, false, is_repainting)
    }

    /// A change, the person's where `user` is set.
    #[must_use]
    pub fn new_with(mode: EnvMode, user: bool, is_repainting: bool) -> Self {
        Self {
            mode,
            user,
            is_repainting,
        }
    }
    /// A change the Shell makes while it starts, before any prompt.
    #[must_use]
    pub fn new_at_early_startup(mode: EnvMode) -> Self {
        Self::new_with(mode, false, false)
    }
}

/// A collection of status and pipestatus.
#[derive(Debug, Clone)]
pub struct Statuses {
    /// Status of the last job to exit.
    pub status: c_int,

    /// Signal from the most recent process in the last job that was terminated by a signal.
    /// None if all processes exited normally.
    pub kill_signal: Option<RawSignal>,

    /// Pipestatus value.
    pub pipestatus: Vec<c_int>,
}

impl Statuses {
    /// Return a Statuses for a single process status.
    #[must_use]
    pub fn just(status: c_int) -> Self {
        Statuses {
            status,
            kill_signal: None,
            pipestatus: vec![status],
        }
    }
}

impl Default for Statuses {
    fn default() -> Self {
        Self::just(0)
    }
}

/// A variable's flags.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct EnvVarFlags {
    /// Whether the variable is exported.
    pub exported: bool,
    /// Whether the variable is read only.
    pub read_only: bool,
    /// Whether the variable is a path variable.
    pub pathvar: bool,
}

/// `EnvVar` is an immutable value-type data structure representing the value of an environment
/// variable.
#[derive(Debug, Clone, PartialEq)]
pub struct EnvVar {
    /// The list of values in this variable.
    /// Arc allows for cheap copying
    values: Arc<[WString]>,
    /// The variable's flags.
    flags: EnvVarFlags,
}

impl Default for EnvVar {
    fn default() -> Self {
        /// A shared read-only empty list.
        static EMPTY_LIST: LazyLock<Arc<[WString]>> = LazyLock::new(|| Arc::new([]));

        EnvVar {
            values: Arc::clone(&*EMPTY_LIST),
            flags: EnvVarFlags::default(),
        }
    }
}

impl EnvVar {
    /// Creates a new `EnvVar`.
    #[must_use]
    pub fn new(value: WString, flags: EnvVarFlags) -> Self {
        Self::new_vec(vec![value], flags)
    }

    /// Creates a new `EnvVar`.
    #[must_use]
    pub fn new_vec(values: Vec<WString>, flags: EnvVarFlags) -> Self {
        EnvVar {
            values: values.into(),
            flags,
        }
    }

    /// Creates a new `EnvVar`, inferring the flags from the variable name.
    #[must_use]
    pub fn new_from_name_vec(name: &wstr, values: Vec<WString>) -> Self {
        Self::new_vec(values, Self::flags_for(name))
    }

    /// Creates a new `EnvVar`, inferring the flags from the variable name.
    #[must_use]
    pub fn new_from_name(name: &wstr, value: WString) -> Self {
        Self::new_from_name_vec(name, vec![value])
    }

    /// Returns whether the variable has no values or a single empty value.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty() || (self.values.len() == 1 && self.values[0].is_empty())
    }

    /// Returns whether the variable is exported.
    #[must_use]
    pub fn exports(&self) -> bool {
        self.flags.exported
    }

    /// Returns whether the variable is a path variable.
    #[must_use]
    pub fn is_pathvar(&self) -> bool {
        self.flags.pathvar
    }

    /// Returns whether the variable is read-only.
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.flags.read_only
    }

    /// Returns the variable's flags.
    #[must_use]
    pub fn flags(&self) -> EnvVarFlags {
        self.flags
    }

    /// Returns the variable's value as a string.
    #[must_use]
    pub fn as_string(&self) -> WString {
        join_strings(&self.values, self.delimiter())
    }

    /// Returns the variable's values.
    #[must_use]
    pub fn as_list(&self) -> &[WString] {
        &self.values
    }

    /// Returns the delimiter character used when converting from a list to a string.
    #[must_use]
    pub fn delimiter(&self) -> char {
        if self.is_pathvar() {
            PATH_ARRAY_SEP
        } else {
            NONPATH_ARRAY_SEP
        }
    }

    /// Returns a copy of the variable with new values.
    #[must_use]
    pub fn setting_vals(&self, values: Vec<WString>) -> Self {
        EnvVar {
            values: values.into(),
            flags: self.flags,
        }
    }

    /// Returns a copy of the variable with the export flag changed.
    #[must_use]
    pub fn setting_exports(&self, export: bool) -> Self {
        let mut flags = self.flags;
        flags.exported = export;
        EnvVar {
            values: self.values.clone(),
            flags,
        }
    }

    /// Returns a copy of the variable with the path variable flag changed.
    #[must_use]
    pub fn setting_pathvar(&self, pathvar: bool) -> Self {
        let mut flags = self.flags;
        flags.pathvar = pathvar;
        EnvVar {
            values: self.values.clone(),
            flags,
        }
    }

    /// Returns flags for a variable with the given name.
    #[must_use]
    pub fn flags_for(name: &wstr) -> EnvVarFlags {
        let mut result = EnvVarFlags::default();
        if is_read_only(name) {
            result.read_only = true;
        }
        result
    }
}

/// The variables of one scope, by name.
pub type VarTable = HashMap<WString, EnvVar>;

/// The variable the Shell states the terminal's colour theme in, `light`
/// or `dark` as the terminal answers (`doc_src/cmds/fish_config.rst`).
pub const FISH_TERMINAL_COLOUR_THEME_VAR: &wstr = L!("fish_terminal_color_theme");

#[cfg(test)]
mod tests {
    mod values {
        use crate::env::{EnvVar, EnvVarFlags, NONPATH_ARRAY_SEP, PATH_ARRAY_SEP, Statuses};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-316. Technique: partition. Oracle: fish's own
        /// test of variable values (`test_env_vars`), kept.
        #[test]
        fn a_value_equals_another_of_the_same_elements_and_flags_only() {
            let exported = EnvVarFlags {
                exported: true,
                ..EnvVarFlags::default()
            };
            let one = EnvVar::new(L!("abc").to_owned(), exported);
            let same = EnvVar::new_vec(vec![L!("abc").to_owned()], exported);
            let unexported = EnvVar::new_vec(vec![L!("abc").to_owned()], EnvVarFlags::default());
            let two = EnvVar::new_vec(vec![L!("abc").to_owned(), L!("def").to_owned()], exported);
            assert_eq!(one, same);
            assert_ne!(one, unexported);
            assert_ne!(one, two);
        }

        /// Verifies: REQ-SHELL-316. Technique: partition. Oracle:
        /// fish 4.10.0's manual, the language page ("PATH variables": joined with colons when
        /// quoted; "Lists": others with spaces).
        #[test]
        fn a_path_variable_joins_with_colons_and_any_other_with_spaces() {
            let elements = vec![L!("/bin").to_owned(), L!("/usr/bin").to_owned()];
            let plain = EnvVar::new_vec(elements, EnvVarFlags::default());
            assert_eq!(plain.delimiter(), NONPATH_ARRAY_SEP);
            assert_eq!(plain.as_string(), L!("/bin /usr/bin"));
            let path = plain.setting_pathvar(true);
            assert!(path.is_pathvar());
            assert_eq!(path.delimiter(), PATH_ARRAY_SEP);
            assert_eq!(path.as_string(), L!("/bin:/usr/bin"));
            assert_eq!(path.as_list(), plain.as_list());
        }

        /// Verifies: REQ-SHELL-316. Technique: boundary. Oracle:
        /// `doc_src/cmds/set.rst` (`set -q` and `test -n "$var"`: a variable
        /// of no elements or of one empty element is empty).
        #[test]
        fn a_variable_of_no_element_or_one_empty_element_is_empty() {
            assert!(EnvVar::default().is_empty());
            assert_eq!(EnvVar::default().as_list().len(), 0);
            assert!(EnvVar::new(WString::new(), EnvVarFlags::default()).is_empty());
            assert!(!EnvVar::new(L!("x").to_owned(), EnvVarFlags::default()).is_empty());
            let two_empty =
                EnvVar::new_vec(vec![WString::new(), WString::new()], EnvVarFlags::default());
            assert!(!two_empty.is_empty());
        }

        /// Verifies: REQ-SHELL-316. Technique: state-transition. Oracle:
        /// invariant: a changed copy differs from the original in the
        /// changed part alone.
        #[test]
        fn a_changed_copy_keeps_what_it_does_not_change() {
            let original = EnvVar::new(L!("a").to_owned(), EnvVarFlags::default());
            let exported = original.setting_exports(true);
            assert!(exported.exports());
            assert!(!original.exports());
            assert_eq!(exported.as_list(), original.as_list());
            let changed = exported.setting_vals(vec![L!("b").to_owned()]);
            assert_eq!(changed.as_list(), &[L!("b").to_owned()]);
            assert_eq!(changed.flags(), exported.flags());
            assert!(!changed.is_read_only());
        }

        /// Verifies: REQ-SHELL-318. Technique: partition. Oracle:
        /// fish 4.10.0's manual, the language page ("Special variables": `status`, `PWD` and
        /// the others are read-only, a variable of the person's is not).
        #[test]
        fn a_variable_the_shell_computes_is_flagged_read_only_by_its_name() {
            assert!(EnvVar::flags_for(L!("status")).read_only);
            assert!(EnvVar::new_from_name(L!("PWD"), L!("/").to_owned()).is_read_only());
            assert!(!EnvVar::flags_for(L!("umask")).read_only);
            assert!(!EnvVar::new_from_name_vec(L!("mine"), vec![]).is_read_only());
        }

        /// Verifies: REQ-SHELL-318. Technique: partition. Oracle:
        /// fish 4.10.0's manual, the language page (`$status` and `$pipestatus` of a single
        /// command: its status, alone).
        #[test]
        fn the_statuses_of_one_command_are_its_status_alone() {
            let statuses = Statuses::just(3);
            assert_eq!(statuses.status, 3);
            assert_eq!(statuses.pipestatus, vec![3]);
            assert_eq!(statuses.kill_signal, None);
            let none = Statuses::default();
            assert_eq!((none.status, none.pipestatus), (0, vec![0]));
        }
    }

    mod modes {
        use crate::env::{EnvMode, EnvSetMode};

        /// Verifies: REQ-SHELL-314. Technique: decision-table. Oracle:
        /// `doc_src/cmds/set.rst` (`-l`, `-g`, `-U`, `-x`, `-u` each set one
        /// scope or the export flag, no option none).
        #[test]
        fn each_mode_names_its_scope_and_export_flag_alone() {
            let scopes = |mode: EnvMode| {
                (
                    [mode.local, mode.function, mode.global, mode.universal],
                    mode.export,
                    mode.pathvar,
                )
            };
            let none = [false; 4];
            for (mode, expected) in [
                (EnvMode::default(), (none, None)),
                (EnvMode::EXPORTED, (none, Some(true))),
                (EnvMode::UNEXPORT, (none, Some(false))),
                (EnvMode::LOCAL, ([true, false, false, false], None)),
                (
                    EnvMode::LOCAL_EXPORTED,
                    ([true, false, false, false], Some(true)),
                ),
                (EnvMode::GLOBAL, ([false, false, true, false], None)),
                (
                    EnvMode::GLOBAL_EXPORTED,
                    ([false, false, true, false], Some(true)),
                ),
                (EnvMode::UNIVERSAL, ([false, false, false, true], None)),
            ] {
                assert_eq!(scopes(mode), (expected.0, expected.1, None), "{mode:?}");
            }
        }

        /// Verifies: REQ-SHELL-315. Technique: partition. Oracle:
        /// `doc_src/cmds/set.rst` (only a change the person asks for is
        /// refused on a read-only variable).
        #[test]
        fn a_set_mode_is_the_persons_only_where_it_says_so() {
            let shell = EnvSetMode::new(EnvMode::GLOBAL, true);
            assert!(!shell.user && shell.is_repainting && shell.mode == EnvMode::GLOBAL);
            let person = EnvSetMode::new_with(EnvMode::LOCAL, true, false);
            assert!(person.user && !person.is_repainting);
            let start = EnvSetMode::new_at_early_startup(EnvMode::UNIVERSAL);
            assert!(!start.user && !start.is_repainting && start.mode == EnvMode::UNIVERSAL);
        }
    }
}
