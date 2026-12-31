// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/feature-flags/src/lib.rs`; its crate paths
//! renamed to atomos's crates, its flags' array made without `unsafe`, its
//! items documented and given a `Debug`, its metadata's fields all public and
//! its tests named as the sentences they prove.
//!
//! Flags to enable upcoming features: the changes of the language a person
//! turns on or off through `$fish_features`, each read where the Shell
//! decides by it.
//!
//! ```
//! use atomos_aosh_feature_flags::{FeatureFlag, feature_test, set_from_string};
//! use atomos_aosh_widestring::L;
//!
//! // `qmark-noglob` is on by default: a `?` is no wildcard.
//! assert!(feature_test(FeatureFlag::QuestionMarkNoGlob));
//! set_from_string(L!("no-qmark-noglob"));
//! assert!(!feature_test(FeatureFlag::QuestionMarkNoGlob));
//! ```

#![forbid(unsafe_code)]

use std::{
    cell::RefCell,
    sync::atomic::{AtomicBool, Ordering},
};

use atomos_aosh_widestring::{L, WExt as _, wstr};

/// The list of flags.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FeatureFlag {
    /// Whether ^ is supported for stderr redirection.
    StderrNoCaret,

    /// Whether ? is supported as a glob.
    QuestionMarkNoGlob,

    /// Whether string replace -r double-unescapes the replacement.
    StringReplaceBackslash,

    /// Whether "&" is not-special if followed by a word character.
    AmpersandNoBgInToken,
    /// Whether "%self" is expanded to fish's pid
    RemovePercentSelf,

    /// Remove `test`'s one and zero arg mode (make `test -n` return false etc)
    TestRequireArg,

    /// Whether to write OSC 133 prompt markers
    MarkPrompt,

    /// Do not look up $TERM in terminfo database.
    IgnoreTerminfo,

    /// Whether we are allowed to query the TTY for extra information.
    QueryTerm,

    /// Do not try to work around incompatible terminal.
    OmitTermWorkarounds,
}

#[derive(Debug)]
struct Features {
    // Values for the flags.
    // These are atomic to "fix" a race reported by tsan where tests of feature flags and other
    // tests which use them conceptually race.
    values: [AtomicBool; METADATA.len()],
}

/// Metadata about feature flags: a record of the table `METADATA`, read by
/// `status features` and `status test-feature`.
#[derive(Debug)]
pub struct FeatureMetadata {
    /// The flag itself.
    pub flag: FeatureFlag,

    /// User-presentable short name of the feature flag.
    pub name: &'static wstr,

    /// Comma-separated list of feature groups.
    pub groups: &'static wstr,

    /// User-presentable description of the feature flag.
    pub description: &'static wstr,

    /// Default flag value.
    pub default_value: bool,

    /// Whether the value can still be changed or not.
    pub read_only: bool,
}

/// The metadata, indexed by flag.
pub const METADATA: &[FeatureMetadata] = &[
    FeatureMetadata {
        flag: FeatureFlag::StderrNoCaret,
        name: L!("stderr-nocaret"),
        groups: L!("3.0"),
        description: L!("^ no longer redirects stderr (historical, can no longer be changed)"),
        default_value: true,
        read_only: true,
    },
    FeatureMetadata {
        flag: FeatureFlag::QuestionMarkNoGlob,
        name: L!("qmark-noglob"),
        groups: L!("3.0"),
        description: L!("? no longer globs"),
        default_value: true,
        read_only: false,
    },
    FeatureMetadata {
        flag: FeatureFlag::StringReplaceBackslash,
        name: L!("regex-easyesc"),
        groups: L!("3.1"),
        description: L!("string replace -r needs fewer \\'s"),
        default_value: true,
        read_only: false,
    },
    FeatureMetadata {
        flag: FeatureFlag::AmpersandNoBgInToken,
        name: L!("ampersand-nobg-in-token"),
        groups: L!("3.4"),
        description: L!("& only backgrounds if followed by a separator"),
        default_value: true,
        read_only: false,
    },
    FeatureMetadata {
        flag: FeatureFlag::RemovePercentSelf,
        name: L!("remove-percent-self"),
        groups: L!("4.0"),
        description: L!("%self is no longer expanded (use $fish_pid)"),
        default_value: false,
        read_only: false,
    },
    FeatureMetadata {
        flag: FeatureFlag::TestRequireArg,
        name: L!("test-require-arg"),
        groups: L!("4.0"),
        description: L!("builtin test requires an argument"),
        default_value: false,
        read_only: false,
    },
    FeatureMetadata {
        flag: FeatureFlag::MarkPrompt,
        name: L!("mark-prompt"),
        groups: L!("4.0"),
        description: L!("write OSC 133 prompt markers to the terminal"),
        default_value: true,
        read_only: false,
    },
    FeatureMetadata {
        flag: FeatureFlag::IgnoreTerminfo,
        name: L!("ignore-terminfo"),
        groups: L!("4.1"),
        description: L!(
            "do not look up $TERM in terminfo database (historical, can no longer be changed)"
        ),
        default_value: true,
        read_only: true,
    },
    FeatureMetadata {
        flag: FeatureFlag::QueryTerm,
        name: L!("query-term"),
        groups: L!("4.1"),
        description: L!("query the TTY to enable extra functionality"),
        default_value: true,
        read_only: false,
    },
    FeatureMetadata {
        flag: FeatureFlag::OmitTermWorkarounds,
        name: L!("omit-term-workarounds"),
        groups: L!("4.3"),
        description: L!("skip workarounds for incompatible terminals"),
        default_value: false,
        read_only: false,
    },
];

thread_local!(
    static LOCAL_OVERRIDE_STACK: RefCell<Vec<(FeatureFlag, bool)>> =
        const { RefCell::new(Vec::new()) };
);

/// The singleton shared feature set.
static FEATURES: Features = Features::new();

/// Perform a feature test on the global set of features.
#[must_use]
pub fn feature_test(flag: FeatureFlag) -> bool {
    if let Some(value) = LOCAL_OVERRIDE_STACK.with(|stack| {
        for &(overridden_feature, value) in stack.borrow().iter().rev() {
            if flag == overridden_feature {
                return Some(value);
            }
        }
        None
    }) {
        return value;
    }
    FEATURES.test(flag)
}

/// Parses a comma-separated feature-flag string, updating ourselves with the values.
/// Feature names or group names may be prefixed with "no-" to disable them.
/// The special group name "all" may be used for those who like to live on the edge.
/// Unknown features are silently ignored.
pub fn set_from_string<'a>(str: impl Into<&'a wstr>) {
    FEATURES.set_from_string(str.into());
}

impl Features {
    /// Every flag at its default: an array of flags made off, each then set
    /// from its row of [`METADATA`] by a loop the compiler runs, so that the
    /// shared set is a `static` made as the build compiles.
    const fn new() -> Self {
        let mut values = [const { AtomicBool::new(false) }; METADATA.len()];
        let mut index = 0;
        while index < METADATA.len() {
            values[index] = AtomicBool::new(METADATA[index].default_value);
            index += 1;
        }
        Features { values }
    }

    fn test(&self, flag: FeatureFlag) -> bool {
        self.values[flag as usize].load(Ordering::SeqCst)
    }

    fn set(&self, flag: FeatureFlag, value: bool) {
        self.values[flag as usize].store(value, Ordering::SeqCst);
    }

    fn set_from_string(&self, str: &wstr) {
        for entry in str.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }

            // A "no-" prefix inverts the sense.
            let (name, value) = match entry.strip_prefix("no-") {
                Some(suffix) => (suffix, false),
                None => (entry, true),
            };
            // Look for a feature with this name. If we don't find it, assume it's a group name and set
            // all features whose group contain it. Do nothing even if the string is unrecognised; this
            // is to allow uniform invocations of fish (e.g. disable a feature that is only present in
            // future versions).
            // The special name 'all' may be used for those who like to live on the edge.
            if let Some(feature) = METADATA.iter().find(|feature| feature.name == name) {
                // Only change it if it's not read-only.
                // Don't complain if it is, this is typically set from a variable.
                if !feature.read_only {
                    self.set(feature.flag, value);
                }
            } else {
                for feature in METADATA {
                    if (feature.groups == name || name == L!("all")) && !feature.read_only {
                        self.set(feature.flag, value);
                    }
                }
            }
        }
    }
}

/// Run code with a feature overridden.
/// This should only be used in tests.
pub fn with_overridden_feature(flag: FeatureFlag, value: bool, test_fn: impl FnOnce()) {
    LOCAL_OVERRIDE_STACK.with(|stack| {
        stack.borrow_mut().push((flag, value));
        test_fn();
        stack.borrow_mut().pop();
    });
}

#[cfg(test)]
mod tests {
    use atomos_aosh_widestring::L;

    use super::{
        FeatureFlag, Features, METADATA, feature_test, set_from_string, with_overridden_feature,
    };

    /// Verifies: REQ-SHELL-460. Technique: partition. Oracle: specification.
    ///
    /// A read-only flag keeps its value whether the string names it on or off, and a name no
    /// flag or group has changes nothing.
    #[test]
    fn a_read_only_flag_keeps_its_value_whatever_the_string_says() {
        let features = Features::new();
        features.set_from_string(L!("stderr-nocaret,nonsense"));
        assert!(features.test(FeatureFlag::StderrNoCaret));
        features.set_from_string(L!("stderr-nocaret,no-stderr-nocaret,nonsense"));
        assert!(features.test(FeatureFlag::StderrNoCaret));
    }

    /// Verifies: REQ-SHELL-460. Technique: partition. Oracle: specification.
    ///
    /// A writable flag named alone is turned off by its name after `no-`, and on again by its
    /// name.
    #[test]
    fn a_writable_flag_named_alone_is_turned_off_and_on() {
        let features = Features::new();
        features.set_from_string(L!("no-qmark-noglob"));
        assert!(!features.test(FeatureFlag::QuestionMarkNoGlob));
        features.set_from_string(L!("qmark-noglob"));
        assert!(features.test(FeatureFlag::QuestionMarkNoGlob));
    }

    /// Verifies: REQ-SHELL-460. Technique: decision-table. Oracle: specification.
    ///
    /// A group's name sets every writable flag of the group, `all` every writable flag, and
    /// `no-` before either turns them off; read-only flags stay as they are.
    #[test]
    fn a_group_name_and_all_set_every_writable_flag_they_name() {
        let features = Features::new();
        features.set_from_string(L!("no-3.0"));
        assert!(!features.test(FeatureFlag::QuestionMarkNoGlob));
        assert!(features.test(FeatureFlag::StderrNoCaret));
        assert!(features.test(FeatureFlag::StringReplaceBackslash));

        features.set_from_string(L!(" all ,,"));
        for feature in METADATA.iter().filter(|feature| !feature.read_only) {
            assert!(features.test(feature.flag), "{}", feature.name);
        }

        features.set_from_string(L!("no-all"));
        for feature in METADATA {
            assert_eq!(
                features.test(feature.flag),
                feature.read_only && feature.default_value,
                "{}",
                feature.name
            );
        }
    }

    /// Verifies: REQ-SHELL-124. Technique: exhaustive. Oracle: invariant.
    ///
    /// The table lists every flag once, at the index of the flag itself, so that `status
    /// features` names each flag with its own state.
    #[test]
    fn the_metadata_lists_each_flag_once_at_its_own_index() {
        let mut counts: [usize; METADATA.len()] = [0; METADATA.len()];
        for feature in METADATA {
            counts[feature.flag as usize] += 1;
        }
        for count in counts {
            assert_eq!(count, 1);
        }

        for (index, feature) in METADATA.iter().enumerate() {
            assert_eq!(feature.flag as usize, index, "{}", feature.name);
        }
        assert_eq!(
            METADATA[FeatureFlag::StderrNoCaret as usize].name,
            L!("stderr-nocaret")
        );
    }

    /// Verifies: REQ-SHELL-124, REQ-SHELL-460. Technique: decision-table (each flag's
    /// row). Oracle: specification (fish 4.10.0's `doc_src/language.rst`, "Feature flags":
    /// the table `status features` prints -- each flag's name, its default and the version
    /// that groups it -- and the two flags that "cannot be turned off", `stderr-nocaret` and
    /// `ignore-terminfo`).
    #[test]
    fn each_flag_has_the_name_default_and_group_fish_documents() {
        let documented = [
            (
                FeatureFlag::StderrNoCaret,
                "stderr-nocaret",
                true,
                "3.0",
                true,
            ),
            (
                FeatureFlag::QuestionMarkNoGlob,
                "qmark-noglob",
                true,
                "3.0",
                false,
            ),
            (
                FeatureFlag::StringReplaceBackslash,
                "regex-easyesc",
                true,
                "3.1",
                false,
            ),
            (
                FeatureFlag::AmpersandNoBgInToken,
                "ampersand-nobg-in-token",
                true,
                "3.4",
                false,
            ),
            (
                FeatureFlag::RemovePercentSelf,
                "remove-percent-self",
                false,
                "4.0",
                false,
            ),
            (
                FeatureFlag::TestRequireArg,
                "test-require-arg",
                false,
                "4.0",
                false,
            ),
            (FeatureFlag::MarkPrompt, "mark-prompt", true, "4.0", false),
            (
                FeatureFlag::IgnoreTerminfo,
                "ignore-terminfo",
                true,
                "4.1",
                true,
            ),
            (FeatureFlag::QueryTerm, "query-term", true, "4.1", false),
            (
                FeatureFlag::OmitTermWorkarounds,
                "omit-term-workarounds",
                false,
                "4.3",
                false,
            ),
        ];
        assert_eq!(METADATA.len(), documented.len());
        let features = Features::new();
        for (flag, name, default, group, read_only) in documented {
            let row = &METADATA[flag as usize];
            assert_eq!(row.flag, flag);
            assert_eq!(row.name, name);
            assert_eq!(row.default_value, default, "{name}");
            assert_eq!(row.groups, group, "{name}");
            assert_eq!(row.read_only, read_only, "{name}");
            assert_eq!(features.test(flag), default, "{name} starts at its default");
        }
    }

    /// Verifies: REQ-SHELL-341. Technique: state-transition. Oracle: specification.
    ///
    /// A feature overridden on or off answers as overridden, and of two nested overrides the
    /// inner one answers.
    #[test]
    fn an_overridden_feature_answers_its_innermost_override() {
        with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, true, || {
            assert!(feature_test(FeatureFlag::QuestionMarkNoGlob));
        });

        with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, false, || {
            assert!(!feature_test(FeatureFlag::QuestionMarkNoGlob));
        });

        with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, false, || {
            with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, true, || {
                assert!(feature_test(FeatureFlag::QuestionMarkNoGlob));
            });
        });
    }

    /// Verifies: REQ-SHELL-341, REQ-SHELL-460. Technique: partition. Oracle: specification.
    ///
    /// While another flag is overridden, a flag answers from the Shell's own set, and there a
    /// read-only flag stays on whatever the string says; the string names only a read-only
    /// flag, so the set the other tests read is unchanged.
    #[test]
    fn a_flag_not_overridden_answers_from_the_shells_own_set() {
        with_overridden_feature(FeatureFlag::QuestionMarkNoGlob, false, || {
            set_from_string(L!("no-stderr-nocaret"));
            assert!(feature_test(FeatureFlag::StderrNoCaret));
            assert!(!feature_test(FeatureFlag::QuestionMarkNoGlob));
        });
    }

    /// Verifies: REQ-SHELL-468. Technique: partition. Oracle: specification.
    ///
    /// A flag's metadata shows its name and state in its `Debug` text.
    #[test]
    fn a_flags_metadata_shows_its_name_in_its_debug_text() {
        let text = format!("{:?}", METADATA[FeatureFlag::QueryTerm as usize]);
        assert!(text.contains("QueryTerm"), "{text}");
        assert!(text.contains("read_only: false"), "{text}");
        assert!(format!("{:?}", Features::new()).starts_with("Features"));
    }
}
