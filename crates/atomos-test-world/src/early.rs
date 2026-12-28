// SPDX-License-Identifier: Apache-2.0

//! What the test daemon reads of the machine's early bound of tasks as it
//! starts, before any claim of its own reloads systemd (roadmap M4.231,
//! decision 0152 §4): the journal's group's `pids.max` beside the
//! `DefaultTasksMax` every later unit is given, with when the journal's run
//! began, when `systemd-sysctl` started, and when systemd last loaded its
//! units again -- each in microseconds of the monotonic clock, as
//! `systemctl show` says them.
//!
//! ```text
//! TESTD early-tasks journal=9441 default=9441 began=6810998 sysctl=8202275 loaded=0
//! ```
//!
//! -- or, where the daemon could not read it, `TESTD early-tasks unread`, a
//! tab and why, escaped as a field is (`atomos_tsv::escape`). The line is read
//! from the first `TESTD ` on it, as an answer is ([`crate::answer`]), and
//! may end in the carriage return a console adds.
//!
//! The journal's unit is made before `systemd-sysctl` runs, and systemd works
//! its bound out of the kernel's `pid_max` of that moment; where the command
//! line set `pid_max` first, the bound is the default every later unit has.
//! A reload makes every bound anew at the next start beside it, so the
//! reading proves the start only where systemd loaded no units again since
//! the journal's run began: `UnitsLoadTimestampMonotonic` is set at each
//! reload (src/core/manager.c:2037 and :3784, systemd v257.13) and is 0 on a
//! boot that has not reloaded (:2104). The daemon writes the line, and a
//! QEMU test reads it, by this one definition (§5d rule 28).

/// What the line begins with.
pub const PREFIX: &str = "TESTD early-tasks ";

/// The word after [`PREFIX`] of a line that says why nothing was read.
const UNREAD: &str = "unread";

/// The line the daemon says as it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Early {
    /// What it read: `journal=<bound> default=<bound> began=<us>
    /// sysctl=<us> loaded=<us>`.
    Tasks(EarlyTasks),
    /// `unread<TAB><why>`: why it read nothing.
    Unread(String),
}

impl Early {
    /// The line that says it, without its newline: the reading's five
    /// values, each `key=value` and a space between them, or `unread`, a
    /// tab and why, escaped.
    ///
    /// A bound must hold no space and no line break, as no bound the kernel
    /// or systemd writes does: one that does is written all the same and
    /// does not read back as itself.
    #[must_use]
    pub fn written(&self) -> String {
        match self {
            Self::Tasks(tasks) => tasks.line(),
            Self::Unread(why) => format!("{PREFIX}{UNREAD}\t{}", atomos_tsv::escape(why)),
        }
    }

    /// The line `line` says, where it is one: from the first `TESTD ` on
    /// it, [`PREFIX`], then the reading's five values, or `unread`
    /// and after a tab why, one field. None for any other line, or one that
    /// holds no reading whole.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let rest = crate::answer::following(line, PREFIX)?;
        match rest
            .strip_prefix(UNREAD)
            .and_then(|why| why.strip_prefix('\t'))
        {
            Some(why) => (!why.contains('\t'))
                .then_some(why)
                .and_then(|why| atomos_tsv::unescape(why).ok())
                .map(|why| Self::Unread(why.into_owned())),
            None => EarlyTasks::fields(rest).map(Self::Tasks),
        }
    }
}

/// What the daemon read of the machine as it started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlyTasks {
    /// The journal's group's `pids.max`, as the kernel says it.
    pub journal: String,
    /// systemd's `DefaultTasksMax`.
    pub default: String,
    /// When the journal's run began: its `InactiveExitTimestampMonotonic`.
    pub began: u64,
    /// When `systemd-sysctl` started: its `ExecMainStartTimestampMonotonic`,
    /// 0 where it has not run.
    pub sysctl: u64,
    /// When systemd last loaded its units again:
    /// `UnitsLoadTimestampMonotonic`, 0 where it has not since it started.
    pub loaded: u64,
}

impl EarlyTasks {
    /// The line that says the reading, the [`Early::Tasks`] arm's.
    fn line(&self) -> String {
        let Self {
            journal,
            default,
            began,
            sysctl,
            loaded,
        } = self;
        format!(
            "{PREFIX}journal={journal} default={default} began={began} sysctl={sysctl} \
             loaded={loaded}"
        )
    }

    /// The reading `rest`, a line after its [`PREFIX`], says: the five
    /// values, each `key=value` in their order.
    fn fields(rest: &str) -> Option<Self> {
        let mut fields = rest.split(' ');
        let mut field = |key: &str| {
            fields
                .next()
                .and_then(|field| field.strip_prefix(key))
                .and_then(|value| value.strip_prefix('='))
                .map(str::to_owned)
        };
        let journal = field("journal")?;
        let default = field("default")?;
        let began = crate::answer::decimal(&field("began")?)?;
        let sysctl = crate::answer::decimal(&field("sysctl")?)?;
        let loaded = crate::answer::decimal(&field("loaded")?)?;
        fields.next().is_none().then_some(Self {
            journal,
            default,
            began,
            sysctl,
            loaded,
        })
    }

    /// Whether the reading proves that the journal's unit, made before
    /// `systemd-sysctl` ran, was bounded at the default every later unit
    /// has -- and why not: a reading taken after systemd made the bound
    /// anew proves nothing, and says so rather than holding.
    ///
    /// # Errors
    ///
    /// Why it does not.
    pub fn proves(&self) -> Result<(), Unproved> {
        let Self {
            journal,
            default,
            began,
            sysctl,
            loaded,
        } = self;
        if *sysctl == 0 {
            return Err(Unproved::Unsettled);
        }
        if began >= sysctl {
            return Err(Unproved::BeganLate {
                began: *began,
                sysctl: *sysctl,
            });
        }
        if loaded >= began {
            return Err(Unproved::LoadedAgain {
                loaded: *loaded,
                began: *began,
            });
        }
        if journal != default {
            return Err(Unproved::Bounded {
                journal: journal.clone(),
                default: default.clone(),
            });
        }
        Ok(())
    }
}

/// Why a reading does not prove the start's one figure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unproved {
    /// `systemd-sysctl` has not run: there is no start to prove yet.
    #[error("systemd-sysctl has not run")]
    Unsettled,
    /// The journal's run began after `systemd-sysctl`'s: started again, its
    /// bound proves nothing of the start.
    #[error(
        "the journal's run began at {began} us, not before systemd-sysctl's at {sysctl} us: its \
         bound proves nothing of the start"
    )]
    BeganLate {
        /// When the journal's run began.
        began: u64,
        /// When `systemd-sysctl` started.
        sysctl: u64,
    },
    /// systemd loaded its units again after the journal's run began: the
    /// bound was made anew.
    #[error(
        "systemd loaded its units again at {loaded} us, after the journal's run began at {began} \
         us: its bound was made anew"
    )]
    LoadedAgain {
        /// When systemd last loaded its units.
        loaded: u64,
        /// When the journal's run began.
        began: u64,
    },
    /// The journal, made before `systemd-sysctl`, holds a bound other than
    /// the default: its share was of another figure.
    #[error(
        "the journal, started before systemd-sysctl, is bounded at {journal} tasks, not the \
         default {default}"
    )]
    Bounded {
        /// The journal's bound.
        journal: String,
        /// systemd's `DefaultTasksMax`.
        default: String,
    },
}

#[cfg(test)]
pub(crate) mod tests {
    use proptest::prelude::*;

    use super::{Early, EarlyTasks, PREFIX};

    /// A machine whose command line set `pid_max` first: the 8 GiB plane's
    /// figures, and a boot that has not reloaded.
    fn held() -> EarlyTasks {
        EarlyTasks {
            journal: "9441".to_owned(),
            default: "9441".to_owned(),
            began: 6_810_998,
            sysctl: 8_202_275,
            loaded: 0,
        }
    }

    /// Verifies: REQ-BOOT-213. Technique: syntax. Oracle: specification.
    #[test]
    fn the_line_is_read_back_as_it_was_said_and_nothing_else_is() {
        let said = Early::Tasks(held()).written();
        assert_eq!(
            said,
            "TESTD early-tasks journal=9441 default=9441 began=6810998 sysctl=8202275 loaded=0"
        );
        // Wherever a console puts it, and with the carriage return it adds.
        let console = format!("[    9.1] atomos-testd[664]: {said}\r");
        assert_eq!(Early::read(&console), Some(Early::Tasks(held())));
        // The specification's line, as docs/boot/testd.md shows it.
        let page: Vec<&str> = include_str!("../../../docs/boot/testd.md")
            .lines()
            .filter(|line| line.starts_with(PREFIX))
            .collect();
        assert_eq!(page, [said.as_str()]);
        for broken in [
            "",
            "TESTD early-tasks",
            "TESTD early-tasks ",
            "TESTD early-tasks journal=9441",
            "TESTD early-tasks journal=9441 default=9441",
            "TESTD early-tasks journal=9441 default=9441 began=6810998",
            "TESTD early-tasks journal=9441 default=9441 began=6810998 sysctl=8202275",
            "TESTD early-tasks journal=9441 default=9441 began=1 sysctl=x loaded=0",
            "TESTD early-tasks journal=9441 default=9441 began=1 sysctl=2 loaded=x",
            "TESTD early-tasks journal=9441 default=9441 began=x sysctl=8202275 loaded=0",
            "TESTD early-tasks journal=9441 default=9441 began=+1 sysctl=2 loaded=0",
            "TESTD early-tasks journal=9441 default=9441 began=1 sysctl=2 loaded=0 more=1",
            "TESTD early-tasks journal=9441 default=9441 began=1 sysctl=2 loaded=0 loaded=0",
            "TESTD early-tasks journal=9441 default=9441 began=1 sysctl=2 loaded",
            "TESTD early-tasks default=9441 journal=9441 began=1 sysctl=2 loaded=0",
            "TESTD early-tasks unread",
            "TESTD early-tasks unread why",
            "TESTD early-tasks unread\tno bus\tagain",
            "TESTD ok layers:tasks_from_the_start [layers:-]\t\ttook=3",
            "TESTD ok a:b [x] TESTD early-tasks unread\tno bus",
        ] {
            assert_eq!(Early::read(broken), None, "{broken:?}");
        }
    }

    /// Verifies: REQ-BOOT-213. Technique: boundary. Oracle: round trip.
    #[test]
    fn why_nothing_was_read_holds_any_text_on_one_line() {
        // Technique: boundary -- why empty, and holding the four characters
        // a field escapes. Oracle: the specification: `unread`, a tab and
        // why, escaped as a field is and read back as it was.
        for (why, line) in [
            ("", "TESTD early-tasks unread\t"),
            ("no bus", "TESTD early-tasks unread\tno bus"),
            (
                "a\tb\nc\\d\re",
                "TESTD early-tasks unread\ta\\tb\\nc\\\\d\\re",
            ),
        ] {
            let unread = Early::Unread(why.to_owned());
            assert_eq!(unread.written(), line);
            assert_eq!(Early::read(&format!("{line}\r")), Some(unread));
        }
    }

    /// Verifies: REQ-BOOT-209, REQ-BOOT-213. Technique: partition, boundary. Oracle:
    /// specification, systemd v257.13's manager (src/core/manager.c:2037,
    /// :2104 and :3784).
    #[test]
    fn the_reading_proves_the_start_only_where_nothing_made_the_bound_anew() {
        assert_eq!(held().proves(), Ok(()));
        // A reload before the journal began is the start's own: its units
        // loaded once, the journal made after them.
        assert_eq!(
            EarlyTasks {
                loaded: 6_810_997,
                ..held()
            }
            .proves(),
            Ok(())
        );
        for (moved, why) in [
            (
                EarlyTasks {
                    journal: "4915".to_owned(),
                    ..held()
                },
                "the journal, started before systemd-sysctl, is bounded at 4915 tasks, not the \
                 default 9441",
            ),
            (
                EarlyTasks {
                    sysctl: 0,
                    ..held()
                },
                "systemd-sysctl has not run",
            ),
            (
                EarlyTasks {
                    began: 8_202_275,
                    ..held()
                },
                "the journal's run began at 8202275 us, not before systemd-sysctl's at 8202275 \
                 us: its bound proves nothing of the start",
            ),
            (
                EarlyTasks {
                    loaded: 6_810_998,
                    ..held()
                },
                "systemd loaded its units again at 6810998 us, after the journal's run began at \
                 6810998 us: its bound was made anew",
            ),
        ] {
            assert_eq!(
                moved.proves().map_err(|why| why.to_string()),
                Err(why.to_owned()),
                "{moved:?}"
            );
        }
    }

    /// Any line the daemon says as it starts: a bound as the kernel and
    /// systemd write one, no space and no control character in it.
    pub(crate) fn an_early() -> impl Strategy<Value = Early> {
        let bound = "[^ \\p{Cc}]{0,12}";
        prop_oneof![
            (bound, bound, any::<(u64, u64, u64)>()).prop_map(
                |(journal, default, (began, sysctl, loaded))| Early::Tasks(EarlyTasks {
                    journal,
                    default,
                    began,
                    sysctl,
                    loaded,
                })
            ),
            "(?s).{0,32}".prop_map(Early::Unread),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BOOT-213. Technique: property. Oracle: round trip.
        #[test]
        fn every_line_is_one_line_that_reads_back_as_itself(early in an_early()) {
            let line = early.written();
            prop_assert!(!line.contains('\n'));
            prop_assert_eq!(Early::read(&line), Some(early));
        }

        /// Verifies: REQ-BOOT-213. Technique: property. Oracle: round trip.
        #[test]
        fn any_text_is_read_or_refused_and_what_is_read_writes_back_the_same(
            line in "(TESTD early-tasks )?\\PC*\t?\\PC*",
        ) {
            if let Some(early) = Early::read(&line) {
                prop_assert_eq!(Early::read(&early.written()), Some(early));
            }
        }
    }
}
