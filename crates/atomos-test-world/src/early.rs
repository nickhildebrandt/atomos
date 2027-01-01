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
//! The journal's unit is made before `systemd-sysctl` runs, and systemd works
//! its bound out of the kernel's `pid_max` of that moment; where the command
//! line set `pid_max` first, the bound is the default every later unit has.
//! A reload makes every bound anew at the next start beside it, so the
//! reading proves the start only where systemd loaded no units again since
//! the journal's run began: `UnitsLoadTimestampMonotonic` is set at each
//! reload (src/core/manager.c:2037 and :3784, systemd v257.13) and is 0 on a
//! boot that has not reloaded (:2104). The daemon writes the line, and a
//! QEMU test reads it, by this one definition (§5d rule 28).

use std::fmt;

/// What the line begins with.
pub const PREFIX: &str = "TESTD early-tasks ";

/// How the record says a bound of tasks that bounds nothing: as systemd
/// says it, `DefaultTasksMax=infinity` (systemd.resource-control(5),
/// `TasksMax=`), where the kernel's `pids.max` says `max` -- the one word
/// the daemon writes for it and [`EarlyTasks::proves`] compares.
pub const UNBOUNDED: &str = "infinity";

/// What the daemon read of the machine as it started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlyTasks {
    /// The journal's group's `pids.max`, as systemd says a bound beside
    /// its `DefaultTasksMax`: [`UNBOUNDED`] where the kernel says `max`.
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
    /// The line the daemon says it by.
    #[must_use]
    pub fn line(&self) -> String {
        self.to_string()
    }

    /// The reading a line holds, read from the first [`PREFIX`] on it, or
    /// none where it holds none whole.
    #[must_use]
    pub fn read(line: &str) -> Option<Self> {
        let (_, rest) = line.split_once(PREFIX)?;
        let mut fields = rest.trim_end().split(' ');
        let mut field = |key: &str| {
            fields
                .next()
                .and_then(|field| field.strip_prefix(key))
                .and_then(|value| value.strip_prefix('='))
                .map(str::to_owned)
        };
        let journal = field("journal")?;
        let default = field("default")?;
        let began = field("began")?.parse().ok()?;
        let sysctl = field("sysctl")?.parse().ok()?;
        let loaded = field("loaded")?.parse().ok()?;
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

impl fmt::Display for EarlyTasks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            journal,
            default,
            began,
            sysctl,
            loaded,
        } = self;
        write!(
            f,
            "{PREFIX}journal={journal} default={default} began={began} sysctl={sysctl} \
             loaded={loaded}"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::EarlyTasks;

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
        let said = held().line();
        assert_eq!(
            said,
            "TESTD early-tasks journal=9441 default=9441 began=6810998 sysctl=8202275 loaded=0"
        );
        // Wherever a console puts it, and with the carriage return it adds.
        assert_eq!(
            EarlyTasks::read(&format!("[    9.1] atomos-testd[664]: {said}\r")),
            Some(held())
        );
        for broken in [
            "TESTD early-tasks journal=9441 default=9441 began=6810998 sysctl=8202275",
            "TESTD early-tasks journal=9441 default=9441 began=x sysctl=8202275 loaded=0",
            "TESTD early-tasks journal=9441 default=9441 began=1 sysctl=2 loaded=0 more=1",
            "TESTD early-tasks default=9441 journal=9441 began=1 sysctl=2 loaded=0",
            "TESTD ok layers:tasks_from_the_start [layers:-]\t\ttook=3",
        ] {
            assert_eq!(EarlyTasks::read(broken), None, "{broken}");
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
}
