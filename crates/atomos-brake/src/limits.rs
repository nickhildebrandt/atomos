// SPDX-License-Identifier: Apache-2.0

//! The limits an executor holds acts to, a line for each class as the
//! image carries them (`/etc/atomos/brake`) and an update's manifest
//! declares them: the project's `brake` block with every class it leaves
//! out at its default, written by the build.
//!
//! Each class has two limits, each over an hour and a day ([`Scope`]): one
//! actor's, and the project's -- every actor's acts together. A line is the
//! class's word, then the actor's hour and day, then the project's:
//!
//! ```text
//! administrator_grants 3 5 6 10
//! administrator_removals 5 10 10 20
//! ...
//! ```
//!
//! **Lowering takes effect at once, raising only after it was admitted.** An
//! executor judges a statement by the lower of the limits it runs under and
//! the limits the statement declares ([`Limits::lower`]): a publish that
//! lowers a limit is itself held to the lower one, and one that raises a
//! limit is held to the limits in force, its raise a weakening that needs
//! four eyes ([`Limits::raised`], decision 0097).

use std::fmt::Write as _;

use crate::class::Class;

/// Where the image carries them.
pub const IN_IMAGE: &str = "/etc/atomos/brake";

/// The two windows a class is counted over: an hour for a burst, a day for
/// the slow and steady -- each sliding, never one that starts afresh on the
/// hour, which would let twice a limit through across its edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Window {
    /// The last hour.
    Hour,
    /// The last day.
    Day,
}

impl Window {
    /// Both, the shorter first.
    pub const ALL: [Self; 2] = [Self::Hour, Self::Day];

    /// The word the metrics and the ledger's readers say it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Hour => "hour",
            Self::Day => "day",
        }
    }

    /// The unit a rate over it is written with in the project's `brake`
    /// block: `10/h`, `100/d`.
    #[must_use]
    pub fn unit(self) -> &'static str {
        match self {
            Self::Hour => "h",
            Self::Day => "d",
        }
    }

    /// How long it is, in milliseconds.
    #[must_use]
    pub fn milliseconds(self) -> u64 {
        match self {
            Self::Hour => 3_600_000,
            Self::Day => 86_400_000,
        }
    }
}

/// Whose acts a limit holds together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// One actor's acts: what one key does.
    Actor,
    /// Every actor's acts together: what many keys, or a name renamed, do.
    Project,
}

impl Scope {
    /// Both, the narrower first.
    pub const ALL: [Self; 2] = [Self::Actor, Self::Project];

    /// The word the metrics and the project's `brake` block say it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Actor => "actor",
            Self::Project => "project",
        }
    }
}

/// The most of a class's acts made in each window, by one actor or by the
/// project: the act that would take the count past it is blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    /// In the last hour.
    pub hour: u64,
    /// In the last day.
    pub day: u64,
}

impl Limit {
    /// The limit over `window`.
    #[must_use]
    pub fn over(self, window: Window) -> u64 {
        match window {
            Window::Hour => self.hour,
            Window::Day => self.day,
        }
    }

    /// The count from which an act over `window` alerts: half the limit,
    /// rounded up.
    #[must_use]
    pub fn alerting(self, window: Window) -> u64 {
        self.over(window).div_ceil(2)
    }
}

/// The limits of every class, in both scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// A limit for each class, in [`Class::ALL`]'s order, each in
    /// [`Scope::ALL`]'s.
    each: [[Limit; 2]; Class::ALL.len()],
}

impl Default for Limits {
    /// Every class at its default.
    fn default() -> Self {
        Self {
            each: Class::ALL.map(|class| Scope::ALL.map(|scope| class.default_limit(scope))),
        }
    }
}

impl Limits {
    /// The limit of `class` in `scope`.
    #[must_use]
    pub fn of(&self, class: Class, scope: Scope) -> Limit {
        self.each[index(class)][scope as usize]
    }

    /// The same, `class` held to `limit` in `scope`.
    #[must_use]
    pub fn with(mut self, class: Class, scope: Scope, limit: Limit) -> Self {
        self.each[index(class)][scope as usize] = limit;
        self
    }

    /// The lower of these and `other`, window by window: what a statement
    /// that declares `other` is judged by where these are in force -- a
    /// lowering at once, a raise not before it is admitted.
    #[must_use]
    pub fn lower(&self, other: &Self) -> Self {
        let mut lower = self.clone();
        for class in Class::ALL {
            for scope in Scope::ALL {
                let (running, declared) = (self.of(class, scope), other.of(class, scope));
                lower = lower.with(
                    class,
                    scope,
                    Limit {
                        hour: running.hour.min(declared.hour),
                        day: running.day.min(declared.day),
                    },
                );
            }
        }
        lower
    }

    /// Each class and scope `declared` allows more of than these, in
    /// either window, in the catalogue's order: the limits a statement
    /// raises over those in force -- a weakening (decision 0097).
    #[must_use]
    pub fn raised(&self, declared: &Self) -> Vec<(Class, Scope)> {
        Class::ALL
            .into_iter()
            .flat_map(|class| Scope::ALL.map(|scope| (class, scope)))
            .filter(|(class, scope)| {
                let (running, raised) = (self.of(*class, *scope), declared.of(*class, *scope));
                raised.hour > running.hour || raised.day > running.day
            })
            .collect()
    }

    /// The line of `class`, as the image's file writes it and a manifest
    /// declares it after `brake `: the class's word, then the actor's hour
    /// and day, then the project's.
    #[must_use]
    pub fn line(&self, class: Class) -> String {
        let [actor, project] = Scope::ALL.map(|scope| self.of(class, scope));
        format!(
            "{} {} {} {} {}",
            class.word(),
            actor.hour,
            actor.day,
            project.hour,
            project.day
        )
    }

    /// The lines the image carries: every class, in the catalogue's order.
    #[must_use]
    pub fn text(&self) -> String {
        Class::ALL.iter().fold(String::new(), |mut text, class| {
            let _ = writeln!(text, "{}", self.line(*class));
            text
        })
    }

    /// The limits `text` holds, as [`Limits::text`] writes them, a line
    /// beginning with `#` and an empty line passed over.
    ///
    /// # Errors
    ///
    /// [`Error::Line`] for a line that is not the next class's;
    /// [`Error::Missing`] where a class has none.
    pub fn read(text: &str) -> Result<Self, Error> {
        let mut limits = Self::default();
        let mut next = Class::ALL.iter();
        for (index, line) in text.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let class = next.next().ok_or(Error::Line { line: index + 1 })?;
            limits = limits
                .read_line(*class, line)
                .ok_or(Error::Line { line: index + 1 })?;
        }
        match next.next() {
            Some(class) => Err(Error::Missing { class: *class }),
            None => Ok(limits),
        }
    }

    /// The same, `class` held to what `line` says of it, as
    /// [`Limits::line`] writes it: none where it is not the class's word
    /// and four whole numbers of one at least, each hour's no more than its
    /// day's.
    #[must_use]
    pub fn read_line(self, class: Class, line: &str) -> Option<Self> {
        let mut words = line.split(' ');
        if words.next() != Some(class.word()) {
            return None;
        }
        let counts: Vec<u64> = words.map(counted).collect::<Option<Vec<u64>>>()?;
        let &[actor_hour, actor_day, project_hour, project_day] = counts.as_slice() else {
            return None;
        };
        let [actor, project] = [(actor_hour, actor_day), (project_hour, project_day)]
            .map(|(hour, day)| Limit { hour, day });
        (actor.hour <= actor.day && project.hour <= project.day).then(|| {
            self.with(class, Scope::Actor, actor)
                .with(class, Scope::Project, project)
        })
    }
}

/// Where `class` is in [`Class::ALL`]: its place in the declaration, which
/// the catalogue lists in order.
fn index(class: Class) -> usize {
    class as usize
}

/// A count as the file writes one: a whole number of one at least, with no
/// leading nought.
fn counted(written: &str) -> Option<u64> {
    let count: u64 = written.parse().ok()?;
    (count >= 1 && count.to_string() == written).then_some(count)
}

/// Why the limits do not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A line that is not the next class's limits.
    #[error(
        "line {line} of the brake's limits is not the next class's, `<class> <an actor's per \
         hour> <per day> <the project's per hour> <per day>`, each a whole number of one at \
         least and each hour's no more than its day's"
    )]
    Line {
        /// Its number, from one.
        line: usize,
    },
    /// A class with no line.
    #[error("the brake's limits name none for {class}")]
    Missing {
        /// The first class without one.
        class: Class,
    },
}

#[cfg(test)]
mod tests {
    use super::{Error, Limit, Limits, Scope, Window};
    use crate::class::Class;

    /// Verifies: REQ-UPDATE-94. Technique: syntax. Oracle: specification.
    #[test]
    fn the_limits_read_back_as_they_are_written() {
        let limits = Limits::default()
            .with(Class::DeviceLocks, Scope::Actor, Limit { hour: 3, day: 7 })
            .with(
                Class::DeviceLocks,
                Scope::Project,
                Limit { hour: 4, day: 9 },
            );
        let text = limits.text();
        assert!(
            text.starts_with("administrator_grants 3 5 6 10\nadministrator_removals 5 10 10 20\n"),
            "{text}"
        );
        assert!(text.contains("\ndevice_locks 3 7 4 9\n"), "{text}");
        assert_eq!(text.lines().count(), Class::ALL.len());
        assert_eq!(Limits::read(&text).expect("it reads"), limits);
        let headed = format!("# Written by atomos.\n\n{text}");
        assert_eq!(Limits::read(&headed).expect("it reads"), limits);
        assert_eq!(
            limits.of(Class::DeviceLocks, Scope::Actor),
            Limit { hour: 3, day: 7 }
        );
        assert_eq!(
            limits.of(Class::Deletions, Scope::Project),
            Class::Deletions.default_limit(Scope::Project)
        );
        assert_eq!(Scope::ALL.map(Scope::word), ["actor", "project"]);
    }

    /// Verifies: REQ-UPDATE-94. Technique: syntax. Oracle: specification.
    #[test]
    fn a_line_that_is_not_the_next_class_s_is_refused_at_its_number() {
        let text = Limits::default().text();
        let refused = |from: &str, to: &str| {
            let changed = text.replacen(from, to, 1);
            assert_ne!(changed, text, "{from:?}");
            match Limits::read(&changed) {
                Err(Error::Line { line }) => line,
                other => panic!("{to:?}: {other:?}"),
            }
        };
        let first = "administrator_grants 3 5 6 10";
        for wrong in [
            "administrator_grants 3 5 6",
            "administrator_grants 0 5 6 10",
            "administrator_grants 03 5 6 10",
            "administrator_grants 3 x 6 10",
            "administrator_grants 3 5 6 10 1",
            "device_locks 3 5 6 10",
            "administrator_grants 6 5 6 10",
            "administrator_grants 3 5 11 10",
        ] {
            assert_eq!(refused(first, wrong), 1, "{wrong}");
        }
        assert_eq!(
            refused(
                "containment 5 10 10 20\n",
                "containment 5 10 10 20\ncontainment 5 10 10 20\n"
            ),
            15
        );
        let said = Limits::read(&format!("{first}\n"))
            .expect_err("short")
            .to_string();
        assert_eq!(
            said,
            "the brake's limits name none for administrator removals"
        );
        assert!(
            Limits::read("x\n")
                .expect_err("refused")
                .to_string()
                .starts_with("line 1 of the brake's limits")
        );
    }

    /// Verifies: REQ-UPDATE-94, REQ-UPDATE-105. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_lower_of_two_takes_each_window_apart_and_a_raise_is_named() {
        let running = Limits::default();
        let declared = Limits::default()
            .with(Class::Deletions, Scope::Actor, Limit { hour: 2, day: 40 })
            .with(Class::Weakenings, Scope::Project, Limit { hour: 1, day: 1 });
        let lower = running.lower(&declared);
        // The hour lowered at once, the day's raise not yet.
        assert_eq!(
            lower.of(Class::Deletions, Scope::Actor),
            Limit { hour: 2, day: 20 }
        );
        assert_eq!(
            lower.of(Class::Weakenings, Scope::Project),
            Limit { hour: 1, day: 1 }
        );
        assert_eq!(declared.lower(&running), lower);
        assert_eq!(
            running.raised(&declared),
            [(Class::Deletions, Scope::Actor)]
        );
        assert_eq!(declared.raised(&running).len(), 2);
        assert_eq!(running.raised(&running), []);
    }

    #[test]
    fn each_class_s_place_is_its_place_in_the_catalogue() {
        for (place, class) in Class::ALL.into_iter().enumerate() {
            assert_eq!(super::index(class), place, "{class}");
        }
    }

    #[test]
    fn a_window_s_limit_alerts_from_its_half_rounded_up() {
        let limit = Limit { hour: 5, day: 10 };
        assert_eq!(limit.over(Window::Hour), 5);
        assert_eq!(limit.over(Window::Day), 10);
        assert_eq!(limit.alerting(Window::Hour), 3);
        assert_eq!(limit.alerting(Window::Day), 5);
        assert_eq!(Limit { hour: 1, day: 1 }.alerting(Window::Hour), 1);
        assert_eq!(Window::ALL.map(Window::word), ["hour", "day"]);
        assert_eq!(Window::ALL.map(Window::unit), ["h", "d"]);
        assert_eq!(
            Window::ALL.map(Window::milliseconds),
            [3_600_000, 86_400_000]
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_reads_as_limits_or_is_refused(text: String) {
            // §7: a reader panics on nothing.
            let _ = Limits::read(&text);
        }

        /// Verifies: REQ-UPDATE-94. Technique: property. Oracle: relation (the round trip).
        #[test]
        fn any_limits_read_back_as_written(hour in 1u64..10_000, more in 0u64..10_000) {
            let day = hour + more;
            for class in Class::ALL {
                for scope in Scope::ALL {
                    let limits = Limits::default().with(class, scope, Limit { hour, day });
                    proptest::prop_assert_eq!(Limits::read(&limits.text()).expect("reads"), limits);
                }
            }
        }
    }
}
