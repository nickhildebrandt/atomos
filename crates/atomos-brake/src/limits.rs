// SPDX-License-Identifier: Apache-2.0

//! The limits an executor holds acts to, a line for each class as the
//! image carries them (`/etc/atomos/brake`, a file of
//! [`atomos_setting_lines`]' form, decision 0367) and an update's manifest
//! declares them: the project's `brake` block with every class it leaves
//! out at its default, written by the build.
//!
//! Each class has two limits, each over an hour and a day ([`Scope`]): one
//! actor's, and the project's -- every actor's acts together. A line is the
//! class's word, then the actor's hour and day, then the project's -- the
//! class's word the setting's name, the four counts its value:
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

use atomos_setting_lines::Writer;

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
        format!("{} {}", class.word(), self.counts(class))
    }

    /// The lines the image carries: every class, in the catalogue's order,
    /// written by the one writer of the form and held to [`Limits::read`],
    /// so that no limits it refuses are written.
    ///
    /// # Errors
    ///
    /// [`Unwritable::Refused`] for limits [`Limits::read`] refuses: a count
    /// of nought, or an hour's above its day's.
    pub fn text(&self) -> Result<String, Unwritable> {
        let mut writer = Writer::default();
        for class in Class::ALL {
            writer.setting(class.word(), &self.counts(class))?;
        }
        let text = writer.finish();
        Self::read(text.as_bytes()).map_err(Unwritable::Refused)?;
        Ok(text)
    }

    /// The four counts of `class`, as its line says them after its word:
    /// the actor's hour and day, then the project's.
    fn counts(&self, class: Class) -> String {
        let [actor, project] = Scope::ALL.map(|scope| self.of(class, scope));
        format!(
            "{} {} {} {}",
            actor.hour, actor.day, project.hour, project.day
        )
    }

    /// The limits `input` holds, as [`Limits::text`] writes them: a line
    /// for every class, in any order.
    ///
    /// # Errors
    ///
    /// [`Error::Lines`] for a file that is no file of settings, or says a
    /// class twice, leaves one out or says one there is none of;
    /// [`Error::Line`] for a class's counts that are not four, each a whole
    /// number of one at least and each hour's no more than its day's.
    pub fn read(input: &[u8]) -> Result<Self, Error> {
        let mut lines = atomos_setting_lines::read(input)?;
        let mut limits = Self::default();
        for class in Class::ALL {
            let said = lines.one(class.word())?;
            limits = limits
                .counted(class, said.value)
                .ok_or(Error::Line { line: said.line })?;
        }
        lines.end()?;
        Ok(limits)
    }

    /// The same, `class` held to what `line` says of it, as
    /// [`Limits::line`] writes it: none where it is not the class's word
    /// and four whole numbers of one at least, each hour's no more than its
    /// day's.
    ///
    /// A manifest's line, not a file of settings: the update's manifest is
    /// a signed statement of one fixed order, whose own reader frames each
    /// line and hands its value here -- the class it expects there, by the
    /// catalogue's order, never a comment, an empty line or a class in
    /// another order, which the file of [`Limits::read`] takes. The counts
    /// are read by the one rule both share.
    #[must_use]
    pub fn read_line(self, class: Class, line: &str) -> Option<Self> {
        let counts = line
            .strip_prefix(class.word())
            .and_then(|rest| rest.strip_prefix(' '))?;
        self.counted(class, counts)
    }

    /// The same, `class` held to `counts`, its line's four after its word.
    fn counted(self, class: Class, counts: &str) -> Option<Self> {
        let counts: Vec<u64> = counts
            .split(' ')
            .map(counted)
            .collect::<Option<Vec<u64>>>()?;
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

atomos_error::error! {
    /// Why the limits do not read.
    #[derive(Debug)]
    pub enum Error {
        /// A file that is no file of settings, or a class said twice, left out,
        /// or none of the catalogue's.
        #[error(transparent)]
        Lines(#[from] atomos_setting_lines::Error),
        /// A class's counts that are not its limits.
        #[error(
            "line {line} of the brake's limits is not `<class> <an actor's per hour> <per day> <the \
             project's per hour> <per day>`, each a whole number of one at least and each hour's no \
             more than its day's"
        )]
        Line {
            /// Its number, from one.
            line: usize,
        },
    }
}

atomos_error::error! {
    /// What [`Limits::text`] refuses: limits [`Limits::read`] would refuse.
    #[derive(Debug)]
    pub enum Unwritable {
        /// A line no file of settings holds.
        #[error(transparent)]
        Line(#[from] atomos_setting_lines::Unwritable),
        /// Limits the brake would refuse as it reads them.
        #[error("the brake would refuse these limits")]
        Refused(#[source] Error),
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Limit, Limits, Scope, Unwritable, Window};
    use crate::class::Class;

    /// Verifies: REQ-SETTINGLINES-7. Technique: partition. Oracle:
    /// specification -- the limits the build writes, a line for each class
    /// in the catalogue's order, read back as written, under a header and in
    /// any order of their lines.
    #[test]
    fn the_limits_read_back_as_they_are_written() {
        let limits = Limits::default()
            .with(Class::DeviceLocks, Scope::Actor, Limit { hour: 3, day: 7 })
            .with(
                Class::DeviceLocks,
                Scope::Project,
                Limit { hour: 4, day: 9 },
            );
        let text = limits.text().expect("written");
        assert!(
            text.starts_with("administrator_grants 3 5 6 10\nadministrator_removals 5 10 10 20\n"),
            "{text}"
        );
        assert!(text.contains("\ndevice_locks 3 7 4 9\n"), "{text}");
        assert_eq!(text.lines().count(), Class::ALL.len());
        assert_eq!(Limits::read(text.as_bytes()).expect("it reads"), limits);
        let headed = format!("# Written by atomos.\n\n{text}");
        assert_eq!(Limits::read(headed.as_bytes()).expect("it reads"), limits);
        let mut reversed: Vec<&str> = text.lines().collect();
        reversed.reverse();
        let reversed = format!("{}\n", reversed.join("\n"));
        assert_eq!(Limits::read(reversed.as_bytes()).expect("it reads"), limits);
        assert_eq!(
            limits.of(Class::DeviceLocks, Scope::Actor),
            Limit { hour: 3, day: 7 }
        );
        assert_eq!(
            limits.of(Class::Deletions, Scope::Project),
            Class::Deletions.default_limit(Scope::Project)
        );
        assert_eq!(Scope::ALL.map(Scope::word), ["actor", "project"]);
        assert_eq!(limits.line(Class::DeviceLocks), "device_locks 3 7 4 9");
    }

    /// Verifies: REQ-SETTINGLINES-3, REQ-SETTINGLINES-5. Technique:
    /// partition, boundary. Oracle: specification -- a class's counts that
    /// are not four whole numbers of one at least, each hour's no more than
    /// its day's, are refused at their line; a class said twice, left out or
    /// none of the catalogue's is refused as the form says.
    #[test]
    fn a_line_that_is_not_a_class_s_limits_is_refused_at_its_number() {
        let text = Limits::default().text().expect("written");
        let refused = |from: &str, to: &str| {
            let changed = text.replacen(from, to, 1);
            assert_ne!(changed, text, "{from:?}");
            Limits::read(changed.as_bytes()).expect_err("refused")
        };
        let first = "administrator_grants 3 5 6 10";
        for wrong in [
            "administrator_grants 3 5 6",
            "administrator_grants 0 5 6 10",
            "administrator_grants 03 5 6 10",
            "administrator_grants 3 x 6 10",
            "administrator_grants 3 5 6 10 1",
            "administrator_grants 6 5 6 10",
            "administrator_grants 3 5 11 10",
            "administrator_grants 3 5 6 10x",
        ] {
            assert!(
                matches!(refused(first, wrong), Error::Line { line: 1 }),
                "{wrong}"
            );
        }
        // The least of every count and the most of its day.
        let least = text.replacen(first, "administrator_grants 1 1 1 1", 1);
        assert!(Limits::read(least.as_bytes()).is_ok());
        assert!(matches!(
            refused(
                "containment 5 10 10 20\n",
                "containment 5 10 10 20\ncontainment 5 10 10 20\n"
            ),
            Error::Lines(atomos_setting_lines::Error::Repeated { line: 15, .. })
        ));
        assert!(matches!(
            refused(first, "device_locks 3 5 6 10"),
            Error::Lines(atomos_setting_lines::Error::Missing {
                name: "administrator_grants"
            })
        ));
        let said = Limits::read(format!("{first}\n").as_bytes())
            .expect_err("short")
            .to_string();
        assert_eq!(said, "administrator_removals is not said");
        assert!(matches!(
            refused(first, &format!("{first}\nunlocks 1 1 1 1")),
            Error::Lines(atomos_setting_lines::Error::Unknown { line: 2, .. })
        ));
        assert!(
            refused(first, "administrator_grants 0 5 6 10")
                .to_string()
                .starts_with("line 1 of the brake's limits is not `<class>")
        );
        // A manifest's line: the class's word, then its counts.
        let limits = Limits::default();
        assert_eq!(
            limits
                .clone()
                .read_line(Class::AdministratorGrants, "administrator_grants 1 2 3 4")
                .map(|read| read.of(Class::AdministratorGrants, Scope::Project)),
            Some(Limit { hour: 3, day: 4 })
        );
        for wrong in [
            "administrator_removals 1 2 3 4",
            "administrator_grants_x 1 2 3 4",
            "administrator_grants",
            "administrator_grants 1 2 3",
        ] {
            assert_eq!(
                limits.clone().read_line(Class::AdministratorGrants, wrong),
                None,
                "{wrong}"
            );
        }
    }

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

    /// Verifies: REQ-SETTINGLINES-7. Technique: boundary. Oracle:
    /// specification -- limits the brake refuses as it reads them, a count
    /// of nought and an hour's above its day's, are refused by the writer
    /// with the brake's own refusal at the class's line.
    #[test]
    fn the_writer_refuses_limits_the_brake_refuses() {
        for (limit, line) in [
            (Limit { hour: 0, day: 1 }, 2),
            (Limit { hour: 2, day: 1 }, 2),
        ] {
            let refused = Limits::default()
                .with(Class::AdministratorRemovals, Scope::Project, limit)
                .text()
                .expect_err("refused");
            assert!(
                matches!(refused, Unwritable::Refused(Error::Line { line: at }) if at == line),
                "{refused:?}"
            );
        }
        let refused = Limits::default()
            .with(
                Class::AdministratorGrants,
                Scope::Actor,
                Limit { hour: 0, day: 0 },
            )
            .text()
            .expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with(
                "the brake would refuse these limits: line 1 of the brake's limits is not"
            ),
            "{said}"
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_reads_as_limits_or_is_refused(text: Vec<u8>) {
            // §7: a reader panics on nothing.
            let _ = Limits::read(&text);
        }

        /// Verifies: REQ-SETTINGLINES-7. Technique: property. Oracle:
        /// relation -- any limits of any class and scope, written, read
        /// back as themselves.
        #[test]
        fn any_limits_read_back_as_written(hour in 1u64..10_000, more in 0u64..10_000) {
            let day = hour + more;
            for class in Class::ALL {
                for scope in Scope::ALL {
                    let limits = Limits::default().with(class, scope, Limit { hour, day });
                    let text = limits.text().expect("written");
                    proptest::prop_assert_eq!(Limits::read(text.as_bytes()).expect("reads"), limits);
                }
            }
        }

        /// Verifies: REQ-SETTINGLINES-7. Technique:
        /// property. Oracle: relation -- for any counts of any class and
        /// scope, nought and an hour's above its day's among them, what the
        /// writer writes the brake reads back as the same limits, and what
        /// it refuses is a file the brake refuses, where the counts are laid
        /// out by hand a class a line, as the form says.
        #[test]
        fn the_writer_writes_exactly_what_the_brake_reads_back(
            class in proptest::sample::select(Class::ALL.to_vec()),
            scope in proptest::sample::select(Scope::ALL.to_vec()),
            hour in 0u64..4,
            day in 0u64..4,
        ) {
            let limits = Limits::default().with(class, scope, Limit { hour, day });
            let by_hand: Vec<String> = Class::ALL
                .into_iter()
                .map(|each| {
                    let [actor, project] = Scope::ALL.map(|scope| limits.of(each, scope));
                    format!(
                        "{} {} {} {} {}\n",
                        each.word(), actor.hour, actor.day, project.hour, project.day
                    )
                })
                .collect();
            let by_hand = by_hand.concat();
            if let Ok(text) = limits.text() {
                proptest::prop_assert_eq!(Limits::read(text.as_bytes()).ok(), Some(limits));
            } else {
                proptest::prop_assert!(Limits::read(by_hand.as_bytes()).is_err());
            }
        }
    }
}
