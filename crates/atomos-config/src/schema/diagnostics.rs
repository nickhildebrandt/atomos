// SPDX-License-Identifier: Apache-2.0

//! `diagnostics` ([decision 0352]): the machine's one switch for detail,
//! in the image file -- a build's own setting (D-20261222-2023).
//!
//! ```yaml
//! diagnostics:
//!   debug: [everything]        # or the components: [desktop, networks, pools]
//!   expires: 2027-01-31
//! ```
//!
//! `debug` is a list of words of a closed set, `everything` written alone
//! or the components: the reader refuses any other word at its line, and
//! the block's validation `everything` beside a component.
//!
//! Absent, the machine says what somebody needs the morning after and no
//! more: nothing debugs by default (CONTRIBUTING §12d). That is the
//! standard, not a choice (decision 0100): a machine at debug detail
//! records more of what its people do, costs time and room, and helps only
//! whoever looks for a fault on purpose, so nobody writes `normal`.
//!
//! Written, every program of the components it names says its debug
//! entries, into the diagnostic record -- journald's namespace
//! `atomos-record` -- through systemd's own signal, `DEBUG_INVOCATION`,
//! which the unit builder writes into each of their units; `system` is the
//! service manager and the kernel's core. A component is the name of the
//! section of the configuration that configures it ([`COMPONENTS`]).
//!
//! `expires` is required: debug detail is personal detail, and ends. It is
//! the glossary's word for the day something stops counting: the detail is
//! raised until the day before. Written as it is, never by a variable
//! (`substitution`'s T6), it is judged where the image is made, against
//! the build's recorded moment (D-20261224-1426, [`judged`]): a day after
//! the build's, and at most [`LONGEST_DAYS`] after it. A command that only
//! reads the configuration later never refuses it for its day -- nobody
//! edited it -- and says from that day on that the detail is past its
//! date ([`past_its_date`]). On the machine the detail ends on that day
//! all the same: every program's start checks it, as systemd hands it on
//! (`atomos_journal::detail`). No debug build exists: every image has the
//! same programs, and the block decides what they say (one build,
//! D-20261223-0852-2).
//!
//! [decision 0352]: ../../../../docs/decisions/0352-one-switch-for-a-machine-s-diagnostic-detail.md

use atomos_vault::administrator::Day;
use atomos_yaml::Spanned;
use serde::Deserialize;
use serde::de::{self, Deserializer, SeqAccess, Visitor};

use super::at;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};

/// The most days after the build's that `expires` may name: debug detail is
/// personal detail, and is raised for a search, not for good.
pub const LONGEST_DAYS: i64 = 90;

/// Every component whose detail can be raised, by the section of the
/// configuration that configures it -- and `system`, the service manager,
/// the kernel's core and every program of atomos's no section configures
/// -- in the order of their names.
pub const COMPONENTS: &[&str] = WORDS.split_at(1).1;

/// Every word `debug`'s list takes: [`EVERYTHING`], then [`COMPONENTS`].
const WORDS: &[&str] = &[
    EVERYTHING,
    "backup",
    "desktop",
    "dns",
    "dyndns",
    "firewall",
    "kiosk",
    "networks",
    "pools",
    "services",
    "ssh",
    "system",
    "telemetry",
    "threats",
    "time",
    "updates",
    "vault",
    "workloads",
];

/// The component that is the service manager, the kernel's core and every
/// program of atomos's no section configures.
pub const SYSTEM: &str = "system";

/// The word that raises the detail of every component.
pub const EVERYTHING: &str = "everything";

/// The `diagnostics` block.
#[derive(Debug, Clone, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostics {
    /// Whose detail is raised: every component's, or those named.
    pub debug: Spanned<Debug>,
    /// The day the raised detail ends: required, so that a block without
    /// it is refused as it is read.
    pub expires: Spanned<String>,
}

impl Described for Diagnostics {
    const BLOCK: &'static Block = {
        let (debug, expires) = match None::<&Self> {
            Some(Self { debug, expires }) => (Some(debug), Some(expires)),
            None => (None, None),
        };
        &Block {
            name: "Diagnostics",
            help: "The components whose detail the image raises, and until when (decision 0352): \
                   their programs say their debug entries, into the diagnostic record.",
            closed: true,
            fields: &[
                Field::of(
                    debug,
                    "debug",
                    Kind::Fact,
                    Absence::Refused(
                        "whose detail is raised -- `[everything]`, or the components by the \
                         sections that configure them and `system`; atomos cannot know where \
                         somebody looks for a fault",
                    ),
                    "Whose detail is raised, a list: `[everything]`, or the components, each \
                     by the section that configures it, and `system` for the service manager, \
                     the kernel's core and every program of atomos's no section configures.",
                ),
                Field::of(
                    expires,
                    "expires",
                    Kind::Fact,
                    Absence::Refused(
                        "the day the raised detail ends, after the build's and at most 90 days \
                         on; debug detail is personal detail, and ends",
                    ),
                    "The day the raised detail ends, `YYYY-MM-DD`: after the build's, and at \
                     most 90 days on. A build after it is refused.",
                ),
            ],
        }
    };
}

/// Whose detail is raised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Debug {
    /// Every component's: [`EVERYTHING`], written alone.
    Everything,
    /// The words named, each where it is written: [`COMPONENTS`], once the
    /// block's validation has taken them -- `everything` beside them, none
    /// and one twice it refuses.
    Components(Vec<Spanned<String>>),
}

/// A list of words of a closed set: `everything`, then the components.
/// As a person writes it: `[everything]`, or the components' words, each as
/// written -- the machine's assembled form ([`crate::assembled_form`]).
impl serde::Serialize for Debug {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Everything => serializer.collect_seq([EVERYTHING]),
            Self::Components(words) => serializer.collect_seq(words),
        }
    }
}

impl Shaped for Debug {
    const SHAPE: Shape = {
        let (Some(Self::Everything | Self::Components(_)) | None) = None::<Self>;
        Shape::List(&Shape::Value(Value::Word(&[
            Word {
                word: EVERYTHING,
                help: "Every component, `system` among them: written alone.",
            },
            Word {
                word: "backup",
                help: "The backups, as `backup` configures them.",
            },
            Word {
                word: "desktop",
                help: "The desktop and its sessions, as `desktop` configures them.",
            },
            Word {
                word: "dns",
                help: "The name service, as `dns` configures it.",
            },
            Word {
                word: "dyndns",
                help: "The dynamic DNS updates, as `dyndns` configures them.",
            },
            Word {
                word: "firewall",
                help: "The firewall, as `firewall` configures it.",
            },
            Word {
                word: "kiosk",
                help: "The kiosk, as `kiosk` configures it.",
            },
            Word {
                word: "networks",
                help: "The networks and their addresses, as `networks` configures them.",
            },
            Word {
                word: "pools",
                help: "The pools and their datasets, as `pools` configures them.",
            },
            Word {
                word: "services",
                help: "The services, as `services` configures them.",
            },
            Word {
                word: "ssh",
                help: "The SSH server, as `ssh` configures it.",
            },
            Word {
                word: SYSTEM,
                help: "The service manager, the kernel's core and every program of atomos's \
                       no section configures.",
            },
            Word {
                word: "telemetry",
                help: "What the machine ships, as `telemetry` configures it.",
            },
            Word {
                word: "threats",
                help: "The threat detection, as `threats` configures it.",
            },
            Word {
                word: "time",
                help: "The clock, as `time` configures it.",
            },
            Word {
                word: "updates",
                help: "The updates, as `updates` configures them.",
            },
            Word {
                word: "vault",
                help: "The vault and its secrets, as `vault` configures them.",
            },
            Word {
                word: "workloads",
                help: "The workloads, as `workloads` configures them.",
            },
        ])))
    };
}

impl<'de> Deserialize<'de> for Debug {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(DebugVisitor)
    }
}

/// What reads [`Debug`]: a list of [`WORDS`], of which `[everything]`,
/// written alone, raises every component.
struct DebugVisitor;

impl<'de> Visitor<'de> for DebugVisitor {
    type Value = Debug;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "a list: `[{EVERYTHING}]`, or the components whose detail is raised"
        )
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Debug, A::Error> {
        let mut named = Vec::new();
        while let Some(word) = list.next_element::<Spanned<Named>>()? {
            named.push(Spanned::new(word.value.0.to_owned(), word.defined));
        }
        Ok(match named.as_slice() {
            [only] if only.value == EVERYTHING => Debug::Everything,
            _ => Debug::Components(named),
        })
    }
}

/// One word of `debug`'s list, one of [`WORDS`]: any other is refused where
/// it is written, as it is read.
struct Named(&'static str);

impl<'de> Deserialize<'de> for Named {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(NamedVisitor)
    }
}

/// What reads [`Named`]: a word of [`WORDS`].
struct NamedVisitor;

impl Visitor<'_> for NamedVisitor {
    type Value = Named;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "one of {}", WORDS.join(", "))
    }

    fn visit_str<E: de::Error>(self, word: &str) -> Result<Named, E> {
        WORDS
            .iter()
            .copied()
            .find(|known| *known == word)
            .map(Named)
            .ok_or_else(|| E::unknown_variant(word, WORDS))
    }
}

impl Diagnostics {
    /// Whether the detail of `component`, one of [`COMPONENTS`], is raised.
    #[must_use]
    pub fn raises(&self, component: &str) -> bool {
        match &self.debug.value {
            Debug::Everything => true,
            Debug::Components(named) => named.iter().any(|written| written.value == component),
        }
    }

    /// The components whose detail is raised, in [`COMPONENTS`]' order.
    #[must_use]
    pub fn raised(&self) -> Vec<&'static str> {
        COMPONENTS
            .iter()
            .copied()
            .filter(|component| self.raises(component))
            .collect()
    }

    /// The day the raised detail ends, where it is written as one.
    #[must_use]
    pub fn ends(&self) -> Option<Day> {
        self.expires.value.parse().ok()
    }
}

/// What every command that reads the configuration says of a machine whose
/// image raises the detail of its components: [`DIAGNOSTIC_DETAIL_RAISED`],
/// naming them and the day it expires, at the block's line. None where the
/// block is not written.
///
/// [`DIAGNOSTIC_DETAIL_RAISED`]: crate::warnings::DIAGNOSTIC_DETAIL_RAISED
#[must_use]
pub fn raised(config: &crate::schema::Config) -> Option<crate::warnings::Warning> {
    let diagnostics = config.diagnostics.as_ref()?;
    let expires = &diagnostics.value.expires.value;
    Some(
        crate::warnings::Warning::new(
            &crate::warnings::DIAGNOSTIC_DETAIL_RAISED,
            format!(
                "the image raises the detail of {} until {expires}: their programs say their \
                 debug entries into the diagnostic record, more of what the machine's people do \
                 among them, until that day",
                diagnostics.value.raised().join(", ")
            ),
        )
        .at("diagnostics", at(diagnostics)),
    )
}

/// What the service manager, the kernel and systemd's own daemons say at
/// debug into the main journal a day, where `system` is raised, on a
/// machine once it is up (measurement 0351 §4): what no namespace takes,
/// which the journal's room holds beside its security evidence.
pub const SYSTEM_DEBUG_PER_DAY: u64 = SETTLED_DEBUG_BYTES_PER_MINUTE * 60 * HOURS;

/// The bytes of [`SYSTEM_DEBUG_PER_DAY`] a minute, as journald exports
/// them, measured on the pooled QEMU machine raising `everything`, from its
/// first login to its restart, two minutes with nothing asked of it but
/// logins over SSH: 62,181,899 bytes in 121 s, 98 % of them debug, nine in
/// ten entries the service manager's (measurement 0351 §4, 2026-12-27).
const SETTLED_DEBUG_BYTES_PER_MINUTE: u64 = 30_000_000;

/// The hours of a day.
const HOURS: u64 = 24;

/// What every command that reads the configuration says of a machine that
/// raises `system`'s detail, where the main journal's largest room would
/// not hold its security evidence's days beside the service manager's and
/// the kernel's debug, which go there ([`SYSTEM_DEBUG_PER_DAY`]):
/// [`DIAGNOSTIC_DETAIL_CROWDS_THE_JOURNAL`], with the days it holds. None
/// where it holds them, or the block raises no `system`.
///
/// [`DIAGNOSTIC_DETAIL_CROWDS_THE_JOURNAL`]: crate::warnings::DIAGNOSTIC_DETAIL_CROWDS_THE_JOURNAL
#[must_use]
pub fn crowds_the_journal(config: &crate::schema::Config) -> Option<crate::warnings::Warning> {
    let diagnostics = config.diagnostics.as_ref()?;
    if !diagnostics.value.raises(SYSTEM) {
        return None;
    }
    let room = atomos_journal::room::FILLED_MOST;
    let held = room * HOURS / SYSTEM_DEBUG_PER_DAY;
    let kept = config.journal_keeps();
    (held < kept * HOURS).then(|| {
        crate::warnings::Warning::new(
            &crate::warnings::DIAGNOSTIC_DETAIL_CROWDS_THE_JOURNAL,
            format!(
                "the service manager's and the kernel's debug go to the main journal, about {} \
                 MiB a day once the machine is up: its largest room, {} MiB, holds {held} hours \
                 of it, where the security evidence's period is {kept} days -- while the detail \
                 is raised, the oldest evidence goes first",
                SYSTEM_DEBUG_PER_DAY >> 20,
                room >> 20
            ),
        )
        .at("diagnostics.debug", at(&diagnostics.value.debug))
    })
}

/// A refusal of the block's `field`.
fn refused(
    path: &str,
    location: crate::error::Location,
    field: &str,
    (problem, expected): (&str, String),
    found: String,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected,
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}

/// What every command that reads the configuration says of a machine whose
/// raised detail has ended by `today`: [`DIAGNOSTIC_DETAIL_PAST_ITS_DATE`],
/// at `expires`' line. Never a refusal: nobody edited the configuration,
/// and the machine's detail has ended by itself. None before the day, and
/// where the block is not written.
///
/// [`DIAGNOSTIC_DETAIL_PAST_ITS_DATE`]: crate::warnings::DIAGNOSTIC_DETAIL_PAST_ITS_DATE
#[must_use]
pub fn past_its_date(
    config: &crate::schema::Config,
    today: Day,
) -> Option<crate::warnings::Warning> {
    let diagnostics = config.diagnostics.as_ref()?;
    let expires = &diagnostics.value.expires;
    let ends = diagnostics.value.ends().filter(|ends| *ends <= today)?;
    Some(
        crate::warnings::Warning::new(
            &crate::warnings::DIAGNOSTIC_DETAIL_PAST_ITS_DATE,
            format!(
                "the image's raised detail of {} expired on {ends}: the machine says its \
                 programs' detail at normal again, and an image built from this file is \
                 refused until the block is taken away or a later day written",
                diagnostics.value.raised().join(", ")
            ),
        )
        .at("diagnostics.expires", at(expires)),
    )
}

/// The block as it is read: at least one component, each once, and
/// `everything` beside none; `expires` written, and a day.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(crate) fn validate(path: &str, diagnostics: &Spanned<Diagnostics>) -> Result<(), Error> {
    if let Debug::Components(named) = &diagnostics.value.debug.value {
        components(path, &diagnostics.value.debug, named)?;
    }
    written(path, &diagnostics.value.expires).map(|_| ())
}

/// The day `expires` writes.
fn written(path: &str, expires: &Spanned<String>) -> Result<Day, Error> {
    expires.value.parse::<Day>().map_err(|_| {
        refused(
            path,
            at(expires),
            "diagnostics.expires",
            (
                "not a day",
                "a day of the calendar, written YYYY-MM-DD".to_owned(),
            ),
            format!("{:?}", expires.value),
            "write the day the raised detail ends, such as 2027-01-31",
        )
    })
}

/// The block judged where its image is made, against `built`, the build's
/// recorded moment (D-20261224-1426): `expires` after the build's day and
/// at most [`LONGEST_DAYS`] after it.
///
/// # Errors
///
/// [`Error::Invalid`] at `expires`.
pub fn judged(
    path: &str,
    diagnostics: &Spanned<Diagnostics>,
    built: std::time::SystemTime,
) -> Result<(), Error> {
    judged_on(path, &diagnostics.value.expires, Day::of(built))
}

/// `expires` judged against `today`, the build's day.
fn judged_on(path: &str, expires: &Spanned<String>, today: Day) -> Result<(), Error> {
    let day = written(path, expires)?;
    let latest = today.days_later(LONGEST_DAYS);
    if day <= today {
        return Err(refused(
            path,
            at(expires),
            "diagnostics.expires",
            (
                "a day that is not after the build's",
                format!("a day after {today}, the day this build is made on"),
            ),
            expires.value.clone(),
            "the raised detail has ended by that day: take the block away to build the machine \
             at normal detail, or write a later day where the search goes on",
        ));
    }
    if day > latest {
        return Err(refused(
            path,
            at(expires),
            "diagnostics.expires",
            (
                "a day further off than raised detail lasts",
                format!("{latest} at the latest, {LONGEST_DAYS} days after the build's"),
            ),
            expires.value.clone(),
            "debug detail is personal detail, and is raised for a search, not for good: write \
             a day at most 90 days ahead, and build again with a later one where the search \
             goes on",
        ));
    }
    Ok(())
}

/// The components named, each a word the reader took: at least one, each
/// once, and `everything` beside none.
fn components(path: &str, debug: &Spanned<Debug>, named: &[Spanned<String>]) -> Result<(), Error> {
    if named.is_empty() {
        return Err(refused(
            path,
            at(debug),
            "diagnostics.debug",
            (
                "a list that raises nothing",
                format!(
                    "`[{EVERYTHING}]`, or components of {}",
                    COMPONENTS.join(", ")
                ),
            ),
            "[]".to_owned(),
            "name the components whose detail is raised, or take the block away: an empty list \
             says what no block says",
        ));
    }
    if let Some(everything) = named.iter().find(|word| word.value == EVERYTHING) {
        return Err(refused(
            path,
            at(everything),
            "diagnostics.debug",
            (
                "`everything` beside components",
                format!("`[{EVERYTHING}]` alone, or the components without it"),
            ),
            format!("{:?}", everything.value),
            "`everything` raises every component already: write `[everything]`, or name the \
             components alone",
        ));
    }
    super::once(path, named, "diagnostics.debug", "component")
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::Day;
    use atomos_yaml::Spanned;

    use super::{
        COMPONENTS, Debug, Diagnostics, EVERYTHING, LONGEST_DAYS, WORDS, judged, judged_on,
        validate,
    };
    use crate::error::Error;
    use crate::schema::registry::{Shape, Shaped, Value};

    /// The day the tests' builds are made on.
    fn today() -> Day {
        "2026-12-27".parse().expect("a day")
    }

    /// The block read from `text`.
    fn read(text: &str) -> Spanned<Diagnostics> {
        atomos_yaml::read::<Spanned<Diagnostics>>(text).expect("the block reads")
    }

    /// What the block of `text` is refused for as it is read and as it is
    /// built on [`today`]: its field, line and problem; none where it is
    /// taken.
    fn refused(text: &str) -> Option<(String, u64, String)> {
        let block = read(text);
        let judged = validate("image.atomos.yaml", &block)
            .and_then(|()| judged_on("image.atomos.yaml", &block.value.expires, today()));
        match judged {
            Ok(()) => None,
            Err(Error::Invalid(invalid)) => Some((
                invalid.field.clone(),
                invalid.location.line,
                invalid.problem.clone(),
            )),
            Err(other) => panic!("not a refusal of a field: {}", atomos_error::said(&other)),
        }
    }

    /// What the reader refuses of `text`: its line and what it says.
    fn unread(text: &str) -> (u64, String) {
        let refusal = atomos_yaml::read::<Diagnostics>(text).expect_err("refused as it is read");
        (refusal.location().line(), atomos_error::said(&refusal))
    }

    /// Every component and the word, taken; a list in the components'
    /// order whatever its own.
    #[test]
    fn everything_or_any_components_are_raised_until_the_day_written() {
        let everything = read("debug: [everything]\nexpires: 2027-01-31\n");
        assert_eq!(everything.value.debug.value, Debug::Everything);
        assert_eq!(everything.value.raised(), COMPONENTS);
        assert_eq!(refused("debug: [everything]\nexpires: 2027-01-31\n"), None);
        let named = read("debug: [pools, desktop]\nexpires: 2027-01-31\n");
        assert_eq!(named.value.raised(), ["desktop", "pools"]);
        assert!(named.value.raises("pools") && !named.value.raises("system"));
        assert_eq!(named.value.ends(), "2027-01-31".parse().ok());
        for component in COMPONENTS {
            let text = format!("debug: [{component}]\nexpires: 2027-01-31\n");
            assert_eq!(refused(&text), None, "{component}");
        }
    }

    /// The boundaries of `expires` at the build: the build's day and the
    /// day after it, the 90th day and the 91st (boundary value analysis);
    /// missing, and not a day (equivalence classes). Read, any day is
    /// taken: a configuration nobody edited is never refused for its day.
    #[test]
    fn the_day_it_expires_is_after_the_build_s_and_at_most_ninety_days_on() {
        for days in [-400, 0, LONGEST_DAYS + 400] {
            let text = format!(
                "debug: [everything]\nexpires: {}\n",
                today().days_later(days)
            );
            assert!(
                validate("image.atomos.yaml", &read(&text)).is_ok(),
                "{text}"
            );
        }
        // Judged against the moment the build records: the clock's day.
        let now = std::time::SystemTime::now();
        let built = Day::of(now);
        for (days, taken) in [(0, false), (1, true), (LONGEST_DAYS, true)] {
            let text = format!("debug: [everything]\nexpires: {}\n", built.days_later(days));
            assert_eq!(
                judged("image.atomos.yaml", &read(&text), now).is_ok(),
                taken,
                "{text}"
            );
        }
        let on = |days: i64| {
            format!(
                "debug: [everything]\nexpires: {}\n",
                today().days_later(days)
            )
        };
        let problem = |text: &str| refused(text).map(|(_, _, problem)| problem);
        assert_eq!(
            problem(&on(0)).as_deref(),
            Some("a day that is not after the build's")
        );
        assert_eq!(
            problem(&on(-3)).as_deref(),
            Some("a day that is not after the build's")
        );
        assert_eq!(problem(&on(1)), None);
        assert_eq!(problem(&on(LONGEST_DAYS)), None);
        assert_eq!(
            problem(&on(LONGEST_DAYS + 1)).as_deref(),
            Some("a day further off than raised detail lasts")
        );
        let unended = atomos_yaml::read::<Diagnostics>("debug: [everything]\n")
            .expect_err("a block without the day it ends");
        assert!(
            atomos_error::said(&unended).contains("expires"),
            "{}",
            atomos_error::said(&unended)
        );
        for written in ["2027-02-30", "31.01.2027", "tomorrow", "2027-1-31"] {
            assert_eq!(
                refused(&format!("debug: [everything]\nexpires: {written}\n")),
                Some(("diagnostics.expires".to_owned(), 2, "not a day".to_owned())),
                "{written}"
            );
        }
    }

    /// A word of no component, a number and a word not in a list, each
    /// refused as it is read at its line; `everything` beside a component,
    /// one twice, and none at all, each refused at its line by the block's
    /// validation.
    #[test]
    fn a_name_that_is_no_component_is_refused_at_its_line() {
        for (text, line) in [
            ("debug:\n  - desktop\n  - kitchen\nexpires: 2027-01-31\n", 3),
            ("debug: [all]\nexpires: 2027-01-31\n", 1),
            ("expires: 2027-01-31\ndebug:\n  - 7\n", 3),
        ] {
            let (at, said) = unread(text);
            assert_eq!(at, line, "{text}");
            assert!(
                said.contains("expected one of everything, backup, desktop,"),
                "{said}"
            );
        }
        for scalar in ["everything", "time"] {
            let (at, said) = unread(&format!("expires: 2027-01-31\ndebug: {scalar}\n"));
            assert_eq!(at, 2, "{scalar}");
            assert!(said.contains("expected a list here"), "{said}");
        }
        assert_eq!(
            refused("debug:\n  - time\n  - everything\nexpires: 2027-01-31\n"),
            Some((
                "diagnostics.debug".to_owned(),
                3,
                "`everything` beside components".to_owned()
            ))
        );
        assert_eq!(
            refused("debug: [desktop, desktop]\nexpires: 2027-01-31\n"),
            Some((
                "diagnostics.debug".to_owned(),
                1,
                "the same component twice".to_owned()
            ))
        );
        assert_eq!(
            refused("debug: []\nexpires: 2027-01-31\n"),
            Some((
                "diagnostics.debug".to_owned(),
                1,
                "a list that raises nothing".to_owned()
            ))
        );
    }

    /// The names are each one's and in the order of their names: what
    /// `atomos-modules` maps its modules onto. The registry's words are the
    /// reader's, in their order: `everything`, then the components.
    #[test]
    fn the_components_are_named_once_in_order() {
        let mut sorted = COMPONENTS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, COMPONENTS);
        assert_eq!(WORDS.split_first(), Some((&EVERYTHING, COMPONENTS)));
        let Shape::List(&Shape::Value(Value::Word(words))) = Debug::SHAPE else {
            panic!("no list of words: {:?}", Debug::SHAPE);
        };
        let listed: Vec<&str> = words.iter().map(|word| word.word).collect();
        assert_eq!(listed, WORDS);
        let unended = read("debug: [everything]\nexpires: someday\n");
        assert_eq!(unended.value.ends(), None);
    }
}
