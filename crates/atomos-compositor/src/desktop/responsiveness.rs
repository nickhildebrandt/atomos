// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What is recorded of a client that does not answer (roadmap M7.81; the
//! desktop's rulebook, R16.4): how long it owed the answer to a ping, said
//! as [`APP_DID_NOT_ANSWER`] where that is [`UNANSWERED`] or longer, of
//! atomos's apps and another's alike.
//!
//! The compositor has one asker of its clients, its liveness
//! (`desktop/liveness.rs`, R22.5), and one path for their answers: this
//! module asks nothing and hears no pong of its own. It reads liveness's
//! waits -- a `Record` rides on each -- so that what is measured and what
//! is marked are one wait, counted from one ping. Liveness asks a client as
//! it sends it a press of a key or a button ([`Awaited::Press`]) or a frame
//! of scrolling ([`Awaited::Scroll`]), configures a window of it the person
//! laid out anew ([`Awaited::Configure`]), asks it to close a window
//! ([`Awaited::Close`]), or, a part of the shell, as its surface is due to
//! show ([`Awaited::Show`]); never on a timer, and never
//! twice a wait: what the client is asked for while its answer is owed is
//! added to the record, which counts from the first ping. The person's
//! Wait in the close dialog asks again, and the record goes on: the answer
//! is owed from the first ping all the same.
//!
//! Each answer owed is said twice where it is long: as it reaches
//! [`UNANSWERED`] still owed -- the one deadline its ping armed
//! (`Record::due_us`), sampled at the end of the session's turn once the
//! clients were read, so that a hang that never ends is in the journal all
//! the same, the one that matters most -- and as it ends, with how long it
//! was owed: answered at last, or never, the client gone -- its shell
//! closed, or ended by the person's Force Quit or as a part of the shell
//! past liveness's bound. An answer given sooner is said nothing, and its
//! deadline goes with it. A client asked to close and asked nothing else
//! that goes unanswered did as it was asked, however long it took to save
//! and end: its end is not said -- unless liveness ever marked it
//! unanswered, the person's Wait after it or not, so that it went only as
//! it was ended. Its open entry is said all the same: its loop held up
//! while the person waited for the window to go. A privileged client that
//! liveness lets go at its bound, to ask it again at its next input, ends
//! its record with the entry said as it reached [`UNANSWERED`]. A client
//! no window of which gave an identifier -- a part of the shell that hangs
//! before it shows one -- is named `unknown`.
//!
//! Liveness marks a client at five seconds, as mutter does; this measures
//! from the quarter second on which a person sees a hang (Apple's
//! threshold).

use std::fmt;
use std::time::Duration;

use atomos_journal::Priority;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Personal, Technical};
use atomos_journal::message::compositor::APP_DID_NOT_ANSWER;
use atomos_journal::message::desktop::{
    ANSWERED, APP_ID, AWAITED, UNANSWERED, UNANSWERED_LONG, UNANSWERED_MS, VISIBLE,
};

/// The application identifier of a client whose window gave none.
const UNKNOWN: &str = "unknown";

/// What the compositor asked a client's answer for: what a person, or the
/// desktop, waits on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Awaited {
    /// A press of a key or a button.
    Press,
    /// A frame of scrolling (`wl_pointer.axis` and its `frame`).
    Scroll,
    /// A configure of a window the person laid out anew: maximised,
    /// restored or tiled by a key or a drag, or resized by the pointer.
    Configure,
    /// A request to close a window.
    Close,
    /// A part of the shell's surface, due to show.
    Show,
}

impl Awaited {
    /// Each, in the order an entry names them.
    const ALL: [Self; 5] = [
        Self::Press,
        Self::Scroll,
        Self::Configure,
        Self::Close,
        Self::Show,
    ];

    /// Its word, as an entry says it.
    const fn word(self) -> &'static str {
        match self {
            Self::Press => "press",
            Self::Scroll => "scroll",
            Self::Configure => "configure",
            Self::Close => "close",
            Self::Show => "show",
        }
    }

    /// Its bit in a set of them.
    const fn bit(self) -> u8 {
        match self {
            Self::Press => 1,
            Self::Scroll => 2,
            Self::Configure => 4,
            Self::Close => 8,
            Self::Show => 16,
        }
    }
}

/// What a client was asked an answer for while it owed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Awaits(u8);

impl Awaits {
    /// The set with `awaited` added.
    #[must_use]
    pub const fn with(self, awaited: Awaited) -> Self {
        Self(self.0 | awaited.bit())
    }

    /// The set with every one of `other` added.
    #[must_use]
    pub const fn and(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl fmt::Display for Awaits {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let words: Vec<&str> = Awaited::ALL
            .into_iter()
            .filter(|awaited| self.0 & awaited.bit() != 0)
            .map(Awaited::word)
            .collect();
        formatter.write_str(&words.join(" "))
    }
}

/// What a client was asked for, as liveness asked it: what, whether a
/// window of it was shown then, and its application's identifier, where a
/// window of it gave one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Asked {
    /// What it was asked an answer for.
    pub awaits: Awaits,
    /// Whether a window of it was shown on the workspace shown.
    pub visible: bool,
    /// Its application's identifier.
    pub app_id: Option<String>,
}

/// How an answer owed stood as it was said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Not given yet: it reached [`UNANSWERED`] owed.
    Pending,
    /// Given at last, late.
    Late,
    /// Never given: the client went.
    Never,
}

/// What is recorded of the answer a client owes, from the first ping of a
/// wait of liveness's on: since when, what it was asked for meanwhile,
/// whether a window of it was shown at any point, its application's
/// identifier, and whether it was said as it reached [`UNANSWERED`] owed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Record {
    since_us: i64,
    asked: Asked,
    said: bool,
    /// Whether liveness marked the client unanswered at any point of the
    /// wait: kept through the person's Wait, which asks again but does
    /// not make a client that hung one that answered.
    marked: bool,
}

impl Record {
    /// The record of an answer owed from `since_us`, a ping's, `asked`.
    pub(super) const fn new(since_us: i64, asked: Asked) -> Self {
        Self {
            since_us,
            asked,
            said: false,
            marked: false,
        }
    }

    /// Liveness marked the client unanswered: its going, from here on, is
    /// no close it did as asked.
    pub(super) const fn mark(&mut self) {
        self.marked = true;
    }

    /// The client was `asked` again while it owed the answer: what for is
    /// added, a window shown where it was at any point, its identifier
    /// kept where it gave one.
    pub(super) fn add(&mut self, asked: Asked) {
        self.asked.awaits = self.asked.awaits.and(asked.awaits);
        self.asked.visible |= asked.visible;
        if self.asked.app_id.is_none() {
            self.asked.app_id = asked.app_id;
        }
    }

    /// When it reaches [`UNANSWERED`] unsaid, in microseconds; none where it
    /// was said.
    pub(super) fn due_us(&self) -> Option<i64> {
        (!self.said).then(|| {
            self.since_us
                .saturating_add(i64::try_from(UNANSWERED.as_micros()).unwrap_or(i64::MAX))
        })
    }

    /// What is said of it at `now_us`, where it reached [`UNANSWERED`]
    /// unsaid: once, [`Outcome::Pending`].
    pub(super) fn sample(&mut self, now_us: i64) -> Option<Overdue> {
        let due = self.due_us().is_some_and(|due| due <= now_us);
        self.said |= due;
        due.then(|| self.said_at(now_us, Outcome::Pending))
    }

    /// It ended at `now_us`, `answered` or the client gone: what is said of
    /// it, where it was owed [`UNANSWERED`] or longer -- but for a client
    /// asked to close alone that went before liveness ever marked it, as it
    /// was asked; one marked hung, the person's Wait after it or not, went
    /// only as the person or the compositor ended it.
    pub(super) fn end(self, now_us: i64, answered: bool) -> Option<Overdue> {
        let outcome = if answered {
            Outcome::Late
        } else {
            Outcome::Never
        };
        let said = self.said_at(now_us, outcome);
        let closed = !answered
            && !self.marked
            && self.asked.awaits == Awaits::default().with(Awaited::Close);
        (said.unanswered >= UNANSWERED && !closed).then_some(said)
    }

    /// What is said of it at `now_us`, its answer standing as `outcome`.
    fn said_at(&self, now_us: i64, outcome: Outcome) -> Overdue {
        Overdue {
            app_id: self
                .asked
                .app_id
                .clone()
                .unwrap_or_else(|| UNKNOWN.to_owned()),
            unanswered: Duration::from_micros(
                u64::try_from(now_us.saturating_sub(self.since_us)).unwrap_or_default(),
            ),
            awaits: self.asked.awaits,
            visible: self.asked.visible,
            outcome,
        }
    }
}

/// An answer a client owed for [`UNANSWERED`] or longer, given late, or
/// never: what is said of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Overdue {
    /// Its application's identifier, as its window gave it; `unknown`
    /// where it gave none.
    pub app_id: String,
    /// How long it owed the answer.
    pub unanswered: Duration,
    /// What it was asked the answer for meanwhile.
    pub awaits: Awaits,
    /// Whether a window of it was shown meanwhile.
    pub visible: bool,
    /// Whether it answered at last, has not yet, or went.
    pub outcome: Outcome,
}

impl Overdue {
    /// How much it matters: a notice, a warning from [`UNANSWERED_LONG`].
    #[must_use]
    pub fn priority(&self) -> Priority {
        if self.unanswered >= UNANSWERED_LONG {
            Priority::Warning
        } else {
            Priority::Notice
        }
    }

    /// What it says for a person: the application, how long, and what it
    /// was asked for.
    #[must_use]
    pub fn message(&self) -> String {
        let end = match self.outcome {
            Outcome::Pending => "and has not answered yet",
            Outcome::Late => "then answered",
            Outcome::Never => "and never answered",
        };
        let shown = if self.visible { "shown" } else { "not shown" };
        format!(
            "{} did not answer for {} ms, {end}: given {}, its window {shown}",
            self.app_id,
            self.unanswered.as_millis(),
            self.awaits
        )
    }

    /// Its fields, by the catalogue's names.
    #[must_use]
    pub fn fields(&self) -> Vec<(FieldName, String)> {
        vec![
            (APP_ID, self.app_id.clone()),
            (UNANSWERED_MS, self.unanswered.as_millis().to_string()),
            (
                ANSWERED,
                yes_or_no(self.outcome == Outcome::Late).to_owned(),
            ),
            (AWAITED, self.awaits.to_string()),
            (VISIBLE, yes_or_no(self.visible).to_owned()),
        ]
    }

    /// Says it in the process's journal as [`APP_DID_NOT_ANSWER`].
    pub fn say(&self) {
        // The class goes by the field, as a frame's record has it: the
        // application a person ran is personal detail, the rest technical.
        let fields: Vec<Field> = self
            .fields()
            .iter()
            .map(|(name, value)| {
                if *name == APP_ID {
                    Field::new(name.clone(), &Personal(value.as_str()))
                } else {
                    Field::new(name.clone(), &Technical(value))
                }
            })
            .collect();
        let message = self.message();
        atomos_journal::record(
            &Entry::new(self.priority(), &APP_DID_NOT_ANSWER, &message).with(&fields),
        );
    }
}

/// `yes` or `no`.
const fn yes_or_no(yes: bool) -> &'static str {
    if yes { "yes" } else { "no" }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_journal::Priority;
    use atomos_journal::message::desktop::{ANSWERED, APP_ID, AWAITED, UNANSWERED_MS, VISIBLE};

    use super::{Asked, Awaited, Awaits, Outcome, Overdue, Record};

    /// `start` and `milliseconds` after it, in microseconds.
    const fn at(start: i64, milliseconds: i64) -> i64 {
        start + milliseconds * 1000
    }

    /// What a client of `app_id` is asked for: `awaited`, its window shown
    /// or not.
    fn asked(awaited: Awaited, visible: bool, app_id: &str) -> Asked {
        Asked {
            awaits: Awaits::default().with(awaited),
            visible,
            app_id: Some(app_id.to_owned()),
        }
    }

    /// Verifies: R16.4. Technique: decision-table. Oracle: specification.
    ///
    /// How a record ends, rule by rule: an answer under the quarter second
    /// is said nothing; at it or later, said answered, with what the client
    /// was asked for meanwhile, shown where it was at any point; a client
    /// gone, said never answered -- but not where it was asked to close and
    /// asked nothing else and went before it was marked, which it did;
    /// marked first, it is said; asked to close and answering late, it is
    /// said; the first identifier given stands.
    #[test]
    fn a_record_ends_said_where_the_answer_came_late_or_the_client_went() {
        let start = 1_000_000_000;
        let ada = || {
            let mut record = Record::new(start, asked(Awaited::Press, false, "org.example.Ada"));
            record.add(Asked {
                awaits: Awaits::default().with(Awaited::Close),
                visible: true,
                app_id: Some("org.example.Other".to_owned()),
            });
            record
        };
        assert_eq!(ada().end(at(start, 249), true), None);
        assert_eq!(
            ada().end(at(start, 250), true),
            Some(Overdue {
                app_id: "org.example.Ada".to_owned(),
                unanswered: Duration::from_millis(250),
                awaits: Awaits::default().with(Awaited::Press).with(Awaited::Close),
                visible: true,
                outcome: Outcome::Late,
            })
        );
        assert_eq!(
            ada().end(at(start, 2000), false).map(|said| said.outcome),
            Some(Outcome::Never)
        );
        let closing = || Record::new(start, asked(Awaited::Close, true, "org.example.Bob"));
        assert_eq!(closing().end(at(start, 2000), false), None);
        // Marked hung first, and gone only as it was ended: said.
        let mut marked = closing();
        marked.mark();
        assert_eq!(
            marked.end(at(start, 6000), false).map(|said| said.outcome),
            Some(Outcome::Never)
        );
        assert_eq!(
            closing().end(at(start, 500), true).map(|said| said.outcome),
            Some(Outcome::Late)
        );
        // Scrolled or laid out anew, gone unanswered: said, as a press is --
        // only a close alone is what the client was asked to do; scrolled
        // as it was asked to close, it is said too.
        for awaited in [Awaited::Scroll, Awaited::Configure] {
            let given = Record::new(start, asked(awaited, true, "org.example.Carol"));
            assert_eq!(
                given.end(at(start, 2000), false).map(|said| said.awaits),
                Some(Awaits::default().with(awaited))
            );
            let mut closing_too = closing();
            closing_too.add(asked(awaited, true, "org.example.Bob"));
            assert_eq!(
                closing_too
                    .end(at(start, 2000), false)
                    .map(|said| said.outcome),
                Some(Outcome::Never)
            );
        }
        // A part's surface due to show, gone unanswered: said.
        let part = Record::new(start, asked(Awaited::Show, false, "org.example.Part"));
        assert_eq!(
            part.end(at(start, 5000), false).map(|said| said.awaits),
            Some(Awaits::default().with(Awaited::Show))
        );
        // No window gave an identifier: unknown, until one does.
        let mut nameless = Record::new(start, Asked::default());
        assert_eq!(
            nameless
                .clone()
                .end(at(start, 300), true)
                .map(|said| said.app_id),
            Some("unknown".to_owned())
        );
        nameless.add(asked(Awaited::Press, false, "org.example.Named"));
        assert_eq!(
            nameless.end(at(start, 300), true).map(|said| said.app_id),
            Some("org.example.Named".to_owned())
        );
    }

    /// Verifies: R16.4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_record_is_said_from_a_quarter_second_and_a_warning_from_a_second() {
        let start = 1_000_000_000;
        let after = |milliseconds: i64| {
            Record::new(start, asked(Awaited::Press, true, "a"))
                .end(at(start, milliseconds), true)
                .map(|said| said.priority())
        };
        assert_eq!(after(249), None);
        assert_eq!(after(250), Some(Priority::Notice));
        assert_eq!(after(999), Some(Priority::Notice));
        assert_eq!(after(1000), Some(Priority::Warning));
    }

    /// Verifies: R16.4. Technique: state-transition. Oracle: specification.
    ///
    /// The one deadline a record arms as its ping goes out, a quarter
    /// second on: not due a microsecond before; said open at it, once, its
    /// answer pending; no deadline left once said; said again as it ends.
    #[test]
    fn a_record_is_said_open_as_it_reaches_a_quarter_second_once_and_again_as_it_ends() {
        let start = 1_000_000_000;
        let mut record = Record::new(start, asked(Awaited::Press, true, "org.example.Ada"));
        assert_eq!(record.due_us(), Some(at(start, 250)));
        assert_eq!(record.sample(at(start, 250) - 1), None);
        let open = record.sample(at(start, 250)).expect("said open");
        assert_eq!(
            open,
            Overdue {
                app_id: "org.example.Ada".to_owned(),
                unanswered: Duration::from_millis(250),
                awaits: Awaits::default().with(Awaited::Press),
                visible: true,
                outcome: Outcome::Pending,
            }
        );
        assert_eq!(
            open.message(),
            "org.example.Ada did not answer for 250 ms, and has not answered yet: \
             given press, its window shown"
        );
        assert!(
            open.fields()
                .iter()
                .any(|(name, value)| name.word() == ANSWERED.word() && value == "no"),
            "{:?}",
            open.fields()
        );
        assert_eq!(record.due_us(), None, "said once");
        assert_eq!(record.sample(at(start, 60_000)), None, "said once");
        let late = record.end(at(start, 5000), true).expect("said");
        assert_eq!(
            (late.unanswered, late.outcome),
            (Duration::from_millis(5000), Outcome::Late)
        );
    }

    /// Verifies: R16.4. Technique: partition. Oracle: specification.
    #[test]
    fn an_overdue_answer_is_said_by_its_application_how_long_and_what_it_was_asked_for() {
        let said = Overdue {
            app_id: "org.chromium.Chromium".to_owned(),
            unanswered: Duration::from_micros(1_500_900),
            awaits: Awaits::default().with(Awaited::Close).with(Awaited::Press),
            visible: false,
            outcome: Outcome::Never,
        };
        assert_eq!(
            said.message(),
            "org.chromium.Chromium did not answer for 1500 ms, and never answered: \
             given press close, its window not shown"
        );
        let fields: Vec<(String, String)> = said
            .fields()
            .into_iter()
            .map(|(name, value)| (name.word().to_owned(), value))
            .collect();
        assert_eq!(
            fields,
            [
                (APP_ID.word().to_owned(), "org.chromium.Chromium".to_owned()),
                (UNANSWERED_MS.word().to_owned(), "1500".to_owned()),
                (ANSWERED.word().to_owned(), "no".to_owned()),
                (AWAITED.word().to_owned(), "press close".to_owned()),
                (VISIBLE.word().to_owned(), "no".to_owned()),
            ]
        );
        // Said in the process's journal, which a test's standard error
        // stands for; what the journal makes of it is atomos-journal's.
        said.say();
    }

    /// Verifies: R16.4. Technique: partition. Oracle: specification.
    #[test]
    fn what_a_client_was_asked_for_is_named_in_one_order_whatever_the_order_asked() {
        let all = Awaits::default()
            .with(Awaited::Show)
            .with(Awaited::Close)
            .with(Awaited::Configure)
            .and(Awaits::default().with(Awaited::Scroll).with(Awaited::Press));
        assert_eq!(all.to_string(), "press scroll configure close show");
        // Each alone, by its own word: no two share a bit.
        let words: Vec<String> = [
            Awaited::Show,
            Awaited::Close,
            Awaited::Configure,
            Awaited::Scroll,
            Awaited::Press,
        ]
        .into_iter()
        .map(|awaited| Awaits::default().with(awaited).to_string())
        .collect();
        assert_eq!(words, ["show", "close", "configure", "scroll", "press"]);
        let shown = Overdue {
            app_id: "a".to_owned(),
            unanswered: Duration::from_millis(300),
            awaits: Awaits::default().with(Awaited::Close),
            visible: true,
            outcome: Outcome::Late,
        };
        assert_eq!(
            shown.message(),
            "a did not answer for 300 ms, then answered: given close, its window shown"
        );
    }
}
