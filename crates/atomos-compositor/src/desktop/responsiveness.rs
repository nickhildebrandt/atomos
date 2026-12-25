// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether the desktop's clients answer (roadmap M7.81; the desktop's
//! rulebook, R16.4): the compositor pings a client -- `xdg_wm_base.ping`,
//! which every client of xdg-shell answers from its main loop -- as it gives
//! a mapped window of it something a person waits on, and a client that
//! answers [`UNANSWERED`] or later, or never, is said as
//! [`APP_DID_NOT_ANSWER`], atomos's apps and another's alike.
//!
//! What starts a wait is an event of the desktop's, never a timer: input
//! that reaches the client (a key, a button, a scroll; the pointer's motion
//! is no input a person waits on an answer to), a configure, or a request
//! to close. A client whose wait is open is not pinged again: the wait is
//! counted from its first ping, and what the client is given meanwhile is
//! added to it. A client with no window mapped yet is not pinged: its first
//! frame is its start, which is measured as that. A wait ends as the client
//! answers, or as its shell goes -- the client closed it or ended --
//! unanswered.
//!
//! Each wait is said twice where it is long: as it reaches [`UNANSWERED`]
//! still open -- a deadline of the wait's own, once, armed as it opens, so
//! that a hang that never ends is in the journal all the same, the one
//! that matters most -- and as it ends, with how long it was. A wait that
//! ends sooner is said nothing, and its deadline goes with it; no timer
//! runs that no wait armed. A client asked to close and given nothing else
//! that goes unanswered did as it was asked, however long it took to save
//! and end: its end is not said.
//!
//! Mutter pings on the same events and calls a client that has not
//! answered in five seconds "not responding"; this measures from the
//! quarter second on which a person sees a hang (Apple's threshold), and
//! shows no dialog.

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use atomos_journal::Priority;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::message::{
    ANSWERED, APP_DID_NOT_ANSWER, APP_ID, AWAITED, UNANSWERED, UNANSWERED_LONG, UNANSWERED_MS,
    VISIBLE,
};
use atomos_wayland::xdg::ToplevelSurface;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use wayland_server::Resource;
use wayland_server::backend::ClientId;

use super::Desktop;

impl Desktop {
    /// The client of `surface` was given `awaited`: it is pinged where no
    /// wait of it is open and a window of it is mapped, and its wait opens
    /// or grows ([`Responsiveness::given`]).
    pub(super) fn given(&mut self, surface: &WlSurface, awaited: Awaited) {
        let active = self.management.workspaces.active();
        // A surface whose client is gone has no window of it mapped.
        let client = surface.client().map(|client| client.id());
        let of_client = |toplevel: &ToplevelSurface| {
            client.is_some() && toplevel.wl_surface().client().map(|owner| owner.id()) == client
        };
        let Some((client, toplevel)) = self
            .windows
            .iter()
            .find(|window| window.location.is_some() && of_client(&window.toplevel))
            .and_then(|mapped| Some((client.clone()?, mapped.toplevel.clone())))
        else {
            return;
        };
        let visible = self
            .windows
            .iter()
            .any(|window| window.is_shown_on(active) && of_client(&window.toplevel));
        let app_id = toplevel.app_id().unwrap_or_else(|| UNKNOWN.to_owned());
        if self
            .responsiveness
            .given(client, awaited, visible, &app_id, self.now_us())
        {
            let _serial = toplevel.ping();
        }
    }

    /// Sends `toplevel` the configure its pending state makes, and waits
    /// for its client's answer ([`Self::given`]).
    pub(super) fn send_configure(&mut self, toplevel: &ToplevelSurface) {
        let _serial = toplevel.send_configure();
        self.given(toplevel.wl_surface(), Awaited::Configure);
    }

    /// Asks the client of `toplevel` to close its window, and waits for its
    /// answer ([`Self::given`]).
    pub(super) fn send_close(&mut self, toplevel: &ToplevelSurface) {
        toplevel.send_close();
        self.given(toplevel.wl_surface(), Awaited::Close);
    }

    /// `client`'s wait ended now, `answered` or its shell gone: kept to be
    /// said ([`Desktop::take_unanswered`]), where it was [`UNANSWERED`] or
    /// longer.
    pub(super) fn wait_ended(&mut self, client: &ClientId, answered: bool) {
        let now_us = self.now_us();
        self.unanswered
            .extend(self.responsiveness.ended(client, now_us, answered));
    }

    /// When a wait open next reaches [`UNANSWERED`] unsaid, in
    /// microseconds ([`Responsiveness::deadline`]).
    pub(super) fn unanswered_deadline(&self) -> Option<i64> {
        self.responsiveness.deadline()
    }

    /// Keeps to be said each wait open at `now_us` that reached
    /// [`UNANSWERED`] unsaid ([`Responsiveness::due`]).
    pub(super) fn say_unanswered_due(&mut self, now_us: i64) {
        self.unanswered.extend(self.responsiveness.due(now_us));
    }

    /// Now on the session's clock. `CLOCK_MONOTONIC` and a test's stepped
    /// clock are always read; were one not, the time the clients' requests
    /// were last read stands for now, a turn of the loop early at most.
    fn now_us(&self) -> i64 {
        self.clock.now_us().unwrap_or(self.dispatched_us)
    }
}

/// The application identifier of a client whose window gave none.
const UNKNOWN: &str = "unknown";

/// What the compositor gave a client that a person waits on its answer to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Awaited {
    /// A key, a button or a scroll.
    Input,
    /// A window's new size or state.
    Configure,
    /// A request to close a window.
    Close,
}

impl Awaited {
    /// Each, in the order an entry names them.
    const ALL: [Self; 3] = [Self::Input, Self::Configure, Self::Close];

    /// Its word, as an entry says it.
    const fn word(self) -> &'static str {
        match self {
            Self::Input => "input",
            Self::Configure => "configure",
            Self::Close => "close",
        }
    }

    /// Its bit in a set of them.
    const fn bit(self) -> u8 {
        match self {
            Self::Input => 1,
            Self::Configure => 2,
            Self::Close => 4,
        }
    }
}

/// What a client was given while the compositor waited for its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Awaits(u8);

impl Awaits {
    /// The set with `awaited` added.
    #[must_use]
    pub const fn with(self, awaited: Awaited) -> Self {
        Self(self.0 | awaited.bit())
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

/// How a client's wait stood as it was said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Not given yet: the wait reached [`UNANSWERED`] open.
    Pending,
    /// Given at last, late.
    Late,
    /// Never given: the client's shell went unanswered.
    Never,
}

/// A client's wait: since when the compositor waits for its answer, what
/// it gave it meanwhile, whether a window of it was shown, its
/// application's identifier, and whether it was said as it reached
/// [`UNANSWERED`] open.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Wait {
    since_us: i64,
    awaits: Awaits,
    visible: bool,
    app_id: String,
    said: bool,
}

impl Wait {
    /// When it reaches [`UNANSWERED`], in microseconds.
    fn due_us(&self) -> i64 {
        self.since_us
            .saturating_add(i64::try_from(UNANSWERED.as_micros()).unwrap_or(i64::MAX))
    }

    /// What is said of it at `now_us`, its answer standing as `answer`.
    fn said_at(&self, now_us: i64, answer: Answer) -> Unanswered {
        Unanswered {
            app_id: self.app_id.clone(),
            unanswered: Duration::from_micros(
                u64::try_from(now_us - self.since_us).unwrap_or_default(),
            ),
            awaits: self.awaits,
            visible: self.visible,
            answer,
        }
    }
}

/// A client that has not answered for [`UNANSWERED`], answered as late or
/// later, or never: what is said of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unanswered {
    /// Its application's identifier, as its window gave it; `unknown`
    /// where it gave none.
    pub app_id: String,
    /// How long it did not answer.
    pub unanswered: Duration,
    /// What it was given meanwhile.
    pub awaits: Awaits,
    /// Whether a window of it was shown meanwhile.
    pub visible: bool,
    /// Whether it answered at last, has not yet, or its shell went
    /// unanswered.
    pub answer: Answer,
}

impl Unanswered {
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
    /// was given.
    #[must_use]
    pub fn message(&self) -> String {
        let end = match self.answer {
            Answer::Pending => "and has not answered yet",
            Answer::Late => "then answered",
            Answer::Never => "and never answered",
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
            (ANSWERED, yes_or_no(self.answer == Answer::Late).to_owned()),
            (AWAITED, self.awaits.to_string()),
            (VISIBLE, yes_or_no(self.visible).to_owned()),
        ]
    }

    /// Says it in the process's journal as [`APP_DID_NOT_ANSWER`].
    pub fn say(&self) {
        let fields = self.fields();
        let borrowed: Vec<(FieldName, &str)> = fields
            .iter()
            .map(|(name, value)| (name.clone(), value.as_str()))
            .collect();
        let message = self.message();
        atomos_journal::record(
            &Entry::new(self.priority(), &message)
                .of(&APP_DID_NOT_ANSWER)
                .with(&borrowed),
        );
    }
}

/// `yes` or `no`.
const fn yes_or_no(yes: bool) -> &'static str {
    if yes { "yes" } else { "no" }
}

/// The clients the compositor waits for an answer from.
#[derive(Debug, Default)]
pub(super) struct Responsiveness {
    waits: HashMap<ClientId, Wait>,
}

impl Responsiveness {
    /// `client`, of the application `app_id`, was given `awaited` at
    /// `now_us`, microseconds of the session's clock,
    /// a window of it `visible` or not: whether to ping it now. A client
    /// already waited for is not pinged again; what it was given is added
    /// to its wait, which is visible where it was at any point.
    pub(super) fn given(
        &mut self,
        client: ClientId,
        awaited: Awaited,
        visible: bool,
        app_id: &str,
        now_us: i64,
    ) -> bool {
        if let Some(wait) = self.waits.get_mut(&client) {
            wait.awaits = wait.awaits.with(awaited);
            wait.visible |= visible;
            return false;
        }
        self.waits.insert(
            client,
            Wait {
                since_us: now_us,
                awaits: Awaits::default().with(awaited),
                visible,
                app_id: app_id.to_owned(),
                said: false,
            },
        );
        true
    }

    /// When a wait open next reaches [`UNANSWERED`] unsaid, in
    /// microseconds: the earliest deadline the waits armed as they opened,
    /// none where every wait open was said.
    pub(super) fn deadline(&self) -> Option<i64> {
        self.waits
            .values()
            .filter(|wait| !wait.said)
            .map(Wait::due_us)
            .min()
    }

    /// What is said at `now_us` of the waits open that reached
    /// [`UNANSWERED`] unsaid: each once, its answer [`Answer::Pending`].
    pub(super) fn due(&mut self, now_us: i64) -> Vec<Unanswered> {
        self.waits
            .values_mut()
            .filter(|wait| !wait.said && wait.due_us() <= now_us)
            .map(|wait| {
                wait.said = true;
                wait.said_at(now_us, Answer::Pending)
            })
            .collect()
    }

    /// `client`'s wait ended at `now_us`, as it `answered` or as its shell
    /// went unanswered: what is said of it, where it waited [`UNANSWERED`]
    /// or longer -- but for a client asked to close alone that went, as it
    /// was asked. A client not waited for ends nothing.
    pub(super) fn ended(
        &mut self,
        client: &ClientId,
        now_us: i64,
        answered: bool,
    ) -> Option<Unanswered> {
        let wait = self.waits.remove(client)?;
        let answer = if answered {
            Answer::Late
        } else {
            Answer::Never
        };
        let said = wait.said_at(now_us, answer);
        let closed = !answered && wait.awaits == Awaits::default().with(Awaited::Close);
        (said.unanswered >= UNANSWERED && !closed).then_some(said)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::time::Duration;

    use atomos_journal::Priority;
    use atomos_journal::message::{ANSWERED, APP_ID, AWAITED, UNANSWERED_MS, VISIBLE};
    use wayland_server::Display;
    use wayland_server::backend::ClientId;

    use super::{Answer, Awaited, Awaits, Responsiveness, Unanswered};

    /// Two clients of a display of their own, each by its id, and their
    /// far ends, which keep them connected.
    fn two_clients() -> (Display<()>, [UnixStream; 2], ClientId, ClientId) {
        let display = Display::<()>::new().expect("a display");
        let mut handle = display.handle();
        let mut client = || {
            let (ours, theirs) = UnixStream::pair().expect("a pair");
            let id = handle
                .insert_client(ours, Arc::new(()))
                .expect("a client")
                .id();
            (id, theirs)
        };
        let (first, first_end) = client();
        let (second, second_end) = client();
        (display, [first_end, second_end], first, second)
    }

    /// `start` and `milliseconds` after it, in microseconds.
    const fn at(start: i64, milliseconds: i64) -> i64 {
        start + milliseconds * 1000
    }

    /// Verifies: R16.4. Technique: decision-table. Oracle: specification.
    ///
    /// The ping's timing, rule by rule: a client given something while no
    /// wait of it is open is pinged and its wait opens; given more while
    /// it is open, it is not pinged again and what it was given is added,
    /// shown where it was at any point; another client's wait is its own;
    /// an answer under the threshold is said nothing and the next input
    /// pings again; an answer at the threshold or later is said answered;
    /// a shell gone is said unanswered, but not where the client was
    /// asked to close and given nothing else, which it did; asked to close
    /// and answering late, it is said; a client not waited for ends
    /// nothing.
    #[test]
    fn a_client_is_pinged_once_a_wait_and_said_as_it_answers_late_or_goes() {
        let (_display, _ends, ada, bob) = two_clients();
        let start = 1_000_000_000;
        let mut waits = Responsiveness::default();
        assert!(waits.given(ada.clone(), Awaited::Input, false, "org.example.Ada", start));
        assert!(!waits.given(
            ada.clone(),
            Awaited::Configure,
            true,
            "org.example.Ada",
            at(start, 100)
        ));
        assert!(waits.given(
            bob.clone(),
            Awaited::Close,
            false,
            "org.example.Bob",
            at(start, 100)
        ));
        assert_eq!(waits.ended(&bob, at(start, 349), true), None);
        assert!(waits.given(
            bob.clone(),
            Awaited::Input,
            false,
            "org.example.Bob",
            at(start, 400)
        ));
        assert_eq!(
            waits.ended(&ada, at(start, 250), true),
            Some(Unanswered {
                app_id: "org.example.Ada".to_owned(),
                unanswered: Duration::from_millis(250),
                awaits: Awaits::default()
                    .with(Awaited::Input)
                    .with(Awaited::Configure),
                visible: true,
                answer: Answer::Late,
            })
        );
        assert_eq!(
            waits.ended(&bob, at(start, 2400), false),
            Some(Unanswered {
                app_id: "org.example.Bob".to_owned(),
                unanswered: Duration::from_millis(2000),
                awaits: Awaits::default().with(Awaited::Input),
                visible: false,
                answer: Answer::Never,
            })
        );
        assert!(waits.given(
            bob.clone(),
            Awaited::Close,
            true,
            "org.example.Bob",
            at(start, 3000)
        ));
        assert_eq!(waits.ended(&bob, at(start, 5000), false), None);
        assert!(waits.given(
            bob.clone(),
            Awaited::Close,
            true,
            "org.example.Bob",
            at(start, 6000)
        ));
        assert_eq!(
            waits.ended(&bob, at(start, 6500), true),
            Some(Unanswered {
                app_id: "org.example.Bob".to_owned(),
                unanswered: Duration::from_millis(500),
                awaits: Awaits::default().with(Awaited::Close),
                visible: true,
                answer: Answer::Late,
            })
        );
        assert_eq!(waits.ended(&ada, at(start, 9000), true), None);
    }

    /// Verifies: R16.4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_wait_is_said_from_a_quarter_second_and_a_warning_from_a_second() {
        let (_display, _ends, ada, _bob) = two_clients();
        let start = 1_000_000_000;
        let mut waits = Responsiveness::default();
        let mut after = |milliseconds: i64| {
            assert!(waits.given(ada.clone(), Awaited::Input, true, "a", start));
            waits
                .ended(&ada, at(start, milliseconds), true)
                .map(|said| said.priority())
        };
        assert_eq!(after(249), None);
        assert_eq!(after(250), Some(Priority::Notice));
        assert_eq!(after(999), Some(Priority::Notice));
        assert_eq!(after(1000), Some(Priority::Warning));
    }

    /// Verifies: R16.4. Technique: partition. Oracle: specification.
    #[test]
    fn an_unanswered_client_is_said_by_its_application_how_long_and_what_it_was_given() {
        let said = Unanswered {
            app_id: "org.chromium.Chromium".to_owned(),
            unanswered: Duration::from_micros(1_500_900),
            awaits: Awaits::default().with(Awaited::Close).with(Awaited::Input),
            visible: false,
            answer: Answer::Never,
        };
        assert_eq!(
            said.message(),
            "org.chromium.Chromium did not answer for 1500 ms, and never answered: \
             given input close, its window not shown"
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
                (AWAITED.word().to_owned(), "input close".to_owned()),
                (VISIBLE.word().to_owned(), "no".to_owned()),
            ]
        );
        // Said in the process's journal, which a test's standard error
        // stands for; what the journal makes of it is atomos-journal's.
        said.say();
    }

    /// Verifies: R16.4. Technique: partition. Oracle: specification.
    #[test]
    fn what_a_client_was_given_is_named_in_one_order_whatever_the_order_given() {
        let all = Awaits::default()
            .with(Awaited::Close)
            .with(Awaited::Configure)
            .with(Awaited::Input);
        assert_eq!(all.to_string(), "input configure close");
        assert_eq!(
            Awaits::default().with(Awaited::Configure).to_string(),
            "configure"
        );
        let shown = Unanswered {
            app_id: "a".to_owned(),
            unanswered: Duration::from_millis(300),
            awaits: Awaits::default().with(Awaited::Configure),
            visible: true,
            answer: Answer::Late,
        };
        assert_eq!(
            shown.message(),
            "a did not answer for 300 ms, then answered: given configure, its window shown"
        );
    }

    /// Verifies: R16.4. Technique: state-transition. Oracle: specification.
    ///
    /// The one deadline each wait arms as it opens, a quarter second on:
    /// a client that never answers is said open there, once, its answer
    /// pending; one that answers at 249 ms is said nothing, and its deadline
    /// goes with its wait; one that answers at 251 ms is said open at
    /// 250 ms and answered at 251 ms; one whose shell goes in between is
    /// said open, then never answered -- but for a client asked to close
    /// alone, whose going ends nothing more; one whose shell goes sooner,
    /// nothing. The deadline named is the earliest of the waits unsaid.
    #[test]
    fn a_wait_is_said_open_as_it_reaches_a_quarter_second_once_and_again_as_it_ends() {
        let (_display, _ends, ada, bob) = two_clients();
        let start = 1_000_000_000;
        let mut waits = Responsiveness::default();
        assert_eq!(waits.deadline(), None);
        assert!(waits.due(at(start, 9000)).is_empty(), "no wait");
        // Ada never answers.
        assert!(waits.given(ada.clone(), Awaited::Input, true, "org.example.Ada", start));
        assert!(waits.given(
            bob.clone(),
            Awaited::Configure,
            false,
            "org.example.Bob",
            at(start, 100)
        ));
        assert_eq!(waits.deadline(), Some(at(start, 250)));
        assert!(waits.due(at(start, 249)).is_empty(), "not yet due");
        let open = waits.due(at(start, 250));
        assert_eq!(
            open,
            [Unanswered {
                app_id: "org.example.Ada".to_owned(),
                unanswered: Duration::from_millis(250),
                awaits: Awaits::default().with(Awaited::Input),
                visible: true,
                answer: Answer::Pending,
            }]
        );
        assert_eq!(
            open[0].message(),
            "org.example.Ada did not answer for 250 ms, and has not answered yet: \
             given input, its window shown"
        );
        assert!(
            open[0]
                .fields()
                .iter()
                .any(|(name, value)| name.word() == ANSWERED.word() && value == "no"),
            "{:?}",
            open[0].fields()
        );
        assert_eq!(waits.deadline(), Some(at(start, 350)), "Bob's, Ada's said");
        // Bob answers at 249 ms: nothing, and no deadline is left of it.
        assert_eq!(waits.ended(&bob, at(start, 349), true), None);
        assert_eq!(waits.deadline(), None, "Ada's said once, Bob's gone");
        assert!(waits.due(at(start, 60_000)).is_empty(), "said once");
        // Bob answers at 251 ms.
        let then = at(start, 1000);
        assert!(waits.given(bob.clone(), Awaited::Input, false, "org.example.Bob", then));
        let open = waits.due(at(then, 250));
        assert_eq!(open.len(), 1, "{open:?}");
        assert_eq!(open[0].answer, Answer::Pending);
        let late = waits.ended(&bob, at(then, 251), true).expect("said");
        assert_eq!(
            (late.unanswered, late.answer),
            (Duration::from_millis(251), Answer::Late)
        );
        // Bob's shell goes in between.
        let then = at(start, 2000);
        assert!(waits.given(bob.clone(), Awaited::Input, false, "org.example.Bob", then));
        assert_eq!(waits.due(at(then, 300)).len(), 1);
        let gone = waits.ended(&bob, at(then, 400), false).expect("said");
        assert_eq!(
            (gone.unanswered, gone.answer),
            (Duration::from_millis(400), Answer::Never)
        );
        // Asked to close alone, Bob goes in between: said open only.
        let then = at(start, 3000);
        assert!(waits.given(bob.clone(), Awaited::Close, true, "org.example.Bob", then));
        assert_eq!(waits.due(at(then, 250)).len(), 1);
        assert_eq!(waits.ended(&bob, at(then, 900), false), None);
        // Bob's shell goes sooner: nothing, and no deadline is left of it.
        let then = at(start, 4000);
        assert!(waits.given(bob.clone(), Awaited::Input, false, "org.example.Bob", then));
        assert_eq!(waits.ended(&bob, at(then, 100), false), None);
        assert_eq!(waits.deadline(), None);
        // Ada's wait, said open, ends late.
        let ended = waits.ended(&ada, at(start, 5000), true).expect("said");
        assert_eq!(
            (ended.unanswered, ended.answer),
            (Duration::from_millis(5000), Answer::Late)
        );
    }
}
