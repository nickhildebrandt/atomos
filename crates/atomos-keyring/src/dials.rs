// SPDX-License-Identifier: Apache-2.0

//! The pace of the `PPPoE` sessions NetworkManager dials ([decision
//! 0032](../../../docs/decisions/0032-networkmanager-asks-the-keyring.md),
//! amended 2026-12-27): when the keyring lets a session dial by itself, and
//! when it holds it back -- decided here from what NetworkManager does, and
//! done by the agent ([`crate::networkmanager`]) as NetworkManager's
//! `connection.autoconnect` turned on or off in its memory.
//!
//! A session is let dial once at a time. NetworkManager asks for its
//! password only once the provider answered the dial and waits for the
//! password: the keyring answers, and holds the session back from then on,
//! until the activation it answered has ended one way or the other.
//!
//! - It came up: the session is let dial again, so that NetworkManager
//!   dials again at once whenever the line is gone -- the provider's nightly
//!   hang-up included, which no wait may slow.
//! - It ended without coming up: the provider took no session with the
//!   password it was given. NetworkManager 1.52.1 says no more than that on
//!   its bus -- a refusal of the password (pppd's exit 19) fails the device
//!   as every other end of pppd does -- and a refusal is by far its likeliest
//!   cause; so it counts as one. The session is let dial again only after
//!   the wait the one rule states, which a refusal is waited out by in
//!   atomos (quirk Q-11, `atomos_pppoe::redial`): half a minute, doubling
//!   with each refusal in a row to five minutes, each spread by up to a
//!   fifth either way -- the one doubling backoff's
//!   ([`atomos_serving::Backoff`]). Said once, at its first, with where the password is
//!   in the vault; shown as the keyring's status for as long as it lasts.
//! - A dial the provider never answers asks for no password, and is never
//!   held back: NetworkManager dials it again at once, as before.
//!
//! A changed password reaches a machine only in a new image, whose keyring
//! starts with no refusal counted: it is dialled at once.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use atomos_journal::Priority;
use atomos_journal::message::Message;
use atomos_journal::message::keyring::{
    KEYRING_DIAL_REFUSED, KEYRING_DIAL_UNFOLLOWED, KEYRING_DIAL_UP_AGAIN,
};
use atomos_serving::Backoff;
use atomos_settings::secrets::Table;

/// The setting of a `PPPoE` session's profile, which its password is in.
pub(crate) const PPPOE: &str = "pppoe";

/// An activation under way, as NetworkManager's `State` and `StateChanged`
/// of `org.freedesktop.NetworkManager.Connection.Active` say it
/// (`NM_ACTIVE_CONNECTION_STATE_ACTIVATING`).
pub(crate) const ACTIVATING: u32 = 1;

/// An activation that came up (`NM_ACTIVE_CONNECTION_STATE_ACTIVATED`).
pub(crate) const ACTIVATED: u32 = 2;

/// An activation that has ended (`NM_ACTIVE_CONNECTION_STATE_DEACTIVATED`).
pub(crate) const DEACTIVATED: u32 = 4;

/// Why a session is let dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cause {
    /// NetworkManager took the keyring: the password is there.
    Registered,
    /// The session came up: NetworkManager dials it again whenever its
    /// line is gone.
    Up,
    /// The wait after the provider took no session is over.
    Waited,
}

/// What the agent is to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Act {
    /// Let the session of the profile with this uuid dial by itself, for
    /// the cause.
    Let(String, Cause),
    /// Hold it back.
    Hold(String),
    /// Say this, at that priority, as that message of the catalogue.
    Say(Priority, &'static Message, String),
}

/// One session the table holds the password of.
#[derive(Debug)]
struct Dial {
    /// The network's name.
    network: String,
    /// The vault entry its password is in.
    entry: String,
    /// The activation answered, whose end is waited for: its object path.
    answered: Option<String>,
    /// Activations in a row that ended without coming up, and the waits
    /// after them.
    refusals: Backoff,
    /// When it is let dial again, where it waits.
    until: Option<Instant>,
}

/// Every `PPPoE` session of a table, and how it is paced.
#[derive(Debug)]
pub(crate) struct Dials {
    by_uuid: BTreeMap<String, Dial>,
}

impl Dials {
    /// The `PPPoE` sessions of `table`, none waiting, each waited out by
    /// `refused` after a refusal.
    pub(crate) fn new(table: &Table, refused: Backoff) -> Self {
        let by_uuid = table
            .iter()
            .filter(|((_, setting), _)| setting == PPPOE)
            .map(|((uuid, _), secret)| {
                let dial = Dial {
                    network: secret.network.clone(),
                    entry: secret.entry.clone(),
                    answered: None,
                    refusals: refused,
                    until: None,
                };
                (uuid.clone(), dial)
            })
            .collect();
        Self { by_uuid }
    }

    /// Whether the profile `uuid` is a session paced here.
    pub(crate) fn paces(&self, uuid: &str) -> bool {
        self.by_uuid.contains_key(uuid)
    }

    /// A NetworkManager took the keyring: each session that is not waiting
    /// is let dial.
    pub(crate) fn registered(&self) -> Vec<Act> {
        self.by_uuid
            .iter()
            .filter(|(_, dial)| dial.until.is_none())
            .map(|(uuid, _)| Act::Let(uuid.clone(), Cause::Registered))
            .collect()
    }

    /// The NetworkManager whose activations were answered went, or who
    /// holds its name is no longer known: none of them is waited for any
    /// more. A session whose activation was, whose end is not known now, is
    /// let dial again after the wait its refusals in a row state -- spread
    /// by `drawn` --, never at once and never held back for good; a wait
    /// that runs, runs on.
    pub(crate) fn forget(&mut self, now: Instant, drawn: u64) {
        for dial in self
            .by_uuid
            .values_mut()
            .filter(|dial| dial.answered.is_some())
        {
            dial.answered = None;
            dial.until = Some(now + dial.refusals.next_drawn(drawn));
        }
    }

    /// The session of `uuid` could not be let dial at `now`: it is let dial
    /// again after the wait its refusals in a row state, spread by `drawn`,
    /// never left held back.
    pub(crate) fn retry(&mut self, uuid: &str, now: Instant, drawn: u64) {
        self.by_uuid
            .entry(uuid.to_owned())
            .and_modify(|dial| dial.until = Some(now + dial.refusals.next_drawn(drawn)));
    }

    /// NetworkManager was given the password of `uuid` for the activation
    /// at `activation`: held back until it ends. Where the activation was
    /// not found, the session is left as it is -- let dial -- and that is
    /// said.
    pub(crate) fn answered(&mut self, uuid: &str, activation: Option<String>) -> Vec<Act> {
        let Some(dial) = self.by_uuid.get_mut(uuid) else {
            return Vec::new();
        };
        match activation {
            Some(path) => {
                dial.answered = Some(path);
                vec![Act::Hold(uuid.to_owned())]
            }
            None => vec![Act::Say(
                Priority::Warning,
                &KEYRING_DIAL_UNFOLLOWED,
                format!(
                    "NetworkManager was given the password of {}, but no activation of it was \
                     found: whether the provider takes it is not followed, and a refusal is \
                     dialled again at once",
                    dial.network
                ),
            )],
        }
    }

    /// The activations answered whose end is waited for: what is asked of
    /// NetworkManager again where its word of them may have been let go.
    pub(crate) fn awaited(&self) -> Vec<String> {
        self.by_uuid
            .values()
            .filter_map(|dial| dial.answered.clone())
            .collect()
    }

    /// The activation at `path` is in `state` now, at `now`: a session
    /// answered that came up or ended, or nothing paced here. A wait is
    /// spread by `drawn`, a number drawn at random.
    pub(crate) fn changed(&mut self, path: &str, state: u32, now: Instant, drawn: u64) -> Vec<Act> {
        let Some((uuid, dial)) = self
            .by_uuid
            .iter_mut()
            .find(|(_, dial)| dial.answered.as_deref() == Some(path))
        else {
            return Vec::new();
        };
        match state {
            ACTIVATED => {
                // A dial by hand during a wait came up: the wait is over too.
                dial.answered = None;
                dial.until = None;
                let mut acts = Vec::new();
                let refusals = dial.refusals.succeeded();
                if refusals > 0 {
                    acts.push(Act::Say(
                        Priority::Notice,
                        &KEYRING_DIAL_UP_AGAIN,
                        format!(
                            "{} came up after {refusals} activations in a row that did not: the \
                             provider took its password",
                            dial.network
                        ),
                    ));
                }
                acts.push(Act::Let(uuid.clone(), Cause::Up));
                acts
            }
            DEACTIVATED => {
                dial.answered = None;
                let wait = dial.refusals.failed_drawn(drawn);
                dial.until = Some(now + wait);
                if dial.refusals.failures() > 1 {
                    return Vec::new();
                }
                vec![Act::Say(
                    Priority::Error,
                    &KEYRING_DIAL_REFUSED,
                    format!(
                        "the provider took no session of {network} with the password \
                         NetworkManager was given, most likely refusing it: where it did, the \
                         vault's entry {entry} is not the account's password -- set it with \
                         `atomos vault set {entry}` where the configuration is, and install the \
                         image built with it. {network} is dialled again in {} s, and after \
                         each further refusal at waits doubling to {} s, so that the provider \
                         does not lock the account",
                        wait.as_secs(),
                        dial.refusals.longest().as_secs(),
                        network = dial.network,
                        entry = dial.entry,
                    ),
                )]
            }
            _ => Vec::new(),
        }
    }

    /// Each session whose wait is over at `now`, let dial -- but one whose
    /// activation, dialled by hand, is under way: its end decides.
    pub(crate) fn due(&mut self, now: Instant) -> Vec<Act> {
        self.by_uuid
            .iter_mut()
            .filter(|(_, dial)| dial.answered.is_none())
            .filter(|(_, dial)| dial.until.is_some_and(|until| until <= now))
            .map(|(uuid, dial)| {
                dial.until = None;
                Act::Let(uuid.clone(), Cause::Waited)
            })
            .collect()
    }

    /// How long from `now` until the first wait is over, where one runs
    /// that [`Dials::due`] ends.
    pub(crate) fn next(&self, now: Instant) -> Option<Duration> {
        self.by_uuid
            .values()
            .filter(|dial| dial.answered.is_none())
            .filter_map(|dial| dial.until)
            .min()
            .map(|until| until.saturating_duration_since(now))
    }

    /// The network of the profile `uuid`, where it is paced here.
    pub(crate) fn network(&self, uuid: &str) -> Option<&str> {
        self.by_uuid.get(uuid).map(|dial| dial.network.as_str())
    }

    /// What the keyring's status says of the sessions: each one whose
    /// activations did not come up, with how many in a row, whether it
    /// waits, and what to do where the password is what the provider
    /// refuses -- its vault entry set; nothing where every one came up or
    /// was not dialled yet.
    pub(crate) fn status(&self) -> String {
        let mut status = String::new();
        for dial in self
            .by_uuid
            .values()
            .filter(|dial| dial.refusals.failures() > 0)
        {
            let waiting = if dial.until.is_some() {
                ", and waits to be dialled again"
            } else {
                ""
            };
            // Written into a `String`, which takes all.
            let _ = write!(
                status,
                "; the provider took no session of {} in {} activations in a row{waiting} \
                 (where it refuses the password: `atomos vault set {}`)",
                dial.network,
                dial.refusals.failures(),
                dial.entry
            );
        }
        status
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use atomos_journal::Priority;
    use atomos_journal::message::keyring::{
        KEYRING_DIAL_REFUSED, KEYRING_DIAL_UNFOLLOWED, KEYRING_DIAL_UP_AGAIN,
    };
    use atomos_pppoe::redial::{REFUSED_FIRST, REFUSED_LONGEST, SPREAD};
    use atomos_serving::Backoff;
    use atomos_settings::secrets;

    use super::{ACTIVATED, ACTIVATING, Act, Cause, DEACTIVATED, Dials};

    const EXTERNAL: &str = "0f4e3c2a-1b2c-8d3e-9f40-112233445566";
    const OFFICE: &str = "0f4e3c2a-1b2c-8d3e-9f40-aabbccddeeff";
    const FIRST: &str = "/org/freedesktop/NetworkManager/ActiveConnection/1";
    const SECOND: &str = "/org/freedesktop/NetworkManager/ActiveConnection/2";

    /// A number drawn that is the middle of every spread of a fifth: 20 of
    /// the 41 percentages it picks from, every wait as stated.
    const MIDDLE: u64 = 20 + 41 * 1_000_000;

    /// The one rule's waits after a refusal (quirk Q-11).
    const REFUSED: Backoff = Backoff::new(REFUSED_FIRST, REFUSED_LONGEST).spread(SPREAD);

    fn dials(refused: Backoff) -> Dials {
        let table = secrets::read(&format!(
            "{EXTERNAL}\texternal\tpppoe\tpassword\tisp\n\
             {OFFICE}\toffice\t802-11-wireless-security\tpsk\toffice-wlan\n"
        ))
        .expect("a table");
        Dials::new(&table, refused)
    }

    fn lets(cause: Cause) -> Act {
        Act::Let(EXTERNAL.to_owned(), cause)
    }

    /// Verifies: REQ-VAULT-354. Technique: state-transition. Oracle:
    /// specification. A session is let dial once NetworkManager took the
    /// keyring, held back once its password was given, and let dial again
    /// at once where it came up, so that a line gone is dialled again at
    /// once (decision 0032, amended 2026-12-27).
    #[test]
    fn a_session_that_came_up_is_let_dial_again_at_once() {
        let mut dials = dials(REFUSED);
        let now = Instant::now();
        assert!(dials.paces(EXTERNAL));
        assert!(!dials.paces(OFFICE), "a WLAN is not paced");
        assert_eq!(dials.network(EXTERNAL), Some("external"));
        assert_eq!(dials.registered(), [lets(Cause::Registered)]);
        assert_eq!(
            dials.answered(EXTERNAL, Some(FIRST.to_owned())),
            [Act::Hold(EXTERNAL.to_owned())]
        );
        assert_eq!(dials.awaited(), [FIRST]);
        // Another activation's states, and one still activating, change
        // nothing.
        assert_eq!(dials.changed(SECOND, DEACTIVATED, now, MIDDLE), []);
        assert_eq!(dials.changed(FIRST, ACTIVATING, now, MIDDLE), []);
        assert_eq!(
            dials.changed(FIRST, ACTIVATED, now, MIDDLE),
            [lets(Cause::Up)]
        );
        assert_eq!(dials.awaited(), [""; 0], "no longer waited for");
        // Its end afterwards is a line gone: NetworkManager's, not waited
        // for here.
        assert_eq!(dials.changed(FIRST, DEACTIVATED, now, MIDDLE), []);
        assert_eq!(dials.next(now), None);
        assert_eq!(dials.status(), "");
        // Nothing is answered for a profile that is not paced.
        assert_eq!(dials.answered(OFFICE, Some(SECOND.to_owned())), []);
        // The NetworkManager answered went: its activation's end, whatever
        // it is, is not waited for, and the session is let dial after the
        // first wait, uncounted.
        dials.answered(EXTERNAL, Some(SECOND.to_owned()));
        dials.forget(now, MIDDLE);
        assert_eq!(dials.awaited(), [""; 0]);
        assert_eq!(dials.changed(SECOND, DEACTIVATED, now, MIDDLE), []);
        assert_eq!(dials.next(now), Some(Duration::from_secs(30)));
        assert_eq!(dials.status(), "");
        let over = now + Duration::from_secs(30);
        assert_eq!(dials.due(over), [lets(Cause::Waited)]);
        // Not let dial: tried again after the first wait; a profile not
        // paced here is not made one.
        dials.retry(EXTERNAL, over, MIDDLE);
        dials.retry(OFFICE, over, MIDDLE);
        assert_eq!(dials.next(over), Some(Duration::from_secs(30)));
        assert!(!dials.paces(OFFICE));
    }

    /// Verifies: REQ-VAULT-354, REQ-PPPOE-12. Technique: state-transition.
    /// Oracle: specification. An activation that ended without coming up
    /// is waited out by the one rule's waits -- 30, 60, 120 and 240
    /// seconds, and five minutes from then on however many more there are
    /// (quirk Q-11) --, said once at its first with the vault's entry,
    /// shown in the status while it lasts, and forgotten once one comes
    /// up, its wait with it.
    #[test]
    fn refusals_in_a_row_are_waited_out_longer_each_time_and_said_once() {
        let mut dials = dials(REFUSED);
        let start = Instant::now();
        dials.registered();
        let mut now = start;
        let mut said = Vec::new();
        for (refusal, wait) in [30_u64, 60, 120, 240, 300, 300].into_iter().enumerate() {
            let path = format!("/org/freedesktop/NetworkManager/ActiveConnection/{refusal}");
            dials.answered(EXTERNAL, Some(path.clone()));
            said.extend(dials.changed(&path, DEACTIVATED, now, MIDDLE));
            assert_eq!(dials.next(now), Some(Duration::from_secs(wait)));
            assert_eq!(
                dials.status(),
                format!(
                    "; the provider took no session of external in {} activations in a row, \
                     and waits to be dialled again (where it refuses the password: `atomos \
                     vault set isp`)",
                    refusal + 1
                )
            );
            // Not a moment before its wait is over.
            let over = now + Duration::from_secs(wait);
            let before = over
                .checked_sub(Duration::from_millis(1))
                .expect("a moment before");
            assert_eq!(dials.due(before), []);
            assert_eq!(dials.due(over), [lets(Cause::Waited)]);
            assert_eq!(dials.next(over), None);
            now = over;
        }
        let [Act::Say(Priority::Error, message, first)] = &said[..] else {
            panic!("one refusal said, at error: {said:?}");
        };
        assert_eq!(*message, &KEYRING_DIAL_REFUSED);
        assert!(
            first.contains("vault's entry isp") && first.contains("`atomos vault set isp`"),
            "{first}"
        );
        assert!(
            first.contains("dialled again in 30 s") && first.contains("doubling to 300 s"),
            "{first}"
        );
        // Registered with again while a wait runs, it is not let dial.
        dials.answered(EXTERNAL, Some(FIRST.to_owned()));
        dials.changed(FIRST, DEACTIVATED, now, MIDDLE);
        assert_eq!(dials.registered(), []);
        assert_eq!(dials.next(now), Some(Duration::from_mins(5)));
        // Dialled by hand all the same: its wait's end does not let it dial
        // while that activation is under way, which decides; it came up:
        // said, and forgotten.
        dials.answered(EXTERNAL, Some(SECOND.to_owned()));
        assert_eq!(dials.next(now), None);
        assert_eq!(dials.due(now + Duration::from_mins(5)), []);
        let came_up = dials.changed(SECOND, ACTIVATED, now, MIDDLE);
        assert_eq!(
            came_up,
            [
                Act::Say(
                    Priority::Notice,
                    &KEYRING_DIAL_UP_AGAIN,
                    "external came up after 7 activations in a row that did not: the provider \
                     took its password"
                        .to_owned()
                ),
                lets(Cause::Up),
            ]
        );
        assert_eq!(dials.status(), "");
        assert_eq!(dials.next(now), None, "its wait over too");
        // The next refusal waits the first wait again.
        dials.answered(EXTERNAL, Some(FIRST.to_owned()));
        assert_eq!(dials.changed(FIRST, DEACTIVATED, now, MIDDLE).len(), 1);
        assert_eq!(dials.next(now), Some(Duration::from_secs(30)));
    }

    /// Verifies: REQ-VAULT-354. Technique: partition. Oracle: specification.
    /// A password given where no activation of it was found leaves the
    /// session as it was, and is said: nothing is held back that nothing
    /// would let dial again.
    #[test]
    fn an_answer_without_its_activation_holds_nothing_back_and_is_said() {
        let mut dials = dials(REFUSED);
        let acts = dials.answered(EXTERNAL, None);
        let [Act::Say(Priority::Warning, message, said)] = &acts[..] else {
            panic!("said: {acts:?}");
        };
        assert_eq!(*message, &KEYRING_DIAL_UNFOLLOWED);
        assert!(said.contains("external"), "{said}");
        assert_eq!(dials.next(Instant::now()), None);
    }
}
