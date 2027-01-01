// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/messageTray.js`; ported to Rust in a daemon without GTK, every
//! field and count bounded and the store kept across a restart.
//!
//! The notifications the desktop holds: the list, Do Not Disturb and what
//! is unread -- the state the rulebook's R21.2 and R21.3 keep in a daemon
//! without GTK, so that a crash of the shell's UI loses none of it
//! (desktop-quality ST-4).
//!
//! A notification is added, replaced, opened, dismissed or closed; each
//! change says what follows from it ([`Change`]): shown, with a banner or
//! without, or closed, with the reason the specification numbers. While Do
//! Not Disturb is on, nothing shows a banner but what is critical (R21.3,
//! as GNOME). A transient notification is never kept: it shows its banner
//! and is closed as expired when the banner is gone. Everything else stays
//! until it is dismissed, opened or closed by its sender.
//!
//! A notification belongs to the connection that sent it, which alone may
//! replace or close it and hears what becomes of it. One restored from disk
//! belongs to none ([`Origin`]): a connection's unique name is the bus's
//! for as long as the connection lasts, and a new bus gives the same names
//! to others, so a name kept across a restart would hand another process
//! the power to close or replace it, and its signals. The person dismisses
//! it through the shell.
//!
//! Everything is bounded: [`KEPT`] notifications, [`PER_APP`] of one
//! application, each field cut to its bound -- a body after its markup is
//! reduced, so that a notification bounded once is bounded already, and
//! one read back from disk is the one written. Past a bound the oldest
//! goes, closed with the reason "undefined", as the specification's
//! servers do with what they cannot keep.

use std::fmt;

use crate::markup;

/// The most notifications kept.
pub const KEPT: usize = 256;

/// The most notifications kept of one application.
pub const PER_APP: usize = 32;

/// The most bytes of a summary.
pub const SUMMARY_BYTES: usize = 512;

/// The most bytes of a body, its markup reduced ([`markup::bounded`]).
pub const BODY_BYTES: usize = 4096;

/// The most bytes of a body as it was sent that are read: what lies past
/// them is not looked at. Reducing costs a body's length (`markup`), and
/// this bounds that length however long the sender made it; sixteen times
/// the bound leaves room for the markup reduction strips.
pub const BODY_READ_BYTES: usize = 16 * BODY_BYTES;

/// The most bytes of an application's name, identifier, icon or action, and
/// of a GLib notification's own identifier.
pub const NAME_BYTES: usize = 255;

/// The most actions of one notification, the default one not counted.
pub const ACTIONS: usize = 3;

/// How urgent a notification is: the specification's `urgency` hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Urgency {
    /// 0.
    Low,
    /// 1, where a sender says nothing.
    #[default]
    Normal,
    /// 2: shown through Do Not Disturb.
    Critical,
}

impl Urgency {
    /// The urgency of the hint's byte; above 2 is critical.
    #[must_use]
    pub const fn of(byte: u8) -> Self {
        match byte {
            0 => Self::Low,
            1 => Self::Normal,
            _ => Self::Critical,
        }
    }

    /// The hint's byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Low => 0,
            Self::Normal => 1,
            Self::Critical => 2,
        }
    }
}

/// Why a notification closed: the specification's `NotificationClosed`
/// reasons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// 1: a transient one's banner is gone.
    Expired = 1,
    /// 2: the person dismissed or opened it.
    Dismissed = 2,
    /// 3: its sender closed it.
    Closed = 3,
    /// 4: it was pushed out by a bound.
    Undefined = 4,
}

/// Who sent a notification, and how it is answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// Through `org.freedesktop.Notifications`, from the connection of
    /// this unique name, which alone may replace or close it and which its
    /// signals go to.
    Freedesktop {
        /// The sender's unique bus name; `None` for one restored from disk,
        /// which belongs to no connection.
        sender: Option<String>,
    },
    /// Through `org.gtk.Notifications`, by the application `app_id` under
    /// its own identifier, from the connection of this unique name, which
    /// alone may replace or remove it.
    Gtk {
        /// The sender's unique bus name; `None` for one restored from disk,
        /// which belongs to no connection.
        sender: Option<String>,
        /// The application's own identifier of the notification.
        id: String,
    },
}

impl Origin {
    /// The connection it belongs to, where one does.
    #[must_use]
    pub fn sender(&self) -> Option<&str> {
        match self {
            Self::Freedesktop { sender } | Self::Gtk { sender, .. } => sender.as_deref(),
        }
    }
}

/// A notification as it was sent, bounded and its markup reduced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    /// The number it is known by, from 1.
    pub id: u32,
    /// The application's name, as it gave it.
    pub app_name: String,
    /// The application's desktop entry, without `.desktop`; empty where it
    /// gave none.
    pub app_id: String,
    /// The summary, as text.
    pub summary: String,
    /// The body, in the reduced markup ([`markup::reduced`]).
    pub body: String,
    /// An icon's name or path; empty where it gave none.
    pub icon: String,
    /// Its default action's key, where it has one.
    pub default_action: Option<String>,
    /// Its other actions, each a key and a label.
    pub actions: Vec<(String, String)>,
    /// How urgent it is.
    pub urgency: Urgency,
    /// Whether it stays after its action is invoked.
    pub resident: bool,
    /// Whether it shows a banner alone and is not kept.
    pub transient: bool,
    /// When it came, in microseconds since the epoch.
    pub time_us: i64,
    /// Whether the person has not seen the list since it came.
    pub unread: bool,
    /// Who sent it.
    pub origin: Origin,
}

impl Notification {
    /// The application it is counted under: its desktop entry, or its name
    /// where it gave none.
    #[must_use]
    pub fn application(&self) -> &str {
        if self.app_id.is_empty() {
            &self.app_name
        } else {
            &self.app_id
        }
    }
}

/// The compositor's xdg-activation token for an act of the person's, which
/// the shell asked for and handed with it: what lets the window it is
/// handed to take the focus. Never empty -- an empty one is none
/// ([`ActivationToken::given`]) --, carried as it was handed, and never
/// printed: its `Debug` withholds it, as the compositor's own does (§5d
/// rule 48).
#[derive(Clone, PartialEq, Eq)]
pub struct ActivationToken(String);

impl ActivationToken {
    /// The token `handed`, as the shell hands it; none where it is empty,
    /// which is how the shell says it has none.
    #[must_use]
    pub fn given(handed: &str) -> Option<Self> {
        (!handed.is_empty()).then(|| Self(handed.to_owned()))
    }

    /// The token, as it was handed.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ActivationToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ActivationToken(..)")
    }
}

/// What a change means for the shell and the sender.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// The notification is shown, new or replaced; with a banner where
    /// `banner`.
    Shown {
        /// It, as it is kept.
        notification: Notification,
        /// Whether a banner shows it.
        banner: bool,
    },
    /// The notification is gone, for `reason`.
    Closed {
        /// It, as it was.
        notification: Notification,
        /// Why.
        reason: Reason,
    },
    /// Do Not Disturb or the unread count changed.
    State,
    /// The person invoked the action `key` of the notification.
    Invoked {
        /// It, as it was.
        notification: Notification,
        /// The action's key.
        key: String,
        /// The compositor's token for the person's act, which lets the
        /// sender's window take the focus; none where the shell had none.
        activation_token: Option<ActivationToken>,
    },
    /// The person opened the notification, which has no default action:
    /// its application is brought up.
    Opened {
        /// It, as it was.
        notification: Notification,
        /// The compositor's token for the person's act, as
        /// [`Change::Invoked`]'s.
        activation_token: Option<ActivationToken>,
    },
}

/// The list, Do Not Disturb and the next number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Store {
    notifications: Vec<Notification>,
    next: u32,
    do_not_disturb: bool,
}

impl Default for Store {
    fn default() -> Self {
        Self {
            notifications: Vec::new(),
            next: 1,
            do_not_disturb: false,
        }
    }
}

impl Store {
    /// A store of what was kept: `notifications` oldest first, the next
    /// number, and Do Not Disturb -- held to the bounds [`Store::add`]
    /// holds a store to, whatever the file said: each one's fields cut and
    /// its markup reduced, past [`PER_APP`] of an application or [`KEPT`]
    /// in all the oldest left out, and a next number at or below one kept
    /// moved past it. Each number is one notification's: a reader refuses
    /// a number twice.
    #[must_use]
    pub fn of(notifications: Vec<Notification>, next: u32, do_not_disturb: bool) -> Self {
        let mut store = Self {
            notifications: Vec::new(),
            next,
            do_not_disturb,
        };
        for mut notification in notifications {
            bound(&mut notification);
            let _left_out = store.room(notification.application());
            store.notifications.push(notification);
        }
        let highest = store
            .notifications
            .iter()
            .map(|kept| kept.id)
            .max()
            .unwrap_or(0);
        if next <= highest {
            store.next = highest.wrapping_add(1).max(1);
        }
        store
    }

    /// The notifications, oldest first.
    #[must_use]
    pub fn notifications(&self) -> &[Notification] {
        &self.notifications
    }

    /// The number the next notification gets.
    #[must_use]
    pub const fn next(&self) -> u32 {
        self.next
    }

    /// Whether Do Not Disturb is on.
    #[must_use]
    pub const fn do_not_disturb(&self) -> bool {
        self.do_not_disturb
    }

    /// How many notifications are unread.
    #[must_use]
    pub fn unread(&self) -> u32 {
        u32::try_from(self.notifications.iter().filter(|kept| kept.unread).count())
            .unwrap_or(u32::MAX)
    }

    /// The notification numbered `id`.
    #[must_use]
    pub fn get(&self, id: u32) -> Option<&Notification> {
        self.notifications.iter().find(|kept| kept.id == id)
    }

    /// The number of `app_id`'s notification it calls `id`, sent from the
    /// connection `sender` (`org.gtk.Notifications`): another sender's of
    /// the same names is not it, nor one restored from disk. Both names are
    /// cut to their bound first, as a notification's are when it is kept,
    /// so that one with a longer name is found by it.
    #[must_use]
    pub fn gtk(&self, sender: &str, app_id: &str, id: &str) -> Option<u32> {
        let (mut app_id, mut id) = (app_id.to_owned(), id.to_owned());
        cut(&mut app_id, NAME_BYTES);
        cut(&mut id, NAME_BYTES);
        let origin = Origin::Gtk {
            sender: Some(sender.to_owned()),
            id,
        };
        self.notifications
            .iter()
            .find(|kept| kept.app_id == app_id && kept.origin == origin)
            .map(|kept| kept.id)
    }

    /// Adds `notification`, bounded and its markup reduced, at
    /// `time_us`: in place of the one numbered `replaces` where it is the
    /// same sender's, under that number; otherwise under a new one -- one
    /// that belongs to no sender is replaced by none. Its number, and what
    /// follows.
    pub fn add(
        &mut self,
        mut notification: Notification,
        replaces: u32,
        time_us: i64,
    ) -> (u32, Vec<Change>) {
        bound(&mut notification);
        notification.time_us = time_us;
        notification.unread = !notification.transient;
        let mut changes = Vec::new();
        let in_place = self.notifications.iter().position(|kept| {
            kept.id == replaces
                && replaces != 0
                && kept.origin.sender().is_some()
                && kept.origin == notification.origin
                && kept.app_id == notification.app_id
        });
        let id = if let Some(at) = in_place {
            let id = self.notifications[at].id;
            self.notifications.remove(at);
            id
        } else {
            self.number()
        };
        notification.id = id;
        let banner = !self.do_not_disturb || notification.urgency == Urgency::Critical;
        changes.extend(self.room(notification.application()));
        changes.push(Change::Shown {
            notification: notification.clone(),
            banner,
        });
        self.notifications.push(notification);
        changes.push(Change::State);
        (id, changes)
    }

    /// Closes the notification numbered `id` for `reason`: what follows,
    /// nothing where there is none.
    pub fn close(&mut self, id: u32, reason: Reason) -> Vec<Change> {
        match self.notifications.iter().position(|kept| kept.id == id) {
            Some(at) => vec![self.take(at, reason), Change::State],
            None => Vec::new(),
        }
    }

    /// The banner of the notification numbered `id` is gone: a transient
    /// one is closed as expired, any other stays.
    pub fn banner_done(&mut self, id: u32) -> Vec<Change> {
        if self.get(id).is_some_and(|kept| kept.transient) {
            self.close(id, Reason::Expired)
        } else {
            Vec::new()
        }
    }

    /// The person invoked the action `action` of the notification numbered
    /// `id` -- its default one where `action` is empty: the notification,
    /// as it was, and whether its action is one it has; it is closed as
    /// dismissed unless it is resident.
    pub fn invoke(&mut self, id: u32, action: &str) -> Option<(Notification, bool, Vec<Change>)> {
        let notification = self.get(id)?.clone();
        let known = if action.is_empty() {
            notification.default_action.is_some()
        } else {
            notification.actions.iter().any(|(key, _)| key == action)
        };
        let changes = if notification.resident {
            Vec::new()
        } else {
            self.close(id, Reason::Dismissed)
        };
        Some((notification, known, changes))
    }

    /// Do Not Disturb on or off.
    pub fn set_do_not_disturb(&mut self, on: bool) -> Vec<Change> {
        if self.do_not_disturb == on {
            return Vec::new();
        }
        self.do_not_disturb = on;
        vec![Change::State]
    }

    /// Every notification read: the person opened the list.
    pub fn mark_read(&mut self) -> Vec<Change> {
        if self.unread() == 0 {
            return Vec::new();
        }
        for kept in &mut self.notifications {
            kept.unread = false;
        }
        vec![Change::State]
    }

    /// The notification at `at` taken out, closed for `reason`.
    fn take(&mut self, at: usize, reason: Reason) -> Change {
        let notification = self.notifications.remove(at);
        Change::Closed {
            notification,
            reason,
        }
    }

    /// Room for one more of `application`'s: its oldest closed where it has
    /// [`PER_APP`], then the oldest of all where the store holds [`KEPT`].
    fn room(&mut self, application: &str) -> Vec<Change> {
        let mut changes = Vec::new();
        let mine = self
            .notifications
            .iter()
            .filter(|kept| kept.application() == application)
            .count();
        if mine >= PER_APP
            && let Some(at) = self
                .notifications
                .iter()
                .position(|kept| kept.application() == application)
        {
            changes.push(self.take(at, Reason::Undefined));
        }
        if self.notifications.len() >= KEPT {
            changes.push(self.take(0, Reason::Undefined));
        }
        changes
    }

    /// A new number: never 0, never one held.
    fn number(&mut self) -> u32 {
        loop {
            let id = self.next;
            self.next = self.next.wrapping_add(1).max(1);
            if self.get(id).is_none() {
                return id;
            }
        }
    }
}

/// `notification`'s fields cut to their bounds, its body's markup reduced
/// first and cut after. Bounding twice is bounding once.
fn bound(notification: &mut Notification) {
    cut(&mut notification.app_name, NAME_BYTES);
    cut(&mut notification.app_id, NAME_BYTES);
    cut(&mut notification.icon, NAME_BYTES);
    cut(&mut notification.summary, SUMMARY_BYTES);
    cut(&mut notification.body, BODY_READ_BYTES);
    notification.body = markup::bounded(&notification.body, BODY_BYTES);
    notification.actions.truncate(ACTIONS);
    for (key, label) in &mut notification.actions {
        cut(key, NAME_BYTES);
        cut(label, NAME_BYTES);
    }
    if let Some(key) = &mut notification.default_action {
        cut(key, NAME_BYTES);
    }
    if let Origin::Gtk { id, .. } = &mut notification.origin {
        cut(id, NAME_BYTES);
    }
}

/// `text` cut to at most `bytes`, at a character's boundary.
pub fn cut(text: &mut String, bytes: usize) {
    text.truncate(text.floor_char_boundary(bytes));
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        ACTIONS, ActivationToken, BODY_BYTES, BODY_READ_BYTES, Change, KEPT, NAME_BYTES,
        Notification, Origin, PER_APP, Reason, SUMMARY_BYTES, Store, Urgency, bound, cut,
    };

    /// A notification of `app` from `sender`.
    fn sent(app: &str, sender: &str) -> Notification {
        Notification {
            id: 0,
            app_name: app.to_owned(),
            app_id: String::new(),
            summary: format!("from {app}"),
            body: "<b>body</b> & more".to_owned(),
            icon: String::new(),
            default_action: None,
            actions: Vec::new(),
            urgency: Urgency::Normal,
            resident: false,
            transient: false,
            time_us: 0,
            unread: false,
            origin: Origin::Freedesktop {
                sender: Some(sender.to_owned()),
            },
        }
    }

    fn closed(changes: &[Change]) -> Vec<(u32, Reason)> {
        changes
            .iter()
            .filter_map(|change| match change {
                Change::Closed {
                    notification,
                    reason,
                } => Some((notification.id, *reason)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn urgency_is_the_hint_s_byte_and_above_two_is_critical() {
        assert_eq!(
            [0, 1, 2, 9].map(Urgency::of),
            [
                Urgency::Low,
                Urgency::Normal,
                Urgency::Critical,
                Urgency::Critical
            ]
        );
        assert_eq!(
            [Urgency::Low, Urgency::Normal, Urgency::Critical].map(Urgency::byte),
            [0, 1, 2]
        );
    }

    #[test]
    fn a_notification_is_numbered_bounded_reduced_and_unread() {
        let mut store = Store::default();
        let mut long = sent(&"n".repeat(NAME_BYTES + 1), ":1.5");
        long.summary = "s".repeat(SUMMARY_BYTES + 1);
        long.body = "<i>a</i>".repeat(BODY_BYTES);
        long.icon = "i".repeat(NAME_BYTES + 1);
        long.default_action = Some("d".repeat(NAME_BYTES + 1));
        long.actions = (0..5)
            .map(|index| {
                (
                    format!("{index}{}", "k".repeat(NAME_BYTES)),
                    "label".repeat(60),
                )
            })
            .collect();
        let (id, changes) = store.add(long, 0, 77);
        assert_eq!(id, 1);
        assert!(
            matches!(
                &changes[..],
                [Change::Shown { notification, banner: true }, Change::State]
                    if notification.id == 1
            ),
            "{changes:?}"
        );
        let kept = store.get(1).expect("kept");
        assert_eq!(kept.app_name.len(), NAME_BYTES);
        assert_eq!(kept.summary.len(), SUMMARY_BYTES);
        assert_eq!(kept.icon.len(), NAME_BYTES);
        assert_eq!(
            kept.default_action.as_deref().map(str::len),
            Some(NAME_BYTES)
        );
        assert_eq!(kept.actions.len(), ACTIONS);
        assert!(
            kept.actions
                .iter()
                .all(|(key, label)| key.len() == NAME_BYTES && label.len() == NAME_BYTES)
        );
        // As many as fit, each tag closed: 512 of 8 bytes each.
        assert_eq!(kept.body, "<i>a</i>".repeat(512));
        assert_eq!((kept.time_us, kept.unread), (77, true));
        assert_eq!(store.unread(), 1);
        assert_eq!(sent("x", "y").application(), "x");
    }

    #[test]
    fn a_replacement_keeps_its_number_only_for_the_same_sender() {
        let mut store = Store::default();
        let (first, _) = store.add(sent("mail", ":1.5"), 0, 1);
        let (again, changes) = store.add(sent("mail", ":1.5"), first, 2);
        assert_eq!(again, first);
        assert_eq!(closed(&changes), []);
        assert_eq!(store.notifications().len(), 1);
        // Another sender cannot replace it: it is a new one.
        let (other, _) = store.add(sent("mail", ":1.6"), first, 3);
        assert_eq!(other, 2);
        assert_eq!(store.notifications().len(), 2);
        // A number that is none is a new one too.
        let (new, _) = store.add(sent("mail", ":1.5"), 99, 4);
        assert_eq!(new, 3);
        // One that belongs to no sender, restored from disk, is replaced
        // by none, not even one of no sender.
        let mut store = Store::of(
            vec![Notification {
                id: 1,
                origin: Origin::Freedesktop { sender: None },
                ..sent("mail", ":1.5")
            }],
            2,
            false,
        );
        let mut orphan = sent("mail", ":1.5");
        orphan.origin = Origin::Freedesktop { sender: None };
        assert_eq!(store.add(orphan, 1, 5).0, 2);
        assert_eq!(store.add(sent("mail", ":1.5"), 1, 6).0, 3);
        assert_eq!(store.notifications().len(), 3);
    }

    #[test]
    fn past_its_bounds_the_oldest_goes_as_undefined() {
        let mut store = Store::default();
        for _ in 0..PER_APP {
            let _ = store.add(sent("chatty", ":1.5"), 0, 0);
        }
        let (_, changes) = store.add(sent("chatty", ":1.5"), 0, 0);
        assert_eq!(closed(&changes), [(1, Reason::Undefined)]);
        assert_eq!(store.notifications().len(), PER_APP);
        let mut store = Store::default();
        for index in 0..KEPT {
            let _ = store.add(sent(&format!("app {}", index % 100), ":1.5"), 0, 0);
        }
        let (_, changes) = store.add(sent("another", ":1.5"), 0, 0);
        assert_eq!(closed(&changes), [(1, Reason::Undefined)]);
        assert_eq!(store.notifications().len(), KEPT);
    }

    #[test]
    fn do_not_disturb_holds_back_every_banner_but_a_critical_one() {
        let mut store = Store::default();
        assert_eq!(store.set_do_not_disturb(true), [Change::State]);
        assert_eq!(store.set_do_not_disturb(true), []);
        assert!(store.do_not_disturb());
        let (_, changes) = store.add(sent("a", ":1.5"), 0, 0);
        assert!(
            matches!(&changes[0], Change::Shown { notification, banner: false } if notification.id == 1),
            "{changes:?}"
        );
        let mut critical = sent("battery", ":1.7");
        critical.urgency = Urgency::Critical;
        let (_, changes) = store.add(critical, 0, 0);
        assert!(
            matches!(&changes[0], Change::Shown { notification, banner: true } if notification.id == 2),
            "{changes:?}"
        );
    }

    #[test]
    fn a_transient_one_is_closed_as_expired_when_its_banner_goes() {
        let mut store = Store::default();
        let mut transient = sent("volume", ":1.5");
        transient.transient = true;
        let (id, _) = store.add(transient, 0, 0);
        assert_eq!(store.unread(), 0);
        let (kept, _) = store.add(sent("mail", ":1.5"), 0, 0);
        assert_eq!(store.banner_done(kept), []);
        assert_eq!(closed(&store.banner_done(id)), [(id, Reason::Expired)]);
        assert_eq!(store.banner_done(id), []);
        assert_eq!(store.close(id, Reason::Closed), []);
    }

    #[test]
    fn an_action_invoked_closes_it_unless_it_is_resident() {
        let mut store = Store::default();
        let mut with = sent("mail", ":1.5");
        with.default_action = Some("default".to_owned());
        with.actions = vec![("reply".to_owned(), "Reply".to_owned())];
        let (id, _) = store.add(with.clone(), 0, 0);
        let (notification, known, changes) = store.invoke(id, "reply").expect("invoked");
        assert_eq!((notification.id, known), (id, true));
        assert_eq!(closed(&changes), [(id, Reason::Dismissed)]);
        assert!(store.invoke(id, "").is_none());
        with.resident = true;
        let (resident, _) = store.add(with, 0, 0);
        let (_, known, changes) = store.invoke(resident, "").expect("invoked");
        assert!(known);
        assert_eq!(changes, []);
        let (_, known, _) = store.invoke(resident, "unknown").expect("invoked");
        assert!(!known);
        let (plain, _) = store.add(sent("x", ":1.5"), 0, 0);
        let (_, known, _) = store.invoke(plain, "").expect("invoked");
        assert!(!known);
    }

    #[test]
    fn reading_the_list_clears_every_unread_one() {
        let mut store = Store::default();
        assert_eq!(store.mark_read(), []);
        let _ = store.add(sent("a", ":1.5"), 0, 0);
        let _ = store.add(sent("b", ":1.5"), 0, 0);
        assert_eq!(store.unread(), 2);
        assert_eq!(store.mark_read(), [Change::State]);
        assert_eq!(store.unread(), 0);
    }

    #[test]
    fn a_gtk_notification_is_found_by_its_application_and_its_own_name() {
        let mut store = Store::default();
        let mut gtk = sent("", "");
        gtk.app_id = "de.ts13.atomos.Clocks".to_owned();
        gtk.origin = Origin::Gtk {
            sender: Some(":1.7".to_owned()),
            id: "alarm".to_owned(),
        };
        let (id, _) = store.add(gtk, 0, 0);
        assert_eq!(
            store.gtk(":1.7", "de.ts13.atomos.Clocks", "alarm"),
            Some(id)
        );
        assert_eq!(store.gtk(":1.7", "de.ts13.atomos.Clocks", "timer"), None);
        assert_eq!(store.gtk(":1.7", "other", "alarm"), None);
        // Another connection's of the same names is not it.
        assert_eq!(store.gtk(":1.8", "de.ts13.atomos.Clocks", "alarm"), None);
        // Names past their bound are kept cut, and found by the whole.
        let (app_id, name) = ("a".repeat(NAME_BYTES + 9), "n".repeat(NAME_BYTES + 9));
        let mut long = sent("", "");
        long.app_id.clone_from(&app_id);
        long.origin = Origin::Gtk {
            sender: Some(":1.7".to_owned()),
            id: name.clone(),
        };
        let (number, _) = store.add(long, 0, 0);
        let kept = store.get(number).expect("kept");
        assert_eq!(kept.app_id.len(), NAME_BYTES);
        assert!(matches!(&kept.origin, Origin::Gtk { id, .. } if id.len() == NAME_BYTES));
        assert_eq!(kept.origin.sender(), Some(":1.7"));
        assert_eq!(store.gtk(":1.7", &app_id, &name), Some(number));
    }

    #[test]
    fn a_kept_store_is_bounded_and_numbers_past_what_it_holds() {
        // Each of its own application: past KEPT in all.
        let many: Vec<Notification> = (1..=u32::try_from(KEPT).expect("a count") + 2)
            .map(|id| Notification {
                id,
                ..sent(&format!("app {id}"), ":1.5")
            })
            .collect();
        let store = Store::of(many, 5, true);
        assert_eq!(store.notifications().len(), KEPT);
        assert_eq!(store.notifications()[0].id, 3);
        assert_eq!(store.next(), u32::try_from(KEPT).expect("a count") + 3);
        assert!(store.do_not_disturb());
        // All of one application's, its fields past their bounds: past
        // PER_APP of it, and each cut and reduced as one added is.
        let mine: Vec<Notification> = (1..=u32::try_from(PER_APP).expect("a count") + 1)
            .map(|id| Notification {
                id,
                summary: "s".repeat(SUMMARY_BYTES + 1),
                body: "<x>a</x> & b".to_owned(),
                ..sent("a", ":1.5")
            })
            .collect();
        let store = Store::of(mine, 1, false);
        assert_eq!(store.notifications().len(), PER_APP);
        assert_eq!(store.notifications()[0].id, 2);
        assert_eq!(store.notifications()[0].summary.len(), SUMMARY_BYTES);
        assert_eq!(store.notifications()[0].body, "a &amp; b");
        let store = Store::of(Vec::new(), 40, false);
        assert_eq!(store.next(), 40);
        // A number past the last wraps round to 1, never 0.
        let top = Store::of(
            vec![Notification {
                id: u32::MAX,
                ..sent("a", ":1.5")
            }],
            0,
            false,
        );
        assert_eq!(top.next(), 1);
    }

    #[test]
    fn a_new_number_skips_one_still_held() {
        let mut store = Store::of(
            vec![Notification {
                id: 2,
                ..sent("a", ":1.5")
            }],
            1,
            false,
        );
        store.next = 2;
        let (id, _) = store.add(sent("b", ":1.5"), 0, 0);
        assert_eq!(id, 3);
    }

    #[test]
    fn an_activation_token_is_none_where_empty_kept_whole_and_never_printed() {
        assert_eq!(ActivationToken::given(""), None);
        let token = ActivationToken::given("4a0c6e1f9b2d8a7c5e3f1b0d9c8a7e6f").expect("a token");
        assert_eq!(token.as_str(), "4a0c6e1f9b2d8a7c5e3f1b0d9c8a7e6f");
        assert_eq!(format!("{token:?}"), "ActivationToken(..)");
    }

    #[test]
    fn text_is_cut_at_a_character_s_boundary() {
        let mut text = "a\u{e9}".to_owned();
        cut(&mut text, 2);
        assert_eq!(text, "a");
        let mut short = "ab".to_owned();
        cut(&mut short, 5);
        assert_eq!(short, "ab");
    }

    #[test]
    fn a_body_bounded_once_is_the_same_when_bounded_again() {
        let mut store = Store::default();
        // 4,096 bytes that reduce to five times as many, and a body whose
        // bound, were it cut before it is reduced, falls inside an entity.
        let angles = Notification {
            body: "<".repeat(BODY_BYTES),
            ..sent("a", ":1.5")
        };
        let ampersands = Notification {
            body: format!("xxx{}", "&".repeat(BODY_BYTES - 3)),
            ..sent("b", ":1.5")
        };
        let _ = store.add(angles, 0, 0);
        let _ = store.add(ampersands, 0, 0);
        assert_eq!(store.notifications()[0].body, "&lt;".repeat(1024));
        assert_eq!(
            store.notifications()[1].body,
            format!("xxx{}", "&amp;".repeat(818))
        );
        // Held to the bounds again, as a store read from disk is: the same.
        let again = Store::of(store.notifications().to_vec(), store.next(), false);
        assert_eq!(again, store);
        // Past what is read, a body is not looked at: tags that reduce to
        // nothing, the text after them beyond it, and the bound cutting the
        // last tag to a `<` of text.
        let mut huge = sent("c", ":1.5");
        huge.body = format!("{}tail", "<x>".repeat(BODY_READ_BYTES / 3 + 1));
        bound(&mut huge);
        assert_eq!(huge.body, "&lt;");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// A text cut to a bound keeps the longest beginning of it that is
        /// whole characters within the bound. Technique: property, any
        /// texts and bounds. Oracle: invariant.
        #[test]
        fn a_cut_keeps_the_longest_whole_characters_within_the_bound(
            text in "\\PC{0,24}",
            bytes in 0usize..64,
        ) {
            let mut kept = text.clone();
            cut(&mut kept, bytes);
            prop_assert!(text.starts_with(&kept));
            prop_assert!(kept.len() <= bytes);
            let next = text[kept.len()..].chars().next();
            prop_assert!(next.is_none_or(|next| kept.len() + next.len_utf8() > bytes));
        }

        #[test]
        fn bounding_twice_is_bounding_once(
            body in "(<[/]?[biu]>|&[#a-z0-9]{0,4};?|[<>&]|[a-z\u{e9}]{0,3}){0,2000}",
            summary in ".{0,600}",
            name in "[a-z\u{e9}]{0,300}",
        ) {
            let mut once = Notification {
                app_name: name.clone(),
                app_id: name.clone(),
                icon: name.clone(),
                summary,
                body,
                default_action: Some(name.clone()),
                actions: vec![(name.clone(), name); ACTIONS + 1],
                ..sent("x", ":1.5")
            };
            bound(&mut once);
            prop_assert!(once.body.len() <= BODY_BYTES);
            let mut twice = once.clone();
            bound(&mut twice);
            prop_assert_eq!(twice, once);
        }

        #[test]
        fn whatever_happens_the_store_stays_within_its_bounds(
            steps in proptest::collection::vec((0_u8..6, 0_u32..40, 0_u8..4), 0..400),
        ) {
            let mut store = Store::default();
            for (step, number, app) in steps {
                let notification = sent(&format!("app {app}"), ":1.5");
                let _ = match step {
                    0 | 1 => store.add(notification, number, 0).1,
                    2 => store.close(number, Reason::Closed),
                    3 => store.invoke(number, "").map_or_default(|(_, _, changes)| changes),
                    4 => store.set_do_not_disturb(number % 2 == 0),
                    _ => store.mark_read(),
                };
                prop_assert!(store.notifications().len() <= KEPT);
                let mut ids: Vec<u32> = store.notifications().iter().map(|kept| kept.id).collect();
                prop_assert!(!ids.contains(&0));
                ids.sort_unstable();
                ids.dedup();
                prop_assert_eq!(ids.len(), store.notifications().len());
                prop_assert!(store.unread() as usize <= store.notifications().len());
            }
        }
    }
}
