// SPDX-License-Identifier: GPL-3.0-or-later

//! The quick settings menu the top bar's system area opens, without a
//! screen: gnome-shell's `QuickSettingsMenu` and its grid
//! (`js/ui/quickSettings.js`), the system row and its power menu
//! (`js/ui/status/system.js`, `js/misc/systemActions.js`), the volume's
//! sliders (`status/volume.js`), the brightness slider
//! (`status/brightness.js`) and Do Not Disturb (`status/doNotDisturb.js`),
//! gnome-shell main at 119761e, and the keep-awake toggle (roadmap M12.41),
//! new in the port, which GNOME has as the Caffeine extension.
//!
//! - [`Item`] is every item the menu can hold, in the menu's order: the
//!   one place a later row adds its toggle or slider, as a variant, and
//!   [`rows`] lays whichever are shown into the grid's two columns;
//!   [`submenu`] keeps one submenu open at a time, of an item that
//!   [`Item::has_submenu`].
//! - [`percent`] reads a percent the settings daemon publishes, and
//!   [`written`] the percent a slider's value asks for.
//! - [`battery_icon`] and [`power_icon`] are the battery's and the
//!   indicator's icons.
//! - [`Sound`] is what the settings daemon says of the sound, each
//!   [`Direction`]'s [`Stream`] -- its level, its muting, its devices --,
//!   [`level_icon`] a level's icon and [`scrolled`] the level a scroll over
//!   the top bar's volume reaches.
//! - [`Answer`] -- gnome-session's `ActionAvailability`, atomos-dbus's
//!   one definition, or why there is none --, [`Hindrance`], [`Action`] and
//!   [`PowerMenu`] decide which of the power menu's actions are offered,
//!   and which are shown and cannot be chosen, with why; [`Holders`] are
//!   the apps whose work holds the session's end off, as the menu names
//!   them.
//! - [`Toggle`] is a switch whose state another process owns, asked and
//!   told, and [`Slider`] a value it owns that the person drags.
//!
//! Every source is the one owner of its setting (decision 0217): the
//! brightness, the battery and the sound the settings daemon's (decision
//! 0215), Do Not
//! Disturb the notification daemon's, and suspending and the session's end
//! the session manager's, as gnome-shell main asks them
//! (`js/misc/systemActions.js`). Keeping awake is the person's own, held by
//! the shell as an inhibition of the session's (decision 0209).

use atomos_dbus::availability::ActionAvailability;
use atomos_dbus::errors::Word;
use atomos_programs::Program;

/// The grid's columns (`N_QUICK_SETTINGS_COLUMNS`, `js/ui/panel.js`).
pub const COLUMNS: u8 = 2;

/// An item of the menu. The variants are in the menu's order, gnome-shell's
/// (`QuickSettings._setupIndicators`): the whole-width items first -- the
/// system row, then the sliders -- and the toggles after them. A later row
/// adds its item here, where gnome-shell inserts it: the network's toggle
/// before [`Item::DoNotDisturb`] and airplane mode after it (roadmap
/// M22.12's third part), the location before the network (M12.67) and the
/// power profile before [`Item::KeepAwake`] (M12.51), which is beside it;
/// Bluetooth has none, left out of atomos 1.0 (D-20261227-1045). Every
/// variant is a row marked built of the rulebook's R21.9, the one list of
/// the quick settings' tiles and buttons, built or not, which this module's
/// tests read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Item {
    /// The system row: the battery, Settings, Lock and the power menu.
    System,
    /// The sound's output, a slider with its menu of devices.
    Output,
    /// The sound's input, a slider with its menu of devices, shown while an
    /// app records.
    Input,
    /// The panel's brightness, a slider.
    Brightness,
    /// Do Not Disturb, a toggle.
    DoNotDisturb,
    /// Keep awake, a toggle: the screen not blanked and the machine not
    /// suspended for the person's absence while it is on (roadmap M12.41).
    KeepAwake,
}

/// How wide an item is in the grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Span {
    /// One column: a toggle.
    Half,
    /// Both: the system row and a slider.
    Whole,
}

impl Span {
    /// The columns it takes.
    #[must_use]
    pub const fn columns(self) -> u8 {
        match self {
            Self::Half => 1,
            Self::Whole => COLUMNS,
        }
    }
}

impl Item {
    /// Every item, in the menu's order.
    pub const ALL: [Self; 6] = [
        Self::System,
        Self::Output,
        Self::Input,
        Self::Brightness,
        Self::DoNotDisturb,
        Self::KeepAwake,
    ];

    /// How wide it is: the system row and the sliders take the whole width
    /// (`_addItemsBefore(..., N_QUICK_SETTINGS_COLUMNS)`), a toggle one
    /// column.
    #[must_use]
    pub const fn span(self) -> Span {
        match self {
            Self::System | Self::Output | Self::Input | Self::Brightness => Span::Whole,
            Self::DoNotDisturb | Self::KeepAwake => Span::Half,
        }
    }

    /// Whether it opens a submenu under its row (`QuickSettingsItem`'s
    /// `hasMenu`): the system row its power menu, a volume's slider its
    /// devices; a later menu toggle -- the network's, the power
    /// profiles' -- its own.
    #[must_use]
    pub const fn has_submenu(self) -> bool {
        match self {
            Self::System | Self::Output | Self::Input => true,
            Self::Brightness | Self::DoNotDisturb | Self::KeepAwake => false,
        }
    }

    /// The program whose service it acts through, by atomos's table of
    /// programs (the rulebook's R21.9, its column "Program"): the settings
    /// daemon's for the sliders, the notification daemon's for Do Not
    /// Disturb, the session manager's for keep awake, which holds its
    /// inhibition; none for the system row, whose buttons each have their
    /// own owner and show themselves.
    #[must_use]
    pub const fn service(self) -> Option<&'static Program> {
        match self {
            Self::System => None,
            Self::Output | Self::Input | Self::Brightness => Some(&atomos_programs::SETTINGSD),
            Self::DoNotDisturb => Some(&atomos_programs::NOTIFICATIONS),
            Self::KeepAwake => Some(&atomos_programs::SESSION_MANAGER),
        }
    }

    /// Whether an image lays the service it acts through: an item whose
    /// service no image lays is not shown, as it would do nothing (the
    /// rulebook, R21.9). A service only a test image's preview lays
    /// ([`Program::preview`](atomos_programs::Program::preview), decision
    /// 0338) is laid by no image a person runs. The system row has no
    /// service of its own and is always laid. A slider is shown only once
    /// its service has said what it shows, which a service no image lays
    /// never does; a toggle shown whatever its owner says is shown only
    /// where this holds.
    #[must_use]
    pub const fn laid(self) -> bool {
        match self.service() {
            Some(program) => program.carried() && program.preview.is_none(),
            None => true,
        }
    }
}

/// The submenu open after `item`'s was asked `opened` or closed, `open`
/// the one open before: at most one is open at a time
/// (`QuickSettingsMenu`'s overlay holds one), opening one closes another,
/// and an item without a submenu opens none. Closing one that is not open
/// leaves the open one.
#[must_use]
pub fn submenu(open: Option<Item>, item: Item, opened: bool) -> Option<Item> {
    match (opened, item.has_submenu()) {
        (true, true) => Some(item),
        (true, false) => open,
        (false, _) => open.filter(|open| *open != item),
    }
}

/// The grid's rows of the items `shown`, in the menu's order whatever order
/// they come in, each at most once: gnome-shell's
/// `QuickSettingsLayout._getRows`, which starts a row where an item does
/// not fit the one begun.
#[must_use]
pub fn rows(shown: &[Item]) -> Vec<Vec<Item>> {
    let mut items = shown.to_vec();
    items.sort_unstable();
    items.dedup();
    let mut rows: Vec<Vec<Item>> = Vec::new();
    let mut taken = 0;
    for item in items {
        let span = item.span().columns();
        match rows.last_mut() {
            Some(row) if taken > 0 && taken + span <= COLUMNS => row.push(item),
            _ => {
                rows.push(vec![item]);
                taken = 0;
            }
        }
        taken = (taken + span) % COLUMNS;
    }
    rows
}

/// A percent the settings daemon publishes (`Brightness`, `Battery`): the
/// value where it is one, `None` for its -1 -- no backlight, no battery --
/// and for any other value outside 0 to 100, which no daemon of the
/// interface's publishes and which the shell shows as none.
#[must_use]
pub fn percent(published: i32) -> Option<u8> {
    u8::try_from(published)
        .ok()
        .filter(|percent| *percent <= 100)
}

/// The percent a slider's `value` asks for: its whole number nearest, 0 to
/// 100. The slider counts in the daemon's own percent, so that a value it
/// was told is asked back unchanged.
#[must_use]
pub fn written(value: f64) -> u8 {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "rounded and clamped to 0..=100 just before; NaN casts to 0"
    )]
    let percent = value.round().clamp(0.0, 100.0) as u8;
    percent
}

/// The battery's icon at `percent`, being charged or not (`PowerToggle._sync`):
/// the level rounded down to tens, `-charging` while it charges, and the
/// charged icon for a full battery still charging.
#[must_use]
pub fn battery_icon(percent: u8, charging: bool) -> String {
    let fill = 10 * (percent.min(100) / 10);
    if charging && fill == 100 {
        "battery-level-100-charged-symbolic".to_owned()
    } else if charging {
        format!("battery-level-{fill}-charging-symbolic")
    } else {
        format!("battery-level-{fill}-symbolic")
    }
}

/// The system area's indicator of the menu (`Indicator._sync` in
/// `status/system.js`): the battery's icon where there is one, the power
/// icon where there is none.
#[must_use]
pub fn power_icon(battery: Option<u8>, charging: bool) -> String {
    battery.map_or_else(
        || "system-shutdown-symbolic".to_owned(),
        |percent| battery_icon(percent, charging),
    )
}

/// Why the session manager did not say an action may be taken, or did not
/// take it when chosen: its refusal, its failure, or no word of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hindrance {
    /// The question was refused: the computer does not let the session know
    /// (`org.freedesktop.DBus.Error.AccessDenied`) -- logind's refusal,
    /// which the session manager passes on, where no authority answers
    /// for the person (roadmap M4.125).
    Refused,
    /// The owner said it could not say: it failed, or what it asks did not
    /// answer it (the session manager's general error where logind did not
    /// answer).
    Unanswered,
    /// No word of the owner's came: the bus found no owner, or the owner
    /// did not answer in time or left first (the specification's
    /// `ServiceUnknown`, `NameHasNoOwner`, `NoReply`, `Disconnected`,
    /// `Timeout`, `TimedOut`), or the call never left (no D-Bus error at
    /// all). Nothing is known of whether it serves the session's end.
    Unreached,
}

impl Hindrance {
    /// The hindrance a failed call's D-Bus error `name` says -- the empty
    /// name where the failure was no D-Bus error --, read as
    /// [`atomos_dbus::errors::Word`] reads it: the callee's refusal
    /// refused; the bus's word, or none, unreached; any other, the
    /// owner's own, unanswered.
    #[must_use]
    pub fn of_error(name: &str) -> Self {
        match Word::of(name) {
            Word::Refused => Self::Refused,
            Word::Undelivered => Self::Unreached,
            Word::Unserved | Word::Failed => Self::Unanswered,
        }
    }
}

/// Why an action the power menu shows cannot be chosen, or was refused
/// when it was: the entry shows its reason under its name -- never hidden
/// as if the machine could not, and never offered to fail once chosen
/// (roadmap M22.377; gnome-shell hides it, `_updateHaveSuspend`'s
/// `catch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// What the session manager said: its answer to whether the action may
    /// be taken, or its refusal when it was chosen.
    Said(Hindrance),
    /// An app's work holds the session's end off -- running, or not saved
    /// (decision 0209) -- and the shell serves no dialog to ask the person
    /// about it: the session manager would refuse the end (the owner,
    /// 2026-12-27 15:26, D-20261227-1526-19). The entry names the apps
    /// ([`Holders`]).
    Held,
}

/// What the session manager said of an action of the machine's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Answer {
    /// Nothing yet: not asked, or its owner gone or come again.
    #[default]
    Unasked,
    /// Its answer: gnome-session's `ActionAvailability`, defined once for
    /// the session manager that answers it and the shell that reads it.
    Said(ActionAvailability),
    /// Its owner does not serve the question: nothing is offered, as by an
    /// owner without the action.
    Unserved,
    /// It could not say.
    Hindered(Hindrance),
}

impl Answer {
    /// The answer of a call answered with gnome-session's `number`
    /// ([`ActionAvailability::of_number`]).
    #[must_use]
    pub const fn of_number(number: u32) -> Self {
        Self::Said(ActionAvailability::of_number(number))
    }

    /// The answer of a failed call, by its D-Bus error `name`: an owner
    /// that does not serve the method (the specification's
    /// `UnknownMethod`, `UnknownInterface` and `UnknownObject`) unserved;
    /// any other error hinders the action ([`Hindrance::of_error`]).
    #[must_use]
    pub fn of_error(name: &str) -> Self {
        match Word::of(name) {
            Word::Unserved => Self::Unserved,
            _ => Self::Hindered(Hindrance::of_error(name)),
        }
    }

    /// Whether the menu offers it: as the owner said.
    #[must_use]
    pub(crate) const fn offered(self) -> bool {
        match self {
            Self::Said(availability) => availability.offered(),
            Self::Unasked | Self::Unserved | Self::Hindered(_) => false,
        }
    }

    /// What hinders it, where its owner could not say.
    #[must_use]
    pub(crate) const fn hindrance(self) -> Option<Hindrance> {
        match self {
            Self::Hindered(hindrance) => Some(hindrance),
            Self::Unasked | Self::Said(_) | Self::Unserved => None,
        }
    }
}

/// An action of the power menu, in the menu's order (`ShutdownItem`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Action {
    /// Suspend, by the session manager, which asks logind -- honouring
    /// its inhibitors.
    Suspend,
    /// Restart, by the session manager, which asks first.
    Restart,
    /// Power Off, by the session manager.
    PowerOff,
    /// Log Out, by the session manager; a separator above it.
    LogOut,
}

impl Action {
    /// Every action, in the menu's order.
    pub(crate) const ALL: [Self; 4] = [Self::Suspend, Self::Restart, Self::PowerOff, Self::LogOut];

    /// Its place in the menu's order.
    const fn index(self) -> usize {
        match self {
            Self::Suspend => 0,
            Self::Restart => 1,
            Self::PowerOff => 2,
            Self::LogOut => 3,
        }
    }
}

/// GNOME's inhibition flag of the session's end (gnome-session's
/// `GSM_INHIBITOR_FLAG_LOGOUT`, GTK's `GTK_APPLICATION_INHIBIT_LOGOUT`): a
/// bit of the session manager's `InhibitedActions` and of an inhibitor's
/// `GetFlags`.
pub const LOGOUT: u32 = 1;

/// What the power menu's owner, the session manager, says of each action
/// (gnome-session main's `CanSuspend`, `CanReboot`, `CanShutdown`), what
/// holds the session's end off, and what it refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PowerMenu {
    /// Its `CanSuspend`.
    pub suspend: Answer,
    /// Its `CanReboot`.
    pub restart: Answer,
    /// Its `CanShutdown`.
    pub power_off: Answer,
    /// Whether it serves the session's end: its `CanShutdown` answered, or
    /// refused by an error of its method's -- a call, never its name
    /// alone: an owner of the name that does not serve the session's end
    /// (`UnknownMethod`) offers none of it. The session's end is its
    /// alone, so without it no action that ends the session is shown.
    pub session: bool,
    /// Whether an app's work holds the session's end off: its
    /// `InhibitedActions` holding [`LOGOUT`].
    pub held: bool,
    /// Whether the shell serves the end-session dialog
    /// (`org.gnome.SessionManager.EndSessionDialog`), in which the session
    /// manager asks the person about an end that work holds off.
    pub asks: bool,
    /// What the session manager refused each action with when the person
    /// last chose it, in the menu's order -- Suspend, Restart, Power Off,
    /// Log Out --: said under its entry until it is chosen again or the
    /// owner changes hands.
    pub refusals: [Option<Hindrance>; 4],
    /// Which owner of the session manager's name it hears: counted on each
    /// time the name changes hands ([`Self::unanswered`]), so that an
    /// answer of an owner gone since is told apart ([`Self::heard`]): a
    /// question asked of the owner heard now is answered with this turn.
    pub turn: u32,
}

impl PowerMenu {
    /// The session manager not answered -- gone, or come and not yet
    /// asked --: nothing is known, and the owner heard from now on is
    /// another. Whether the shell asks is the shell's own, and stays.
    pub fn unanswered(&mut self) {
        *self = Self {
            turn: self.turn.wrapping_add(1),
            asks: self.asks,
            ..Self::default()
        };
    }

    /// `told` the answer to a question asked in `turn`: taken where the
    /// owner asked is the one it hears still, dropped where the name has
    /// changed hands since -- an answer of an owner gone says nothing of
    /// the menu now. Whether the menu changed by it: an answer the same as
    /// the last -- each opening of the menu asks again -- changes nothing,
    /// and its failure is no news to say.
    pub fn heard(&mut self, turn: u32, told: impl FnOnce(&mut Self)) -> bool {
        let before = *self;
        if turn == self.turn {
            told(self);
        }
        *self != before
    }

    /// The session manager's answer to `CanShutdown`, `answer`: what it
    /// says of the power off, and whether it serves the session's end at
    /// all -- where a word of its own came, a number or an error of the
    /// method's; not where it does not know the method; as known before
    /// where no word of its own came.
    pub const fn told_power_off(&mut self, answer: Answer) {
        self.session = match answer {
            Answer::Said(_) | Answer::Hindered(Hindrance::Refused | Hindrance::Unanswered) => true,
            Answer::Unserved => false,
            Answer::Unasked | Answer::Hindered(Hindrance::Unreached) => self.session,
        };
        self.power_off = answer;
    }

    /// The session manager's `InhibitedActions`, `actions`: whether an
    /// app's work holds the session's end off.
    pub const fn told_inhibited(&mut self, actions: u32) {
        self.held = actions & LOGOUT != 0;
    }

    /// The person chose `action`: what was refused of it before is said
    /// no more.
    pub const fn chosen(&mut self, action: Action) {
        self.refusals[action.index()] = None;
    }

    /// The session manager refused `action`, chosen, with the D-Bus error
    /// `name` ([`Hindrance::of_error`]): said under its entry while it is
    /// offered. Not where work holds the end off by now -- the session
    /// manager announces the hold before it answers a call after it, as
    /// the bus keeps one sender's messages in order --: that is why it
    /// refused, which the entry says ([`Reason::Held`]), and kept, it
    /// would outlast the hold in another's words.
    pub fn refused(&mut self, action: Action, name: &str) {
        if self.carried_out(action) {
            self.refusals[action.index()] = Some(Hindrance::of_error(name));
        }
    }

    /// The answer about `action`, of the three the session manager is asked
    /// whether they may be taken; none for a log out, which it is not.
    const fn answer(self, action: Action) -> Option<Answer> {
        match action {
            Action::Suspend => Some(self.suspend),
            Action::Restart => Some(self.restart),
            Action::PowerOff => Some(self.power_off),
            Action::LogOut => None,
        }
    }

    /// Whether the session manager would take `action`, as far as its
    /// owner says: suspending where it offers it; a restart and a power
    /// off where it serves the session's end and offers them; a log out
    /// where it serves the session's end.
    const fn available(&self, action: Action) -> bool {
        match (action, self.answer(action)) {
            (Action::Suspend, Some(answer)) => answer.offered(),
            (_, Some(answer)) => self.session && answer.offered(),
            (_, None) => self.session,
        }
    }

    /// Whether an end asked now is carried out, as the session manager
    /// takes it (`atomos_session_manager::ending::course`): at once where
    /// no app's work holds it off, which takes the session manager alone;
    /// asked of the person where one does, which takes the shell's dialog
    /// as well. Suspending is no end: logind honours what holds it off.
    const fn carried_out(&self, action: Action) -> bool {
        matches!(action, Action::Suspend) || !self.held || self.asks
    }

    /// Whether `action` is offered -- shown and chosen --: where the whole
    /// path that carries it out exists -- the session manager would take
    /// it, and an end that work holds off can be asked of the person:
    /// never an entry that would do nothing, as Lock is not offered until
    /// the screen locks.
    #[must_use]
    pub const fn offers(&self, action: Action) -> bool {
        self.available(action) && self.carried_out(action)
    }

    /// What hinders `action`, where it is shown and cannot be chosen, or
    /// was refused when it was: its question to the session manager failed
    /// -- suspending whenever, a restart and a power off where it serves
    /// the session's end --; else work holds the end off where it would be
    /// offered but for that; else what the session manager refused it with
    /// when last chosen, where it is offered.
    #[must_use]
    pub const fn reason(&self, action: Action) -> Option<Reason> {
        let asked = match (action, self.answer(action)) {
            (Action::Suspend, Some(answer)) => answer.hindrance(),
            (_, Some(answer)) if self.session => answer.hindrance(),
            _ => None,
        };
        if let Some(hindrance) = asked {
            Some(Reason::Said(hindrance))
        } else if self.available(action) && !self.carried_out(action) {
            Some(Reason::Held)
        } else if self.offers(action) {
            match self.refusals[action.index()] {
                Some(hindrance) => Some(Reason::Said(hindrance)),
                None => None,
            }
        } else {
            None
        }
    }

    /// Whether `action`'s entry is shown: offered, or hindered.
    #[must_use]
    pub const fn shows(&self, action: Action) -> bool {
        self.offers(action) || self.reason(action).is_some()
    }

    /// Whether the menu is shown at all: where it shows an action
    /// (`ShutdownItem._sync`).
    #[must_use]
    pub fn shown(&self) -> bool {
        Action::ALL.into_iter().any(|action| self.shows(action))
    }
}

/// An app whose work holds the session's end off, as the power menu names
/// it: what GNOME Shell's end-session dialog reads of each inhibitor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    /// Its name, as the dock shows it.
    pub name: String,
    /// Why, in the app's own words (the inhibitor's `GetReason`).
    pub reason: String,
}

/// The apps whose work holds the session's end off, as last read whole
/// from the session manager: each reading asked has its ticket, and only
/// the last one asked is taken, so that a reading begun before a change and
/// answered after the next one's never shows what is gone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Holders {
    /// The last reading's ticket.
    asked: u32,
    /// The apps it found.
    listed: Vec<Holder>,
}

impl Holders {
    /// A new reading asked: its ticket.
    pub const fn ask(&mut self) -> u32 {
        self.asked = self.asked.wrapping_add(1);
        self.asked
    }

    /// The reading of `ticket` found `listed`: taken where it is the last
    /// asked. Whether what is listed changed.
    pub fn told(&mut self, ticket: u32, listed: Vec<Holder>) -> bool {
        if ticket != self.asked || listed == self.listed {
            return false;
        }
        self.listed = listed;
        true
    }

    /// Nothing known of them: the session manager gone. Whether anything
    /// was listed.
    pub fn forgotten(&mut self) -> bool {
        self.asked = self.asked.wrapping_add(1);
        !std::mem::take(&mut self.listed).is_empty()
    }

    /// The apps, in the session manager's order.
    #[must_use]
    pub fn listed(&self) -> &[Holder] {
        &self.listed
    }
}

/// Whether an inhibition of the GNOME `flags` (an inhibitor's `GetFlags`)
/// holds the session's end off.
#[must_use]
pub const fn holds_the_end(flags: u32) -> bool {
    flags & LOGOUT != 0
}

/// A switch whose state another process owns: shown as asked while the
/// askings run, then as its owner told it. Its owner's word is the state;
/// the shell's asking only goes before it. Each asking has its ticket, so
/// that an answer is its own asking's even where the person asked for the
/// same state twice before the owner answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Toggle {
    /// What the owner said last, where it said anything.
    told: Option<bool>,
    /// What was asked last and is not answered yet.
    asked: Option<bool>,
    /// The last asking's ticket.
    asking: u32,
}

impl Toggle {
    /// Whether it shows on: as asked, else as told, else off.
    #[must_use]
    pub fn shown(&self) -> bool {
        self.asked.or(self.told).unwrap_or(false)
    }

    /// Whether its owner has said anything yet.
    #[must_use]
    pub const fn known(&self) -> bool {
        self.told.is_some()
    }

    /// The person asks for `on`: the asking's ticket, where the owner is to
    /// be asked -- none where it already shows so.
    pub fn ask(&mut self, on: bool) -> Option<u32> {
        if self.shown() == on {
            return None;
        }
        self.asked = Some(on);
        self.asking = self.asking.wrapping_add(1);
        Some(self.asking)
    }

    /// The owner answered the asking of `ticket` for `on`: taken where
    /// `done`. The last asking answered, none is waited for; an earlier
    /// one answered, the last still is.
    pub fn answered(&mut self, ticket: u32, on: bool, done: bool) {
        if done {
            self.told = Some(on);
        }
        if ticket == self.asking {
            self.asked = None;
        }
    }

    /// The owner says what it is now: `said`, none where its word is of
    /// another shape than its interface's.
    pub fn told(&mut self, said: Option<bool>) {
        self.told = said;
    }

    /// The owner left: nothing is known any more, and no asking is waited
    /// for. The tickets go on, so that an answer still coming is taken for
    /// no later asking.
    pub fn forgotten(&mut self) {
        *self = Self {
            asking: self.asking,
            ..Self::default()
        };
    }
}

/// A value another process owns that the person moves continuously -- the
/// brightness slider's percent --, whose owner's word arrives behind the
/// movement. While writes run, it shows what was written last, not the
/// owner's echoes of the earlier ones, which would pull the slider back;
/// the last write answered, it shows the owner's last word again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Slider {
    /// What the owner said last: none where it has no such value.
    told: Option<u8>,
    /// What was written last.
    asked: u8,
    /// The writes not answered yet.
    writing: u32,
}

impl Slider {
    /// What it shows: none where the owner has no value -- the slider
    /// hidden --, what was written last while writes run, else the owner's
    /// word.
    #[must_use]
    pub fn shown(&self) -> Option<u8> {
        self.told
            .map(|told| if self.writing > 0 { self.asked } else { told })
    }

    /// The person moves it to `percent`: whether the owner is to be
    /// written -- not where it has no value to move.
    pub fn write(&mut self, percent: u8) -> bool {
        if self.told.is_none() {
            return false;
        }
        self.asked = percent;
        self.writing = self.writing.saturating_add(1);
        true
    }

    /// The owner answered a write, taken or refused: its word is shown
    /// again once no write runs.
    pub fn answered(&mut self) {
        self.writing = self.writing.saturating_sub(1);
    }

    /// The owner says its value is `said`, none where it has none.
    pub fn told(&mut self, said: Option<u8>) {
        self.told = said;
    }
}

/// The step a scroll over the top bar's volume moves it by, in percent: the
/// slider's `SLIDER_SCROLL_STEP`, 0.02 of its range (`js/ui/slider.js`).
pub const SCROLL_STEP: f64 = 2.0;

/// A direction of the sound, each with its default device and its slider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Direction {
    /// The output: the speakers or the headphones.
    Output,
    /// The input: a microphone.
    Input,
}

impl Direction {
    /// Both, in the menu's order.
    pub const ALL: [Self; 2] = [Self::Output, Self::Input];

    /// The word the settings daemon's properties of it begin with:
    /// `OutputVolume`, `OutputMuted`, `Output` and `Outputs` for the output,
    /// the same with `Input` for the input.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Output => "Output",
            Self::Input => "Input",
        }
    }

    /// Its item of the menu: its slider.
    #[must_use]
    pub const fn item(self) -> Item {
        match self {
            Self::Output => Item::Output,
            Self::Input => Item::Input,
        }
    }

    /// Its level's icons, from muted to high (`StreamSlider._icons`). The
    /// output's fifth, overamplified, is never reached: the settings
    /// daemon's level ends at the norm, 100.
    const fn icons(self) -> [&'static str; 4] {
        match self {
            Self::Output => [
                "audio-volume-muted-symbolic",
                "audio-volume-low-symbolic",
                "audio-volume-medium-symbolic",
                "audio-volume-high-symbolic",
            ],
            Self::Input => [
                "microphone-sensitivity-muted-symbolic",
                "microphone-sensitivity-low-symbolic",
                "microphone-sensitivity-medium-symbolic",
                "microphone-sensitivity-high-symbolic",
            ],
        }
    }
}

/// The icon of a level of `direction`, `volume` in percent, `muted` or not
/// (`StreamSlider.getIcon`): muted or at nought the first; else the third
/// of the range the level is in, rounded up -- `ceil(3 * volume / 100)` --,
/// low to 33, medium to 66, high above.
#[must_use]
pub const fn level_icon(direction: Direction, volume: u8, muted: bool) -> &'static str {
    let [silent, low, medium, high] = direction.icons();
    match (muted, volume) {
        (true, _) | (false, 0) => silent,
        (false, 1..=33) => low,
        (false, 34..=66) => medium,
        (false, _) => high,
    }
}

/// The level a scroll over the top bar's volume reaches from `level`, the
/// percent its slider shows: [`SCROLL_STEP`] a step of `dy`, GTK's vertical
/// steps, a scroll up below nought raising it (`Slider.scroll`), within 0
/// to 100.
#[must_use]
pub fn scrolled(level: u8, dy: f64) -> u8 {
    written(f64::from(level) - dy * SCROLL_STEP)
}

/// A device the sound may go to or come from.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Device {
    /// Its name, which the settings daemon is told to choose it.
    pub name: String,
    /// Its description, which the person reads.
    pub description: String,
}

/// What the settings daemon says of a direction's default device, and what
/// the person asked of it: its level, its muting -- a switch the daemon
/// owns, shown as asked while the asking runs --, and the devices to
/// choose from. Its slider shows nought while it is muted
/// (`StreamSlider._updateVolume`), and what was written last while writes
/// run.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Stream {
    /// The level the daemon said: none where there is no default device.
    volume: Option<u8>,
    /// Its muting, as asked and told.
    muted: Toggle,
    /// The level its slider shows, as written and told.
    slider: Slider,
    /// The default device's name, empty where there is none.
    device: String,
    /// The devices, in the server's order.
    devices: Vec<Device>,
}

impl Stream {
    /// The daemon says the level is `published`: -1 for none, and any
    /// other value outside 0 to 100, which it never publishes, none too.
    pub fn told_volume(&mut self, published: i32) {
        self.volume = percent(published);
        self.retold();
    }

    /// The daemon says whether it is `muted`.
    pub fn told_muted(&mut self, muted: bool) {
        self.muted.told(Some(muted));
        self.retold();
    }

    /// The daemon names the default device, `name`.
    pub fn told_device(&mut self, name: &str) {
        name.clone_into(&mut self.device);
    }

    /// The daemon lists the `devices`.
    pub fn told_devices(&mut self, devices: Vec<Device>) {
        self.devices = devices;
    }

    /// The daemon left: nothing is known. A write or an asking still
    /// running is answered into nothing.
    pub(crate) fn forgotten(&mut self) {
        self.volume = None;
        self.muted.forgotten();
        self.device.clear();
        self.devices.clear();
        self.retold();
    }

    /// The person moves the slider to `percent`: whether the daemon is to
    /// be written -- not where there is no device.
    pub fn write(&mut self, percent: u8) -> bool {
        self.slider.write(percent)
    }

    /// The daemon answered a write, taken or refused.
    pub fn answered_write(&mut self) {
        self.slider.answered();
    }

    /// The person presses the slider's icon (`icon-clicked`): the muting to
    /// ask, the opposite of what is shown, with its asking's ticket; none
    /// where there is no device.
    pub fn ask_muted(&mut self) -> Option<(u32, bool)> {
        self.volume?;
        let on = !self.muted.shown();
        let ticket = self.muted.ask(on)?;
        self.retold();
        Some((ticket, on))
    }

    /// The daemon answered the asking of `ticket`, taken or refused: what
    /// it announced is shown. A taking is announced before it is answered,
    /// so the answer itself tells nothing: read as the state, it would
    /// take back a later announcement that reached the shell first.
    pub fn answered_muted(&mut self, ticket: u32) {
        self.muted.answered(ticket, false, false);
        self.retold();
    }

    /// The level its slider shows, in percent: none where there is no
    /// device.
    #[must_use]
    pub fn level(&self) -> Option<u8> {
        self.slider.shown()
    }

    /// Whether it shows muted.
    #[must_use]
    pub fn muted(&self) -> bool {
        self.muted.shown()
    }

    /// Its level's icon ([`level_icon`]): none where there is no device.
    #[must_use]
    pub(crate) fn icon(&self, direction: Direction) -> Option<&'static str> {
        let muted = self.muted();
        self.volume
            .map(|volume| level_icon(direction, volume, muted))
    }

    /// The default device's name, empty where there is none.
    #[must_use]
    pub fn device(&self) -> &str {
        &self.device
    }

    /// The devices, in the server's order.
    #[must_use]
    pub fn devices(&self) -> &[Device] {
        &self.devices
    }

    /// Whether its slider's menu of devices may be opened: where there is
    /// more than one device to choose from (`StreamSlider._sync`'s
    /// `menuEnabled`).
    #[must_use]
    pub fn menu_enabled(&self) -> bool {
        self.devices.len() > 1
    }

    /// The slider told again what it is to show: the level, nought while
    /// muted.
    fn retold(&mut self) {
        let muted = self.muted();
        self.slider
            .told(self.volume.map(|volume| if muted { 0 } else { volume }));
    }
}

/// What the settings daemon says of the sound
/// (`de.ts13.atomos.SettingsDaemon.Sound`), and what the person asked of
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sound {
    /// The output.
    pub output: Stream,
    /// The input.
    pub input: Stream,
    /// Whether the default output is headphones.
    pub headphones: bool,
    /// Whether an app records from an input.
    pub recording: bool,
}

impl Sound {
    /// The stream of `direction`.
    #[must_use]
    pub const fn stream(&self, direction: Direction) -> &Stream {
        match direction {
            Direction::Output => &self.output,
            Direction::Input => &self.input,
        }
    }

    /// The stream of `direction`, to change.
    pub const fn stream_mut(&mut self, direction: Direction) -> &mut Stream {
        match direction {
            Direction::Output => &mut self.output,
            Direction::Input => &mut self.input,
        }
    }

    /// Whether the slider of `direction` is shown: where it has a device,
    /// the input's only while an app records (`_maybeShowInput`).
    #[must_use]
    pub fn shown(&self, direction: Direction) -> bool {
        let device = self.stream(direction).level().is_some();
        match direction {
            Direction::Output => device,
            Direction::Input => device && self.recording,
        }
    }

    /// The icon of the slider of `direction`, the button that mutes it:
    /// the output's the headphones' where the default output is headphones,
    /// else the speakers' (`_updateSliderIcon`); the input's the
    /// microphone's.
    #[must_use]
    pub const fn slider_icon(&self, direction: Direction) -> &'static str {
        match direction {
            Direction::Output if self.headphones => "audio-headphones-symbolic",
            Direction::Output => "audio-speakers-symbolic",
            Direction::Input => "audio-input-microphone-symbolic",
        }
    }

    /// The top bar's icon of the volume: the output's level, while its
    /// slider is shown (`OutputIndicator`). The input has none here: the
    /// microphone in use is the privacy indicator's to show.
    #[must_use]
    pub fn indicator(&self) -> Option<&'static str> {
        self.output
            .icon(Direction::Output)
            .filter(|_| self.shown(Direction::Output))
    }

    /// The daemon left: nothing is known of either direction.
    pub fn forgotten(&mut self) {
        self.output.forgotten();
        self.input.forgotten();
        self.headphones = false;
        self.recording = false;
    }
}

#[cfg(test)]
mod tests {
    use atomos_dbus::availability::ActionAvailability;
    use atomos_dbus::specified::ACCESS_DENIED;

    use super::{
        Action, Answer, Device, Direction, Hindrance, Holder, Holders, Item, LOGOUT, PowerMenu,
        Reason, Slider, Sound, Span, Stream, Toggle, battery_icon, holds_the_end, level_icon,
        percent, power_icon, rows, scrolled, submenu, written,
    };

    #[test]
    fn the_grid_lays_whole_items_alone_and_toggles_two_by_two() {
        // Requirement: M22.12, gnome-shell's grid of two columns.
        // Technique: partition (whole, half; an odd and an even count of
        // halves). Oracle: QuickSettingsLayout._getRows.
        assert_eq!(
            rows(&Item::ALL),
            [
                vec![Item::System],
                vec![Item::Output],
                vec![Item::Input],
                vec![Item::Brightness],
                vec![Item::DoNotDisturb, Item::KeepAwake]
            ]
        );
        assert_eq!(
            rows(&[Item::System, Item::KeepAwake]),
            [vec![Item::System], vec![Item::KeepAwake]],
            "a toggle alone in its row: the model's row of one, which the menu has no empty \
             half beside until a toggle shown only sometimes comes (M12.51)"
        );
        assert_eq!(rows(&[]), Vec::<Vec<Item>>::new());
        assert_eq!(Span::Whole.columns(), 2);
        assert_eq!(Span::Half.columns(), 1);
    }

    #[test]
    fn the_grid_keeps_the_menu_s_order_whatever_order_items_come_in() {
        // Requirement: M22.12, GNOME's order. Technique: metamorphic
        // (reversed and repeated input). Oracle: the enumeration's order.
        assert_eq!(
            rows(&[Item::DoNotDisturb, Item::System, Item::DoNotDisturb]),
            [vec![Item::System], vec![Item::DoNotDisturb]]
        );
        assert_eq!(
            rows(&[Item::DoNotDisturb, Item::Brightness]),
            [vec![Item::Brightness], vec![Item::DoNotDisturb]]
        );
        // The volume's sliders after the system row, before the
        // brightness (QuickSettings._setupIndicators).
        assert_eq!(
            rows(&[Item::Brightness, Item::Input, Item::System, Item::Output]),
            [
                vec![Item::System],
                vec![Item::Output],
                vec![Item::Input],
                vec![Item::Brightness]
            ]
        );
        assert_eq!(
            rows(&[Item::KeepAwake, Item::DoNotDisturb, Item::System]),
            [
                vec![Item::System],
                vec![Item::DoNotDisturb, Item::KeepAwake]
            ]
        );
    }

    #[test]
    fn a_published_percent_is_shown_and_minus_one_is_none() {
        // Requirement: decision 0215, -1 where the machine has no backlight
        // or battery. Technique: boundary values. Oracle: interface.rs.
        assert_eq!(percent(-1), None);
        assert_eq!(percent(0), Some(0));
        assert_eq!(percent(100), Some(100));
        assert_eq!(percent(101), None);
        assert_eq!(percent(i32::MIN), None);
    }

    #[test]
    fn a_slider_asks_the_nearest_whole_percent() {
        // Requirement: the brightness written as the person drags.
        // Technique: boundary values. Oracle: 0 to 100, rounded.
        assert_eq!(written(42.4), 42);
        assert_eq!(written(42.5), 43);
        assert_eq!(written(-3.0), 0);
        assert_eq!(written(250.0), 100);
        assert_eq!(written(f64::NAN), 0);
    }

    #[test]
    fn the_battery_shows_its_tens_and_whether_it_charges() {
        // Requirement: M22.12, the battery shown as GNOME shows it.
        // Technique: boundary values. Oracle: PowerToggle._sync.
        assert_eq!(battery_icon(57, false), "battery-level-50-symbolic");
        assert_eq!(battery_icon(9, true), "battery-level-0-charging-symbolic");
        assert_eq!(battery_icon(99, true), "battery-level-90-charging-symbolic");
        assert_eq!(
            battery_icon(100, true),
            "battery-level-100-charged-symbolic"
        );
        assert_eq!(battery_icon(100, false), "battery-level-100-symbolic");
        assert_eq!(power_icon(Some(57), false), "battery-level-50-symbolic");
        assert_eq!(power_icon(None, true), "system-shutdown-symbolic");
    }

    #[test]
    fn each_owner_s_answer_is_read_as_gnome_reads_it() {
        // Requirement: the power menu offers what its owners offer.
        // Technique: partition of each answer. Oracle: gnomeSession.js's
        // ActionAvailability and loginManager.js's canSuspend.
        assert_eq!(
            [0, 1, 2, 3, 4].map(|number| Answer::of_number(number).offered()),
            [false, true, true, true, false]
        );
        assert_eq!(
            Answer::of_number(2),
            Answer::Said(ActionAvailability::Challenge)
        );
    }

    #[test]
    fn a_failed_question_is_unserved_refused_unanswered_or_unreached_by_its_error() {
        // Requirement: M22.377, an answer the panel cannot get shows the
        // entry greyed with its reason. Technique: partition of the
        // D-Bus Specification's error names. Oracle: the specification's
        // errors -- an unknown method, interface or object is no
        // service of the owner's; AccessDenied a refusal (logind's,
        // passed on by the session manager); the bus's and the
        // connection's own errors, or none at all, no word of the owner's;
        // any other the owner's own failure.
        for unserved in [
            "org.freedesktop.DBus.Error.UnknownMethod",
            "org.freedesktop.DBus.Error.UnknownInterface",
            "org.freedesktop.DBus.Error.UnknownObject",
        ] {
            assert_eq!(Answer::of_error(unserved), Answer::Unserved, "{unserved}");
        }
        assert_eq!(
            Answer::of_error(ACCESS_DENIED.word()),
            Answer::Hindered(Hindrance::Refused)
        );
        for unreached in [
            "org.freedesktop.DBus.Error.ServiceUnknown",
            "org.freedesktop.DBus.Error.NameHasNoOwner",
            "org.freedesktop.DBus.Error.NoReply",
            "org.freedesktop.DBus.Error.Disconnected",
            "org.freedesktop.DBus.Error.Timeout",
            "org.freedesktop.DBus.Error.TimedOut",
            "",
        ] {
            assert_eq!(
                Answer::of_error(unreached),
                Answer::Hindered(Hindrance::Unreached),
                "{unreached}"
            );
        }
        for unanswered in [
            "org.gnome.SessionManager.GeneralError",
            "org.freedesktop.DBus.Error.Failed",
        ] {
            assert_eq!(
                Answer::of_error(unanswered),
                Answer::Hindered(Hindrance::Unanswered),
                "{unanswered}"
            );
        }
        // Only an answer offers; only a failed question hinders.
        let answers = [
            Answer::Unasked,
            Answer::Said(ActionAvailability::Unavailable),
            Answer::Said(ActionAvailability::Blocked),
            Answer::Unserved,
            Answer::Hindered(Hindrance::Refused),
        ];
        assert_eq!(
            answers.map(Answer::offered),
            [false, false, true, false, false]
        );
        assert_eq!(
            answers.map(Answer::hindrance),
            [None, None, None, None, Some(Hindrance::Refused)]
        );
    }

    #[test]
    fn the_session_s_end_is_offered_only_where_the_session_manager_serves_it() {
        // Requirement: M22.94, the session's end through the session's
        // path alone, offered on an answered call. Technique:
        // combinatorial (each answer given, unserved or failed). Oracle:
        // systemActions.js's availability; the session manager's answer
        // to CanShutdown for its own actions.
        let nothing = PowerMenu::default();
        assert!(!nothing.shown());
        // CanShutdown unknown to the owner: suspending alone, as it says.
        let mut suspend = PowerMenu {
            suspend: Answer::Said(ActionAvailability::Available),
            restart: Answer::Said(ActionAvailability::Available),
            ..PowerMenu::default()
        };
        suspend.told_power_off(Answer::Unserved);
        assert!(!suspend.session);
        assert!(suspend.shown());
        assert_eq!(
            Action::ALL.map(|action| suspend.offers(action)),
            [true, false, false, false]
        );
        let mut session = PowerMenu {
            suspend: Answer::Said(ActionAvailability::Unavailable),
            restart: Answer::Said(ActionAvailability::Blocked),
            ..PowerMenu::default()
        };
        session.told_power_off(Answer::Said(ActionAvailability::Unavailable));
        assert!(session.session);
        assert_eq!(
            Action::ALL.map(|action| session.offers(action)),
            [false, true, false, true]
        );
        assert_eq!(
            Action::ALL.map(|action| session.shows(action)),
            [false, true, false, true]
        );
        // The session manager gone or come again: what it said is
        // forgotten, suspending too.
        let mut forgotten = session;
        forgotten.unanswered();
        assert_eq!(
            Action::ALL.map(|action| forgotten.shows(action)),
            [false; 4]
        );
        assert_ne!(forgotten.turn, session.turn);
        // An answer asked of the owner gone is dropped; one asked of the
        // owner there now is taken.
        let mut late = forgotten;
        let offered = |power: &mut PowerMenu| {
            power.suspend = Answer::Said(ActionAvailability::Available);
        };
        assert!(!late.heard(session.turn, offered));
        assert_eq!(late, forgotten);
        assert!(late.heard(forgotten.turn, offered));
        assert!(late.offers(Action::Suspend));
        // The same answer again changes nothing, and says so.
        assert!(!late.heard(forgotten.turn, offered));
        // No word of its own to CanShutdown -- the bus's error, or none --
        // leaves what is known of the session's end as it was.
        let mut unreached = session;
        unreached.told_power_off(Answer::Hindered(Hindrance::Unreached));
        assert!(unreached.session);
        let mut never = PowerMenu::default();
        never.told_power_off(Answer::Hindered(Hindrance::Unreached));
        assert!(!never.session);
        assert_eq!(
            Action::ALL.map(|action| never.shows(action)),
            [false, false, false, false]
        );
        never.told_power_off(Answer::Unasked);
        assert!(!never.session);
    }

    #[test]
    fn an_action_its_owner_could_not_answer_is_shown_and_cannot_be_chosen() {
        // Requirement: M22.377, never an entry that fails and never one
        // hidden as if the machine could not. Technique: decision table
        // (each action's answer hindered or not, the session's end served
        // or not). Oracle: the brief -- shown greyed with its reason.
        let refused = Answer::Hindered(Hindrance::Refused);
        let mut today = PowerMenu {
            suspend: refused,
            restart: refused,
            ..PowerMenu::default()
        };
        // As today's image answers: logind refuses the person every
        // question, and the session manager passes the refusal on.
        today.told_power_off(Answer::Hindered(Hindrance::Unanswered));
        assert!(today.session, "a refusal is an answer of the method's own");
        assert_eq!(
            Action::ALL.map(|action| today.offers(action)),
            [false, false, false, true]
        );
        assert_eq!(
            Action::ALL.map(|action| today.reason(action)),
            [
                Some(Reason::Said(Hindrance::Refused)),
                Some(Reason::Said(Hindrance::Refused)),
                Some(Reason::Said(Hindrance::Unanswered)),
                None
            ]
        );
        assert!(Action::ALL.into_iter().all(|action| today.shows(action)));
        // Without the session's end served, a hindered restart is not
        // shown -- nothing of the session's end is -- and suspending is.
        let unserved = PowerMenu {
            session: false,
            ..today
        };
        assert_eq!(
            Action::ALL.map(|action| unserved.shows(action)),
            [true, false, false, false]
        );
        assert!(unserved.shown());
    }

    /// The session manager's course for an end the shell asks -- `Logout`
    /// in no-confirmation mode, `Reboot`, `Shutdown`: all heeding what holds
    /// the end off --, by whether work holds it off:
    /// `atomos_session_manager::ending::course`'s table, written out.
    #[derive(Debug, Clone, Copy)]
    enum Course {
        /// Carried out at once.
        Now,
        /// Asked of the person in the shell's end-session dialog.
        Ask,
    }

    /// [`Course`] of an end held off or not.
    const fn course(held: bool) -> Course {
        if held { Course::Ask } else { Course::Now }
    }

    /// Whether `action`, asked, is carried out: suspending is no end, which
    /// logind takes as it is; an end by its course, an asked one where the
    /// shell's dialog is there to ask it. The oracle, written apart from
    /// the model's own judgement.
    const fn carried_out(action: Action, held: bool, asks: bool) -> bool {
        match (action, course(held)) {
            (Action::Suspend, _) | (_, Course::Now) => true,
            (_, Course::Ask) => asks,
        }
    }

    #[test]
    fn an_end_is_offered_only_where_the_session_manager_can_carry_it_out() {
        // Requirement: the owner, 2026-12-27 15:26 (D-20261227-1526-19): an
        // end with nothing held comes at once, one held off is asked; an
        // entry that would end nothing is not offered; a refusal is said
        // under its entry while it is offered. Technique: decision table,
        // every combination of the owner's answer, the session's end served
        // or not, the hold, the shell's dialog and a refusal said before.
        // Oracle: the session manager's course ([`course`]) and
        // gnome-session's availability.
        let answers = [
            Answer::Unasked,
            Answer::Said(ActionAvailability::Available),
            Answer::Said(ActionAvailability::Challenge),
            Answer::Said(ActionAvailability::Unavailable),
            Answer::Unserved,
            Answer::Hindered(Hindrance::Refused),
            Answer::Hindered(Hindrance::Unanswered),
        ];
        let flags = [false, true];
        for answer in answers {
            for (session, held, asks, refused) in flags.into_iter().flat_map(|session| {
                flags.into_iter().flat_map(move |held| {
                    flags.into_iter().flat_map(move |asks| {
                        flags.map(move |refused| (session, held, asks, refused))
                    })
                })
            }) {
                let menu = PowerMenu {
                    suspend: answer,
                    restart: answer,
                    power_off: answer,
                    session,
                    held,
                    asks,
                    refusals: [refused.then_some(Hindrance::Unanswered); 4],
                    ..PowerMenu::default()
                };
                for action in Action::ALL {
                    let case = format!(
                        "{action:?} {answer:?} session {session} held {held} asks {asks} \
                         refused {refused}"
                    );
                    // gnome-session's: a log out is the session's end
                    // itself; a restart and a power off its end as the
                    // owner says of them; suspending as the owner says.
                    let (available, asked) = match action {
                        Action::Suspend => (answer.offered(), answer.hindrance()),
                        Action::LogOut => (session, None),
                        Action::Restart | Action::PowerOff => (
                            session && answer.offered(),
                            answer.hindrance().filter(|_| session),
                        ),
                    };
                    let offered = available && carried_out(action, held, asks);
                    let why = asked
                        .map(Reason::Said)
                        .or((available && !offered).then_some(Reason::Held))
                        .or((offered && refused).then_some(Reason::Said(Hindrance::Unanswered)));
                    assert_eq!(menu.offers(action), offered, "{case}");
                    assert_eq!(menu.reason(action), why, "{case}");
                    assert_eq!(menu.shows(action), offered || why.is_some(), "{case}");
                }
            }
        }
        // The hold read of the session manager's InhibitedActions: LOGOUT
        // alone holds the end off, whatever else is held beside it.
        let mut menu = PowerMenu::default();
        for (actions, held) in [
            (0, false),
            (LOGOUT, true),
            (4 | 8, false),
            (LOGOUT | 4, true),
        ] {
            menu.told_inhibited(actions);
            assert_eq!(menu.held, held, "{actions:#x}");
        }
        // Without the session's end served, nothing of it is shown, held
        // or not.
        let unserved = PowerMenu {
            held: true,
            ..PowerMenu::default()
        };
        assert_eq!(Action::ALL.map(|action| unserved.shows(action)), [false; 4]);
        // The shell's dialog is its own: the session manager gone keeps it.
        let mut asking = PowerMenu {
            asks: true,
            held: true,
            session: true,
            ..PowerMenu::default()
        };
        asking.unanswered();
        assert!(asking.asks && !asking.held && !asking.session);
    }

    #[test]
    fn a_refused_action_is_said_under_its_entry_until_it_is_chosen_again() {
        // Requirement: a refused end is said where it was asked (the
        // brief's Do 3). Technique: state transition -- chosen, refused,
        // chosen again; the owner changing hands; a refusal that came while
        // work holds the end off. Oracle: the D-Bus Specification's errors
        // as atomos-dbus reads them, and the hold said before a refusal.
        let mut menu = PowerMenu {
            suspend: Answer::Said(ActionAvailability::Available),
            restart: Answer::Said(ActionAvailability::Available),
            power_off: Answer::Said(ActionAvailability::Available),
            session: true,
            ..PowerMenu::default()
        };
        menu.chosen(Action::PowerOff);
        menu.refused(Action::PowerOff, ACCESS_DENIED.word());
        menu.refused(Action::LogOut, "org.gnome.SessionManager.GeneralError");
        assert_eq!(
            Action::ALL.map(|action| menu.reason(action)),
            [
                None,
                None,
                Some(Reason::Said(Hindrance::Refused)),
                Some(Reason::Said(Hindrance::Unanswered))
            ]
        );
        // Still offered: chosen again, it may be taken.
        assert!(Action::ALL.into_iter().all(|action| menu.offers(action)));
        menu.chosen(Action::PowerOff);
        assert_eq!(menu.reason(Action::PowerOff), None);
        assert_eq!(
            menu.reason(Action::LogOut),
            Some(Reason::Said(Hindrance::Unanswered))
        );
        // Work holding the end off is why it is refused, and is said in
        // its place; a refusal that came with the hold is not kept.
        menu.told_inhibited(LOGOUT);
        assert_eq!(menu.reason(Action::LogOut), Some(Reason::Held));
        menu.chosen(Action::LogOut);
        menu.refused(Action::LogOut, "org.gnome.SessionManager.GeneralError");
        menu.told_inhibited(0);
        assert_eq!(menu.reason(Action::LogOut), None);
        // A question failed now says that, not the refusal of before.
        menu.refused(Action::Restart, "org.freedesktop.DBus.Error.NoReply");
        menu.restart = Answer::Hindered(Hindrance::Refused);
        assert_eq!(
            menu.reason(Action::Restart),
            Some(Reason::Said(Hindrance::Refused))
        );
        menu.restart = Answer::Said(ActionAvailability::Unavailable);
        assert_eq!(menu.reason(Action::Restart), None);
        assert!(!menu.shows(Action::Restart));
        // Suspending is held off by logind, not by the session: refused,
        // its refusal is said whatever the session holds.
        menu.told_inhibited(LOGOUT);
        menu.refused(Action::Suspend, ACCESS_DENIED.word());
        assert_eq!(
            menu.reason(Action::Suspend),
            Some(Reason::Said(Hindrance::Refused))
        );
        // The owner gone, what it refused is forgotten with the rest.
        menu.unanswered();
        assert_eq!(menu.refusals, [None; 4]);
    }

    #[test]
    fn the_apps_holding_the_end_are_the_last_reading_s() {
        // Requirement: the entry names the apps whose work holds the end
        // off, as they are now. Technique: state transition -- readings
        // answered in and out of their order, the same answer again, the
        // owner gone. Oracle: the last reading asked is the state.
        let files = Holder {
            name: "Files".to_owned(),
            reason: "Operations are running".to_owned(),
        };
        let editor = Holder {
            name: "Text Editor".to_owned(),
            reason: "There are unsaved documents".to_owned(),
        };
        let mut holders = Holders::default();
        let first = holders.ask();
        let second = holders.ask();
        assert!(
            !holders.told(first, vec![files.clone()]),
            "a later one asked"
        );
        assert_eq!(holders.listed(), &[] as &[Holder]);
        assert!(holders.told(second, vec![files.clone(), editor.clone()]));
        assert!(!holders.told(second, vec![files.clone(), editor.clone()]));
        assert_eq!(holders.listed(), [files, editor]);
        let late = holders.ask();
        assert!(holders.forgotten());
        assert!(!holders.forgotten());
        assert!(!holders.told(late, Vec::new()));
        assert_eq!(holders.listed(), &[] as &[Holder]);
        // An inhibitor holds the end where its flags hold LOGOUT.
        assert_eq!(
            [0, LOGOUT, 4 | 8, LOGOUT | 4].map(holds_the_end),
            [false, true, false, true]
        );
    }

    #[test]
    fn a_toggle_shows_what_was_asked_until_its_owner_answers() {
        // Requirement: Do Not Disturb is the notification daemon's
        // (decision 0217). Technique: state transition. Oracle: the owner's
        // word is the state; an asking refused leaves it; each answer is
        // its own asking's, by its ticket, in the order they were asked.
        let mut toggle = Toggle::default();
        assert!(!toggle.known());
        assert!(!toggle.shown());
        assert_eq!(toggle.ask(false), None, "already off: nothing to ask");
        let first = toggle.ask(true).unwrap_or_else(|| panic!("not asked"));
        assert!(toggle.shown(), "shown as asked");
        toggle.answered(first, true, false);
        assert!(!toggle.shown(), "refused: as it was");
        let second = toggle.ask(true).unwrap_or_else(|| panic!("not asked"));
        assert_ne!(first, second, "each asking its own ticket");
        toggle.answered(second, true, true);
        assert!(toggle.shown() && toggle.known());
        toggle.told(Some(false));
        assert!(!toggle.shown(), "the owner's later word");
        assert!(toggle.ask(true).is_some());
        toggle.told(Some(false));
        assert!(toggle.shown(), "an asking not yet answered goes before");
        toggle.told(None);
        assert!(!toggle.known(), "a word of another shape is none");
        assert!(toggle.shown(), "the asking still goes before");
        // On, off and on again before the first answer: the earlier
        // answers are their own askings', the last still waited for; its
        // refusal leaves what the owner took.
        let mut toggle = Toggle::default();
        let on = toggle.ask(true).unwrap_or_else(|| panic!("not asked"));
        let off = toggle.ask(false).unwrap_or_else(|| panic!("not asked"));
        let again = toggle.ask(true).unwrap_or_else(|| panic!("not asked"));
        toggle.answered(on, true, true);
        assert!(toggle.shown(), "the last asking still shown");
        toggle.answered(off, false, true);
        assert!(toggle.shown(), "the last asking still shown");
        toggle.answered(again, true, false);
        assert!(!toggle.shown(), "refused: as the owner took the second");
        // Forgotten, an answer still coming is no later asking's.
        let lost = toggle.ask(true).unwrap_or_else(|| panic!("not asked"));
        toggle.forgotten();
        assert!(!toggle.known() && !toggle.shown());
        let after = toggle.ask(true).unwrap_or_else(|| panic!("not asked"));
        toggle.answered(lost, false, false);
        assert!(toggle.shown(), "the later asking still waited for");
        toggle.answered(after, true, true);
        assert!(toggle.shown() && toggle.known());
    }

    #[test]
    fn one_submenu_is_open_at_a_time() {
        // Requirement: M22.12, submenus expanding in place as one
        // mechanism. Technique: state transition over every item, opened
        // and closed. Oracle: quickSettings.js -- one overlay, one menu
        // open; an item without a menu opens none.
        assert!(Item::System.has_submenu());
        assert!(Item::Output.has_submenu() && Item::Input.has_submenu());
        assert!(
            !Item::Brightness.has_submenu()
                && !Item::DoNotDisturb.has_submenu()
                && !Item::KeepAwake.has_submenu()
        );
        assert_eq!(submenu(None, Item::System, true), Some(Item::System));
        assert_eq!(
            submenu(Some(Item::System), Item::Output, true),
            Some(Item::Output),
            "the output's devices close the power menu"
        );
        assert_eq!(
            submenu(Some(Item::Output), Item::Input, true),
            Some(Item::Input)
        );
        assert_eq!(
            submenu(Some(Item::Input), Item::Output, false),
            Some(Item::Input)
        );
        assert_eq!(submenu(None, Item::DoNotDisturb, true), None);
        assert_eq!(
            submenu(Some(Item::System), Item::Brightness, true),
            Some(Item::System),
            "no submenu of its own: the open one stays"
        );
        assert_eq!(submenu(Some(Item::System), Item::System, false), None);
        assert_eq!(
            submenu(Some(Item::System), Item::DoNotDisturb, false),
            Some(Item::System),
            "closing another leaves the open one"
        );
        for item in Item::ALL {
            for open in [
                None,
                Some(Item::System),
                Some(Item::Output),
                Some(Item::Input),
            ] {
                let after = submenu(open, item, true);
                assert!(after.is_none_or(Item::has_submenu));
                assert_eq!(submenu(after, item, false), after.filter(|a| *a != item));
            }
        }
    }

    #[test]
    fn a_slider_shows_the_last_write_until_every_write_is_answered() {
        // Requirement: the brightness written as the person drags (M22.12),
        // the daemon's word the state (decision 0217). Technique: state
        // transition. Oracle: the slider never pulled back by an echo of an
        // earlier write; the owner's last word shown once none runs.
        let mut slider = Slider::default();
        assert_eq!(slider.shown(), None);
        assert!(!slider.write(30), "no backlight: nothing written");
        slider.told(Some(50));
        assert_eq!(slider.shown(), Some(50));
        assert!(slider.write(30));
        assert!(slider.write(40));
        assert_eq!(slider.shown(), Some(40), "the last write shown");
        slider.told(Some(30));
        assert_eq!(slider.shown(), Some(40), "the first write's echo");
        slider.answered();
        assert_eq!(slider.shown(), Some(40), "a write still runs");
        slider.told(Some(40));
        slider.answered();
        assert_eq!(slider.shown(), Some(40), "the owner's word");
        // A write refused: the owner's word again.
        assert!(slider.write(90));
        slider.answered();
        assert_eq!(slider.shown(), Some(40));
        // More answers than writes count none below none.
        slider.answered();
        assert!(slider.write(60));
        assert_eq!(slider.shown(), Some(60));
        // The owner gone: none, whatever runs.
        slider.told(None);
        assert_eq!(slider.shown(), None);
    }

    #[test]
    fn a_level_s_icon_is_the_third_it_is_in_rounded_up() {
        // Requirement: M22.12, the volume shown as GNOME shows it.
        // Technique: boundary values (0, 1, 33, 34, 66, 67, 100; muted).
        // Oracle: StreamSlider.getIcon -- ceil(3 * volume / norm), muted or
        // nought the first icon.
        let output =
            [0, 1, 33, 34, 66, 67, 100].map(|volume| level_icon(Direction::Output, volume, false));
        assert_eq!(
            output,
            [
                "audio-volume-muted-symbolic",
                "audio-volume-low-symbolic",
                "audio-volume-low-symbolic",
                "audio-volume-medium-symbolic",
                "audio-volume-medium-symbolic",
                "audio-volume-high-symbolic",
                "audio-volume-high-symbolic",
            ]
        );
        let input =
            [0, 1, 33, 34, 66, 67, 100].map(|volume| level_icon(Direction::Input, volume, false));
        assert_eq!(
            input,
            [
                "microphone-sensitivity-muted-symbolic",
                "microphone-sensitivity-low-symbolic",
                "microphone-sensitivity-low-symbolic",
                "microphone-sensitivity-medium-symbolic",
                "microphone-sensitivity-medium-symbolic",
                "microphone-sensitivity-high-symbolic",
                "microphone-sensitivity-high-symbolic",
            ]
        );
        assert_eq!(
            level_icon(Direction::Output, 100, true),
            "audio-volume-muted-symbolic"
        );
        assert_eq!(
            level_icon(Direction::Input, 50, true),
            "microphone-sensitivity-muted-symbolic"
        );
        assert_eq!(
            Direction::ALL.map(Direction::word),
            ["Output", "Input"],
            "the daemon's properties' words"
        );
        assert_eq!(
            Direction::ALL.map(Direction::item),
            [Item::Output, Item::Input]
        );
    }

    #[test]
    fn a_scroll_moves_the_volume_two_percent_a_step() {
        // Requirement: M22.12, the volume scrolled over the top bar.
        // Technique: boundary values. Oracle: slider.js's scroll --
        // SLIDER_SCROLL_STEP 0.02 a step, up for a scroll up, within the
        // range.
        assert_eq!(scrolled(50, -1.0), 52);
        assert_eq!(scrolled(50, 1.0), 48);
        assert_eq!(scrolled(50, -3.0), 56);
        assert_eq!(scrolled(99, -1.0), 100);
        assert_eq!(scrolled(1, 1.0), 0);
        assert_eq!(scrolled(0, 0.0), 0);
    }

    #[test]
    fn a_stream_s_slider_shows_nought_while_it_is_muted() {
        // Requirement: M22.12, the volume's slider. Technique: state
        // transition (told, muted, written, asked, gone). Oracle:
        // volume.js's _updateVolume -- `muted ? 0 : volume` --, its
        // icon-clicked asking the opposite of the muting shown, and the
        // daemon's word the state (decision 0217).
        let mut stream = Stream::default();
        assert_eq!(stream.level(), None);
        assert_eq!(stream.icon(Direction::Output), None);
        assert_eq!(stream.ask_muted(), None, "no device: nothing to mute");
        assert!(!stream.write(30), "no device: nothing written");
        stream.told_volume(40);
        assert_eq!(stream.level(), Some(40));
        assert_eq!(
            stream.icon(Direction::Output),
            Some("audio-volume-medium-symbolic")
        );
        stream.told_muted(true);
        assert!(stream.muted());
        assert_eq!(stream.level(), Some(0), "nought while muted");
        assert_eq!(
            stream.icon(Direction::Output),
            Some("audio-volume-muted-symbolic")
        );
        // Pressed, the icon asks the opposite of what is shown, shown at
        // once; the daemon refusing, as it was.
        let (ticket, on) = stream.ask_muted().unwrap_or_else(|| panic!("not asked"));
        assert!(!on);
        assert_eq!(stream.level(), Some(40), "unmuted as asked");
        stream.answered_muted(ticket);
        assert_eq!(stream.level(), Some(0), "refused: muted again");
        let (ticket, _) = stream.ask_muted().unwrap_or_else(|| panic!("not asked"));
        stream.told_muted(false);
        stream.answered_muted(ticket);
        assert!(!stream.muted(), "taken, as announced before the answer");
        // An answer after a later announcement does not take it back.
        let (ticket, on) = stream.ask_muted().unwrap_or_else(|| panic!("not asked"));
        assert!(on);
        stream.told_muted(true);
        stream.told_muted(false);
        stream.answered_muted(ticket);
        assert!(!stream.muted(), "the later announcement stands");
        // A drag shows what was written while the write runs.
        assert!(stream.write(70));
        stream.told_volume(40);
        assert_eq!(stream.level(), Some(70), "an echo does not pull it back");
        stream.told_volume(70);
        stream.answered_write();
        assert_eq!(stream.level(), Some(70));
        // A value outside the range is none.
        stream.told_volume(101);
        assert_eq!(stream.level(), None);
        // The devices.
        let device = |name: &str| Device {
            name: name.to_owned(),
            description: format!("{name}'s description"),
        };
        stream.told_volume(70);
        stream.told_devices(vec![device("speakers")]);
        stream.told_device("speakers");
        assert!(!stream.menu_enabled(), "one device: nothing to choose");
        stream.told_devices(vec![device("speakers"), device("headset")]);
        assert!(stream.menu_enabled());
        assert_eq!(stream.device(), "speakers");
        assert_eq!(stream.devices()[1].description, "headset's description");
        // Gone: nothing known; the askings' tickets go on.
        stream.forgotten();
        assert_eq!(
            (stream.level(), stream.muted(), stream.device()),
            (None, false, "")
        );
        assert_eq!(stream.devices(), []);
        assert_ne!(stream, Stream::default(), "the tickets kept");
    }

    #[test]
    fn the_input_s_slider_shows_only_while_an_app_records() {
        // Requirement: M22.12, the volume's sliders and the top bar's
        // indicator. Technique: decision table (a device, recording,
        // headphones). Oracle: volume.js -- _maybeShowInput, the output's
        // slider icon by its kind, OutputIndicator's icon while the output
        // is shown, no input indicator (the privacy indicator's).
        let mut sound = Sound::default();
        assert!(!sound.shown(Direction::Output) && !sound.shown(Direction::Input));
        assert_eq!(sound.indicator(), None);
        sound.stream_mut(Direction::Input).told_volume(60);
        assert!(!sound.shown(Direction::Input), "no app records");
        sound.recording = true;
        assert!(sound.shown(Direction::Input));
        assert_eq!(sound.indicator(), None, "the input has no indicator");
        sound.stream_mut(Direction::Output).told_volume(67);
        assert!(sound.shown(Direction::Output));
        assert_eq!(sound.indicator(), Some("audio-volume-high-symbolic"));
        assert_eq!(sound.stream(Direction::Output).level(), Some(67));
        assert_eq!(
            Direction::ALL.map(|direction| sound.slider_icon(direction)),
            ["audio-speakers-symbolic", "audio-input-microphone-symbolic"]
        );
        sound.headphones = true;
        assert_eq!(
            sound.slider_icon(Direction::Output),
            "audio-headphones-symbolic"
        );
        sound.forgotten();
        assert_eq!(sound, Sound::default());
    }

    /// The rulebook's table of the quick settings (R21.9), held to the
    /// model's items and to atomos's table of programs.
    mod tiles {
        use atomos_programs::Program;

        use super::super::Item;

        /// The desktop rulebook, whose R21.9 is the table.
        const RULEBOOK: &str = include_str!("../../../docs/desktop/rules.md");

        /// The table's header, which its rows follow.
        const HEADER: &str = "| Tile or button | Item | Owner | Program | Laid | Roadmap | Carrier | State | Shows | Act |";

        /// The states of a tile that is not built, each alone or before
        /// its why.
        const WAITING: [&str; 2] = ["planned", "out"];

        /// How a built row whose program no image lays begins its "Shows":
        /// the rule held.
        const NOT_SHOWN: &str = "not shown in any image yet";

        /// A row of the table: the cells the test reads.
        struct Tile<'t> {
            /// The tile or button.
            name: &'t str,
            /// Its item of the model, `-` for none.
            item: &'t str,
            /// The program that serves it, `-` for none.
            program: &'t str,
            /// The image that lays that program.
            laid: &'t str,
            /// The block that builds or lays what is missing.
            carrier: &'t str,
            /// Its state.
            state: &'t str,
            /// When it shows.
            shows: &'t str,
        }

        /// The lines of the table that follows R21.9's lead in
        /// `rulebook`, each a row: none where there is no R21.9.
        fn table_rows(rulebook: &str) -> Vec<&str> {
            rulebook
                .split_once("- **R21.9 ")
                .map_or_else(Vec::new, |(_, after)| {
                    after
                        .lines()
                        .map(str::trim)
                        .skip_while(|line| *line != HEADER)
                        .skip(2)
                        .take_while(|line| line.starts_with('|'))
                        .collect()
                })
        }

        /// The rows of `rulebook`'s table, or the first that is not ten
        /// cells.
        fn tiles(rulebook: &str) -> Result<Vec<Tile<'_>>, String> {
            table_rows(rulebook)
                .into_iter()
                .map(|line| {
                    let cells: Vec<&str> =
                        line.trim_matches('|').split(" | ").map(str::trim).collect();
                    match cells[..] {
                        [name, item, _, program, laid, _, carrier, state, shows, _] => Ok(Tile {
                            name,
                            item,
                            program,
                            laid,
                            carrier,
                            state,
                            shows,
                        }),
                        _ => Err(format!("{line}: {} cells, not ten", cells.len())),
                    }
                })
                .collect()
        }

        /// The image that lays `program`, in the table's words, as atomos's
        /// table of programs derives it: one only a test image's preview
        /// lays (decision 0338) is laid by no image a person runs.
        fn image(program: &Program) -> &'static str {
            if program.preview.is_some() {
                "none"
            } else if atomos_programs::every_image().contains(&program) {
                "every image"
            } else if atomos_programs::desktop().contains(&program) {
                "desktop"
            } else if program.carried() {
                "by its module"
            } else {
                "none"
            }
        }

        /// The model's item a row names, where it names one.
        fn item_of(tile: &Tile<'_>) -> Option<Item> {
            Item::ALL
                .into_iter()
                .find(|item| tile.item == format!("`Item::{item:?}`"))
        }

        /// What `tiles` says that the model and the table of programs do
        /// not, each said once: nothing where the table holds.
        fn findings(tiles: &[Tile<'_>]) -> Vec<String> {
            let mut found = Vec::new();
            for tile in tiles {
                let name = tile.name;
                let built = tile.state == "built";
                let state = built
                    || WAITING.iter().any(|word| {
                        tile.state
                            .strip_prefix(word)
                            .is_some_and(|why| why.is_empty() || why.starts_with([':', ' ']))
                    });
                if !state {
                    found.push(format!("{name}: `{}` is no state", tile.state));
                }
                if let Some((item, served)) =
                    item_of(tile).and_then(|item| Some((item, item.service()?)))
                    && tile.program != format!("`{}`", served.name)
                {
                    found.push(format!(
                        "{name}: {} is not the program {item:?} acts through, `{}`",
                        tile.program, served.name
                    ));
                }
                match (item_of(tile), tile.item == "-") {
                    (Some(_), _) if !built => {
                        found.push(format!("{name}: names an item, and is not built"));
                    }
                    (None, true) if built => {
                        found.push(format!("{name}: built, and names no item"));
                    }
                    (None, false) => {
                        found.push(format!("{name}: {} is no item of the model", tile.item));
                    }
                    _ => {}
                }
                match tile.program {
                    "-" if tile.laid != "-" => {
                        found.push(format!("{name}: laid `{}` with no program", tile.laid));
                    }
                    "-" => {}
                    program => match program
                        .strip_prefix('`')
                        .and_then(|program| program.strip_suffix('`'))
                        .and_then(atomos_programs::program)
                    {
                        None => found.push(format!("{name}: {program} is no program of atomos's")),
                        Some(served) if image(served) != tile.laid => found.push(format!(
                            "{name}: {program} is laid `{}`, not `{}`",
                            image(served),
                            tile.laid
                        )),
                        Some(_) => {}
                    },
                }
                if tile.laid == "none" && built && !tile.shows.starts_with(NOT_SHOWN) {
                    found.push(format!(
                        "{name}: its service is laid in no image, and it is shown"
                    ));
                }
                if tile.carrier == "-" && (tile.state.starts_with("planned") || tile.laid == "none")
                {
                    found.push(format!("{name}: waits, and names no carrier"));
                }
                if tile.state.starts_with("out") && tile.shows != "never offered" {
                    found.push(format!("{name}: out, and offered"));
                }
            }
            let named: Vec<Item> = tiles.iter().filter_map(item_of).collect();
            if named.windows(2).any(|pair| pair[0] > pair[1]) {
                found.push(format!(
                    "the table's items are out of the menu's order: {named:?}"
                ));
            }
            let mut every = named;
            every.sort_unstable();
            every.dedup();
            if every != Item::ALL {
                found.push(format!(
                    "the table's items are {every:?}, the model's {:?}",
                    Item::ALL
                ));
            }
            found
        }

        /// The rulebook's R21.9 with `rows` for its table's.
        fn planted(rows: &[String]) -> String {
            let mut text = format!("- **R21.9 The tiles.**\n\n  {HEADER}\n  | --- |\n");
            for row in rows {
                text.push_str("  ");
                text.push_str(row);
                text.push('\n');
            }
            text
        }

        /// The findings of the rulebook's table with `change` made to its
        /// rows.
        fn changed(change: impl FnOnce(&mut Vec<String>)) -> Vec<String> {
            let mut rows: Vec<String> = table_rows(RULEBOOK)
                .into_iter()
                .map(str::to_owned)
                .collect();
            change(&mut rows);
            let text = planted(&rows);
            findings(&tiles(&text).unwrap_or_else(|why| panic!("{why}")))
        }

        /// The row of the tile `name` in `rows` with its first `from` made
        /// `to`, which it must hold, so that no planted case is empty.
        fn replaced(rows: &mut [String], name: &str, from: &str, to: &str) {
            let mut named: Vec<&mut String> = rows
                .iter_mut()
                .filter(|row| row.starts_with(&format!("| {name} |")))
                .collect();
            assert_eq!(named.len(), 1, "the rows of {name}");
            for row in &mut named {
                assert!(row.contains(from), "{name}'s row has no {from}");
                **row = row.replacen(from, to, 1);
            }
        }

        /// Verifies: R21.9. Technique: partition. Oracle: specification.
        #[test]
        fn the_items_are_the_rulebook_s_built_tiles() {
            // Every item of the model is a row marked built, in the menu's
            // order; every row marked built is an item and no other row
            // is; every program and the image that lays it are atomos's
            // table of programs' own, an item's the program it acts
            // through; every built row whose service no image lays is not
            // shown; every tile that waits names its carrier.
            let tiles = tiles(RULEBOOK).unwrap_or_else(|why| panic!("{why}"));
            assert_eq!(findings(&tiles), Vec::<String>::new());
            let built: Vec<&str> = tiles
                .iter()
                .filter(|tile| tile.state == "built")
                .map(|tile| tile.name)
                .collect();
            assert_eq!(
                built,
                [
                    "Battery",
                    "Settings",
                    "The power menu: Suspend, Restart, Power Off, Log Out",
                    "Output volume",
                    "Input volume",
                    "Brightness",
                    "Do Not Disturb",
                    "Keep awake"
                ]
            );
            // The built tiles the rule keeps from every image today: the
            // settings daemon's and the notification daemon's.
            let hidden: Vec<&str> = tiles
                .iter()
                .filter(|tile| tile.shows.starts_with(NOT_SHOWN))
                .map(|tile| tile.name)
                .collect();
            assert_eq!(
                hidden,
                [
                    "Battery",
                    "Output volume",
                    "Input volume",
                    "Brightness",
                    "Do Not Disturb"
                ]
            );
            // The model's `laid` is the image the table of programs derives
            // for the program an item acts through; the system row, which
            // acts through none of its own, is laid.
            for item in Item::ALL {
                assert_eq!(
                    item.laid(),
                    item.service().is_none_or(|served| image(served) != "none"),
                    "{item:?}"
                );
            }
            assert_eq!(Item::System.service(), None);
            assert!(Item::System.laid() && Item::KeepAwake.laid() && !Item::DoNotDisturb.laid());
        }

        /// Verifies: R21.9. Technique: partition. Oracle: specification
        /// (each class of a table that departs from the model's items,
        /// planted in the rulebook's own table).
        #[test]
        fn a_table_that_departs_from_the_model_s_items_is_found() {
            // An item without a row: the menu's order is broken where it
            // is missing.
            let missing = changed(|rows| rows.retain(|row| !row.contains("`Item::DoNotDisturb`")));
            assert_eq!(
                missing,
                [
                    "the table's items are [System, Output, Input, Brightness, KeepAwake], the \
                     model's [System, Output, Input, Brightness, DoNotDisturb, KeepAwake]"
                ]
            );
            // The items out of the menu's order: an item's only row moved
            // before the others, and a second row of an item after a later
            // item's.
            let swapped = changed(|rows| {
                let keep = rows.len() - 3;
                assert!(rows[keep].starts_with("| Keep awake |"), "{}", rows[keep]);
                let moved = rows.remove(keep);
                rows.insert(0, moved);
            });
            assert_eq!(
                swapped,
                [
                    "the table's items are out of the menu's order: [KeepAwake, System, System, \
                     System, Output, Input, Brightness, DoNotDisturb]"
                ]
            );
            let late = changed(|rows| {
                let settings = rows.remove(2);
                assert!(settings.starts_with("| Settings |"), "{settings}");
                rows.insert(6, settings);
            });
            assert_eq!(
                late,
                [
                    "the table's items are out of the menu's order: [System, System, Output, \
                     System, Input, Brightness, DoNotDisturb, KeepAwake]"
                ]
            );
            // An item the model has not, and a waiting row naming an item.
            let unknown = changed(|rows| {
                replaced(rows, "Location", "| - |", "| `Item::Location` |");
            });
            assert_eq!(
                unknown,
                ["Location: `Item::Location` is no item of the model"]
            );
            let unbuilt = changed(|rows| {
                replaced(rows, "Keep awake", "| built |", "| planned |");
            });
            assert_eq!(
                unbuilt,
                [
                    "Keep awake: names an item, and is not built",
                    "Keep awake: waits, and names no carrier"
                ]
            );
            // A built row with no item, and a state of no word.
            let itemless = changed(|rows| {
                replaced(rows, "Screenshot", "| planned |", "| built |");
                replaced(rows, "Lock", "| planned: withheld", "| built: withheld");
            });
            assert_eq!(
                itemless,
                [
                    "Screenshot: built, and names no item",
                    "Lock: `built: withheld until the compositor locks the screen, as a button \
                     that looked as if it locked and did not would leave a machine open` is no \
                     state",
                ]
            );
        }

        /// Verifies: R21.9. Technique: partition, decision-table. Oracle:
        /// specification (each class of a table that departs from atomos's
        /// table of programs, and each rule of a row's image, carrier and
        /// state, planted in the rulebook's own table).
        #[test]
        fn a_table_that_departs_from_the_programs_or_the_rule_is_found() {
            // A program atomos has not, an image that is not its own, an
            // image with no program.
            let programs = changed(|rows| {
                replaced(rows, "Battery", "`atomos-settingsd`", "`atomos-upower`");
                replaced(rows, "Power mode", "| every image |", "| by its module |");
                replaced(rows, "Keep awake", "| desktop |", "| every image |");
                replaced(
                    rows,
                    "Night light",
                    "| - | - | - | - | - |",
                    "| - | - | - | desktop | - |",
                );
            });
            assert_eq!(
                programs,
                [
                    "Battery: `atomos-upower` is no program of atomos's",
                    "Power mode: `atomos-power` is laid `every image`, not `by its module`",
                    "Keep awake: `atomos-session-manager` is laid `desktop`, not `every image`",
                    "Night light: laid `desktop` with no program",
                ]
            );
            // An item's row naming another program than the one it acts
            // through.
            let served = changed(|rows| {
                replaced(
                    rows,
                    "Keep awake",
                    "`atomos-session-manager`",
                    "`atomos-compositor`",
                );
            });
            assert_eq!(
                served,
                [
                    "Keep awake: `atomos-compositor` is not the program KeepAwake acts through, \
                     `atomos-session-manager`"
                ]
            );
            // A program a module lays, in the table's word.
            assert_eq!(image(&atomos_programs::CONNECTION_TABLE), "by its module");
            // A built row whose service no image lays and that does not say
            // how it stands to the rule; a tile that waits with no carrier;
            // a tile that is out and offered.
            let rule = changed(|rows| {
                replaced(rows, "Lock", "| brief lockclient1 |", "| - |");
                replaced(
                    rows,
                    "Brightness",
                    "| not shown in any image yet; where laid,",
                    "| shown",
                );
                replaced(rows, "Dark style", "| never offered |", "| always |");
            });
            assert_eq!(
                rule,
                [
                    "Lock: waits, and names no carrier",
                    "Brightness: its service is laid in no image, and it is shown",
                    "Dark style: out, and offered",
                ]
            );
            // A row of other cells than ten, and a rulebook with no R21.9.
            let short = planted(&["| Battery | `Item::System` |".to_owned()]);
            assert_eq!(
                tiles(&short).err(),
                Some("| Battery | `Item::System` |: 2 cells, not ten".to_owned())
            );
            assert_eq!(table_rows("- **R21.8 The search.**\n"), Vec::<&str>::new());
        }
    }
}
