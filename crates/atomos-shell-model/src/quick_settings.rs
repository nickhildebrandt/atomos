// SPDX-License-Identifier: GPL-3.0-or-later

//! The quick settings menu the top bar's system area opens, without a
//! screen: gnome-shell's `QuickSettingsMenu` and its grid
//! (`js/ui/quickSettings.js`), the system row and its power menu
//! (`js/ui/status/system.js`, `js/misc/systemActions.js`), the brightness
//! slider (`status/brightness.js`) and Do Not Disturb
//! (`status/doNotDisturb.js`), gnome-shell main at 119761e, and the
//! keep-awake toggle (roadmap M12.41), new in the port, which GNOME has as
//! the Caffeine extension.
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
//! - [`Availability`], [`Action`] and [`PowerMenu`] decide which of the
//!   power menu's actions are offered.
//! - [`Toggle`] is a switch whose state another process owns, asked and
//!   told, and [`Slider`] a value it owns that the person drags.
//!
//! Every source is the one owner of its setting (decision 0217): the
//! brightness and the battery the settings daemon's (decision 0215), Do Not
//! Disturb the notification daemon's, suspending logind's, and the session's
//! end the session manager's. Keeping awake is the person's own, held by the
//! shell as an inhibition of the session's (decision 0209).

/// The grid's columns (`N_QUICK_SETTINGS_COLUMNS`, `js/ui/panel.js`).
pub const COLUMNS: u8 = 2;

/// An item of the menu. The variants are in the menu's order, gnome-shell's
/// (`QuickSettings._setupIndicators`): the whole-width items first -- the
/// system row, then the sliders -- and the toggles after them. A later row
/// adds its item here, where gnome-shell inserts it: the volume's two
/// sliders after [`Item::System`] (roadmap M22.12's second part), the
/// network's toggle before [`Item::DoNotDisturb`] and airplane mode after
/// it (its third), the location before the network (M12.67) and the power
/// profile after the network and before [`Item::KeepAwake`] (M12.51),
/// which is beside it. gnome-shell's Bluetooth toggle has no place here:
/// atomos 1.0 has no Bluetooth (decision 0406).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Item {
    /// The system row: the battery, Settings, Lock and the power menu.
    System,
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
    pub const ALL: [Self; 4] = [
        Self::System,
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
            Self::System | Self::Brightness => Span::Whole,
            Self::DoNotDisturb | Self::KeepAwake => Span::Half,
        }
    }

    /// Whether it opens a submenu under its row (`QuickSettingsItem`'s
    /// `hasMenu`): the system row its power menu; a later menu toggle --
    /// the network's, the power profiles' -- its own.
    #[must_use]
    pub const fn has_submenu(self) -> bool {
        match self {
            Self::System => true,
            Self::Brightness | Self::DoNotDisturb | Self::KeepAwake => false,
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

/// Whether an action may be taken, as its owner says
/// (`GnomeSession.ActionAvailability`, `js/misc/gnomeSession.js`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Availability {
    /// It cannot be taken, or its owner is not there.
    #[default]
    Unavailable,
    /// Something holds it back; asking shows what.
    Blocked,
    /// It asks for the person's password.
    Challenge,
    /// It may be taken.
    Available,
}

impl Availability {
    /// The session manager's answer to `CanShutdown` or `CanReboot`: 0 to
    /// 3, in the enumeration's order; any other number is none it gives,
    /// and unavailable.
    #[must_use]
    pub const fn of_session(answer: u32) -> Self {
        match answer {
            1 => Self::Blocked,
            2 => Self::Challenge,
            3 => Self::Available,
            _ => Self::Unavailable,
        }
    }

    /// logind's answer to `CanSuspend`: `yes`, or `challenge` for an action
    /// polkit asks a password for; `no`, `na` and anything else are
    /// unavailable (`LoginManager.canSuspend`, `js/misc/loginManager.js`).
    #[must_use]
    pub fn of_logind(answer: &str) -> Self {
        match answer {
            "yes" => Self::Available,
            "challenge" => Self::Challenge,
            _ => Self::Unavailable,
        }
    }

    /// Whether the menu offers it: anything but unavailable
    /// (`SystemActions._updateHaveShutdown`).
    #[must_use]
    pub const fn offered(self) -> bool {
        !matches!(self, Self::Unavailable)
    }
}

/// An action of the power menu, in the menu's order (`ShutdownItem`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Action {
    /// Suspend, by logind, which honours its inhibitors.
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
    pub const ALL: [Self; 4] = [Self::Suspend, Self::Restart, Self::PowerOff, Self::LogOut];
}

/// What the power menu's owners say: logind of suspending, the session
/// manager of the session's end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PowerMenu {
    /// logind's `CanSuspend`.
    pub suspend: Availability,
    /// The session manager's `CanReboot`.
    pub restart: Availability,
    /// The session manager's `CanShutdown`.
    pub power_off: Availability,
    /// Whether the session manager answered `CanShutdown` -- a call, never
    /// its name alone: an owner of the name that does not serve the
    /// session's end offers none. The session's end is its alone, so
    /// without that answer no action that ends the session is offered.
    pub session: bool,
}

impl PowerMenu {
    /// The session manager not answered -- gone, or come and not yet
    /// asked --: nothing of the session's end is known, suspending as
    /// logind said.
    pub fn unanswered(&mut self) {
        *self = Self {
            suspend: self.suspend,
            ..Self::default()
        };
    }

    /// Whether `action` is offered: suspending where logind offers it; a
    /// restart and a power off where the session manager answered and
    /// offers it; a log out where the session manager answered.
    #[must_use]
    pub const fn offers(&self, action: Action) -> bool {
        match action {
            Action::Suspend => self.suspend.offered(),
            Action::Restart => self.session && self.restart.offered(),
            Action::PowerOff => self.session && self.power_off.offered(),
            Action::LogOut => self.session,
        }
    }

    /// Whether the menu is shown at all: where it offers an action
    /// (`ShutdownItem._sync`).
    #[must_use]
    pub fn shown(&self) -> bool {
        Action::ALL.into_iter().any(|action| self.offers(action))
    }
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

#[cfg(test)]
mod tests {
    use super::{
        Action, Availability, Item, PowerMenu, Slider, Span, Toggle, battery_icon, percent,
        power_icon, rows, submenu, written,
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
        assert_eq!(Availability::of_session(0), Availability::Unavailable);
        assert_eq!(Availability::of_session(1), Availability::Blocked);
        assert_eq!(Availability::of_session(2), Availability::Challenge);
        assert_eq!(Availability::of_session(3), Availability::Available);
        assert_eq!(Availability::of_session(4), Availability::Unavailable);
        assert_eq!(Availability::of_logind("yes"), Availability::Available);
        assert_eq!(
            Availability::of_logind("challenge"),
            Availability::Challenge
        );
        for refused in ["no", "na", ""] {
            assert_eq!(Availability::of_logind(refused), Availability::Unavailable);
        }
        assert!(Availability::Blocked.offered());
        assert!(!Availability::default().offered());
    }

    #[test]
    fn the_session_s_end_is_offered_only_where_the_session_manager_answered() {
        // Requirement: M22.94, the session's end through the session's
        // path alone, offered on an answered call. Technique:
        // combinatorial (each owner answered or not). Oracle:
        // systemActions.js's availability; the session manager's answer
        // to CanShutdown for its own actions.
        let nothing = PowerMenu::default();
        assert!(!nothing.shown());
        let suspend = PowerMenu {
            suspend: Availability::Available,
            restart: Availability::Available,
            power_off: Availability::Available,
            session: false,
        };
        assert!(suspend.shown());
        assert_eq!(
            Action::ALL.map(|action| suspend.offers(action)),
            [true, false, false, false]
        );
        let session = PowerMenu {
            suspend: Availability::Unavailable,
            restart: Availability::Blocked,
            power_off: Availability::Unavailable,
            session: true,
        };
        assert_eq!(
            Action::ALL.map(|action| session.offers(action)),
            [false, true, false, true]
        );
        // The session manager gone or come again: what it said is
        // forgotten, logind's word kept.
        let mut forgotten = PowerMenu {
            suspend: Availability::Challenge,
            ..session
        };
        forgotten.unanswered();
        assert_eq!(
            forgotten,
            PowerMenu {
                suspend: Availability::Challenge,
                ..PowerMenu::default()
            }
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
        assert!(
            !Item::Brightness.has_submenu()
                && !Item::DoNotDisturb.has_submenu()
                && !Item::KeepAwake.has_submenu()
        );
        assert_eq!(submenu(None, Item::System, true), Some(Item::System));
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
            for open in [None, Some(Item::System)] {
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
}
