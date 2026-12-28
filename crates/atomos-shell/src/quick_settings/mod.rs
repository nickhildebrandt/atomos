// SPDX-License-Identifier: GPL-3.0-or-later

//! The quick settings' `ViewModel` (the rulebook, R4.2): what the menu the
//! top bar's system area opens shows, each from the one owner of its
//! setting (decision 0217), and the commands the person gives there.
//!
//! - **The brightness and the battery** are the settings daemon's
//!   (decision 0215): `de.ts13.atomos.SettingsDaemon.Power`, read whole as
//!   its name gains an owner and then from each `PropertiesChanged` of that
//!   owner's; a slider dragged writes `Brightness`, shown at once and not
//!   pulled back by the daemon's echoes while writes run, a key steps it
//!   by the daemon's own `StepUp` and `StepDown`. Without the daemon there
//!   is neither.
//! - **The sound** is the settings daemon's too
//!   (`de.ts13.atomos.SettingsDaemon.Sound`), read and followed as the
//!   power is: each direction's level, its muting, its default device and
//!   the devices to choose from, whether the output is headphones and
//!   whether an app records. A slider dragged, stepped by a key or scrolled
//!   over the top bar writes `OutputVolume` or `InputVolume`, as the
//!   brightness slider writes; its icon writes the muting's opposite, shown
//!   as asked until the daemon answers; a device chosen writes `Output` or
//!   `Input`. The output's slider is shown where there is a default output,
//!   the input's only while an app records as well (gnome-shell's
//!   `status/volume.js`).
//! - **Do Not Disturb** is the notification daemon's
//!   (`de.ts13.atomos.Notifications1`), which answers the owner of
//!   `de.ts13.atomos.DesktopShell` alone: the top bar owns the name -- the
//!   component that shows the notifications' list once it is ported -- and
//!   asks the daemon's `State` as the daemon's name gains an owner, and as
//!   the shell gets its own name where the daemon's has one -- never a name
//!   nobody owns --, then follows its `StateChanged`; the toggle asks
//!   `SetDoNotDisturb`.
//! - **Suspend, Restart, Power Off and Log Out** are the session
//!   manager's alone (`org.gnome.SessionManager`, roadmap M22.94), asked as
//!   gnome-shell main asks them (`js/misc/systemActions.js`): `Suspend`,
//!   `Reboot`, `Shutdown`, and `Logout` -- in gnome-session's `no
//!   confirmation` mode, as the owner decided (2026-12-27 15:26,
//!   D-20261227-1526-19): an end with nothing held off comes at once, one
//!   that an app's work holds off is asked --, offered as `CanSuspend`,
//!   `CanReboot` and `CanShutdown` answer gnome-session's
//!   `ActionAvailability`. The session manager asks logind, honouring its
//!   inhibitors -- the apps' ones among them, which the session holds there
//!   (decision 0209). An answer to `CanShutdown` -- a number, or a refusal
//!   of the method's own -- is what offers the session's end at all, Log
//!   Out too; never the name's owner alone: an owner that does not serve
//!   the session's end (one serving only the inhibitions) offers nothing.
//!   A question the session manager could not answer -- logind's refusal
//!   it passes on, or no answer -- shows its entry greyed with why, never
//!   hidden and never offered to fail (roadmap M22.377).
//! - **An end is offered only where it can be carried out**
//!   ([`PowerMenu::offers`]), as Lock is: what holds the session's end off
//!   is followed as GNOME Shell's end-session dialog reads it -- the
//!   session manager's `InhibitedActions`, and each inhibitor's app, reason
//!   and flags (`GetInhibitors`, the inhibitor's `GetAppId`, `GetReason`,
//!   `GetFlags`), read again at each `InhibitorAdded` and
//!   `InhibitorRemoved` --, and while an app's work holds it off, the end
//!   would be asked of the person in the shell's end-session dialog, which
//!   the shell does not serve yet (the own UI library's, uiportshell4):
//!   Restart, Power Off and Log Out are greyed, each app named under them
//!   by the name the dock shows, with its own reason and what to do next.
//!   An end refused when chosen -- logind's word passed on by its name --
//!   is said under its entry until it is chosen again. The shell never
//!   suspends the machine or ends the session another way, and makes no
//!   call on the system bus.
//! - **Lock** is not offered until the compositor locks the screen on
//!   logind's `Lock` (roadmap M22.109): a control that looked as if it
//!   locked and did not would leave a machine open.
//! - **Settings** is the desktop's Settings app, started by D-Bus
//!   activation (decision 0238) as the dock starts an app.
//! - **Keep awake** (roadmap M12.41) is the person's own, held by the shell
//!   itself as every app holds the session off: one inhibition of the
//!   kit's (`inhibit::Inhibitor`, decision 0209) with the reason
//!   `KeptAwake` -- the screen's blanking and the machine's sleep -- in the
//!   top bar's application and with no window, which the session holds
//!   and forwards to logind. The inhibitor held is the toggle's state, so
//!   it shows on only while the shell holds one -- whether the session
//!   took it, GTK does not say beyond a warning of its own. It is let go
//!   as the toggle is turned off and as the `ViewModel` ends; the
//!   process's end -- the shell's restart, the session's end -- closes its
//!   connection to the bus, and the session manager lets go of what that
//!   connection held. A component started anew starts it off, as GNOME's
//!   Caffeine starts a session.
//!
//! A call refused or unanswered is said to the journal and changes nothing
//! shown: what is shown is what the owners said.

mod imp;

use std::cell::{Cell, RefCell};

use atomos_desktop_kit::inhibit::{Inhibitor, Reason};
use atomos_desktop_kit::numbers;
use atomos_gettext::filled;
use atomos_journal::Priority;
use atomos_journal::message::shell::{
    SHELL_KEEP_AWAKE_NOT_HELD, SHELL_POWER_ANSWER_UNREAD, SHELL_SESSION_MANAGER_TURNED,
};
use atomos_quantity_notation::Share;
use atomos_shell_model::quick_settings::{
    self, Action, Answer, Device, Direction, Holder, PowerMenu, holds_the_end,
};
use gio::prelude::*;
use glib::subclass::prelude::*;

use crate::messages;

/// The Settings' desktop entry (decision 0217).
pub const SETTINGS: &str = concat!(
    atomos_namespace::reverse_domain!("SystemSettings"),
    ".desktop"
);

/// The settings daemon's name (decision 0215), as its interface says: the
/// shell depends on no daemon's crate (CONTRIBUTING §5), its names checked
/// against the daemon's by the tests.
pub const SETTINGS_DAEMON: atomos_namespace::ReverseDomainName =
    atomos_namespace::name!("SettingsDaemon");

/// The settings daemon's object of power.
pub const POWER_PATH: &str = atomos_namespace::reverse_domain_path!("SettingsDaemon", "Power");

/// The settings daemon's interface of power.
pub const POWER_INTERFACE: atomos_namespace::ReverseDomainName =
    atomos_namespace::name!("SettingsDaemon", "Power");

/// The settings daemon's object of the sound.
pub const SOUND_PATH: &str = atomos_namespace::reverse_domain_path!("SettingsDaemon", "Sound");

/// The settings daemon's interface of the sound.
pub const SOUND_INTERFACE: atomos_namespace::ReverseDomainName =
    atomos_namespace::name!("SettingsDaemon", "Sound");

/// The notification daemon's interface for the shell, which is its name as
/// well.
pub const NOTIFICATIONS: atomos_namespace::ReverseDomainName =
    atomos_namespace::name!("Notifications1");

/// The notification daemon's object.
pub const NOTIFICATIONS_PATH: &str = atomos_namespace::reverse_domain_path!("Notifications1");

/// The name the shell owns, whose owner alone the notification daemon
/// answers.
pub const SHELL: atomos_namespace::ReverseDomainName = atomos_namespace::name!("DesktopShell");

/// The session manager's name, which is its interface's as well.
pub const SESSION_MANAGER: &str = "org.gnome.SessionManager";

/// The session manager's object.
pub const SESSION_MANAGER_PATH: &str = "/org/gnome/SessionManager";

/// The interface of the session manager's inhibitors' objects.
pub const INHIBITOR: &str = "org.gnome.SessionManager.Inhibitor";

/// The interface every object's properties are read and written by.
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

/// The settings daemon's Settings entry, where it is installed and D-Bus
/// activatable: none otherwise, and the system row shows no Settings
/// button (`SettingsItem._sync`).
#[must_use]
pub fn settings_entry() -> Option<gio::AppInfo> {
    let info: gio::AppInfo = gio_unix::DesktopAppInfo::new(SETTINGS)?.upcast();
    atomos_activation::activatable(&info).map(|_| info)
}

/// The bus's name, object and interface.
const BUS: &str = "org.freedesktop.DBus";

/// The bus's object.
const BUS_PATH: &str = "/org/freedesktop/DBus";

/// Asks the bus for the shell's name on `bus`, for the process: queued
/// behind another owner, never taking it from one and never giving it to
/// another (`RequestName` with no flags). The name is the connection's, not
/// a `ViewModel`'s -- one process, one connection, one owner -- so it is
/// asked once, as the top bar starts, and kept until the connection
/// closes. A name another holds is said to the journal: the notification
/// daemon answers that one, and the quick settings show Do Not Disturb as
/// unknown until the bus hands the name over.
pub fn own_shell_name(bus: &gio::DBusConnection) {
    let bus = bus.clone();
    glib::spawn_future_local(async move {
        let answer = bus
            .call_future(
                Some(BUS),
                BUS_PATH,
                BUS,
                "RequestName",
                Some(&(SHELL.word(), 0_u32).to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                -1,
            )
            .await;
        // 1: the owner now; 4: already the owner. 2: queued behind
        // another.
        match answer.map(|reply| reply.get::<(u32,)>()) {
            Ok(Some((1 | 4,))) => {}
            Ok(reply) => crate::journal::name_not_owned(
                &mut atomos_journal::Process,
                Priority::Warning,
                format_args!("{SHELL} is another's, the desktop shell waits for it ({reply:?})"),
            ),
            Err(error) => crate::journal::name_not_owned(
                &mut atomos_journal::Process,
                Priority::Warning,
                format_args!(
                    "{SHELL} could not be asked for: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            ),
        }
    });
}

/// What the quick settings follow on the buses: the owners' names watched
/// and their signals; each ended when it is dropped.
#[derive(Debug)]
pub struct Following {
    /// The watches of the owners' names.
    watches: Vec<gio::WatcherId>,
    /// The owners' signals, and the bus's of the shell's name.
    _signals: Vec<gio::SignalSubscription>,
}

impl Drop for Following {
    fn drop(&mut self) {
        self.watches.drain(..).for_each(gio::bus_unwatch_name);
    }
}

glib::wrapper! {
    /// The quick settings' ViewModel.
    pub struct QuickSettings(ObjectSubclass<imp::QuickSettings>);
}

impl Default for QuickSettings {
    fn default() -> Self {
        Self::new()
    }
}

impl QuickSettings {
    /// Nothing known yet: no backlight, no battery, no sound, nothing
    /// offered; the Settings the machine's.
    #[must_use]
    pub fn new() -> Self {
        Self::with_settings(settings_entry().as_ref())
    }

    /// Nothing known yet, the Settings' entry `settings`: none where they
    /// are not installed.
    #[must_use]
    pub fn with_settings(settings: Option<&gio::AppInfo>) -> Self {
        glib::Object::builder()
            .property("settings", settings)
            .build()
    }

    /// Follows the owners on `session`: the settings daemon, the
    /// notification daemon and the session manager. The notification daemon
    /// is asked as its name gains an owner, and again as the bus hands the
    /// shell its name ([`own_shell_name`]) while the daemon's has one; the
    /// name lost, nothing is known of Do Not Disturb.
    pub fn follow(&self, session: &gio::DBusConnection) {
        let imp = self.imp();
        imp.session.replace(Some(session.clone()));
        let mut signals = vec![
            self.properties_followed(
                session,
                (POWER_PATH, POWER_INTERFACE),
                Self::published_power,
            ),
            self.properties_followed(
                session,
                (SOUND_PATH, SOUND_INTERFACE),
                Self::published_sound,
            ),
            session.subscribe_to_signal(
                Some(NOTIFICATIONS.word()),
                Some(NOTIFICATIONS.word()),
                Some("StateChanged"),
                Some(NOTIFICATIONS_PATH),
                None,
                gio::DBusSignalFlags::NONE,
                glib::clone!(
                    #[weak(rename_to = model)]
                    self,
                    move |signal| model.told_do_not_disturb(signal.parameters)
                ),
            ),
        ];
        signals.extend(self.holds_followed(session));
        let watches = vec![
            self.watched(
                session,
                SETTINGS_DAEMON.word(),
                Self::read_settings_daemon,
                Self::settings_daemon_gone,
            ),
            self.watched(
                session,
                NOTIFICATIONS.word(),
                |model, bus| {
                    model.imp().notifications.set(true);
                    model.ask_state(bus);
                },
                |model| {
                    model.imp().notifications.set(false);
                    model.forget_do_not_disturb();
                },
            ),
            self.watched(
                session,
                SESSION_MANAGER,
                |model, bus| {
                    model.manager_turned(true);
                    model.refresh();
                    model.read_inhibited(bus);
                    model.read_holders(bus);
                },
                |model| model.manager_turned(false),
            ),
        ];
        let named = |member: &str, told: fn(&Self, &gio::DBusConnection)| {
            let bus = session.clone();
            session.subscribe_to_signal(
                Some(BUS),
                Some(BUS),
                Some(member),
                Some(BUS_PATH),
                Some(SHELL.word()),
                gio::DBusSignalFlags::NONE,
                glib::clone!(
                    #[weak(rename_to = model)]
                    self,
                    move |_| told(&model, &bus)
                ),
            )
        };
        // The shell's name handed over asks the daemon only where its name
        // has an owner: the daemon's coming asks it otherwise, as the watch
        // is told by the bus's `NameOwnerChanged`.
        signals.push(named("NameAcquired", |model, bus| {
            if model.imp().notifications.get() {
                model.ask_state(bus);
            }
        }));
        signals.push(named("NameLost", |model, _| {
            crate::journal::name_not_owned(
                &mut atomos_journal::Process,
                Priority::Warning,
                format_args!("the shell lost {SHELL}: Do Not Disturb is not known"),
            );
            model.forget_do_not_disturb();
        }));
        imp.following.replace(Some(Following {
            watches,
            _signals: signals,
        }));
        self.refresh();
    }

    /// Follows on `session` what holds the session's end off, as GNOME
    /// Shell's end-session dialog follows it: the session manager's
    /// `InhibitedActions` as it changes, and its apps read again whenever
    /// one is added or removed.
    fn holds_followed(&self, session: &gio::DBusConnection) -> Vec<gio::SignalSubscription> {
        let mut signals = vec![session.subscribe_to_signal(
            Some(SESSION_MANAGER),
            Some(PROPERTIES),
            Some("PropertiesChanged"),
            Some(SESSION_MANAGER_PATH),
            Some(SESSION_MANAGER),
            gio::DBusSignalFlags::NONE,
            glib::clone!(
                #[weak(rename_to = model)]
                self,
                move |signal| {
                    let changed = signal
                        .parameters
                        .get::<(String, glib::VariantDict, Vec<String>)>()
                        .and_then(|(_, changed, _)| {
                            changed.lookup::<u32>("InhibitedActions").ok().flatten()
                        });
                    if let Some(actions) = changed {
                        model.set_power(|power| power.told_inhibited(actions));
                    }
                }
            ),
        )];
        for member in ["InhibitorAdded", "InhibitorRemoved"] {
            let bus = session.clone();
            signals.push(session.subscribe_to_signal(
                Some(SESSION_MANAGER),
                Some(SESSION_MANAGER),
                Some(member),
                Some(SESSION_MANAGER_PATH),
                None,
                gio::DBusSignalFlags::NONE,
                glib::clone!(
                    #[weak(rename_to = model)]
                    self,
                    move |_| model.read_holders(&bus)
                ),
            ));
        }
        signals
    }

    /// The settings daemon's `PropertiesChanged` of `interface` at `path`
    /// on `bus`, each taken by `published`; a signal of another shape
    /// publishes nothing.
    fn properties_followed(
        &self,
        bus: &gio::DBusConnection,
        (path, interface): (&str, atomos_namespace::ReverseDomainName),
        published: fn(&Self, &glib::VariantDict),
    ) -> gio::SignalSubscription {
        bus.subscribe_to_signal(
            Some(SETTINGS_DAEMON.word()),
            Some(PROPERTIES),
            Some("PropertiesChanged"),
            Some(path),
            Some(interface.word()),
            gio::DBusSignalFlags::NONE,
            glib::clone!(
                #[weak(rename_to = model)]
                self,
                move |signal| {
                    let changed = signal
                        .parameters
                        .get::<(String, glib::VariantDict, Vec<String>)>()
                        .map_or_else(glib::VariantDict::default, |(_, changed, _)| changed);
                    published(&model, &changed);
                }
            ),
        )
    }

    /// A watch of `name` on `bus`, `appeared` run when it gains an owner
    /// and `vanished` when it loses it.
    fn watched(
        &self,
        bus: &gio::DBusConnection,
        name: &str,
        appeared: fn(&Self, &gio::DBusConnection),
        vanished: fn(&Self),
    ) -> gio::WatcherId {
        gio::bus_watch_name_on_connection(
            bus,
            name,
            gio::BusNameWatcherFlags::NONE,
            glib::clone!(
                #[weak(rename_to = model)]
                self,
                move |bus, _, _| appeared(&model, &bus)
            ),
            glib::clone!(
                #[weak(rename_to = model)]
                self,
                move |_, _| vanished(&model)
            ),
        )
    }

    /// Asks the session manager again, where its name has an owner, what
    /// the power menu may offer: whether the machine may suspend, restart
    /// and power off -- its answer to `CanShutdown` the one that offers the
    /// session's end at all. The menu asks as it opens, as polkit's answers
    /// change without a signal (`ShutdownItem`'s `forceUpdate`).
    pub fn refresh(&self) {
        let imp = self.imp();
        let session = imp.session.borrow().clone();
        if let Some(session) = session.filter(|_| imp.manager.get()) {
            for question in QUESTIONS {
                self.asked_whether(&session, question);
            }
        }
    }

    /// Asks the session manager on `bus` the `question` whether an action
    /// may be taken, and tells the power menu its answer: the availability
    /// it said -- unserved where its reply is of another shape than
    /// gnome-session's --, or what its error says, said to the journal
    /// where it changed the menu: a failure known since the last answer --
    /// each opening asks again -- is no news to fill the journal with.
    fn asked_whether(&self, bus: &gio::DBusConnection, question: Question) {
        let (model, bus) = (self.clone(), bus.clone());
        let turn = self.imp().power.get().turn;
        glib::spawn_future_local(async move {
            let reply = bus
                .call_future(
                    Some(SESSION_MANAGER),
                    SESSION_MANAGER_PATH,
                    SESSION_MANAGER,
                    question.method,
                    None,
                    None,
                    gio::DBusCallFlags::NO_AUTO_START,
                    -1,
                )
                .await;
            let answer = match &reply {
                Ok(reply) => reply
                    .get::<(u32,)>()
                    .map_or(Answer::Unserved, |(said,)| Answer::of_number(said)),
                Err(error) => Answer::of_error(
                    gio::DBusError::remote_error(error)
                        .as_deref()
                        .unwrap_or_default(),
                ),
            };
            let mut changed = false;
            model.set_power(|power| {
                changed = power.heard(turn, |power| (question.told)(power, answer));
            });
            match reply {
                Err(error) if changed => crate::journal::quick_setting_not_answered(
                    &mut atomos_journal::Process,
                    Priority::Warning,
                    format_args!(
                        "{}: {}",
                        question.failed,
                        atomos_desktop_kit::journal::said(&error)
                    ),
                ),
                Ok(reply) if changed && answer == Answer::Unserved => atomos_journal::say(
                    Priority::Warning,
                    &SHELL_POWER_ANSWER_UNREAD,
                    format_args!(
                        "{}: it answered {}, not gnome-session's (u)",
                        question.failed,
                        reply.type_().as_str()
                    ),
                ),
                Ok(_) | Err(_) => {}
            }
        });
    }

    /// The session manager's name gained an owner, where `owned`, or lost
    /// it: nothing it said is known, and an answer still on its way is the
    /// former owner's.
    fn manager_turned(&self, owned: bool) {
        atomos_journal::say(
            Priority::Info,
            &SHELL_SESSION_MANAGER_TURNED,
            format_args!(
                "{}",
                if owned {
                    "the session manager is on the bus: the power menu asks it what it offers"
                } else {
                    "the session manager left the bus: the power menu offers nothing of the \
                     session's end"
                }
            ),
        );
        let imp = self.imp();
        imp.manager.set(owned);
        imp.holders.borrow_mut().forgotten();
        self.set_power(PowerMenu::unanswered);
    }

    /// Reads on `bus` whether an app's work holds the session's end off:
    /// the session manager's `InhibitedActions`, as its name gains an
    /// owner -- each change after it is announced ([`Self::follow`]). Not
    /// read, it is said to the journal, and nothing is known to hold it.
    fn read_inhibited(&self, bus: &gio::DBusConnection) {
        let (model, bus) = (self.clone(), bus.clone());
        let turn = self.imp().power.get().turn;
        glib::spawn_future_local(async move {
            // Unread, what was told stands: a PropertiesChanged heard before
            // this reply failed is newer than nothing.
            if let Some(actions) = inhibited_read(&bus).await {
                model.set_power(|power| {
                    power.heard(turn, |power| power.told_inhibited(actions));
                });
            }
        });
    }

    /// Reads on `bus` the apps whose work holds the session's end off, as
    /// GNOME Shell's end-session dialog reads them: shown where it is the
    /// last reading asked ([`quick_settings::Holders`]).
    fn read_holders(&self, bus: &gio::DBusConnection) {
        let ticket = self.imp().holders.borrow_mut().ask();
        let (model, bus) = (self.clone(), bus.clone());
        glib::spawn_future_local(async move {
            let listed = holders_read(&bus).await;
            if model.imp().holders.borrow_mut().told(ticket, listed) {
                model.shown_again();
            }
        });
    }

    /// Writes the brightness `percent` (decision 0215), as the person drags
    /// the slider: shown at once, and the daemon's echoes of earlier writes
    /// not shown while writes run, which would pull the slider back; the
    /// last one answered, what the daemon said last is shown. Nothing is
    /// written where there is no backlight.
    pub fn ask_brightness(&self, percent: u8) {
        let imp = self.imp();
        let Some(session) = imp.session.borrow().clone() else {
            return;
        };
        let mut slider = imp.slider.get();
        if !slider.write(percent) {
            return;
        }
        imp.slider.set(slider);
        self.shown_again();
        let model = self.clone();
        let value = i32::from(percent).to_variant();
        glib::spawn_future_local(async move {
            let answer = session
                .call_future(
                    Some(SETTINGS_DAEMON.word()),
                    POWER_PATH,
                    PROPERTIES,
                    "Set",
                    Some(&(POWER_INTERFACE.word(), "Brightness", value).to_variant()),
                    None,
                    gio::DBusCallFlags::NO_AUTO_START,
                    -1,
                )
                .await;
            if let Err(error) = &answer {
                crate::journal::quick_setting_not_answered(
                    &mut atomos_journal::Process,
                    Priority::Warning,
                    format_args!(
                        "the settings daemon did not take the brightness: {}",
                        atomos_desktop_kit::journal::said(error)
                    ),
                );
            }
            let imp = model.imp();
            let mut slider = imp.slider.get();
            slider.answered();
            imp.slider.set(slider);
            model.shown_again();
        });
    }

    /// Writes the level of `direction`'s sound, `percent`, as the person
    /// drags its slider, steps it by a key or scrolls over the top bar's
    /// volume: shown at once, and the daemon's echoes of earlier writes not
    /// shown while writes run, as the brightness is written. Nought mutes
    /// the device, any other level unmutes it (the daemon's, as
    /// `StreamSlider._sliderChanged`). Nothing is written where there is no
    /// device.
    pub fn ask_volume(&self, direction: Direction, percent: u8) {
        let imp = self.imp();
        let Some(session) = imp.session.borrow().clone() else {
            return;
        };
        if !imp.sound.borrow_mut().stream_mut(direction).write(percent) {
            return;
        }
        self.shown_again();
        self.write_sound(
            &session,
            format!("{}Volume", direction.word()),
            i32::from(percent).to_variant(),
            "the settings daemon did not take the volume",
            move |model| {
                let mut sound = model.imp().sound.borrow_mut();
                sound.stream_mut(direction).answered_write();
            },
        );
    }

    /// The person presses the icon of `direction`'s slider: its muting
    /// asked the opposite of what is shown, shown at once and as the daemon
    /// announced it once it answers (`icon-clicked`). Unmuting a silent
    /// device raises it first, the daemon's own. Nothing is asked where
    /// there is no device.
    pub fn toggle_muted(&self, direction: Direction) {
        let imp = self.imp();
        let Some(session) = imp.session.borrow().clone() else {
            return;
        };
        let asked = imp.sound.borrow_mut().stream_mut(direction).ask_muted();
        let Some((ticket, on)) = asked else {
            return;
        };
        self.shown_again();
        self.write_sound(
            &session,
            format!("{}Muted", direction.word()),
            on.to_variant(),
            "the settings daemon did not take the muting",
            move |model| {
                let mut sound = model.imp().sound.borrow_mut();
                sound.stream_mut(direction).answered_muted(ticket);
            },
        );
    }

    /// The person chooses the device of `direction` named `name`: the
    /// daemon makes it the default, and announces it.
    pub fn choose_device(&self, direction: Direction, name: &str) {
        if let Some(session) = self.imp().session.borrow().clone() {
            self.write_sound(
                &session,
                direction.word().to_owned(),
                name.to_variant(),
                "the settings daemon did not choose the device",
                |_| {},
            );
        }
    }

    /// A scroll of `dy`, GTK's vertical steps, over the top bar's volume:
    /// the output's level moved by [`quick_settings::SCROLL_STEP`] a step and
    /// written as a drag writes it (`VolumeIndicator._handleScrollEvent`);
    /// nothing where there is no output, or where the level stays.
    pub fn scroll_volume(&self, dy: f64) {
        let level = self.imp().sound.borrow().output.level();
        if let Some(level) = level {
            let reached = quick_settings::scrolled(level, dy);
            if reached != level {
                self.ask_volume(Direction::Output, reached);
            }
        }
    }

    /// The devices of `direction` to choose from, in the server's order:
    /// each a `glib::BoxedAnyObject` of a [`Device`], the list the slider's
    /// menu of devices shows.
    #[must_use]
    pub fn devices(&self, direction: Direction) -> gio::ListStore {
        let imp = self.imp();
        match direction {
            Direction::Output => imp.output_devices.clone(),
            Direction::Input => imp.input_devices.clone(),
        }
    }

    /// Writes the sound's `property` as `value` on `bus`, starting nothing:
    /// `answered` runs as the daemon answers, taken or refused -- what it
    /// took it announced before --; a refusal is said to the journal as
    /// `failed`.
    fn write_sound(
        &self,
        bus: &gio::DBusConnection,
        property: String,
        value: glib::Variant,
        failed: &'static str,
        answered: impl FnOnce(&Self) + 'static,
    ) {
        let (model, bus) = (self.clone(), bus.clone());
        glib::spawn_future_local(async move {
            let answer = bus
                .call_future(
                    Some(SETTINGS_DAEMON.word()),
                    SOUND_PATH,
                    PROPERTIES,
                    "Set",
                    Some(&(SOUND_INTERFACE.word(), property, value).to_variant()),
                    None,
                    gio::DBusCallFlags::NO_AUTO_START,
                    -1,
                )
                .await;
            if let Err(error) = &answer {
                crate::journal::quick_setting_not_answered(
                    &mut atomos_journal::Process,
                    Priority::Warning,
                    format_args!("{failed}: {}", atomos_desktop_kit::journal::said(error)),
                );
            }
            answered(&model);
            model.shown_again();
        });
    }

    /// Steps the brightness by one of the daemon's steps, up or down, as
    /// its keys do (`StepUp`, `StepDown`): the slider moves as the daemon
    /// announces the brightness reached, as it announces every change.
    pub fn step_brightness(&self, up: bool) {
        if let Some(session) = self.imp().session.borrow().clone() {
            let method = if up { "StepUp" } else { "StepDown" };
            self.asked(
                &session,
                (
                    SETTINGS_DAEMON.word(),
                    POWER_PATH,
                    POWER_INTERFACE.word(),
                    method,
                ),
                None,
                "the settings daemon did not step the brightness",
                nothing_to_show,
            );
        }
    }

    /// The person asks for Do Not Disturb `on`: shown at once, asked of the
    /// notification daemon, and shown as it was again where the daemon
    /// refuses.
    pub(crate) fn ask_do_not_disturb(&self, on: bool) {
        let imp = self.imp();
        let mut toggle = imp.toggle.get();
        // Asked for what it shows already -- a binding handing the value
        // back -- nothing is asked.
        let Some(ticket) = toggle.ask(on) else {
            return;
        };
        imp.toggle.set(toggle);
        self.shown_again();
        let Some(session) = imp.session.borrow().clone() else {
            self.answered_do_not_disturb(ticket, on, false);
            return;
        };
        let (model, call) = (self.clone(), session.clone());
        glib::spawn_future_local(async move {
            let answer = call
                .call_future(
                    Some(NOTIFICATIONS.word()),
                    NOTIFICATIONS_PATH,
                    NOTIFICATIONS.word(),
                    "SetDoNotDisturb",
                    Some(&(on,).to_variant()),
                    None,
                    gio::DBusCallFlags::NO_AUTO_START,
                    -1,
                )
                .await;
            if let Err(error) = &answer {
                crate::journal::quick_setting_not_answered(
                    &mut atomos_journal::Process,
                    Priority::Warning,
                    format_args!(
                        "the notification daemon did not take Do Not Disturb: {}",
                        atomos_desktop_kit::journal::said(error)
                    ),
                );
            }
            model.answered_do_not_disturb(ticket, on, answer.is_ok());
        });
    }

    /// The application keeping awake is held in: the top bar's, whose
    /// system area shows it. A keeping awake held in another application is
    /// let go; the same application named again keeps what it holds.
    pub fn set_application(&self, application: &impl IsA<gtk::Application>) {
        let application = application.upcast_ref::<gtk::Application>();
        let imp = self.imp();
        if imp.application.upgrade().as_ref() == Some(application) {
            return;
        }
        self.ask_keep_awake(false);
        imp.application.set(Some(application));
    }

    /// Keeps the machine awake where `on`, or lets it sleep: on, the
    /// session is asked to hold the screen's blanking and the machine's
    /// sleep off, saying why in the person's language, in the application
    /// [`Self::set_application`] named and with no window -- the person's
    /// choice is the session's, not a window's --; off, that is let go.
    /// Without a registered application -- none named, gone, or one GTK
    /// has no session for -- nothing is held and it stays off, said to the
    /// journal.
    pub fn ask_keep_awake(&self, on: bool) {
        let imp = self.imp();
        if imp.awake.borrow().is_some() == on {
            return;
        }
        if on {
            let registered = imp
                .application
                .upgrade()
                .filter(gio::prelude::ApplicationExt::is_registered);
            let Some(application) = registered else {
                atomos_journal::say(
                    Priority::Warning,
                    &SHELL_KEEP_AWAKE_NOT_HELD,
                    "keeping awake was asked with no registered application to hold it in: \
                     nothing is held",
                );
                return;
            };
            let why = filled(
                &messages::text(&messages::KEPT_AWAKE),
                &[messages::text(&messages::SYSTEM)],
            );
            let held = Inhibitor::hold(&application, None::<&gtk::Window>, Reason::KeptAwake, &why);
            imp.awake.replace(Some(held));
        } else {
            drop(imp.awake.take());
        }
        self.notify_keep_awake();
    }

    /// The session bus, once reached: the one apps are started over.
    #[must_use]
    pub fn session(&self) -> Option<gio::DBusConnection> {
        self.imp().session.borrow().clone()
    }

    /// Takes `action` of the power menu, by its owner, the session manager:
    /// a log out in gnome-session's `no confirmation` mode, at once where
    /// nothing holds the session's end off (the owner, D-20261227-1526-19).
    /// An action not offered -- which it never is without the session
    /// manager, nor where it could not say, nor where it would not be
    /// carried out -- is not taken (`SystemActions.activate*`). A refusal
    /// is said to the journal and under the action's entry: what holds the
    /// session's end off read again first, as a hold missed -- made before
    /// the shell listened, or its announcement lost -- is why the session
    /// manager refused, and the entry says the hold, not a refusal in
    /// another's words.
    pub fn act(&self, action: Action) {
        let imp = self.imp();
        let (method, arguments) = match action {
            Action::Suspend => ("Suspend", None),
            Action::Restart => ("Reboot", None),
            Action::PowerOff => ("Shutdown", None),
            Action::LogOut => ("Logout", Some((1_u32,).to_variant())),
        };
        let session = imp.session.borrow().clone();
        let Some(bus) = session.filter(|_| imp.power.get().offers(action)) else {
            return;
        };
        self.set_power(|power| power.chosen(action));
        let (model, turn) = (self.clone(), imp.power.get().turn);
        glib::spawn_future_local(async move {
            let answer = bus
                .call_future(
                    Some(SESSION_MANAGER),
                    SESSION_MANAGER_PATH,
                    SESSION_MANAGER,
                    method,
                    arguments.as_ref(),
                    None,
                    gio::DBusCallFlags::NO_AUTO_START,
                    -1,
                )
                .await;
            if let Err(error) = answer {
                crate::journal::quick_setting_not_answered(
                    &mut atomos_journal::Process,
                    Priority::Warning,
                    format_args!(
                        "{}: {}",
                        "the power menu's action was refused",
                        atomos_desktop_kit::journal::said(&error)
                    ),
                );
                let name = gio::DBusError::remote_error(&error).unwrap_or_default();
                // Told at once: a change announced after this reply, while
                // the holders are read, is newer, and stands.
                if let Some(actions) = inhibited_read(&bus).await {
                    model.set_power(|power| {
                        power.heard(turn, |power| power.told_inhibited(actions));
                    });
                }
                let ticket = model.imp().holders.borrow_mut().ask();
                let listed = holders_read(&bus).await;
                model.imp().holders.borrow_mut().told(ticket, listed);
                model.set_power(|power| {
                    power.heard(turn, |power| power.refused(action, &name));
                });
            }
        });
    }

    /// Calls `call` -- name, object, interface, method -- on `bus` with
    /// `arguments`, starting nothing: `answered` takes the reply; a failure
    /// is said to the journal as `failed`, with its cause. The answer is a
    /// function, not a closure holding anything: one function asks every
    /// call.
    fn asked(
        &self,
        bus: &gio::DBusConnection,
        call: (&'static str, &'static str, &'static str, &'static str),
        arguments: Option<glib::Variant>,
        failed: &'static str,
        answered: fn(&Self, &glib::Variant),
    ) {
        // The model is held until the answer: it lives as long as the
        // shell's state does, and an answer is never lost.
        let (model, bus) = (self.clone(), bus.clone());
        let (name, path, interface, method) = call;
        glib::spawn_future_local(async move {
            let answer = bus
                .call_future(
                    Some(name),
                    path,
                    interface,
                    method,
                    arguments.as_ref(),
                    None,
                    gio::DBusCallFlags::NO_AUTO_START,
                    -1,
                )
                .await;
            match answer {
                Ok(reply) => answered(&model, &reply),
                Err(error) => crate::journal::quick_setting_not_answered(
                    &mut atomos_journal::Process,
                    Priority::Warning,
                    format_args!("{failed}: {}", atomos_desktop_kit::journal::said(&error)),
                ),
            }
        });
    }

    /// Reads the settings daemon's objects whole, on `bus`, as its name
    /// gains an owner: the power and the sound.
    fn read_settings_daemon(&self, bus: &gio::DBusConnection) {
        self.read_power(bus);
        self.read_sound(bus);
    }

    /// The settings daemon left the bus: neither its power nor its sound
    /// known.
    fn settings_daemon_gone(&self) {
        self.power_gone();
        self.sound_gone();
    }

    /// Reads the settings daemon's properties of power whole, on `bus`.
    fn read_power(&self, bus: &gio::DBusConnection) {
        self.asked(
            bus,
            (SETTINGS_DAEMON.word(), POWER_PATH, PROPERTIES, "GetAll"),
            Some((POWER_INTERFACE.word(),).to_variant()),
            "the settings daemon's properties could not be read",
            |model, answer| {
                // An answer of another shape publishes nothing.
                let all = answer
                    .get::<(glib::VariantDict,)>()
                    .map_or_else(glib::VariantDict::default, |(all,)| all);
                model.published_power(&all);
            },
        );
    }

    /// Takes what the settings daemon published of power: `changed`, its
    /// properties by name; one not named keeps its value.
    fn published_power(&self, changed: &glib::VariantDict) {
        let imp = self.imp();
        if let Some(brightness) = changed.lookup::<i32>("Brightness").ok().flatten() {
            let mut slider = imp.slider.get();
            slider.told(quick_settings::percent(brightness));
            imp.slider.set(slider);
            self.shown_again();
        }
        if let Some(battery) = changed.lookup::<i32>("Battery").ok().flatten() {
            self.set_battery(battery, imp.charging.get());
        }
        if let Some(charging) = changed.lookup::<bool>("Charging").ok().flatten() {
            self.set_battery(imp.battery.get(), charging);
        }
    }

    /// Reads the settings daemon's properties of the sound whole, on
    /// `bus`.
    fn read_sound(&self, bus: &gio::DBusConnection) {
        self.asked(
            bus,
            (SETTINGS_DAEMON.word(), SOUND_PATH, PROPERTIES, "GetAll"),
            Some((SOUND_INTERFACE.word(),).to_variant()),
            "the settings daemon's sound could not be read",
            |model, answer| {
                // An answer of another shape publishes nothing.
                let all = answer
                    .get::<(glib::VariantDict,)>()
                    .map_or_else(glib::VariantDict::default, |(all,)| all);
                model.published_sound(&all);
            },
        );
    }

    /// Takes what the settings daemon published of the sound: `changed`,
    /// its properties by name; one not named, or of another type than its
    /// interface's, keeps its value.
    fn published_sound(&self, changed: &glib::VariantDict) {
        let imp = self.imp();
        let bool_of = |name: &str| changed.lookup::<bool>(name).ok().flatten();
        {
            let mut sound = imp.sound.borrow_mut();
            for direction in Direction::ALL {
                let word = direction.word();
                let stream = sound.stream_mut(direction);
                if let Some(volume) = changed
                    .lookup::<i32>(&format!("{word}Volume"))
                    .ok()
                    .flatten()
                {
                    stream.told_volume(volume);
                }
                if let Some(muted) = bool_of(&format!("{word}Muted")) {
                    stream.told_muted(muted);
                }
                if let Some(device) = changed.lookup::<String>(word).ok().flatten() {
                    stream.told_device(&device);
                }
                if let Some(devices) = changed
                    .lookup::<Vec<(String, String)>>(&format!("{word}s"))
                    .ok()
                    .flatten()
                {
                    stream.told_devices(
                        devices
                            .into_iter()
                            .map(|(name, description)| Device { name, description })
                            .collect(),
                    );
                }
            }
            if let Some(headphones) = bool_of("OutputHeadphones") {
                sound.headphones = headphones;
            }
            if let Some(recording) = bool_of("Recording") {
                sound.recording = recording;
            }
        }
        self.listed();
        self.shown_again();
    }

    /// The settings daemon left: nothing of the sound known.
    fn sound_gone(&self) {
        self.imp().sound.borrow_mut().forgotten();
        self.listed();
        self.shown_again();
    }

    /// Each direction's list of devices made again where it is not the
    /// daemon's any more.
    fn listed(&self) {
        let imp = self.imp();
        let sound = imp.sound.borrow().clone();
        for direction in Direction::ALL {
            let store = self.devices(direction);
            let held: Vec<Device> = store
                .iter::<glib::BoxedAnyObject>()
                .filter_map(Result::ok)
                .filter_map(|item| {
                    item.try_borrow::<Device>()
                        .ok()
                        .map(|device| Device::clone(&device))
                })
                .collect();
            let devices = sound.stream(direction).devices();
            if held != devices {
                let items: Vec<glib::BoxedAnyObject> = devices
                    .iter()
                    .cloned()
                    .map(glib::BoxedAnyObject::new)
                    .collect();
                store.splice(0, store.n_items(), &items);
            }
        }
    }

    /// The settings daemon left the bus: no backlight and no battery known.
    fn power_gone(&self) {
        let imp = self.imp();
        let mut slider = imp.slider.get();
        slider.told(None);
        imp.slider.set(slider);
        self.set_battery(-1, false);
    }

    /// The battery's charge the daemon says, -1 for none and for anything
    /// else outside 0 to 100, and whether it is being charged.
    fn set_battery(&self, published: i32, charging: bool) {
        let imp = self.imp();
        let battery = quick_settings::percent(published).map_or(-1, i32::from);
        if imp.battery.replace(battery) != battery {
            self.notify_battery();
        }
        if imp.charging.replace(charging) != charging {
            self.notify_charging();
        }
        self.shown_again();
    }

    /// Asks the notification daemon its state on `bus`, where the shell
    /// owns its name.
    fn ask_state(&self, bus: &gio::DBusConnection) {
        self.asked(
            bus,
            (
                NOTIFICATIONS.word(),
                NOTIFICATIONS_PATH,
                NOTIFICATIONS.word(),
                "State",
            ),
            None,
            "the notification daemon's state could not be read",
            Self::told_do_not_disturb,
        );
    }

    /// The notification daemon says its state, `said`: Do Not Disturb and
    /// the unread count (`(bu)`), Do Not Disturb not known where it is of
    /// another shape.
    fn told_do_not_disturb(&self, said: &glib::Variant) {
        let imp = self.imp();
        let mut toggle = imp.toggle.get();
        toggle.told(said.get::<(bool, u32)>().map(|(on, _unread)| on));
        imp.toggle.set(toggle);
        self.shown_again();
    }

    /// The notification daemon answered the asking of `ticket` for `on`:
    /// `done` or not.
    fn answered_do_not_disturb(&self, ticket: u32, on: bool, done: bool) {
        let imp = self.imp();
        let mut toggle = imp.toggle.get();
        toggle.answered(ticket, on, done);
        imp.toggle.set(toggle);
        self.shown_again();
    }

    /// The notification daemon left, or the shell lost its name: nothing
    /// is known of Do Not Disturb.
    fn forget_do_not_disturb(&self) {
        let imp = self.imp();
        let mut toggle = imp.toggle.get();
        toggle.forgotten();
        imp.toggle.set(toggle);
        self.shown_again();
    }

    /// Changes what the power menu's owners said by `change`, and what is
    /// shown of it.
    fn set_power(&self, change: impl FnOnce(&mut quick_settings::PowerMenu)) {
        let imp = self.imp();
        let mut power = imp.power.get();
        change(&mut power);
        imp.power.set(power);
        self.shown_again();
    }

    /// Every property made of what the owners said, made again, and each
    /// that changed notified.
    fn shown_again(&self) {
        let imp = self.imp();
        let level = imp.slider.get().shown();
        let brightness = level.map_or(-1, i32::from);
        if imp.brightness.replace(brightness) != brightness {
            self.notify_brightness();
        }
        if imp.backlight.replace(level.is_some()) != level.is_some() {
            self.notify_backlight();
        }
        let battery = quick_settings::percent(imp.battery.get());
        let charging = imp.charging.get();
        let icon = quick_settings::power_icon(battery, charging);
        if *imp.power_icon.borrow() != icon {
            imp.power_icon.replace(icon);
            self.notify_power_icon();
        }
        // The charge by the one writer of a share (§5d rule 55), as
        // Settings' Power page writes it.
        let percentage = battery.map_or_else(String::new, |percent| {
            Share::whole(f64::from(percent)).written(&numbers::notation())
        });
        if *imp.percentage.borrow() != percentage {
            imp.percentage.replace(percentage);
            self.notify_percentage();
        }
        if imp.battery_shown.replace(battery.is_some()) != battery.is_some() {
            self.notify_battery_shown();
        }
        let shown = imp.show_percentage.get() && battery.is_some();
        if imp.percentage_shown.replace(shown) != shown {
            self.notify_percentage_shown();
        }
        let toggle = imp.toggle.get();
        if imp.do_not_disturb.replace(toggle.shown()) != toggle.shown() {
            self.notify_do_not_disturb();
        }
        if imp.notifications_reached.replace(toggle.known()) != toggle.known() {
            self.notify_notifications_reached();
        }
        let power = imp.power.get();
        for (cell, action, notify) in [
            (
                &imp.can_suspend,
                Action::Suspend,
                Self::notify_can_suspend as fn(&Self),
            ),
            (&imp.can_restart, Action::Restart, Self::notify_can_restart),
            (
                &imp.can_power_off,
                Action::PowerOff,
                Self::notify_can_power_off,
            ),
            (&imp.can_log_out, Action::LogOut, Self::notify_can_log_out),
        ] {
            if cell.replace(power.offers(action)) != power.offers(action) {
                notify(self);
            }
        }
        let holders = imp.holders.borrow().listed().to_vec();
        for (action, shown, hindrance) in [
            (
                Action::Suspend,
                (&imp.suspend_shown, Self::notify_suspend_shown as fn(&Self)),
                (
                    &imp.suspend_hindrance,
                    Self::notify_suspend_hindrance as fn(&Self),
                ),
            ),
            (
                Action::Restart,
                (&imp.restart_shown, Self::notify_restart_shown),
                (&imp.restart_hindrance, Self::notify_restart_hindrance),
            ),
            (
                Action::PowerOff,
                (&imp.power_off_shown, Self::notify_power_off_shown),
                (&imp.power_off_hindrance, Self::notify_power_off_hindrance),
            ),
            (
                Action::LogOut,
                (&imp.log_out_shown, Self::notify_log_out_shown),
                (&imp.log_out_hindrance, Self::notify_log_out_hindrance),
            ),
        ] {
            self.updated(shown, power.shows(action));
            let why = power.reason(action).map(|reason| match reason {
                quick_settings::Reason::Said(hindrance) => {
                    messages::text(&messages::hindrance(hindrance))
                }
                quick_settings::Reason::Held => messages::held(&holders, messages::counted),
            });
            self.updated_text(hindrance, why.as_deref().unwrap_or_default());
        }
        if imp.power_menu_shown.replace(power.shown()) != power.shown() {
            self.notify_power_menu_shown();
        }
        self.sound_shown_again();
    }

    /// Every property of the sound made again from what the daemon said
    /// and the person asked, and each that changed notified.
    fn sound_shown_again(&self) {
        let imp = self.imp();
        let sound = imp.sound.borrow().clone();
        for direction in Direction::ALL {
            let stream = sound.stream(direction);
            let (volume, muted, shown, menu_enabled, icon, device) = match direction {
                Direction::Output => (
                    (&imp.output_volume, Self::notify_output_volume as fn(&Self)),
                    (&imp.output_muted, Self::notify_output_muted as fn(&Self)),
                    (&imp.output_shown, Self::notify_output_shown as fn(&Self)),
                    (
                        &imp.output_menu_enabled,
                        Self::notify_output_menu_enabled as fn(&Self),
                    ),
                    (&imp.output_icon, Self::notify_output_icon as fn(&Self)),
                    (&imp.output_device, Self::notify_output_device as fn(&Self)),
                ),
                Direction::Input => (
                    (&imp.input_volume, Self::notify_input_volume as fn(&Self)),
                    (&imp.input_muted, Self::notify_input_muted as fn(&Self)),
                    (&imp.input_shown, Self::notify_input_shown as fn(&Self)),
                    (
                        &imp.input_menu_enabled,
                        Self::notify_input_menu_enabled as fn(&Self),
                    ),
                    (&imp.input_icon, Self::notify_input_icon as fn(&Self)),
                    (&imp.input_device, Self::notify_input_device as fn(&Self)),
                ),
            };
            self.updated(volume, stream.level().map_or(-1, i32::from));
            self.updated(muted, stream.muted());
            self.updated(shown, sound.shown(direction));
            self.updated(menu_enabled, stream.menu_enabled());
            self.updated_text(icon, sound.slider_icon(direction));
            self.updated_text(device, stream.device());
        }
        self.updated_text(
            (&imp.volume_icon, Self::notify_volume_icon),
            sound.indicator().unwrap_or_default(),
        );
        let shown = sound.indicator().is_some();
        self.updated((&imp.volume_shown, Self::notify_volume_shown), shown);
    }

    /// `cell` set to `value`, its property notified where it changed.
    fn updated<T: Copy + PartialEq>(&self, (cell, notify): (&Cell<T>, fn(&Self)), value: T) {
        if cell.replace(value) != value {
            notify(self);
        }
    }

    /// `cell` set to the text `value`, its property notified where it
    /// changed.
    fn updated_text(&self, (cell, notify): (&RefCell<String>, fn(&Self)), value: &str) {
        if *cell.borrow() != value {
            value.clone_into(&mut cell.borrow_mut());
            notify(self);
        }
    }
}

/// A call whose reply carries nothing to show was answered: what it
/// changed, its owner announces.
const fn nothing_to_show(_model: &QuickSettings, _reply: &glib::Variant) {}

/// One of the session manager's questions whether an action may be taken.
#[derive(Debug, Clone, Copy)]
struct Question {
    /// Its method.
    method: &'static str,
    /// What the journal says where it could not be answered.
    failed: &'static str,
    /// How the power menu takes its answer.
    told: fn(&mut PowerMenu, Answer),
}

/// The session manager's questions whether the power menu's actions may be
/// taken, each asked as the menu opens and its owner comes.
const QUESTIONS: [Question; 3] = [
    Question {
        method: "CanSuspend",
        failed: "the session manager could not say whether the machine may suspend",
        told: |power, answer| power.suspend = answer,
    },
    Question {
        method: "CanReboot",
        failed: "the session manager could not say whether the machine may restart",
        told: |power, answer| power.restart = answer,
    },
    Question {
        method: "CanShutdown",
        failed: "the session manager could not say whether the machine may power off",
        told: PowerMenu::told_power_off,
    },
];

/// The apps whose work holds the session's end off, read of the session
/// manager on `bus` as GNOME Shell's end-session dialog reads them: each
/// inhibitor's flags, app and reason, those that hold the end kept, each
/// app by its name as the dock shows it -- its desktop entry's, the
/// identifier where it has none. An inhibitor gone while it is read is left
/// out: its removal is announced, and read again. Where the list itself
/// cannot be read, that is said to the journal, and no app is named.
async fn holders_read(bus: &gio::DBusConnection) -> Vec<Holder> {
    let asked = |path: String, interface: &'static str, method: &'static str| {
        bus.call_future(
            Some(SESSION_MANAGER),
            &path,
            interface,
            method,
            None,
            None,
            gio::DBusCallFlags::NO_AUTO_START,
            -1,
        )
    };
    let paths = asked(
        SESSION_MANAGER_PATH.to_owned(),
        SESSION_MANAGER,
        "GetInhibitors",
    )
    .await
    .inspect_err(|error| {
        crate::journal::quick_setting_not_answered(
            &mut atomos_journal::Process,
            Priority::Warning,
            format_args!(
                "{}: {}",
                "the session manager did not list what holds the session's end off",
                atomos_desktop_kit::journal::said(error)
            ),
        );
    })
    .ok()
    .and_then(|reply| reply.get::<(Vec<glib::variant::ObjectPath>,)>())
    .map_or_else(Vec::new, |(paths,)| paths);
    let mut listed = Vec::new();
    for path in paths {
        let flags = asked(path.to_string(), INHIBITOR, "GetFlags").await;
        let application = asked(path.to_string(), INHIBITOR, "GetAppId").await;
        let reason = asked(path.to_string(), INHIBITOR, "GetReason").await;
        let read = (
            flags.ok().and_then(|reply| reply.get::<(u32,)>()),
            application.ok().and_then(|reply| reply.get::<(String,)>()),
            reason.ok().and_then(|reply| reply.get::<(String,)>()),
        );
        if let (Some((flags,)), Some((application,)), Some((reason,))) = read
            && holds_the_end(flags)
        {
            listed.push(Holder {
                name: app_name(&application),
                reason,
            });
        }
    }
    listed
}

/// The session manager's `InhibitedActions` on `bus`: what holds the
/// session's end off. Not read, that is said to the journal, and nothing
/// is known.
async fn inhibited_read(bus: &gio::DBusConnection) -> Option<u32> {
    let reply = bus
        .call_future(
            Some(SESSION_MANAGER),
            SESSION_MANAGER_PATH,
            PROPERTIES,
            "Get",
            Some(&(SESSION_MANAGER, "InhibitedActions").to_variant()),
            None,
            gio::DBusCallFlags::NO_AUTO_START,
            -1,
        )
        .await
        .inspect_err(|error| {
            crate::journal::quick_setting_not_answered(
                &mut atomos_journal::Process,
                Priority::Warning,
                format_args!(
                    "{}: {}",
                    "the session manager did not say what holds the session's end off",
                    atomos_desktop_kit::journal::said(error)
                ),
            );
        })
        .ok()?;
    reply
        .get::<(glib::Variant,)>()
        .and_then(|(value,)| value.get::<u32>())
}

/// The name of the app `application` -- its identifier -- as the dock shows
/// it: its desktop entry's, read as the dock reads it; the identifier where
/// it has none.
fn app_name(application: &str) -> String {
    gio_unix::DesktopAppInfo::new(&format!("{application}.desktop"))
        .map_or_else(|| application.to_owned(), |info| info.name().into())
}

#[cfg(test)]
mod tests {
    use super::{
        NOTIFICATIONS, NOTIFICATIONS_PATH, POWER_INTERFACE, POWER_PATH, SETTINGS_DAEMON, SHELL,
        SOUND_INTERFACE, SOUND_PATH,
    };

    #[test]
    fn the_names_are_the_daemons_own() {
        // Technique: oracle comparison. Oracle: the daemons' crates, which
        // serve these names -- the shell holds its own copies, depending on
        // no daemon (CONTRIBUTING §5).
        assert_eq!(SETTINGS_DAEMON, atomos_settingsd::interface::NAME);
        assert_eq!(POWER_PATH, atomos_settingsd::interface::PATH);
        assert_eq!(POWER_INTERFACE, atomos_settingsd::interface::INTERFACE);
        assert_eq!(SOUND_PATH, atomos_settingsd::sound::object::PATH);
        assert_eq!(SOUND_INTERFACE, atomos_settingsd::sound::object::INTERFACE);
        assert_eq!(NOTIFICATIONS, atomos_notifications::service::INTERFACE);
        assert_eq!(NOTIFICATIONS_PATH, atomos_notifications::service::PATH);
        assert_eq!(SHELL, atomos_notifications::service::SHELL);
    }
}
