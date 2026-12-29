// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-clocks`: `src/alarm-ringing-panel.vala`, `data/ui/alarm-ringing-panel.ui`;
//! ported to Rust, the page dismissed however its alarm stops ringing.
//!
//! The page shown while an alarm rings: its time and name, large, and
//! Stop and Snooze (GNOME Clocks' `Alarm.RingingPanel`,
//! `src/alarm-ringing-panel.vala`, `data/ui/alarm-ringing-panel.ui`).
//!
//! The buttons are the application's `app.stop-alarm` and
//! `app.snooze-alarm`, as the notification's, with the alarm's
//! identifier. The page says `dismiss` as soon as the alarm stops ringing,
//! however that comes -- answered here or in the notification, missed,
//! switched off or removed (F15: upstream's page stayed with dead buttons
//! after its alarm was removed). The time shown is the alarm's set time,
//! as upstream's, also when it rings again after a snooze.

mod imp;

use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::prelude::*;

use crate::alarm_item::AlarmItem;

glib::wrapper! {
    /// The page shown while an alarm rings.
    pub struct RingingPanel(ObjectSubclass<imp::RingingPanel>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl RingingPanel {
    /// The signals of the shown alarm the page follows: its ringing.
    fn signals(&self) -> &glib::SignalGroup {
        self.imp().signals.get_or_init(|| self.followed())
    }

    /// A group that follows an alarm's ringing.
    fn followed(&self) -> glib::SignalGroup {
        let signals = glib::SignalGroup::new::<AlarmItem>();
        signals.connect_notify_local(
            Some("ringing"),
            glib::clone!(
                #[weak(rename_to = panel)]
                self,
                move |item, _| {
                    if let Some(item) = item.downcast_ref::<AlarmItem>()
                        && !item.ringing()
                    {
                        panel.emit_by_name::<()>("dismiss", &[]);
                    }
                }
            ),
        );
        signals
    }

    /// Points the buttons and the followed signals at the shown alarm.
    fn follow(&self) {
        let imp = self.imp();
        let item = self.item();
        let target = item.as_ref().map(|item| item.identifier().to_variant());
        point(&imp.stop_button, "app.stop-alarm", target.as_ref());
        point(&imp.snooze_button, "app.snooze-alarm", target.as_ref());
        self.signals().set_target(item.as_ref());
    }

    /// Calls `then` when the alarm shown stops ringing.
    pub fn connect_dismiss<F: Fn(&Self) + 'static>(&self, then: F) -> glib::SignalHandlerId {
        self.connect_closure(
            "dismiss",
            false,
            glib::closure_local!(move |panel: &Self| then(panel)),
        )
    }
}

/// Points a button at an action with a target, or at nothing without one:
/// a button acts only with an alarm to act on. The target is set before
/// the name, and the name cleared before the target, so that the button
/// never names an action of a parameter without one.
fn point(button: &gtk::Button, action: &str, target: Option<&glib::Variant>) {
    if target.is_some() {
        button.set_action_target_value(target);
        button.set_action_name(Some(action));
    } else {
        button.set_action_name(None);
        button.set_action_target_value(None);
    }
}
