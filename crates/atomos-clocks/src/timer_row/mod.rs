// SPDX-License-Identifier: GPL-3.0-or-later

//! A row of the timers: the countdown, the title -- an entry while the
//! timer is stopped, a label otherwise -- and Start or Pause, Reset and
//! Delete (GNOME Clocks 51.0's `Timer.Row`, `src/timer-row.vala`,
//! `data/ui/timer-row.ui`).
//!
//! Start, Pause and Reset are the row's actions on its timer, Delete the
//! face's `timer.remove` with the timer's identifier; the icon buttons,
//! which upstream named by their tooltips alone, have accessible names
//! (F28). A paused countdown blinks; the blink follows the timer's state,
//! so it goes on when the list sorts the row elsewhere (F24). The row tells
//! its timer while it is shown, so that the countdown is redrawn every
//! second then and not otherwise (F8).

mod imp;

use adw::prelude::*;
use glib::subclass::prelude::*;

use crate::timer_item::TimerItem;

glib::wrapper! {
    /// A row of the timers.
    pub struct TimerRow(ObjectSubclass<imp::TimerRow>)
        @extends gtk::ListBoxRow, gtk::Widget,
        @implements gtk::Accessible, gtk::Actionable, gtk::Buildable, gtk::ConstraintTarget;
}

/// The blink's span: 0 to 1 dimmed, 1 to 2 in the accent.
const BLINK_TO: f64 = 2.0;

/// The blink's period, in milliseconds.
const BLINK_MILLISECONDS: u32 = 2000;

impl TimerRow {
    /// The row of a timer.
    #[must_use]
    pub fn new(item: &TimerItem) -> Self {
        glib::Object::builder().property("item", item).build()
    }

    /// Binds the title, the delete button and the blink to the timer, and
    /// follows its state.
    fn bind(&self) {
        let imp = self.imp();
        let item = self.item();
        // The countdown reads hours, minutes and seconds left to right in
        // every language.
        imp.countdown_label.set_direction(gtk::TextDirection::Ltr);
        // Bound here, not in the template: a template's bindings read the
        // row's timer before the row's properties are set.
        item.bind_property("countdown", &*imp.countdown_label, "label")
            .sync_create()
            .build();
        item.bind_property("name", &*imp.timer_name, "label")
            .sync_create()
            .build();
        item.bind_property("name", &*imp.title, "text")
            .bidirectional()
            .sync_create()
            .build();
        imp.delete_button
            .set_action_target_value(Some(&item.identifier().to_variant()));
        for property in ["running", "paused", "stopped", "name"] {
            item.connect_notify_local(
                Some(property),
                glib::clone!(
                    #[weak(rename_to = row)]
                    self,
                    move |_, _| row.show()
                ),
            );
        }
        self.show();
    }

    /// Shows the timer's state: the stacks, the title and the blink
    /// (`update_state`).
    //
    // A mirror, not a binding: which page a stack shows, the countdown's
    // style classes and the animation follow the state through several
    // widgets at once (R4.5).
    fn show(&self) {
        let imp = self.imp();
        let item = self.item();
        let named = !item.name().is_empty();
        let (delete, reveal, name, reset, start) = if item.running() {
            ("empty", named, "display", "empty", "pause")
        } else if item.paused() {
            ("button", named, "display", "button", "start")
        } else {
            ("button", true, "edit", "empty", "start")
        };
        imp.delete_stack.set_visible_child_name(delete);
        imp.name_revealer.set_reveal_child(reveal);
        imp.name_stack.set_visible_child_name(name);
        imp.reset_stack.set_visible_child_name(reset);
        imp.start_stack.set_visible_child_name(start);
        // A blink stopped is reset, which dims the countdown; the state
        // lights it after.
        if item.paused() {
            self.blink().play();
        } else {
            self.blink().reset();
            self.light(item.running());
        }
    }

    /// The blink of a paused countdown: dimmed and lit by turns, every
    /// second, for as long as it plays (a repeat count of 0).
    fn blink(&self) -> &adw::TimedAnimation {
        self.imp().blink.get_or_init(|| {
            let target = adw::CallbackAnimationTarget::new(glib::clone!(
                #[weak(rename_to = row)]
                self,
                move |value| row.light(value >= 1.0)
            ));
            let blink = adw::TimedAnimation::new(self, 0.0, BLINK_TO, BLINK_MILLISECONDS, target);
            blink.set_repeat_count(0);
            blink.set_easing(adw::Easing::Linear);
            blink
        })
    }

    /// Lights the countdown in the accent, or dims it.
    fn light(&self, lit: bool) {
        let label = &self.imp().countdown_label;
        let (on, off) = if lit {
            ("accent", "dimmed")
        } else {
            ("dimmed", "accent")
        };
        label.add_css_class(on);
        label.remove_css_class(off);
    }

    /// Whether the countdown blinks.
    #[must_use]
    pub fn is_blinking(&self) -> bool {
        self.blink().state() == adw::AnimationState::Playing
    }
}
