// SPDX-License-Identifier: GPL-3.0-or-later

//! A row of the timers (GNOME Clocks 51.0's `Timer.Row`,
//! `src/timer-row.vala`, `data/ui/timer-row.ui`), in the one shape of the
//! four lists (decision 0267, [`crate::overview`]): the timer's name in its
//! colour beside its swatch, the countdown and, under it, the whole
//! duration, and beside the row Reset while it is paused, Start or Pause, and
//! Delete. Upstream put the controls under the countdown and the title in
//! an entry of the row; the title and the colour are the dialog's now,
//! which activating the row opens.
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
use atomos_clocks_model::colour::Colour;
use glib::subclass::prelude::*;

use crate::colour;
use crate::messages;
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

    /// Binds the countdown, the delete button and the blink to the timer,
    /// and follows its state, its name and its colour.
    fn bind(&self) {
        let imp = self.imp();
        let item = self.item();
        // The countdown reads hours, minutes and seconds left to right in
        // every language.
        imp.countdown_label.set_direction(gtk::TextDirection::Ltr);
        imp.duration_label.set_direction(gtk::TextDirection::Ltr);
        // Bound here, not in the template: a template's bindings read the
        // row's timer before the row's properties are set.
        item.bind_property("countdown", &*imp.countdown_label, "label")
            .sync_create()
            .build();
        item.bind_property("duration-label", &*imp.duration_label, "label")
            .sync_create()
            .build();
        imp.delete_button
            .set_action_target_value(Some(&item.identifier().to_variant()));
        for property in ["running", "paused", "stopped", "name", "colour"] {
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

    /// Shows the timer: its title and colour, Reset and Start or Pause, and
    /// the blink (`update_state`).
    //
    // A mirror, not a binding: which page a stack shows, the countdown's
    // style classes, the colour's and the animation follow the state through
    // several widgets at once (R4.5).
    fn show(&self) {
        let imp = self.imp();
        let item = self.item();
        let name = item.name();
        let title = if name.is_empty() {
            messages::translated(messages::TIMER)
        } else {
            name
        };
        imp.timer_name.set_label(&title);
        let tint = Colour::of_word(&item.colour());
        colour::apply(&*imp.content, tint);
        imp.swatch.set_visible(tint.is_some());
        imp.reset_button.set_visible(item.paused());
        imp.start_stack
            .set_visible_child_name(if item.running() { "pause" } else { "start" });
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

impl TimerRow {
    /// The check that selects the timer.
    #[must_use]
    pub fn select_check(&self) -> gtk::CheckButton {
        self.imp().select_check.get()
    }

    /// The button that removes the timer.
    #[must_use]
    pub fn delete_button(&self) -> gtk::Button {
        self.imp().delete_button.get()
    }
}
