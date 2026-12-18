// SPDX-License-Identifier: GPL-3.0-or-later

//! The waveform's subclass: its properties, its drawing, its drag and its
//! keys.

use std::cell::{Cell, RefCell};
use std::sync::LazyLock;

use atomos_sound_recorder_model::waveform::{self, BAR_WIDTH, Kind, Live};
use gtk::prelude::*;
use gtk::subclass::prelude::*;

/// The faintness of a bar not yet played, as upstream has it: its colour's
/// alpha times this, or [`FAINT_HIGH_CONTRAST`] in the high-contrast style.
const FAINT: f32 = 0.55;

/// The faintness of a bar not yet played in the high-contrast style.
const FAINT_HIGH_CONTRAST: f32 = 0.9;

/// The waveform's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::Waveform)]
pub struct Waveform {
    /// Whether it is the player's.
    #[property(get, set, construct_only)]
    pub(super) player: Cell<bool>,
    /// The played fraction, 0 to 1, of the player's.
    #[property(get, set = Self::set_position, explicit_notify, minimum = 0.0, maximum = 1.0)]
    pub(super) position: Cell<f64>,
    /// The recording's length in nanoseconds, which the keys and the
    /// accessible value count by.
    #[property(get, set = Self::set_duration, explicit_notify)]
    pub(super) duration: Cell<u64>,
    /// The recorder's peaks.
    pub(super) live: RefCell<Live>,
    /// The player's peaks.
    pub(super) peaks: RefCell<Vec<f32>>,
    /// The middle line.
    pub(super) cursor: gtk::Box,
    /// The offset a drag began at.
    pub(super) dragged_from: Cell<f64>,
}

impl Waveform {
    /// Sets the position; told and drawn only where it changes.
    fn set_position(&self, position: f64) {
        if self.position.replace(position).to_bits() != position.to_bits() {
            self.obj().notify_position();
            self.obj().describe_value();
            self.obj().queue_draw();
        }
    }

    /// Sets the duration; told only where it changes.
    fn set_duration(&self, duration: u64) {
        if self.duration.replace(duration) != duration {
            self.obj().notify_duration();
            self.obj().describe_value();
        }
    }

    /// The model's kind of this waveform.
    fn kind(&self) -> Kind {
        if self.player.get() {
            Kind::Player
        } else {
            Kind::Recorder
        }
    }

    /// The player's peaks' count.
    fn count(&self) -> usize {
        self.peaks.borrow().len()
    }
}

#[glib::object_subclass]
impl ObjectSubclass for Waveform {
    const NAME: &'static str = "AtomosSoundRecorderWaveform";
    type Type = super::Waveform;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        class.set_css_name("waveform");
        class.set_accessible_role(gtk::AccessibleRole::Slider);
    }
}

#[glib::derived_properties]
impl ObjectImpl for Waveform {
    fn signals() -> &'static [glib::subclass::Signal] {
        static SIGNALS: LazyLock<Vec<glib::subclass::Signal>> = LazyLock::new(|| {
            vec![
                // A drag began on the player's waveform.
                glib::subclass::Signal::builder("pressed").build(),
                // The player's waveform was moved to a position, 0 to 1.
                glib::subclass::Signal::builder("sought")
                    .param_types([f64::static_type()])
                    .build(),
            ]
        });
        SIGNALS.as_ref()
    }

    fn constructed(&self) {
        self.parent_constructed();
        let waveform = self.obj();
        self.cursor.add_css_class("cursor");
        self.cursor.set_parent(&*waveform);
        // The high-contrast style changes the faintness; the handler goes
        // with the waveform, which it watches.
        adw::StyleManager::default().connect_closure(
            "notify::high-contrast",
            false,
            glib::closure_local!(
                #[watch]
                waveform,
                move |_: adw::StyleManager, _: glib::ParamSpec| waveform.queue_draw()
            ),
        );
        if !self.player.get() {
            waveform.add_css_class("recorder");
            return;
        }
        waveform.add_css_class("player");
        waveform.set_focusable(true);
        waveform.describe_value();
        let drag = gtk::GestureDrag::new();
        drag.connect_drag_begin(glib::clone!(
            #[weak]
            waveform,
            move |gesture, _, _| {
                gesture.set_state(gtk::EventSequenceState::Claimed);
                let imp = waveform.imp();
                imp.dragged_from
                    .set(waveform::offset(waveform.position(), imp.count()));
                waveform.emit_by_name::<()>("pressed", &[]);
            }
        ));
        drag.connect_drag_update(glib::clone!(
            #[weak]
            waveform,
            move |_, moved, _| {
                let imp = waveform.imp();
                let count = imp.count();
                let offset = waveform::clamped(imp.dragged_from.get() + moved, count);
                waveform.set_position(waveform::position(offset, count));
            }
        ));
        drag.connect_drag_end(glib::clone!(
            #[weak]
            waveform,
            move |_, _, _| waveform.seek_to(waveform.position())
        ));
        waveform.add_controller(drag);
        let keys = gtk::EventControllerKey::new();
        keys.connect_key_pressed(glib::clone!(
            #[weak]
            waveform,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, _| {
                let position = waveform.position();
                let nudge = waveform.nudge();
                let target = match key {
                    gtk::gdk::Key::Left | gtk::gdk::Key::KP_Left => position - nudge,
                    gtk::gdk::Key::Right | gtk::gdk::Key::KP_Right => position + nudge,
                    gtk::gdk::Key::Home | gtk::gdk::Key::KP_Home => 0.0,
                    gtk::gdk::Key::End | gtk::gdk::Key::KP_End => 1.0,
                    _ => return glib::Propagation::Proceed,
                };
                waveform.seek_to(target);
                glib::Propagation::Stop
            }
        ));
        waveform.add_controller(keys);
    }

    fn dispose(&self) {
        self.cursor.unparent();
    }
}

impl WidgetImpl for Waveform {
    fn measure(&self, orientation: gtk::Orientation, for_size: i32) -> (i32, i32, i32, i32) {
        // The cursor's own size, a line: the waveform asks for nothing more,
        // and fills what its parent gives it.
        let (minimum, natural, _, _) = self.cursor.measure(orientation, for_size);
        (minimum, natural, -1, -1)
    }

    fn size_allocate(&self, width: i32, height: i32, _baseline: i32) {
        let (_, natural, _, _) = self.cursor.measure(gtk::Orientation::Horizontal, height);
        self.cursor.size_allocate(
            &gtk::Allocation::new(width / 2, 0, natural.max(1), height),
            -1,
        );
    }

    fn snapshot(&self, snapshot: &gtk::Snapshot) {
        let waveform = self.obj();
        let width = f64::from(waveform.width());
        let height = f64::from(waveform.height());
        let played = waveform.color();
        let faintness = if adw::StyleManager::default().is_high_contrast() {
            FAINT_HIGH_CONTRAST
        } else {
            FAINT
        };
        let unplayed = played.with_alpha(played.alpha() * faintness);
        let kind = self.kind();
        let bars = match kind {
            Kind::Recorder => waveform::bars(kind, &self.live.borrow().peaks(), width, height, 0.0),
            Kind::Player => {
                let peaks = self.peaks.borrow();
                let offset = waveform::offset(self.position.get(), peaks.len());
                waveform::bars(kind, &peaks, width, height, offset)
            }
        };
        for bar in bars {
            // Bars are a few hundred pixels at most, exact in an f32.
            #[expect(
                clippy::cast_possible_truncation,
                reason = "pixel coordinates of a widget, far within an f32"
            )]
            let rectangle = gtk::graphene::Rect::new(
                (bar.x - BAR_WIDTH / 2.0) as f32,
                bar.top as f32,
                BAR_WIDTH as f32,
                bar.height as f32,
            );
            snapshot.append_color(if bar.played { &played } else { &unplayed }, &rectangle);
        }
        self.parent_snapshot(snapshot);
    }
}
