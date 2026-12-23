// SPDX-License-Identifier: Apache-2.0

//! The properties check (R6.6) on types of its own, declared as atomos
//! declares its types (`Atomos...`, the rulebook's §17): one whose setters
//! each tell a change once, with a property of every kind the check
//! changes, and one whose setters tell nothing, or without a change.

use atomos_desktop_testkit::properties;
use gtk::glib;
use gtk::prelude::*;

/// The bound a window that draws no frame is given: the subject of
/// `undrawn`, which waits it out once (ci/test-durations.tsv).
const FRAME: std::time::Duration = std::time::Duration::from_millis(200);

/// A list of `items`, shown in a window of its own beside a drop-down that
/// holds no list at all.
fn listed(items: &[glib::Object]) -> gtk::Window {
    let store = gtk::gio::ListStore::new::<glib::Object>();
    store.extend_from_slice(items);
    let list = gtk::ListView::new(
        Some(gtk::NoSelection::new(Some(store))),
        Some(gtk::SignalListItemFactory::new()),
    );
    let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
    content.append(&list);
    content.append(&gtk::DropDown::new(
        None::<gtk::gio::ListModel>,
        None::<gtk::Expression>,
    ));
    let window = gtk::Window::builder().child(&content).build();
    window.present();
    window
}

/// An item whose setters tell each change once, of every kind, passes,
/// each property told at its change and at its setting back, its values
/// set back; its object property is left to its type's tests.
pub(crate) fn told() {
    let kept = Kept::default();
    let told = std::rc::Rc::new(std::cell::Cell::new(0_u32));
    kept.connect_notify_local(Some("fraction"), {
        let told = std::rc::Rc::clone(&told);
        move |_, _| told.set(told.get() + 1)
    });
    let window = listed(&[kept.clone().upcast()]);
    assert_eq!(properties::violations(&window), Vec::<String>::new());
    assert_eq!(told.get(), 2);
    assert_eq!(
        (
            kept.flag(),
            kept.small(),
            kept.byte(),
            kept.count(),
            kept.size(),
            kept.wide(),
            kept.large(),
        ),
        (false, 0, 0, 0, 0, 0, 0)
    );
    assert_eq!(kept.single().to_bits(), 0.0_f32.to_bits());
    assert_eq!(kept.fraction().to_bits(), 1.0_f64.to_bits());
    assert_eq!(kept.name(), "");
    assert_eq!(kept.letter(), 'a');
    assert_eq!(kept.shade(), Shade::Light);
    assert_eq!(kept.marks(), Marks::empty());
    assert_eq!(kept.other(), None);
    window.destroy();
}

/// An item whose setters tell a change not at all, or where nothing
/// changed, is said, held by another item alone, and its type once however
/// many objects of it there are, as is what GTK warns of as a property
/// changes; a setter that tells a change twice is told once, GObject's
/// notify queue holding the set's notifications, and a property GObject
/// tells by itself is not the check's.
pub(crate) fn untold() {
    let holding = |held: &Untold| {
        let kept = Kept::default();
        kept.set_other(Some(held.clone().upcast::<glib::Object>()));
        kept.upcast()
    };
    let window = listed(&[holding(&Untold::default()), holding(&Untold::default())]);
    assert_eq!(
        properties::violations(&window),
        [
            "AtomosTestkitUntold's bare changes untold: a property flagged explicit_notify is told by its own setter, where it changes (R6.6)",
            "AtomosTestkitUntold's refused is told where it did not change: its setter tells a change only (R6.6)",
            "AtomosTestkitUntold's loud, changed and set back, made it warn: Gtk-CRITICAL: gtk_adjustment_set_value: assertion 'isfinite (value)' failed",
        ]
    );
    window.destroy();
}

/// A window that draws no frame after a property changed is said, and the
/// check ends there, the property set back.
pub(crate) fn undrawn() {
    let kept = Kept::default();
    let window = listed(&[kept.clone().upcast()]);
    window.set_visible(false);
    assert_eq!(
        properties::violations_within(&window, FRAME),
        ["the window drew no frame within 200ms after AtomosTestkitKept's flag changed"]
    );
    assert!(!kept.flag());
    window.destroy();
}

/// A shade, an enumeration a property carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosTestkitShade")]
pub(crate) enum Shade {
    /// Light.
    #[default]
    Light,
    /// Dark.
    Dark,
}

/// Marks, flags a property carries.
#[glib::flags(name = "AtomosTestkitMarks")]
pub(crate) enum Marks {
    /// The first.
    FIRST = 1,
    /// The second.
    SECOND = 2,
}

glib::wrapper! {
    /// An item whose setters tell each change once.
    pub(crate) struct Kept(ObjectSubclass<kept::Kept>);
}

impl Default for Kept {
    fn default() -> Self {
        glib::Object::new()
    }
}

glib::wrapper! {
    /// An item whose setters break R6.6.
    pub(crate) struct Untold(ObjectSubclass<untold::Untold>);
}

impl Default for Untold {
    fn default() -> Self {
        glib::Object::new()
    }
}

/// The subclass of the item that keeps R6.6.
#[expect(
    unreachable_pub,
    reason = "glib::Properties writes its accessors pub, which a test target reaches from nowhere"
)]
mod kept {
    use std::cell::{Cell, RefCell};

    use gtk::glib;
    use gtk::glib::subclass::prelude::*;
    use gtk::prelude::*;

    use super::{Marks, Shade};

    /// An item whose setters tell each change once.
    #[derive(Debug, glib::Properties)]
    #[properties(wrapper_type = super::Kept)]
    pub(crate) struct Kept {
        /// A boolean.
        #[property(get, set = Self::set_flag, explicit_notify)]
        flag: Cell<bool>,
        /// An integer of 8 bits.
        #[property(get, set = Self::set_small, explicit_notify)]
        small: Cell<i8>,
        /// An unsigned one.
        #[property(get, set = Self::set_byte, explicit_notify)]
        byte: Cell<u8>,
        /// An integer of 32 bits.
        #[property(get, set = Self::set_count, explicit_notify)]
        count: Cell<i32>,
        /// An unsigned one.
        #[property(get, set = Self::set_size, explicit_notify)]
        size: Cell<u32>,
        /// An integer of 64 bits.
        #[property(get, set = Self::set_wide, explicit_notify)]
        wide: Cell<i64>,
        /// An unsigned one.
        #[property(get, set = Self::set_large, explicit_notify)]
        large: Cell<u64>,
        /// A floating-point number of 32 bits.
        #[property(get, set = Self::set_single, explicit_notify)]
        single: Cell<f32>,
        /// One of 64 bits, at the top of its range.
        #[property(get, set = Self::set_fraction, explicit_notify, minimum = 0.0, maximum = 1.0, default = 1.0)]
        fraction: Cell<f64>,
        /// A string.
        #[property(get, set = Self::set_name, explicit_notify)]
        name: RefCell<String>,
        /// A Unicode scalar value.
        #[property(get, set = Self::set_letter, explicit_notify, builder('a'))]
        letter: Cell<char>,
        /// An enumeration.
        #[property(get, set = Self::set_shade, explicit_notify, builder(Shade::Light))]
        shade: Cell<Shade>,
        /// Flags.
        #[property(get, set = Self::set_marks, explicit_notify)]
        marks: Cell<Marks>,
        /// An object, held.
        #[property(get, set = Self::set_other, explicit_notify, nullable)]
        other: RefCell<Option<glib::Object>>,
    }

    impl Default for Kept {
        fn default() -> Self {
            Self {
                flag: Cell::default(),
                small: Cell::default(),
                byte: Cell::default(),
                count: Cell::default(),
                size: Cell::default(),
                wide: Cell::default(),
                large: Cell::default(),
                single: Cell::default(),
                fraction: Cell::new(1.0),
                name: RefCell::default(),
                letter: Cell::new('a'),
                shade: Cell::default(),
                marks: Cell::new(Marks::empty()),
                other: RefCell::default(),
            }
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Kept {
        const NAME: &'static str = "AtomosTestkitKept";
        type Type = super::Kept;
    }

    #[glib::derived_properties]
    impl ObjectImpl for Kept {}

    impl Kept {
        fn set_flag(&self, value: bool) {
            if self.flag.replace(value) != value {
                self.obj().notify_flag();
            }
        }

        fn set_small(&self, value: i8) {
            if self.small.replace(value) != value {
                self.obj().notify_small();
            }
        }

        fn set_byte(&self, value: u8) {
            if self.byte.replace(value) != value {
                self.obj().notify_byte();
            }
        }

        fn set_count(&self, value: i32) {
            if self.count.replace(value) != value {
                self.obj().notify_count();
            }
        }

        fn set_size(&self, value: u32) {
            if self.size.replace(value) != value {
                self.obj().notify_size();
            }
        }

        fn set_wide(&self, value: i64) {
            if self.wide.replace(value) != value {
                self.obj().notify_wide();
            }
        }

        fn set_large(&self, value: u64) {
            if self.large.replace(value) != value {
                self.obj().notify_large();
            }
        }

        fn set_single(&self, value: f32) {
            if self.single.replace(value).to_bits() != value.to_bits() {
                self.obj().notify_single();
            }
        }

        fn set_fraction(&self, value: f64) {
            if self.fraction.replace(value).to_bits() != value.to_bits() {
                self.obj().notify_fraction();
            }
        }

        fn set_name(&self, value: String) {
            if *self.name.borrow() != value {
                self.name.replace(value);
                self.obj().notify_name();
            }
        }

        fn set_letter(&self, value: char) {
            if self.letter.replace(value) != value {
                self.obj().notify_letter();
            }
        }

        fn set_shade(&self, value: Shade) {
            if self.shade.replace(value) != value {
                self.obj().notify_shade();
            }
        }

        fn set_marks(&self, value: Marks) {
            if self.marks.replace(value) != value {
                self.obj().notify_marks();
            }
        }

        fn set_other(&self, value: Option<glib::Object>) {
            if *self.other.borrow() != value {
                self.other.replace(value);
                self.obj().notify_other();
            }
        }
    }
}

/// The subclass of the item that breaks R6.6.
#[expect(
    unreachable_pub,
    reason = "glib::Properties writes its accessors pub, which a test target reaches from nowhere"
)]
mod untold {
    use std::cell::Cell;

    use gtk::glib;
    use gtk::glib::subclass::prelude::*;
    use gtk::prelude::*;

    /// An item whose setters break R6.6.
    #[derive(Debug, Default, glib::Properties)]
    #[properties(wrapper_type = super::Untold)]
    pub(crate) struct Untold {
        /// Set by the derived setter, which tells nothing.
        #[property(get, set, explicit_notify)]
        bare: Cell<i32>,
        /// Told twice for each change, which GObject tells once.
        #[property(get, set = Self::set_twice, explicit_notify)]
        twice: Cell<bool>,
        /// Never changed, and told all the same.
        #[property(get, set = Self::set_refused, explicit_notify)]
        refused: Cell<u8>,
        /// Told by GObject on every set: not the check's.
        #[property(get, set)]
        plain: Cell<i32>,
        /// Told where it changes, and GTK warns as it is set.
        #[property(get, set = Self::set_loud, explicit_notify)]
        loud: Cell<bool>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Untold {
        const NAME: &'static str = "AtomosTestkitUntold";
        type Type = super::Untold;
    }

    #[glib::derived_properties]
    impl ObjectImpl for Untold {}

    impl Untold {
        fn set_twice(&self, value: bool) {
            if self.twice.replace(value) != value {
                self.obj().notify_twice();
                self.obj().notify_twice();
            }
        }

        fn set_refused(&self, _value: u8) {
            self.obj().notify_refused();
        }

        fn set_loud(&self, value: bool) {
            if self.loud.replace(value) != value {
                self.obj().notify_loud();
            }
            // A value that is not finite, which GTK refuses with a critical.
            gtk::Adjustment::builder().build().set_value(f64::NAN);
        }
    }
}
