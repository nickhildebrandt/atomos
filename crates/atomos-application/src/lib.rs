// SPDX-License-Identifier: Apache-2.0

//! The app layer of atomos's own user interface library
//! ([decision 0393](../../../docs/decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md),
//! the library's design §2.1): what GTK's application and libadwaita's
//! style manager did for an app, done by the library itself.
//!
//! - [`preferences`]: a program's preferences, opened from its own file
//!   without the lock before the first frame, each setting a signal of the
//!   window bound to its controls by atomos-view's one `Binding` -- locked,
//!   with its holder, where the project locks it -- a control's change
//!   written through atomos-preferences, another writer's change written
//!   into the signals it changed by the library's watch on the window's
//!   loop; and the note of a locked setting, with what is kept of the
//!   person's own (decision 0410).
//! - [`appearance`]: the desktop's appearance read, never written, from
//!   the Settings portal through the portal's one client, into the window's
//!   one appearance value, atomos-style's, followed live (decision 0227;
//!   D-20261224-1421-2).
//!
//! What the layer does besides -- single instance and activation, actions
//! and the shortcuts, the standard menu, translations and the locale, the
//! session store and operations -- its next blocks add (the design's §5).
//!
//! A window whose dark setting is a signal bound to a switch:
//!
//! ```
//! use atomos_application::preferences::{Bound, Program};
//! use atomos_gettext::Message;
//! use atomos_preferences::Places;
//! use atomos_preferences_model::{
//!     Applies, Constant, DecidedBy, Definition, Evidence, Kind, Person, Preference, Travels,
//!     Unresolved,
//! };
//! use atomos_view::{Binding, Runtime};
//!
//! static DEFINITIONS: [Definition; 1] = [Definition {
//!     name: "dark",
//!     kind: Kind::Boolean,
//!     summary: Message::new("Dark appearance"),
//!     decided_by: DecidedBy::Person(Person {
//!         initial: Constant::Boolean(false),
//!         source: Evidence::gnome("50"),
//!         travels: Travels::Yes,
//!         private: false,
//!         executes: false,
//!         command_only: None,
//!         offer: None,
//!     }),
//!     applies: Applies::Live,
//! }];
//! const DARK: Preference<bool> = Preference::new(&DEFINITIONS[0]);
//!
//! /// A window's state: the preferences it binds, and its switch's value.
//! struct Window {
//!     preferences: Bound<Window>,
//!     dark: Result<Binding<bool>, Unresolved>,
//! }
//!
//! let home = tempfile::tempdir()?;
//! let places = Places::at(home.path().join(".config"), home.path().join("image"));
//! let journal = Box::new(atomos_journal::Recording::default());
//! let program = Program::open("de.ts13.atomos.Example", &DEFINITIONS, &places, journal)?.program;
//! let runtime = Runtime::new(|signals| {
//!     let preferences = Bound::new(&program, signals);
//!     let dark = preferences.bind(signals, DARK);
//!     Window { preferences, dark }
//! });
//! let dark = runtime.state().dark?;
//! assert!(!*runtime.read(dark)?);
//! assert!(runtime.lock(dark)?.writable());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod appearance;
pub mod preferences;
