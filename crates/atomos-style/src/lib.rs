// SPDX-License-Identifier: GPL-3.0-or-later

//! The look as values: libadwaita's colours, type scale, metrics, radii,
//! shadows, light, dark and accents, and its style variants by type
//! (decision 0393, the user interface library's design §2.1).
//!
//! A component names a token -- a [`Tone`], a [`Spacing`], a [`Radius`], a
//! [`TypeStyle`], a [`Variant`] -- never a colour, a length or a class
//! name of its own: no public constructor makes a [`Colour`] or a
//! [`Length`], so a value comes from the look or not at all. A tone, and a
//! [`Transition`] to its [`Timing`], is resolved where its fragment is
//! recorded, by a [`Resolver`] in the window's [`Appearance`] (light or
//! dark, reduced motion, the scroll bars and the pointer's size), which
//! records what of the appearance it read ([`Aspects`]); a change of the
//! appearance re-resolves only what read the aspect that changed. There is
//! no stylesheet, no parser of one, and no colour scheme of an app's own;
//! the accent is the look's, libadwaita's default blue, fixed when atomos
//! is built (D-20261223-0742).
//!
//! Every value lies in one module, the look's, and equals libadwaita
//! 1.7.6's, which a differential test holds against an extract of
//! libadwaita's stylesheets as the measurement 0425 recorded them. The
//! durations and curves of a [`Transition`] are `atomos-motion`'s
//! (decision 0257), named, never written here; the colours of the GNOME
//! palette and the nine accents are `atomos-palette`'s.
//!
//! No app chooses a scheme of its own (no per-app colour scheme, R55 of
//! the library's design): the appearance is the person's, handed to a
//! window by the application layer from the desktop's settings. This
//! crate is app-facing: an app links it and names its tokens, and Rust
//! cannot keep an app from making an [`Appearance`] of its own and
//! resolving a [`Colour`] by it. What holds R55 is that an app links only
//! the app-facing crates, and that no app-facing crate's public API takes
//! a [`Colour`] or an [`Appearance`]: a colour an app resolves reaches no
//! screen.
//!
//! ```
//! use atomos_style::{Appearance, Aspect, Resolver, Scheme, Tone};
//!
//! // A fragment is recorded in the light scheme.
//! let mut light = Resolver::new(Appearance::DEFAULT);
//! let window = light.tone(Tone::WindowBackground);
//! assert_eq!((window.red(), window.green(), window.blue()), (0xfa, 0xfa, 0xfb));
//!
//! // The person turns to the dark scheme: the fragment read the scheme,
//! // so it is recorded again, in the dark window's colour.
//! let dark = Appearance { scheme: Scheme::Dark, ..Appearance::DEFAULT };
//! assert!(light.read().meets(Appearance::DEFAULT.changed(dark)));
//! assert!(light.read().contains(Aspect::Scheme));
//! let window = Resolver::new(dark).tone(Tone::WindowBackground);
//! assert_eq!((window.red(), window.green(), window.blue()), (0x22, 0x22, 0x26));
//! ```

#![forbid(unsafe_code)]

mod appearance;
mod colour;
mod layer;
mod look;
mod metric;
mod transition;
mod typography;
mod variant;

pub use appearance::{Appearance, Aspect, Aspects, Resolver, Scheme, ScrollBars};
pub use colour::{Colour, Share, Tone};
pub use layer::{Layer, Opacity};
pub use metric::{FocusRing, Length, Radius, Rounding, Shadow, ShadowLayer, Spacing};
pub use transition::{Timing, Transition};
pub use typography::{Family, Font, TypeStyle};
pub use variant::Variant;
