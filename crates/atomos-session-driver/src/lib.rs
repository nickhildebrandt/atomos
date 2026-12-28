// SPDX-License-Identifier: Apache-2.0

//! The session driver (the session road, D-20261227-1526-4, roadmap
//! M22.709): a person's session driven as a person drives it, by the keys
//! and the pointer a person has, and watched by what the compositor tells
//! of it -- never by a program started beside the session, nor by a
//! picture guessed at.
//!
//! - [`input`]: the one injector, virtual devices made through
//!   `/dev/uinput` -- a keyboard, a pointer, a touchpad, a placing pointer,
//!   a lid -- which the hardware harness's claims and the test agent both
//!   drive with;
//! - [`attach`]: a virtual device's event node, which the compositor
//!   names as the session takes it (`observer::Observer::took`);
//! - [`keyboard`]: the keyboard as a person types on it -- a name typed
//!   letter by letter, each key let go again, and every key still held let
//!   go on every way out;
//! - [`memory`]: what an app's unit holds, its processes' proportional set
//!   size, read by the unit the observation names;
//! - [`observer`]: the compositor's observation read (its interface is
//!   `atomos_compositor_interface::observation`), every wait for what it
//!   tells bounded by a deadline the caller names and ended by the event
//!   it waits for, never by a poll;
//! - [`person`]: an app opened as a person opens it, its name typed into
//!   the overview's search ([`person::open_as_a_person`]), and the moments
//!   from Return to the overview closed, the window mapped and its first
//!   frame presented.
//!
//! The test agent (`atomos-testd`) and the hardware harness link it, and
//! nothing else: the compositor serves its observation only to the agent
//! a test image declares (its fitting `road`), and only root makes a
//! virtual device. A wait's bound is the caller's: a test names its
//! category (§5d rule 35), the agent the one its asker named.
//!
//! ```
//! use atomos_session_driver::keyboard::{Stroke, strokes};
//! use atomos_syscall::uinput::{KEY_D, KEY_SPACE};
//!
//! let typed = strokes("Dd ").expect("every letter has its key");
//! assert_eq!(
//!     typed,
//!     [
//!         Stroke { code: KEY_D, shifted: true },
//!         Stroke { code: KEY_D, shifted: false },
//!         Stroke { code: KEY_SPACE, shifted: false },
//!     ]
//! );
//! ```

#![forbid(unsafe_code)]

pub mod attach;
pub mod input;
pub mod keyboard;
pub mod memory;
pub mod observer;
pub mod person;
