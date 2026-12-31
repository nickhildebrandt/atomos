// SPDX-License-Identifier: GPL-3.0-or-later

//! `de.ts13.atomos.Compositor.ScreenCast` (roadmap M22.81, decision 0219):
//! a stream of a window, an output or an area, each a video node of the
//! person's PipeWire the compositor produces ([`crate::streams`]), handed
//! to the caller by the node's id, which the portal hands its consumer.
//!
//! Mutter's `org.gnome.Mutter.ScreenCast` makes a session, then a stream in
//! it, then starts the session, and says the node by a signal of the
//! stream's object: four calls and an object a stream. Here one call makes
//! the stream and answers with its node, once the node is in the graph,
//! and one ends it; the portal's session is the portal's.
//!
//! - `RecordWindow(u window, b cursor) -> (u node)`: a window, by the
//!   number the shell knows it by, and its popups, wherever it is.
//! - `RecordOutput(s output, b cursor) -> (u node)`: an output, by its
//!   name, whatever it shows.
//! - `RecordArea(i x, i y, u width, u height, b cursor) -> (u node)`: an
//!   area wholly on the screen, in logical pixels, as `Screenshot`'s
//!   `Area` is.
//! - `Stop(u node)`: the caller's stream of the node ended.
//! - The signal `Stopped(u node, s reason)`, sent to the caller alone: its
//!   stream of the node ended, for a reason [`Stopping`] names -- `gone`,
//!   what it showed is gone (its window closed, its output unplugged);
//!   `locked`, the session locked; `stopped`, the caller stopped it; or
//!   `failed`, the stream failed. Mutter's session says its end by its
//!   `Closed` signal, a reason told by none; here the portal hears why,
//!   to say it to the person.
//!
//! Every recording is judged as `Screenshot`'s calls are; `Stop` is not,
//! for it ends only a stream the caller made. A stream ends too once its
//! caller leaves the bus -- told to nobody --, once its window or its
//! output goes, once the session locks, and once the daemon ends it.
//! `Stopped` is sent once its node was answered: a stream that ends before
//! is refused its call instead.

use atomos_dbus::value::Value;
use atomos_namespace::ReverseDomainName;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};

use crate::desktop::cast::Ended;

/// The interface's name.
pub const INTERFACE: ReverseDomainName = atomos_namespace::name!("Compositor", "ScreenCast");

/// The method that records a window.
pub const RECORD_WINDOW: &str = "RecordWindow";

/// The method that records an output.
pub const RECORD_OUTPUT: &str = "RecordOutput";

/// The method that records an area.
pub const RECORD_AREA: &str = "RecordArea";

/// The method that ends a stream.
pub const STOP: &str = "Stop";

/// The signal that says a stream ended, and why.
pub const STOPPED: &str = "Stopped";

/// Why a stream ended, as [`STOPPED`] says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopping {
    /// What it showed is gone: its window closed, its output unplugged.
    Gone,
    /// The session locked.
    Locked,
    /// The caller stopped it: the person did, through the portal.
    Stopped,
    /// The stream failed: the daemon ended it, or went.
    Failed,
}

impl Stopping {
    /// The reason's word, as the signal carries it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Gone => "gone",
            Self::Locked => "locked",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        }
    }
}

impl From<Ended> for Stopping {
    fn from(ended: Ended) -> Self {
        match ended {
            Ended::Gone => Self::Gone,
            Ended::Locked => Self::Locked,
        }
    }
}

/// Every method of the interface: a call that names one and no interface
/// is the interface's.
pub const METHODS: [&str; 4] = [RECORD_WINDOW, RECORD_OUTPUT, RECORD_AREA, STOP];

/// What a stream records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recorded {
    /// The window of this number, as the shell knows it.
    Window(u32),
    /// The output of this name.
    Output(String),
    /// This area of the logical space.
    Area(Rectangle<Logical>),
}

/// What a call asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Called {
    /// A stream of what is recorded, the pointer drawn into it where
    /// `cursor` says.
    Record {
        /// What it records.
        recorded: Recorded,
        /// Whether the pointer is drawn into it.
        cursor: bool,
    },
    /// The caller's stream of this node ended.
    Stop {
        /// The node.
        node: u32,
    },
}

/// Why a call is not one of the interface's.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The interface has no such method.
    #[error("the interface {INTERFACE} has no method {0}")]
    UnknownMethod(String),
    /// The method's arguments are not of its signature.
    #[error("{member} takes ({expected}), not ({given})")]
    InvalidArgs {
        /// The method.
        member: &'static str,
        /// Its signature.
        expected: &'static str,
        /// The signature it was given.
        given: String,
    },
}

/// What the call of `member` with `signature` and `body` asks.
///
/// # Errors
///
/// [`Error::UnknownMethod`] for a member the interface does not have,
/// [`Error::InvalidArgs`] for arguments of another signature.
pub fn asked(member: &str, signature: &str, body: &[Value]) -> Result<Called, Error> {
    let invalid = |member, expected| Error::InvalidArgs {
        member,
        expected,
        given: signature.to_owned(),
    };
    match member {
        RECORD_WINDOW => match body {
            [Value::Uint32(window), Value::Boolean(cursor)] => Ok(Called::Record {
                recorded: Recorded::Window(*window),
                cursor: *cursor,
            }),
            _ => Err(invalid(RECORD_WINDOW, "ub")),
        },
        RECORD_OUTPUT => match body {
            [Value::String(output), Value::Boolean(cursor)] => Ok(Called::Record {
                recorded: Recorded::Output(output.clone()),
                cursor: *cursor,
            }),
            _ => Err(invalid(RECORD_OUTPUT, "sb")),
        },
        RECORD_AREA => match body {
            [
                Value::Int32(x),
                Value::Int32(y),
                Value::Uint32(width),
                Value::Uint32(height),
                Value::Boolean(cursor),
            ] => Ok(Called::Record {
                // A length past what the logical space counts is on no
                // screen: refused as outside it.
                recorded: Recorded::Area(Rectangle::new(
                    Point::new(*x, *y),
                    Size::new(
                        i32::try_from(*width).unwrap_or(i32::MAX),
                        i32::try_from(*height).unwrap_or(i32::MAX),
                    ),
                )),
                cursor: *cursor,
            }),
            _ => Err(invalid(RECORD_AREA, "iiuub")),
        },
        STOP => match body {
            [Value::Uint32(node)] => Ok(Called::Stop { node: *node }),
            _ => Err(invalid(STOP, "u")),
        },
        other => Err(Error::UnknownMethod(other.to_owned())),
    }
}

#[cfg(test)]
mod tests {
    use atomos_dbus::value::Value;
    use atomos_error::said;
    use atomos_wayland::geometry::{Point, Rectangle, Size};

    use super::{
        Called, Error, RECORD_AREA, RECORD_OUTPUT, RECORD_WINDOW, Recorded, STOP, Stopping, asked,
    };
    use crate::desktop::cast::Ended;

    /// Verifies: REQ-COMPOSITOR-8. Technique: partition of the reasons.
    /// Oracle: specification (the coordinator's ruling of 2026-12-28 on
    /// the review's second finding: the reason a named value -- what it
    /// showed is gone, the session locked, the person stopped it, the
    /// stream failed) -- each its own word, and each of the session's ends
    /// its reason.
    #[test]
    fn each_reason_a_stream_stopped_is_its_own_word() {
        let words = [
            Stopping::Gone,
            Stopping::Locked,
            Stopping::Stopped,
            Stopping::Failed,
        ]
        .map(Stopping::word);
        assert_eq!(words, ["gone", "locked", "stopped", "failed"]);
        assert_eq!(Stopping::from(Ended::Gone), Stopping::Gone);
        assert_eq!(Stopping::from(Ended::Locked), Stopping::Locked);
    }

    /// Verifies: REQ-COMPOSITOR-8. Technique: partition of the
    /// methods. Oracle: specification (the interface's signatures).
    #[test]
    fn each_method_s_arguments_say_what_is_asked() {
        assert_eq!(
            asked(
                RECORD_WINDOW,
                "ub",
                &[Value::Uint32(7), Value::Boolean(true)]
            )
            .ok(),
            Some(Called::Record {
                recorded: Recorded::Window(7),
                cursor: true
            })
        );
        assert_eq!(
            asked(
                RECORD_OUTPUT,
                "sb",
                &[Value::String("HDMI-A-1".into()), Value::Boolean(false)]
            )
            .ok(),
            Some(Called::Record {
                recorded: Recorded::Output("HDMI-A-1".to_owned()),
                cursor: false
            })
        );
        assert_eq!(
            asked(
                RECORD_AREA,
                "iiuub",
                &[
                    Value::Int32(-1),
                    Value::Int32(2),
                    Value::Uint32(3),
                    Value::Uint32(u32::MAX),
                    Value::Boolean(true)
                ]
            )
            .ok(),
            Some(Called::Record {
                recorded: Recorded::Area(Rectangle::new(Point::new(-1, 2), Size::new(3, i32::MAX))),
                cursor: true
            })
        );
        assert_eq!(
            asked(STOP, "u", &[Value::Uint32(42)]).ok(),
            Some(Called::Stop { node: 42 })
        );
    }

    /// Verifies: REQ-COMPOSITOR-8. Technique: error guessing.
    /// Oracle: specification (the standard errors).
    #[test]
    fn arguments_of_another_signature_or_another_method_are_refused() {
        for (member, expected) in [
            (RECORD_WINDOW, "ub"),
            (RECORD_OUTPUT, "sb"),
            (RECORD_AREA, "iiuub"),
            (STOP, "u"),
        ] {
            assert_eq!(
                asked(member, "", &[]).map_err(|error| said(&error)),
                Err(format!("{member} takes ({expected}), not ()"))
            );
        }
        assert!(matches!(
            asked("RecordMonitor", "", &[]),
            Err(Error::UnknownMethod(member)) if member == "RecordMonitor"
        ));
        assert_eq!(
            said(&Error::UnknownMethod("Start".to_owned())),
            "the interface de.ts13.atomos.Compositor.ScreenCast has no method Start"
        );
    }
}
