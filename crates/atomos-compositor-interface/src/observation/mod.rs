// SPDX-License-Identifier: Apache-2.0

//! The compositor's observation (the session road, D-20261227-1526-4):
//! what a person's session shows, as the compositor sees it, told to the
//! test agent alone -- Varlink (decision 0136), interface
//! `de.ts13.atomos.Compositor.Observation`
//! (`data/de.ts13.atomos.Compositor.Observation.varlink`), one method,
//! `Observe`, called with `more`, whose every reply carries one [`Event`].
//!
//! Read-only: nothing on it changes the session or starts a program. The
//! compositor writes each event ([`Event::parameters`]); the session
//! driver, which types into the session as a person does, reads them
//! ([`read`]). Every length is bounded: a word -- an application's id, a
//! unit's name, an output's -- at [`WORD_MOST`] bytes, the outputs a window
//! shows on at [`SHOWN_MOST`], a message at [`LIMIT`]; a reply over any of
//! them is refused as it is read, and a value over its bound is never
//! written ([`bounded`]).

use atomos_json::{Map, Value};

/// The interface's name, atomos's own (decision 0319): the compositor
/// serves it as an `atomos_varlink::service::Interface` of this name and
/// [`DESCRIPTION`], which checks as it is compiled that the description
/// declares it.
pub const INTERFACE: &str = atomos_namespace::reverse_domain!("Compositor", "Observation");

/// Its description in Varlink's interface definition language.
pub const DESCRIPTION: &str = include_str!(concat!(
    "../../data/",
    atomos_namespace::reverse_domain!("Compositor", "Observation"),
    ".varlink"
));

/// The one method's name, qualified by the interface's.
pub const OBSERVE: &str = concat!(
    atomos_namespace::reverse_domain!("Compositor", "Observation"),
    ".Observe"
);

/// Where a desktop's compositor listens for its observers, where its
/// machine's fitting declares the road: in its unit's runtime directory,
/// `/run/atomos-desktop`, which no other session's compositor shares.
pub const SOCKET: &str =
    atomos_namespace::varlink_socket!("atomos-desktop", "Compositor", "Observation");

/// The longest message read or written, in bytes: a window with
/// [`SHOWN_MOST`] places of [`WORD_MOST`]-byte words fits it, with room.
pub const LIMIT: usize = 16 * 1024;

/// The longest word -- an application's id, a unit's name, an output's
/// name, a part's -- in bytes: the longest name a file system takes, which
/// a unit's name is, and more than any application's id a desktop file
/// names.
pub const WORD_MOST: usize = 255;

/// The most outputs a window is said to show on: more monitors than any
/// machine atomos drives (decision 0341's sets hold eight).
pub const SHOWN_MOST: usize = 16;

/// The number `CLOCK_MONOTONIC` has in `clock_gettime(2)`: the clock every
/// presentation is said in.
pub const MONOTONIC: i32 = 1;

/// A rectangle in an output's logical pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Area {
    /// Its left edge.
    pub x: i32,
    /// Its top edge.
    pub y: i32,
    /// Its width.
    pub width: i32,
    /// Its height.
    pub height: i32,
}

/// Where a window shows on one output.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Shown {
    /// The output, by its connector's name.
    pub output: String,
    /// The window's place on it.
    pub area: Area,
}

/// A toplevel window of an application.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Window {
    /// The compositor's number of it, which it keeps while it lives --
    /// hidden and shown again, too.
    pub number: u32,
    /// Its application's id, as its client set it.
    pub app: Option<String>,
    /// The unit of its client's process in the person's own service
    /// manager.
    pub unit: Option<String>,
    /// Where it shows, an entry for each output it is on.
    pub shown: Vec<Shown>,
}

/// A window's first frame on the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Presentation {
    /// The window's number.
    pub number: u32,
    /// The time the frame was presented at: its seconds.
    pub seconds: u64,
    /// And its nanoseconds, below a second.
    pub nanoseconds: u32,
    /// The clock it is said in, by its number in `clock_gettime(2)`.
    pub clock: i32,
}

/// A configure a window's client acknowledged and committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Acknowledgement {
    /// The window's number.
    pub number: u32,
    /// The configure's serial.
    pub serial: u32,
    /// The width it was asked to take, 0 for one the client chooses.
    pub width: i32,
    /// The height it was asked to take, 0 for one the client chooses.
    pub height: i32,
}

/// What has the keyboard.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Focus {
    /// Nothing.
    Nothing,
    /// A window, by its number.
    Window(u32),
    /// A part of the desktop shell, by its role's word.
    Part(String),
}

/// The activities overview.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Overview {
    /// Whether it is open.
    pub open: bool,
    /// Whether its search entry has the keyboard.
    pub search_focused: bool,
}

/// One thing the compositor tells its observer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Event {
    /// A window mapped: shown for the first time.
    Mapped(Window),
    /// A mapped window's place changed.
    Placed(Window),
    /// A window unmapped, by its number.
    Unmapped(u32),
    /// A window's first frame presented.
    Presented(Presentation),
    /// A configure acknowledged and committed.
    Acknowledged(Acknowledgement),
    /// What has the keyboard, changed.
    Focus(Focus),
    /// Whether the session is locked, changed.
    Locked(bool),
    /// The overview, changed.
    Overview(Overview),
    /// Whether the compositor is idle, changed.
    Idle(bool),
    /// An input device the session took: libinput added it, having
    /// emptied the node logind opened for it, so that from then on the
    /// compositor reads every event the device sends. Named by its event node alone,
    /// `event<N>` -- nothing of what is typed on it.
    Attached(String),
}

atomos_error::error! {
    /// Why an observer's reply could not be read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// Not one field given, or more, or one of no event's name.
        #[error("the compositor's reply carries no one event")]
        Shape,
        /// A field of an event missing, of another type, or out of its bounds.
        #[error("the compositor's event has no valid {0}")]
        Field(&'static str),
    }
}

/// Whether `word` is within [`WORD_MOST`] and holds no control character:
/// a word the interface says.
#[must_use]
pub fn bounded(word: &str) -> bool {
    word.len() <= WORD_MOST && !word.chars().any(char::is_control)
}

impl Event {
    /// The field of `Observe`'s reply it is said in.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Mapped(_) => "mapped",
            Self::Placed(_) => "placed",
            Self::Unmapped(_) => "unmapped",
            Self::Presented(_) => "presented",
            Self::Acknowledged(_) => "acknowledged",
            Self::Focus(_) => "focus",
            Self::Locked(_) => "locked",
            Self::Overview(_) => "overview",
            Self::Idle(_) => "idle",
            Self::Attached(_) => "attached",
        }
    }

    /// The reply's parameters that say it: its one field. A word over its
    /// bound is written as none, and a window's places past
    /// [`SHOWN_MOST`] are left out, so that what is written is always
    /// read back.
    #[must_use]
    pub fn parameters(&self) -> Map<String, Value> {
        let value = match self {
            Self::Mapped(window) | Self::Placed(window) => window_value(window),
            Self::Unmapped(number) => Value::from(*number),
            Self::Presented(presented) => object([
                ("number", Value::from(presented.number)),
                ("seconds", Value::from(presented.seconds)),
                ("nanoseconds", Value::from(presented.nanoseconds)),
                ("clock", Value::from(presented.clock)),
            ]),
            Self::Acknowledged(acknowledged) => object([
                ("number", Value::from(acknowledged.number)),
                ("serial", Value::from(acknowledged.serial)),
                ("width", Value::from(acknowledged.width)),
                ("height", Value::from(acknowledged.height)),
            ]),
            Self::Focus(focus) => {
                let (window, part) = match focus {
                    Focus::Nothing => (Value::Null, Value::Null),
                    Focus::Window(number) => (Value::from(*number), Value::Null),
                    Focus::Part(part) => (Value::Null, word_value(Some(part))),
                };
                object([("window", window), ("part", part)])
            }
            Self::Locked(locked) => Value::Bool(*locked),
            Self::Overview(overview) => object([
                ("open", Value::Bool(overview.open)),
                ("search_focused", Value::Bool(overview.search_focused)),
            ]),
            Self::Idle(idle) => Value::Bool(*idle),
            Self::Attached(node) => word_value(Some(node)),
        };
        let mut parameters = Map::new();
        parameters.insert(self.word().to_owned(), value);
        parameters
    }
}

/// An object of `fields`.
fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
    )
}

/// `word` as a value: none where it is none or over its bound.
fn word_value(word: Option<&String>) -> Value {
    word.filter(|word| bounded(word))
        .map_or(Value::Null, |word| Value::String(word.clone()))
}

/// `window` as the interface's `Window`.
fn window_value(window: &Window) -> Value {
    let shown = window
        .shown
        .iter()
        .filter(|shown| bounded(&shown.output))
        .take(SHOWN_MOST)
        .map(|shown| {
            object([
                ("output", Value::String(shown.output.clone())),
                (
                    "area",
                    object([
                        ("x", Value::from(shown.area.x)),
                        ("y", Value::from(shown.area.y)),
                        ("width", Value::from(shown.area.width)),
                        ("height", Value::from(shown.area.height)),
                    ]),
                ),
            ])
        })
        .collect();
    object([
        ("number", Value::from(window.number)),
        ("app", word_value(window.app.as_ref())),
        ("unit", word_value(window.unit.as_ref())),
        ("shown", Value::Array(shown)),
    ])
}

/// The event `parameters`, a reply's to `Observe`, carries.
///
/// # Errors
///
/// [`Malformed`]: anything but one field of an event's name, whose value
/// is that event's, every number in its range and every word within
/// [`WORD_MOST`].
pub fn read(parameters: &Map<String, Value>) -> Result<Event, Malformed> {
    let mut fields = parameters.iter().filter(|(_, value)| !value.is_null());
    let (Some((name, value)), None) = (fields.next(), fields.next()) else {
        return Err(Malformed::Shape);
    };
    Ok(match name.as_str() {
        "mapped" => Event::Mapped(read_window(value)?),
        "placed" => Event::Placed(read_window(value)?),
        "unmapped" => Event::Unmapped(number(Some(value), "unmapped")?),
        "presented" => {
            let fields = value.as_object().ok_or(Malformed::Field("presented"))?;
            Event::Presented(Presentation {
                number: number(fields.get("number"), "number")?,
                seconds: fields
                    .get("seconds")
                    .and_then(Value::as_u64)
                    .ok_or(Malformed::Field("seconds"))?,
                nanoseconds: number(fields.get("nanoseconds"), "nanoseconds")
                    .ok()
                    .filter(|nanoseconds| *nanoseconds < 1_000_000_000)
                    .ok_or(Malformed::Field("nanoseconds"))?,
                clock: integer(fields.get("clock"), "clock")?,
            })
        }
        "acknowledged" => {
            let fields = value.as_object().ok_or(Malformed::Field("acknowledged"))?;
            Event::Acknowledged(Acknowledgement {
                number: number(fields.get("number"), "number")?,
                serial: number(fields.get("serial"), "serial")?,
                width: integer(fields.get("width"), "width")?,
                height: integer(fields.get("height"), "height")?,
            })
        }
        "focus" => {
            let fields = value.as_object().ok_or(Malformed::Field("focus"))?;
            let window = present(fields.get("window"));
            let part = present(fields.get("part"));
            Event::Focus(match (window, part) {
                (None, None) => Focus::Nothing,
                (Some(window), None) => Focus::Window(number(Some(window), "window")?),
                (None, Some(part)) => Focus::Part(word(part, "part")?),
                (Some(_), Some(_)) => return Err(Malformed::Field("focus")),
            })
        }
        "locked" => Event::Locked(value.as_bool().ok_or(Malformed::Field("locked"))?),
        "overview" => {
            let fields = value.as_object().ok_or(Malformed::Field("overview"))?;
            let flag = |name: &'static str| {
                fields
                    .get(name)
                    .and_then(Value::as_bool)
                    .ok_or(Malformed::Field(name))
            };
            Event::Overview(Overview {
                open: flag("open")?,
                search_focused: flag("search_focused")?,
            })
        }
        "idle" => Event::Idle(value.as_bool().ok_or(Malformed::Field("idle"))?),
        "attached" => Event::Attached(word(value, "attached")?),
        _ => return Err(Malformed::Shape),
    })
}

/// `value` where it is given: none where it is missing or `null`.
fn present(value: Option<&Value>) -> Option<&Value> {
    value.filter(|value| !value.is_null())
}

/// The window `value` is.
fn read_window(value: &Value) -> Result<Window, Malformed> {
    let fields = value.as_object().ok_or(Malformed::Field("window"))?;
    let optional = |name: &'static str| -> Result<Option<String>, Malformed> {
        present(fields.get(name))
            .map(|value| word(value, name))
            .transpose()
    };
    let shown = fields
        .get("shown")
        .and_then(Value::as_array)
        .filter(|shown| shown.len() <= SHOWN_MOST)
        .ok_or(Malformed::Field("shown"))?
        .iter()
        .map(read_shown)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Window {
        number: number(fields.get("number"), "number")?,
        app: optional("app")?,
        unit: optional("unit")?,
        shown,
    })
}

/// The place `value` is.
fn read_shown(value: &Value) -> Result<Shown, Malformed> {
    let fields = value.as_object().ok_or(Malformed::Field("shown"))?;
    let area = fields
        .get("area")
        .and_then(Value::as_object)
        .ok_or(Malformed::Field("area"))?;
    Ok(Shown {
        output: word(
            fields.get("output").ok_or(Malformed::Field("output"))?,
            "output",
        )?,
        area: Area {
            x: integer(area.get("x"), "x")?,
            y: integer(area.get("y"), "y")?,
            width: integer(area.get("width"), "width")?,
            height: integer(area.get("height"), "height")?,
        },
    })
}

/// The word `value` is, within its bound.
fn word(value: &Value, name: &'static str) -> Result<String, Malformed> {
    value
        .as_str()
        .filter(|word| bounded(word))
        .map(str::to_owned)
        .ok_or(Malformed::Field(name))
}

/// The number, not negative and within 32 bits, `value` is.
fn number(value: Option<&Value>, name: &'static str) -> Result<u32, Malformed> {
    value
        .and_then(Value::as_u64)
        .and_then(|number| u32::try_from(number).ok())
        .ok_or(Malformed::Field(name))
}

/// The integer within 32 bits `value` is.
fn integer(value: Option<&Value>, name: &'static str) -> Result<i32, Malformed> {
    value
        .and_then(Value::as_i64)
        .and_then(|integer| i32::try_from(integer).ok())
        .ok_or(Malformed::Field(name))
}

#[cfg(test)]
mod tests;
