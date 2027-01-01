// SPDX-License-Identifier: GPL-3.0-or-later

//! The layouts windows are given back (decision 0361): every window of
//! every application opens where and as it was the last time -- its place,
//! its size, maximised, tiled to a half or full screen, on its display and
//! its workspace -- at an ordinary start, after its program ended and after
//! the compositor started again. A Wayland client cannot know or ask for
//! its place, so the compositor keeps it, in one place for every program,
//! and no program needs anything of its own for it.
//!
//! **What a window is known by** ([`Identity`]): its application's id,
//! `xdg_toplevel.set_app_id`, and the tag its client gives it by
//! xdg-toplevel-tag-v1 (`main window`, `settings`), the Wayland form of
//! X11's window role; or, where its client keeps a session of
//! xdg-session-management-v1, the session's id and the name the client gave
//! the window in it, which names one window exactly. A window without an
//! application id is known by nothing and is placed as a new window is; an
//! empty tag, and a tag longer than [`LONGEST_NAME`], which is not kept
//! (`atomos_wayland::toplevel_tag`), tag nothing. What a window is known by
//! is followed while it is shown: tagged, given an application id or
//! named in a session after it first showed, it is kept as what it is
//! known by from then on.
//!
//! **Several windows of one identity** each hold a slot of it: a new window
//! takes the first slot no window of its identity shown holds, and is given
//! back that slot's layout. The slots are in the order the windows closed,
//! the window closed last first, behind those still open
//! ([`Record::closed`]): one window opened again opens where the window of
//! its identity closed last was -- the one the person worked in last --;
//! two open where the two were; a window opened beside one already shown
//! never opens on it, but where the next window was, or, where none was,
//! as a new window ([`MOST_SLOTS`]).
//!
//! **What the person saw** ([`Scene`]): the workspace shown, the window
//! with the focus and the windows open are kept with the layouts, so that
//! once the windows open at the end come back the same workspace is shown
//! and the same window has the focus.
//!
//! **A display that is gone, or shows another size or scale:** a layout is
//! given back on the display it was on, by its connector, make and model;
//! else on the same monitor on another connector, by its make and model;
//! else on the display a new window opens on. Its place is kept relative
//! to the display's corner, and then the window is held wholly on the
//! display's work area: shrunk to it where it is larger, moved onto it
//! where it is off ([`fitted`]). No layout given back leaves a window off
//! the screen or larger than it.
//!
//! **What is never given back:** a dialog -- any window with a parent,
//! placed over its parent --, the shell's own surfaces, a kiosk's program,
//! and a window minimised: a window opens shown. An application that sizes
//! itself -- its smallest size its largest -- keeps its size, and is given
//! back its place.
//!
//! What a layout holds is kept for each identity in the order of use, at
//! most [`MOST_IDENTITIES`] of them, [`MOST_SLOTS`] of one application and
//! [`MOST_SLOTS`] windows each, the one used longest ago dropped first --
//! so that an application that tags its windows anew without end pushes
//! out only its own --, in a file of the person's own
//! (`keeper`): JSON, read by `atomos_json` into closed shapes and held to
//! every bound before it is used ([`Record::read`]).

pub mod keeper;

use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland::xdg::Names;
use serde::{Deserialize, Serialize};

/// The most identities kept: past them, the one used longest ago goes.
pub const MOST_IDENTITIES: usize = 256;

/// The most windows of one identity whose layouts are kept: a window
/// opened while as many of its identity are shown is placed as a new one,
/// and is not kept.
pub const MOST_SLOTS: usize = 8;

/// The most identities of one application kept, its windows' tags apart:
/// past them, the one used longest ago goes.
pub const MOST_OF_ONE_APPLICATION: usize = MOST_SLOTS;

/// The longest name kept, in bytes: an application id (D-Bus's bound on a
/// name), a tag, a session's id, a window's name in it, a connector's
/// name, a make and a model. A window whose application id, session's id
/// or name in it is longer is known by nothing.
pub const LONGEST_NAME: usize = 255;

/// The farthest a place is kept from its display's corner, and the
/// largest side, in logical pixels: far beyond any screen, and small
/// enough that no sum of two overflows.
pub const FARTHEST: i32 = 1 << 20;

/// The most bytes a record is read from: what [`MOST_IDENTITIES`] full
/// identities of [`MOST_SLOTS`] layouts each, every name at its
/// [`LONGEST_NAME`], take written, with room to spare.
pub const MOST_BYTES: usize = 4 << 20;

/// What a window is known by across starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Identity {
    /// An application's window: its application id, and the tag its
    /// client gave it, where it gave one.
    Application {
        /// `xdg_toplevel.set_app_id`'s.
        app_id: String,
        /// `xdg_toplevel_tag_manager_v1.set_toplevel_tag`'s.
        tag: Option<String>,
    },
    /// A window its client named in a session of
    /// xdg-session-management-v1.
    Session {
        /// The session's id, which the compositor made.
        session: String,
        /// The window's name in the session, its client's.
        name: String,
    },
}

impl Identity {
    /// An application's window of `app_id`, tagged `tag`: none where
    /// either is empty or longer than [`LONGEST_NAME`].
    #[must_use]
    pub fn application(app_id: &str, tag: Option<&str>) -> Option<Self> {
        if !keepable(app_id) || tag.is_some_and(|tag| !keepable(tag)) {
            return None;
        }
        Some(Self::Application {
            app_id: app_id.to_owned(),
            tag: tag.map(str::to_owned),
        })
    }

    /// The window named `name` in the session `session`: none where either
    /// is empty or longer than [`LONGEST_NAME`].
    #[must_use]
    pub fn session(session: &str, name: &str) -> Option<Self> {
        (keepable(session) && keepable(name)).then(|| Self::Session {
            session: session.to_owned(),
            name: name.to_owned(),
        })
    }

    /// What a window named `names` is known by: the session and the name
    /// its client named it by, where it did; else its application id and
    /// its tag, where that is not empty. None where it has no application
    /// id, or a name is not kept.
    #[must_use]
    pub fn of(names: &Names<'_>) -> Option<Self> {
        match names.session {
            Some((session, name)) => Self::session(session, name),
            None => Self::application(names.app_id?, names.tag.filter(|tag| !tag.is_empty())),
        }
    }

    /// Whether a window named `names` is known by it, as [`Identity::of`]
    /// says, asked without a copy of any name.
    #[must_use]
    pub fn names(&self, names: &Names<'_>) -> bool {
        match (self, names.session) {
            (Self::Session { session, name }, Some((its_session, its_name))) => {
                session == its_session && name == its_name
            }
            (Self::Application { app_id, tag }, None) => {
                names.app_id == Some(app_id.as_str())
                    && names.tag.filter(|tag| !tag.is_empty()) == tag.as_deref()
            }
            _ => false,
        }
    }

    /// Whether every name of it is kept.
    fn is_keepable(&self) -> bool {
        match self {
            Self::Application { app_id, tag } => {
                keepable(app_id) && tag.as_deref().is_none_or(keepable)
            }
            Self::Session { session, name } => keepable(session) && keepable(name),
        }
    }
}

/// Whether `name` is kept: not empty, and no longer than [`LONGEST_NAME`].
fn keepable(name: &str) -> bool {
    !name.is_empty() && name.len() <= LONGEST_NAME
}

/// A display, as a layout names the one it was on: by what does not change
/// while it is plugged in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Display {
    /// The connector it was on: `eDP-1`, `DP-2`.
    pub connector: String,
    /// Its manufacturer, as its EDID says it.
    pub make: String,
    /// Its model, as its EDID says it.
    pub model: String,
}

impl Display {
    /// Whether every name of it is kept; a make or a model may be empty,
    /// where the display's EDID says none.
    fn is_keepable(&self) -> bool {
        keepable(&self.connector)
            && self.make.len() <= LONGEST_NAME
            && self.model.len() <= LONGEST_NAME
    }
}

/// How a window is laid out, full screen aside: the compositor's
/// `desktop::Mode`, as a layout keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arrangement {
    /// At its own size and place.
    Floating,
    /// Filling the work area.
    Maximised,
    /// The left half of the work area.
    TiledLeft,
    /// The right half of the work area.
    TiledRight,
}

/// What a window's layout was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layout {
    /// The display it was on.
    pub display: Display,
    /// Its place floating, from the display's top left corner, in logical
    /// pixels: where it was, or, laid out, where it floated before.
    pub x: i32,
    /// Its place floating, down from the display's top edge.
    pub y: i32,
    /// Its width floating, in logical pixels.
    pub width: i32,
    /// Its height floating.
    pub height: i32,
    /// How it was laid out.
    pub arrangement: Arrangement,
    /// Whether it filled its display.
    pub fullscreen: bool,
    /// The number of its workspace, the first 0.
    pub workspace: u32,
}

impl Layout {
    /// Whether it is within every bound a record holds: its display's names
    /// kept, its place no farther than [`FARTHEST`], its sides from 1 to
    /// [`FARTHEST`].
    fn is_keepable(&self) -> bool {
        self.display.is_keepable()
            && self.x.unsigned_abs() <= FARTHEST.unsigned_abs()
            && self.y.unsigned_abs() <= FARTHEST.unsigned_abs()
            && (1..=FARTHEST).contains(&self.width)
            && (1..=FARTHEST).contains(&self.height)
    }
}

/// One identity's layouts, each window's in its slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    identity: Identity,
    /// The slots, the first window's first; a slot whose window was
    /// never laid out holds none.
    slots: Vec<Option<Layout>>,
}

/// A slot a new window takes, and the layout it is given back, where its
/// slot holds one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claimed {
    /// The slot.
    pub slot: usize,
    /// Its layout.
    pub layout: Option<Layout>,
}

atomos_error::error! {
    /// Why a record was not read.
    #[derive(Debug)]
    pub enum Refused {
        /// More bytes than any record [`Record::write`] writes.
        #[error("{0} bytes, more than a record's {MOST_BYTES}")]
        TooLong(usize),
        /// No JSON of a record's shape.
        #[error("not a record of windows' layouts")]
        Shape(#[source] atomos_json::Error),
        /// More identities than are kept.
        #[error("{0} identities, more than the {MOST_IDENTITIES} kept")]
        TooManyIdentities(usize),
        /// An identity named twice.
        #[error("an identity named twice: {0:?}")]
        Twice(Identity),
        /// An identity with more slots than are kept, or none.
        #[error("{count} slots of {identity:?}, where 1 to {MOST_SLOTS} are kept")]
        Slots {
            /// The identity.
            identity: Identity,
            /// How many slots it had.
            count: usize,
        },
        /// A name empty or longer than [`LONGEST_NAME`].
        #[error("a name empty or longer than {LONGEST_NAME} bytes in {0:?}")]
        Name(Identity),
        /// More identities of one application than are kept.
        #[error("{count} identities of {app_id:?}, more than the {MOST_OF_ONE_APPLICATION} kept")]
        OfOneApplication {
            /// The application's id.
            app_id: String,
            /// How many identities of it there were.
            count: usize,
        },
        /// A scene naming a window past the bounds.
        #[error("the scene names a window past its bounds: {0:?}")]
        Scene(Identity),
        /// A scene naming more windows open than are kept.
        #[error("the scene names {0} windows open, more than the {most} kept", .0, most = MOST_IDENTITIES * MOST_SLOTS)]
        OpenWindows(usize),
        /// A layout past a bound.
        #[error(
            "a layout of {0:?} past its bounds: a name longer than {LONGEST_NAME} bytes, a place farther than {FARTHEST} or a side outside 1 to {FARTHEST}"
        )]
        Layout(Identity),
    }
}

/// A window of an identity, by its slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Held {
    /// What it is known by.
    pub identity: Identity,
    /// Its slot of it.
    pub slot: usize,
}

impl Held {
    /// Whether it is within the bounds a record holds.
    fn is_keepable(&self) -> bool {
        self.identity.is_keepable() && self.slot < MOST_SLOTS
    }
}

/// What the person saw, as it was last kept: the workspace shown, the
/// window with the focus, and the windows open, each by its slot.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scene {
    /// The number of the workspace shown.
    pub workspace: u32,
    /// The window with the focus, where one had it and is kept.
    pub focused: Option<Held>,
    /// The windows open, each kept.
    pub open: Vec<Held>,
}

/// The layouts kept, the identity used most recently first, and what the
/// person saw.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    entries: Vec<Entry>,
    scene: Scene,
}

impl Record {
    /// The record `bytes` hold, as [`Record::write`] writes one: refused
    /// where it is longer than [`MOST_BYTES`], of another shape, or past
    /// any bound.
    ///
    /// # Errors
    ///
    /// [`Refused`], naming what it is not.
    pub fn read(bytes: &[u8]) -> Result<Self, Refused> {
        if bytes.len() > MOST_BYTES {
            return Err(Refused::TooLong(bytes.len()));
        }
        let record: Self = atomos_json::from_slice(bytes).map_err(Refused::Shape)?;
        if record.entries.len() > MOST_IDENTITIES {
            return Err(Refused::TooManyIdentities(record.entries.len()));
        }
        for (index, entry) in record.entries.iter().enumerate() {
            if !entry.identity.is_keepable() {
                return Err(Refused::Name(entry.identity.clone()));
            }
            if record.entries[..index]
                .iter()
                .any(|earlier| earlier.identity == entry.identity)
            {
                return Err(Refused::Twice(entry.identity.clone()));
            }
            if entry.slots.is_empty() || entry.slots.len() > MOST_SLOTS {
                return Err(Refused::Slots {
                    identity: entry.identity.clone(),
                    count: entry.slots.len(),
                });
            }
            if entry
                .slots
                .iter()
                .flatten()
                .any(|layout| !layout.is_keepable())
            {
                return Err(Refused::Layout(entry.identity.clone()));
            }
            if let Identity::Application { app_id, .. } = &entry.identity {
                let count = record.of_application(app_id);
                if count > MOST_OF_ONE_APPLICATION {
                    return Err(Refused::OfOneApplication {
                        app_id: app_id.clone(),
                        count,
                    });
                }
            }
        }
        let scene = &record.scene;
        if let Some(held) = scene
            .focused
            .iter()
            .chain(&scene.open)
            .find(|held| !held.is_keepable())
        {
            return Err(Refused::Scene(held.identity.clone()));
        }
        if scene.open.len() > MOST_IDENTITIES * MOST_SLOTS {
            return Err(Refused::OpenWindows(scene.open.len()));
        }
        Ok(record)
    }

    /// The record as [`Record::read`] reads it.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        // A record is maps, lists, strings, numbers and booleans alone,
        // which atomos_json writes without fail.
        atomos_json::to_vec(self).unwrap_or_default()
    }

    /// How many identities it keeps.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether it keeps none.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The slot a new window of `identity` takes while the windows of its
    /// identity shown hold the slots `held`, and the layout that slot
    /// keeps: the first slot not held. None where all [`MOST_SLOTS`] are.
    #[must_use]
    pub fn claim(&self, identity: &Identity, held: &[usize]) -> Option<Claimed> {
        let slot = (0..MOST_SLOTS).find(|slot| !held.contains(slot))?;
        let layout = self
            .entries
            .iter()
            .find(|entry| entry.identity == *identity)
            .and_then(|entry| entry.slots.get(slot).cloned().flatten());
        Some(Claimed { slot, layout })
    }

    /// The layout of the window of `identity` in `slot` is `layout` from
    /// now on, its identity then the one used most recently, and the one
    /// used longest ago dropped past [`MOST_IDENTITIES`]. Whether that
    /// changed the record: a layout kept already changes nothing, and a
    /// slot past [`MOST_SLOTS`], an identity or a layout past its bounds is
    /// not kept.
    pub fn keep(&mut self, identity: &Identity, slot: usize, layout: Layout) -> bool {
        if slot >= MOST_SLOTS || !identity.is_keepable() || !layout.is_keepable() {
            return false;
        }
        let at = self
            .entries
            .iter()
            .position(|entry| entry.identity == *identity);
        let mut entry = match at {
            Some(at) => {
                if self.entries[at].slots.get(slot) == Some(&Some(layout.clone())) {
                    return false;
                }
                self.entries.remove(at)
            }
            None => Entry {
                identity: identity.clone(),
                slots: Vec::new(),
            },
        };
        if entry.slots.len() <= slot {
            entry.slots.resize(slot + 1, None);
        }
        entry.slots[slot] = Some(layout);
        self.entries.insert(0, entry);
        if let Identity::Application { app_id, .. } = identity
            && self.of_application(app_id) > MOST_OF_ONE_APPLICATION
            && let Some(oldest) = self.entries.iter().rposition(|entry| {
                matches!(&entry.identity, Identity::Application { app_id: of, .. } if of == app_id)
            })
        {
            self.entries.remove(oldest);
        }
        self.entries.truncate(MOST_IDENTITIES);
        true
    }

    /// How many identities of the application `app_id` it keeps.
    fn of_application(&self, app_id: &str) -> usize {
        self.entries
            .iter()
            .filter(|entry| {
                matches!(&entry.identity, Identity::Application { app_id: of, .. } if of == app_id)
            })
            .count()
    }

    /// The window of `identity` in `slot` closed, while the windows of its
    /// identity in the slots `open` are still open: its layout comes first
    /// of the closed windows', behind the open windows' -- so that the
    /// window closed last is the first a new window takes the place of,
    /// once the open ones are closed or come back too --, the others in
    /// their order. The new slot of each old one, by the old one's number,
    /// where it kept the identity; none where nothing moved.
    pub fn closed(
        &mut self,
        identity: &Identity,
        slot: usize,
        open: &[usize],
    ) -> Option<Vec<usize>> {
        if slot >= MOST_SLOTS {
            return None;
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.identity == *identity)?;
        let open: Vec<usize> = (0..MOST_SLOTS)
            .filter(|held| *held != slot && open.contains(held))
            .collect();
        let length = open
            .iter()
            .chain([&slot])
            .map(|held| held + 1)
            .chain([entry.slots.len()])
            .max()
            .unwrap_or_default();
        let order: Vec<usize> = open
            .iter()
            .copied()
            .chain([slot])
            .chain((0..length).filter(|old| *old != slot && !open.contains(old)))
            .collect();
        if order.iter().copied().eq(0..length) {
            return None;
        }
        entry.slots.resize(length, None);
        let slots = std::mem::take(&mut entry.slots);
        entry.slots = order.iter().map(|old| slots[*old].clone()).collect();
        let mut moved = vec![0; length];
        for (new, old) in order.iter().enumerate() {
            moved[*old] = new;
        }
        let scene = &mut self.scene;
        move_held(
            scene.focused.iter_mut().chain(&mut scene.open),
            identity,
            &moved,
        );
        Some(moved)
    }

    /// What the person saw, as it was last kept.
    #[must_use]
    pub const fn scene(&self) -> &Scene {
        &self.scene
    }

    /// What the person sees is `scene` from now on. Whether that changed
    /// the record; a scene naming a window past the bounds keeps none of
    /// it.
    pub fn see(&mut self, scene: Scene) -> bool {
        let scene = Scene {
            focused: scene.focused.filter(Held::is_keepable),
            open: scene.open.into_iter().filter(Held::is_keepable).collect(),
            workspace: scene.workspace,
        };
        if self.scene == scene {
            return false;
        }
        self.scene = scene;
        true
    }

    /// `identity` is the one used most recently: a window of it opened.
    /// Whether that changed the record.
    pub fn used(&mut self, identity: &Identity) -> bool {
        match self
            .entries
            .iter()
            .position(|entry| entry.identity == *identity)
        {
            Some(0) | None => false,
            Some(at) => {
                let entry = self.entries.remove(at);
                self.entries.insert(0, entry);
                true
            }
        }
    }

    /// Forgets every layout of `identity`. Whether it kept one.
    pub fn forget(&mut self, identity: &Identity) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| entry.identity != *identity);
        self.entries.len() != before
    }

    /// Forgets every layout of the windows of the session `session`.
    /// Whether it kept one.
    pub fn forget_session(&mut self, session: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| {
            !matches!(&entry.identity, Identity::Session { session: kept, .. } if kept == session)
        });
        self.entries.len() != before
    }

    /// The window `from` of the session `session` is `to` from now on: its
    /// layout kept under the new name, in place of any kept there before.
    /// Whether it kept one under the old.
    pub fn rename(&mut self, session: &str, from: &str, to: &str) -> bool {
        let (Some(from), Some(to)) = (
            Identity::session(session, from),
            Identity::session(session, to),
        ) else {
            return false;
        };
        if !self.entries.iter().any(|entry| entry.identity == from) {
            return false;
        }
        self.entries.retain(|entry| entry.identity != to);
        for entry in &mut self.entries {
            if entry.identity == from {
                entry.identity = to.clone();
            }
        }
        true
    }

    /// Whether the session `session` keeps a layout of any window.
    #[must_use]
    pub fn has_session(&self, session: &str) -> bool {
        self.entries.iter().any(
            |entry| matches!(&entry.identity, Identity::Session { session: kept, .. } if kept == session),
        )
    }
}

/// Each of `held` of `identity` in the slot it moved to, `moved` naming the
/// new slot of each old one ([`Record::closed`]).
pub fn move_held<'a>(
    held: impl IntoIterator<Item = &'a mut Held>,
    identity: &Identity,
    moved: &[usize],
) {
    for held in held {
        if held.identity == *identity
            && let Some(new) = moved.get(held.slot)
        {
            held.slot = *new;
        }
    }
}

/// A display shown now, as [`fitted`] reads it.
#[derive(Debug, Clone, Copy)]
pub struct Shown<'a> {
    /// What it is.
    pub display: &'a Display,
    /// Its area of the logical space.
    pub area: Rectangle<Logical>,
    /// Its work area: its area less the bars.
    pub work: Rectangle<Logical>,
}

/// Where a layout is given back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fitted {
    /// The index of the display in the list [`fitted`] was given.
    pub display: usize,
    /// Whether that is the layout's own display -- on its connector, or
    /// the same monitor on another --, not the home display in place of
    /// one gone.
    pub own: bool,
    /// The window's place and size floating, wholly on the display's work
    /// area.
    pub floating: Rectangle<Logical>,
}

/// Where `layout` is given back on the displays `shown`, `home` the one a
/// new window opens on, for a window whose smallest and largest sizes are
/// `smallest` and `largest` (each side 0 where it has none): on its
/// display, else on the same monitor on another connector, else on
/// `home`; at its place from that display's corner and its size, shrunk to
/// the work area and moved wholly onto it. A window that sizes itself --
/// its smallest its largest -- keeps that size. None where nothing is
/// shown or `home` is not.
#[must_use]
pub fn fitted(
    layout: &Layout,
    shown: &[Shown<'_>],
    home: usize,
    smallest: Size<Logical>,
    largest: Size<Logical>,
) -> Option<Fitted> {
    let own = shown
        .iter()
        .position(|shown| *shown.display == layout.display)
        .or_else(|| {
            shown.iter().position(|shown| {
                shown.display.make == layout.display.make
                    && shown.display.model == layout.display.model
                    && !(layout.display.make.is_empty() && layout.display.model.is_empty())
            })
        });
    let display = own.unwrap_or(home);
    let on = shown.get(display)?;
    let fixed = smallest.width > 0 && smallest.height > 0 && smallest == largest;
    let length = |kept: i32, small: i32, large: i32, room: i32| {
        if fixed {
            return small;
        }
        let kept = if large > 0 { kept.min(large) } else { kept };
        // No larger than the work area, and never below what the window
        // can be: a window larger than the area keeps its corner on it.
        kept.min(room.max(1)).max(small).max(1)
    };
    let size = Size::new(
        length(
            layout.width,
            smallest.width,
            largest.width,
            on.work.size.width,
        ),
        length(
            layout.height,
            smallest.height,
            largest.height,
            on.work.size.height,
        ),
    );
    let at = Point::new(
        on.area.location.x.saturating_add(layout.x),
        on.area.location.y.saturating_add(layout.y),
    );
    let at = crate::desktop::place::hold(Rectangle::new(at, size), on.work);
    Some(Fitted {
        display,
        own: own.is_some(),
        floating: Rectangle::new(at, size),
    })
}

#[cfg(test)]
mod tests;
