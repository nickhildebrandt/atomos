// SPDX-License-Identifier: GPL-3.0-or-later

//! The activities overview, as far as the compositor draws it: the windows
//! of the workspace shown laid out side by side ([`super::expose`]), the
//! workspaces' strip, and the passage between the desktop and the overview
//! -- gnome-shell's `overview.js`, `workspace.js` and
//! `workspaceThumbnail.js`, without what its components draw.
//!
//! The shell's overview component draws the search entry, the dock and the
//! search's results over this, and hands each window's caption to be drawn
//! with it; it says where the windows and the strip go, and where its dock
//! is ([`Desktop::set_overview_areas`]), and gives the windows' place to
//! its results while it searches, when they fade out and its dock goes out
//! below ([`super::dock`]). No window's pixels ever
//! leave the compositor: the windows are drawn here, scaled into their
//! slots, never handed to the shell.
//!
//! Opening, each window moves from its place to its slot, and leaving,
//! back, as the desktop moves a thing to another place: over its one
//! duration, 200 ms, on its move's curve, ease-out cubic (`atomos_motion`,
//! decision 0257) -- where gnome-shell's own takes 250 ms and its
//! `EASE_OUT_QUAD`. The passage is a [`Transition`], so that it turns where
//! it is when Super is pressed again mid-way. Each of a window's edges
//! moves on its own and is rounded to its pixel, so that no edge steps
//! back while the window grows or shrinks. While the overview shows, no
//! application's window takes input: a click on a window's slot activates
//! it and leaves the overview, a click on a workspace in the strip shows
//! it, and a click anywhere else leaves.
//!
//! The window the pointer enters -- or, while no component of the shell's
//! has the keyboard, the one the arrow keys and Tab went to -- is
//! highlighted as `windowPreview.js` highlights it: lifted by 5 pixels each
//! side (`WINDOW_ACTIVE_SIZE_INC`) as the desktop moves a thing, raised
//! above its neighbours, with its close button on its top right corner
//! fading in alongside as the desktop fades a thing in ([`super::chrome`])
//! -- both over the one duration, where gnome-shell's `WINDOW_SCALE_TIME`
//! and `WINDOW_OVERLAY_FADE_TIME` are 200 ms on `EASE_OUT_QUAD`. No
//! outline is drawn round it: the window grows, and that is enough (the
//! owner, 2026-12-23 07:42), the keyboard's choice shown by the same lift.
//! The pointer leaving every window takes its highlight along; the
//! keyboard's stays, as a preview with the key focus keeps its overlay.
//! Return chooses the window highlighted. A window is highlighted only once
//! the overview is wholly open, as gnome-shell holds back a preview's
//! overlay while its workspace moves; leaving, the one highlighted settles
//! as the windows go back.
//!
//! A window asked to close from the overview -- its close button, or a
//! component's request -- leaves the layout at once and fades out where it
//! is drawn, and the others move from where they are drawn to their new
//! slots, each over the one duration, as the desktop fades and moves a
//! thing (the owner, 2026-12-23 07:42: "closing is animated and the rest
//! moves up at once"), without waiting for its client: gnome-shell keeps
//! the preview until the window is gone, and moves the others only then,
//! after `WINDOW_REPOSITIONING_DELAY`. Every other change of the slots
//! while the overview is open moves the windows the same way. What that
//! delay guards stays guarded: after a departure, until the pointer moves,
//! the window moved under it is not highlighted, and a press on a window or
//! beside every window does nothing, so that a second click closes,
//! chooses and leaves nothing it was not aimed at. A client that answers
//! the close with a dialog -- it asks about unsaved work before it goes --
//! has the overview left and its dialog focused, as gnome-shell's
//! `Workspace` selects a closing window's new transient. A client that has
//! not taken its window away by the end of its fade -- it asks inside the
//! window, as libadwaita draws a dialog that fits, or it refuses -- has
//! the window back: it comes back into the layout, fading in, from where
//! it was drawn to its slot, the others moving to theirs, so that what it
//! asks is seen (the coordinator's reading of the owner's "unsaved work is
//! asked about", 2026-12-24). The overview left, a departed window still
//! there comes back to its place with the passage.
//!
//! Each window's caption -- its application's icon and its title, which
//! the shell's overview draws into two surfaces of its own and hands over
//! (`atomos_desktop_shell_v1.set_caption`) -- is drawn here with the window, in the
//! same frame and from the same rectangle, so that it moves with the window
//! at every frame: opening and leaving, closing a window and laying the
//! others out anew (the owner, 2026-12-24 14:50: "the icons move with their
//! windows"). As `windowPreview.js` places them: the icon centred under the
//! window across its bottom edge, [`ICON_OVERLAP`] of it above the edge,
//! grown about its centre from nothing as the overview opens and shrunk as
//! it is left (`_updateIconScale`), at the window's opacity; the title
//! centred [`ICON_TITLE_SPACING`] pixels under the icon, shown only on the
//! window highlighted, fading in and out with its close button
//! (`showOverlay`), never by default (the owner: "no text under the windows
//! by default"). The title lies above the top bar, the search and the
//! dock -- beneath the banners and the switcher -- and is moved where it
//! would leave the output, so that it is always seen whole. The pointer on
//! a window's icon is on the window, and on its title shown keeps it
//! highlighted: both are children of gnome-shell's preview.
//!
//! The icons are read as the shell hands them over while the overview is
//! shown, though no frame draws them before the passage moves
//! (`Desktop::icons_to_read`): every frame draws them from the passage's
//! first moving frame on, and that frame is the passage's to draw, not the
//! icons' to read. A title is read where a frame shows it, as any surface
//! is.

use atomos_graphics::Colour;
use atomos_motion::Curve;
use atomos_wayland::compositor::surface_tree;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::ObjectId;
use atomos_wayland_server::Resource;

use super::chrome::CLOSE_DIAMETER;
use super::dock::Dock;
use super::expose;
use super::ready::{Awaited, Dropped, OverviewSaid, Typing};
use super::shell::{ShellChange, ShellSurface, WindowNumber};
use super::transition::{FrameTime, Transition};
use super::{Changed, Desktop, Placed, Window, border, translucent};

/// How long the overview takes to open or leave, in microseconds: the
/// desktop's one duration.
pub const ANIMATION_US: i64 = atomos_motion::MICROSECONDS;

/// The overview's own colour, beneath the workspace: `$system_base_color`,
/// `#222226` ([`atomos_palette::BACKDROP`]).
pub const BACKDROP: Colour = Colour::opaque(atomos_palette::BACKDROP);

/// The top bar's colour at `progress` of the overview's passage, the one
/// value its animation is drawn by ([`Desktop::overview_progress`]): on the
/// desktop, at 0, black, gnome-shell's `$panel_bg_color`; in the overview,
/// at 1, the overview's own [`BACKDROP`] exactly, so that the bar and the
/// overview are one colour, as gnome-shell's panel turns transparent over
/// `#overviewGroup` (`_panel.scss:98-102`); between, the backdrop at
/// `progress` over black, as the overview's own fades in, so that the bar
/// follows the fingers and turns where the passage turns (the owner,
/// 2026-12-30 00:55). Opaque at every step: nothing beneath the bar shows
/// through it, and the bar's text keeps its contrast.
#[must_use]
pub fn bar_colour(progress: f64) -> Colour {
    Colour {
        alpha: 1.0,
        ..super::translucent(BACKDROP, progress)
    }
}

/// GNOME's default accent colour, `#3584e4`
/// ([`atomos_palette::Accent::DEFAULT`]): the border of the workspace shown
/// in the strip, and of a window dragged to an edge's place.
pub const ACCENT: Colour = Colour::opaque(atomos_palette::Accent::DEFAULT.srgb());

/// The width of the border round the workspace shown in the strip
/// (`.workspace-thumbnail-indicator`, 3 pixels).
pub(super) const INDICATOR_WIDTH: i32 = 3;

/// The space between two workspaces in the strip.
pub(super) const THUMBNAIL_SPACING: i32 = 6;

/// How far a highlighted window is lifted on each side, in pixels at the
/// longer of its sides (`WINDOW_ACTIVE_SIZE_INC`).
pub(super) const LIFT: i32 = 5;

/// How long a window takes to lift or settle, its close button fading
/// with it, in microseconds: the desktop's one duration.
pub(super) const LIFT_US: i64 = atomos_motion::MICROSECONDS;

/// How long the windows take to move to slots laid out anew, and a window
/// asked to close to fade out, in microseconds: the desktop's one
/// duration.
pub(super) const REARRANGE_US: i64 = atomos_motion::MICROSECONDS;

/// How much of a caption's icon lies above its window's bottom edge
/// (`windowPreview.js`, `ICON_OVERLAP`).
pub(super) const ICON_OVERLAP: f64 = 0.7;

/// The space between a caption's icon and its title, in pixels
/// (`windowPreview.js`, `ICON_TITLE_SPACING`).
pub(super) const ICON_TITLE_SPACING: f64 = 6.0;

/// A window's caption in the overview: the shell's surfaces of its
/// application's icon and of its title, each of the caption's role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caption {
    /// Its application's icon.
    pub icon: WlSurface,
    /// Its title.
    pub title: WlSurface,
}

/// A way the keyboard moves the highlight among the overview's windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// To the nearest window to the left.
    Left,
    /// To the right.
    Right,
    /// Above.
    Up,
    /// Below.
    Down,
    /// To the next in reading order, round the end: Tab.
    Next,
    /// To the one before: Shift+Tab.
    Previous,
}

/// Whether a component that draws the overview's search and dock is on its
/// way, as an opening that finds no picture of it asks (`ready`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Drawer {
    /// None: none was said to come, or an opening awaited one for the whole
    /// bound and none bound its windows' interface. The overview opens
    /// without.
    NoneComing,
    /// One runs, or is to be started: its picture is awaited.
    Coming,
}

/// The overview's state.
#[derive(Debug)]
pub(super) struct Overview {
    /// Whether it is shown, or being opened.
    pub(super) shown: bool,
    /// How far it is open: 0 the desktop, 1 the overview.
    pub(super) passage: Transition,
    /// Where the windows are laid out.
    pub(super) windows_area: Rectangle<Logical>,
    /// Whether the component shows something in the windows' place -- its
    /// search's results -- and the windows are hidden: told as an area of
    /// no size once it was told one.
    pub(super) windows_hidden: bool,
    /// How far the windows and the workspace's card are shown: they fade
    /// out while hidden, and in again -- over the passage where the
    /// overview is left meanwhile --, as gnome-shell fades its workspaces
    /// for the search (`overviewControls.js` `_onSearchChanged`, main at
    /// 119761e5).
    pub(super) windows_shown: Transition,
    /// Where the workspaces' strip goes.
    pub(super) strip_area: Rectangle<Logical>,
    /// The component's dock, which comes and goes with the passage and the
    /// search ([`super::dock`]).
    pub(super) dock: Dock,
    /// Each window's slot, by its surface.
    pub(super) slots: Vec<(ObjectId, Rectangle<Logical>)>,
    /// The windows whose captions the shell was last told the overview
    /// shows, each with its slot's full width.
    pub(super) captions: Vec<(WindowNumber, u32)>,
    /// The window highlighted, by its surface.
    pub(super) highlighted: Option<ObjectId>,
    /// What moved the highlight there last, and whether the pointer may
    /// move it now.
    pub(super) highlighter: Highlighter,
    /// The window the pointer is on, by its surface: the highlight follows
    /// the pointer only as it enters another.
    pub(super) pointed: Option<ObjectId>,
    /// Whether the pointer is on the highlighted window's close button.
    pub(super) on_close: bool,
    /// Each window's lift, by its surface, while it is or was highlighted.
    pub(super) lifts: Vec<(ObjectId, Lift)>,
    /// Each window's way to a slot laid out anew while the overview showed,
    /// by its surface: from where it was drawn then, while it moves.
    pub(super) moves: Vec<(ObjectId, Move)>,
    /// The windows asked to close from the overview, by their surfaces,
    /// while they fade, or wait for their clients to go.
    pub(super) departures: Vec<(ObjectId, Departure)>,
    /// Whether a component that draws its search and dock is on its way.
    pub(super) drawer: Drawer,
    /// The opening that awaits its component's first picture, while one
    /// does (`ready`).
    pub(super) awaited: Option<Awaited>,
    /// The component's window whose first configure is held until the
    /// content is revealed, by its surface (`ready`).
    pub(super) held_configure: Option<ObjectId>,
    /// What becomes of what is typed and pressed as the overview opens:
    /// held for its component alone, in order, until a frame reads its
    /// picture (`ready`).
    pub(super) typing: Typing,
    /// When what is held for the opening's component is dropped, unless a
    /// frame read its picture by then, in microseconds of
    /// `CLOCK_MONOTONIC` (`ready`).
    pub(super) hold_until: Option<i64>,
    /// Why what is held is dropped, where the one rule, judging the
    /// keyboard again now, drops it (`ready`).
    pub(super) dropping: Dropped,
    /// The window a press gripped, while the button is held
    /// (`super::grip`).
    pub(super) grip: Option<super::grip::Grip>,
    /// When a wheel's click over the overview showed another workspace
    /// last, in microseconds (`super::grip`).
    pub(super) scrolled_us: Option<i64>,
    /// How far a high resolution wheel turned over the overview since its
    /// last whole click, in 120ths of one (`super::grip`).
    pub(super) wheel: i32,
    /// What is to be said at debug of the component held ready, of each
    /// opening and of what was held handed on, until it is taken (`ready`,
    /// decision 0352).
    pub(super) said: Vec<OverviewSaid>,
}

/// What moved the overview's highlight last, and whether the pointer may
/// move it now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Highlighter {
    /// The pointer: the highlight follows it, and leaves with it.
    Pointer,
    /// The keyboard: the highlight stays when the pointer leaves every
    /// window, as a preview with the key focus keeps its overlay in
    /// gnome-shell.
    Keyboard,
    /// A window departed, and the others moved under a pointer that stood
    /// still: the highlight waits for the pointer to move.
    Held,
}

/// A window's way from where it was drawn to its slot, laid out anew: 0
/// where it was, 1 its slot, on the move's curve.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Move {
    /// Where it was drawn when its slot changed, unlifted.
    from: Rectangle<Logical>,
    /// How far it is on its way.
    progress: Transition,
}

/// A window asked to close from the overview: out of the layout at once,
/// fading out where it was drawn, until its client takes it away -- or
/// back, where its client has not by the end of its fade.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Departure {
    /// Where it was drawn when it was asked to close, lifted as it was.
    drawn: Rectangle<Logical>,
    /// How opaque it is drawn, on the fade's curve.
    opacity: Transition,
    /// When its fade ends, its client given until then to take it away,
    /// in microseconds; `None` while the fade waits for its first frame.
    answer_us: Option<i64>,
    /// Whether it came back, its client not having taken it away by the
    /// end of its fade, or the overview left: it is laid out, or goes back
    /// to its place, again, and fades in.
    returned: bool,
}

/// A highlighted window's lift, as gnome-shell's preview has two: its size,
/// which grows as the desktop moves a thing (`WINDOW_SCALE_TIME`), and its
/// close button, which fades in as the desktop fades a thing
/// (`WINDOW_OVERLAY_FADE_TIME`) -- each 0 settled and 1 lifted, both from
/// the same start over the same duration.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Lift {
    /// How far it is grown about its centre.
    size: Transition,
    /// How far its close button is shown.
    overlay: Transition,
}

impl Lift {
    /// A window in its slot, its overlay hidden.
    const fn settled() -> Self {
        Self {
            size: Transition::resting(0.0, Curve::Move),
            overlay: Transition::resting(0.0, Curve::Fade),
        }
    }

    /// Asks it to lift, at 1, or settle, at 0 ([`Transition::go`]).
    fn go(&mut self, to: f64, shown_us: i64, duration_us: i64) {
        self.size.go(to, shown_us, duration_us);
        self.overlay.go(to, shown_us, duration_us);
    }

    /// Starts it at the frame being drawn ([`Transition::start`]).
    fn start(&mut self, frame: FrameTime) {
        self.size.start(frame);
        self.overlay.start(frame);
    }

    /// Whether it still moves at `at_us`, or waits to start.
    fn is_moving(&self, at_us: i64) -> bool {
        self.size.is_moving(at_us) || self.overlay.is_moving(at_us)
    }

    /// Whether it is asked to lift, not to settle.
    fn lifting(&self) -> bool {
        self.size.target() > 0.0
    }
}

impl Overview {
    /// The pointer moved: a highlight held since a departure follows it
    /// again.
    pub(super) fn release_highlight(&mut self) {
        if self.highlighter == Highlighter::Held {
            self.highlighter = Highlighter::Pointer;
        }
    }
}

impl Default for Overview {
    fn default() -> Self {
        Self {
            shown: false,
            passage: Transition::resting(0.0, Curve::Move),
            windows_area: Rectangle::default(),
            windows_hidden: false,
            windows_shown: Transition::resting(1.0, Curve::Fade),
            strip_area: Rectangle::default(),
            dock: Dock::default(),
            slots: Vec::new(),
            captions: Vec::new(),
            highlighted: None,
            highlighter: Highlighter::Pointer,
            pointed: None,
            on_close: false,
            lifts: Vec::new(),
            moves: Vec::new(),
            departures: Vec::new(),
            drawer: Drawer::NoneComing,
            awaited: None,
            held_configure: None,
            typing: Typing::Free,
            hold_until: None,
            dropping: Dropped::Elsewhere,
            grip: None,
            scrolled_us: None,
            wheel: 0,
            said: Vec::new(),
        }
    }
}

/// `slot` lifted `lift` of the way: grown about its centre as gnome-shell
/// scales a preview, by [`LIFT`] pixels each side at the longer side,
/// rounded by its edges.
#[must_use]
pub(super) fn lifted(slot: Rectangle<Logical>, lift: f64) -> Rectangle<Logical> {
    if lift <= 0.0 {
        return slot;
    }
    let longest = f64::from(slot.size.width.max(slot.size.height).max(1));
    let growth = f64::from(2 * LIFT) * lift / longest;
    let (origin_x, origin_y) = (f64::from(slot.location.x), f64::from(slot.location.y));
    let (width, height) = (f64::from(slot.size.width), f64::from(slot.size.height));
    let (wider, taller) = (width * growth / 2.0, height * growth / 2.0);
    let pixel = |value: f64| {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a place on or near the output, held to i32"
        )]
        let whole = value
            .round()
            .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
        whole
    };
    let (x, y) = (pixel(origin_x - wider), pixel(origin_y - taller));
    let (right, bottom) = (
        pixel(origin_x + width + wider),
        pixel(origin_y + height + taller),
    );
    Rectangle::new(
        Point::new(x, y),
        Size::new(right.saturating_sub(x), bottom.saturating_sub(y)),
    )
}

/// A rectangle of `width` by `height` whose centre is (`x`, `y`), its edges
/// rounded to whole pixels.
fn centred_on(x: f64, y: f64, width: f64, height: f64) -> Rectangle<Logical> {
    let pixel = |value: f64| {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a place on or near the output, held to i32"
        )]
        let rounded = value
            .round()
            .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
        rounded
    };
    let (left, top) = (pixel(x - width / 2.0), pixel(y - height / 2.0));
    let (right, bottom) = (pixel(x + width / 2.0), pixel(y + height / 2.0));
    Rectangle::new(
        Point::new(left, top),
        Size::new(right.saturating_sub(left), bottom.saturating_sub(top)),
    )
}

/// Where the icon of a caption, `size` at its full size, is drawn under a
/// window drawn at `window`, grown `grown` of the way to that size about
/// its centre: centred under the window, [`ICON_OVERLAP`] of its height
/// above the window's bottom edge.
#[must_use]
pub(super) fn icon_place(
    window: Rectangle<Logical>,
    size: Size<Logical>,
    grown: f64,
) -> Rectangle<Logical> {
    let (width, height) = (f64::from(size.width), f64::from(size.height));
    let centre_x = f64::from(window.location.x) + f64::from(window.size.width) / 2.0;
    let bottom = f64::from(window.location.y) + f64::from(window.size.height);
    let centre_y = bottom - height * ICON_OVERLAP + height / 2.0;
    let grown = grown.clamp(0.0, 1.0);
    centred_on(centre_x, centre_y, width * grown, height * grown)
}

/// Where the title of a caption, `size`, is drawn under a window drawn at
/// `window` whose icon is `icon_height` tall: centred [`ICON_TITLE_SPACING`]
/// pixels under the icon at its full size, and moved onto `output` where
/// it would leave it, so that it is seen whole; on an output too small for
/// it, its top left corner on the output's.
#[must_use]
pub(super) fn title_place(
    window: Rectangle<Logical>,
    icon_height: i32,
    size: Size<Logical>,
    output: Rectangle<Logical>,
) -> Rectangle<Logical> {
    let (width, height) = (f64::from(size.width), f64::from(size.height));
    let centre_x = f64::from(window.location.x) + f64::from(window.size.width) / 2.0;
    let top = f64::from(window.location.y)
        + f64::from(window.size.height)
        + f64::from(icon_height) * (1.0 - ICON_OVERLAP)
        + ICON_TITLE_SPACING;
    let wanted = centred_on(centre_x, top + height / 2.0, width, height);
    let right = output
        .location
        .x
        .saturating_add(output.size.width)
        .saturating_sub(wanted.size.width);
    let lowest = output
        .location
        .y
        .saturating_add(output.size.height)
        .saturating_sub(wanted.size.height);
    let x = wanted.location.x.min(right).max(output.location.x);
    let y = wanted.location.y.min(lowest).max(output.location.y);
    Rectangle::new(Point::new(x, y), wanted.size)
}

/// Where the close button of a window drawn at `window` goes: its picture
/// centred on the window's top right corner, as gnome-shell aligns it.
#[must_use]
pub(super) fn close_place(window: Rectangle<Logical>) -> Rectangle<Logical> {
    let side = i32::try_from(super::chrome::CLOSE_SIDE).unwrap_or(i32::MAX);
    let right = window.location.x.saturating_add(window.size.width);
    Rectangle::new(
        Point::new(
            right.saturating_sub(side / 2),
            window.location.y.saturating_sub(side / 2),
        ),
        Size::new(side, side),
    )
}

/// Whether `(x, y)` is on the disc of the close button drawn at `place`.
#[must_use]
pub(super) fn on_close_button(place: Rectangle<Logical>, x: f64, y: f64) -> bool {
    let centre_x = f64::from(place.location.x) + f64::from(place.size.width) / 2.0;
    let centre_y = f64::from(place.location.y) + f64::from(place.size.height) / 2.0;
    let (dx, dy) = (x - centre_x, y - centre_y);
    // Squared, so that no `hypot` links `libm` (`tests/linked.rs`).
    dx * dx + dy * dy <= (CLOSE_DIAMETER / 2.0) * (CLOSE_DIAMETER / 2.0)
}

/// The indices of `slots` in reading order: row by row from the top, and
/// left to right in each. A row is the slots that share some height: the
/// layout centres one row's windows on its middle, and bottom-aligns them
/// where there are several rows (`expose`), so the tops of one row differ
/// with their windows' heights, while the next row starts below the
/// lowest of them.
fn reading_order(slots: &[Rectangle<Logical>]) -> Vec<usize> {
    let mut by_top: Vec<usize> = (0..slots.len()).collect();
    by_top.sort_by_key(|at| (slots[*at].location.y, slots[*at].location.x));
    let mut rows: Vec<(i32, Vec<usize>)> = Vec::new();
    for at in by_top {
        let slot = slots[at];
        let bottom = slot.location.y.saturating_add(slot.size.height);
        match rows.last_mut() {
            Some((row_bottom, row)) if slot.location.y < *row_bottom => {
                *row_bottom = (*row_bottom).max(bottom);
                row.push(at);
            }
            _ => rows.push((bottom, vec![at])),
        }
    }
    rows.into_iter()
        .flat_map(|(_, mut row)| {
            row.sort_by_key(|at| slots[*at].location.x);
            row
        })
        .collect()
}

/// Whether `to` lies `direction` of `from` -- wholly beyond its edge that
/// way, as `St`'s focus navigation keeps a candidate -- and how far: the
/// distance between their centres along the way, with the distance across
/// it weighed double, so that the window most nearly straight ahead wins.
/// `None` where it does not lie that way.
fn distance_towards(
    from: Rectangle<Logical>,
    to: Rectangle<Logical>,
    direction: Direction,
) -> Option<i64> {
    let centre = |rect: Rectangle<Logical>| {
        (
            i64::from(rect.location.x) * 2 + i64::from(rect.size.width),
            i64::from(rect.location.y) * 2 + i64::from(rect.size.height),
        )
    };
    let ((fx, fy), (tx, ty)) = (centre(from), centre(to));
    let right = |rect: Rectangle<Logical>| rect.location.x.saturating_add(rect.size.width);
    let bottom = |rect: Rectangle<Logical>| rect.location.y.saturating_add(rect.size.height);
    let (beyond, along, across) = match direction {
        Direction::Left => (right(to) <= from.location.x, fx - tx, (ty - fy).abs()),
        Direction::Right => (to.location.x >= right(from), tx - fx, (ty - fy).abs()),
        Direction::Up => (bottom(to) <= from.location.y, fy - ty, (tx - fx).abs()),
        Direction::Down => (to.location.y >= bottom(from), ty - fy, (tx - fx).abs()),
        Direction::Next | Direction::Previous => return None,
    };
    beyond.then_some(along + 2 * across)
}

/// The point `progress` of the way from `from` to `to`: each edge
/// `progress` of its way, rounded to its pixel, so that an edge moving one
/// way never steps back however the rest rounds -- rounding the corner and
/// the size each on its own would move the far edges by a pixel to and
/// fro.
#[must_use]
pub(super) fn between(
    from: Rectangle<Logical>,
    to: Rectangle<Logical>,
    progress: f64,
) -> Rectangle<Logical> {
    let step = |from: i32, to: i32| {
        let value = f64::from(from) + (f64::from(to) - f64::from(from)) * progress;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "between two values within i32, held to it"
        )]
        let whole = value
            .round()
            .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
        whole
    };
    let left = step(from.location.x, to.location.x);
    let top = step(from.location.y, to.location.y);
    let right = step(
        from.location.x.saturating_add(from.size.width),
        to.location.x.saturating_add(to.size.width),
    );
    let bottom = step(
        from.location.y.saturating_add(from.size.height),
        to.location.y.saturating_add(to.size.height),
    );
    Rectangle::new(
        Point::new(left, top),
        Size::new(right.saturating_sub(left), bottom.saturating_sub(top)),
    )
}

/// How far in from the work area's edges the windows are laid out while no
/// overview component said where: the workspace's margin of gnome-shell's
/// `WorkspacesView` at 1280 pixels across, so that the overview stays
/// usable with the shell's component down.
pub(super) const FALLBACK_MARGIN: i32 = 48;

/// The largest rectangle of `size`'s shape inside `area`, centred in it.
#[must_use]
pub(super) fn fitted(size: Size<Logical>, area: Rectangle<Logical>) -> Rectangle<Logical> {
    if size.width <= 0 || size.height <= 0 {
        return area;
    }
    let (width, height) = (i64::from(size.width), i64::from(size.height));
    let (room_width, room_height) = (i64::from(area.size.width), i64::from(area.size.height));
    let (fit_width, fit_height) = if room_width * height <= room_height * width {
        (room_width, room_width * height / width)
    } else {
        (room_height * width / height, room_height)
    };
    let held = |value: i64| i32::try_from(value).unwrap_or(i32::MAX);
    let (fit_width, fit_height) = (held(fit_width), held(fit_height));
    Rectangle::new(
        Point::new(
            area.location.x + (area.size.width - fit_width) / 2,
            area.location.y + (area.size.height - fit_height) / 2,
        ),
        Size::new(fit_width, fit_height),
    )
}

/// `rect`, a part of `whole`, drawn where `whole` is drawn into `into`.
#[must_use]
pub(super) fn scaled(
    rect: Rectangle<Logical>,
    whole: Rectangle<Logical>,
    into: Rectangle<Logical>,
) -> Rectangle<Logical> {
    let x_scale = f64::from(into.size.width) / f64::from(whole.size.width.max(1));
    let y_scale = f64::from(into.size.height) / f64::from(whole.size.height.max(1));
    let map = |value: i32, from: i32, to: i32, scale: f64| {
        let mapped = f64::from(to) + (f64::from(value) - f64::from(from)) * scale;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a place on or near the output, held to i32"
        )]
        let whole = mapped
            .round()
            .clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32;
        whole
    };
    let left = map(rect.location.x, whole.location.x, into.location.x, x_scale);
    let top = map(rect.location.y, whole.location.y, into.location.y, y_scale);
    let right = map(
        rect.location.x.saturating_add(rect.size.width),
        whole.location.x,
        into.location.x,
        x_scale,
    );
    let bottom = map(
        rect.location.y.saturating_add(rect.size.height),
        whole.location.y,
        into.location.y,
        y_scale,
    );
    Rectangle::new(
        Point::new(left, top),
        Size::new(right.saturating_sub(left), bottom.saturating_sub(top)),
    )
}

/// A window at `rect` on `output`, drawn in a workspace's `thumbnail`.
#[must_use]
pub(super) fn miniature(
    rect: Rectangle<Logical>,
    output: Rectangle<Logical>,
    thumbnail: Rectangle<Logical>,
) -> Rectangle<Logical> {
    scaled(rect, output, thumbnail)
}

impl Desktop {
    /// Where the overview lays the windows out: where its component said,
    /// or the work area less a margin while none did.
    pub(super) fn overview_area(&self) -> Rectangle<Logical> {
        let area = self.management.overview.windows_area;
        if area.size.width > 0 && area.size.height > 0 {
            return area;
        }
        let work = self.work_area();
        Rectangle::new(
            Point::new(
                work.location.x.saturating_add(FALLBACK_MARGIN),
                work.location.y.saturating_add(FALLBACK_MARGIN),
            ),
            Size::new(
                (work.size.width - 2 * FALLBACK_MARGIN).max(0),
                (work.size.height - 2 * FALLBACK_MARGIN).max(0),
            ),
        )
    }

    /// The workspace shown, as the overview draws it: the work area's shape
    /// fitted into the overview's area, as tall as the area where the area
    /// is wide enough -- gnome-shell's workspace, whose width is its height
    /// times the work area's (`WorkspaceLayout.vfunc_get_preferred_width`,
    /// `workspace.js:607-616`, 51.0), centred (`WorkspacesView`'s
    /// `_getFirstFitSingleWorkspaceBox`). The windows are laid out inside
    /// it, as gnome-shell lays them out inside the workspace's background.
    pub(super) fn overview_card(&self) -> Rectangle<Logical> {
        fitted(self.work_area().size, self.overview_area())
    }

    /// Whether the overview is shown, or being opened.
    #[must_use]
    pub const fn is_overview_shown(&self) -> bool {
        self.management.overview.shown
    }

    /// How far the overview is open at the frame being drawn: 0 for the
    /// desktop, 1 for the overview, between while it opens or leaves.
    #[must_use]
    pub fn overview_progress(&self) -> f64 {
        self.management
            .overview
            .passage
            .value(self.management.frame_us)
    }

    /// Records for the shell how far the overview is open at the frame
    /// being drawn, where it changed: told every frame its passage moves,
    /// as the desktop's position along the workspaces is
    /// (`super::slide`), for the component's own use: the compositor
    /// draws the component as far as the overview is open
    /// (`Desktop::place_overview_component`), and the component draws its
    /// parts whole.
    pub(super) fn tell_progress(&mut self) {
        let progress = super::slide::told(self.overview_progress());
        if self.management.told_progress != Some(progress) {
            self.management.told_progress = Some(progress);
            self.record(super::ShellChange::Progress(progress));
        }
    }

    /// Opens the overview, or leaves it; the shell is told, and the keyboard
    /// goes to the overview's component while it shows, every other
    /// client's popup holding a grab dismissed as it opens. While the
    /// session is locked it is not opened.
    pub(super) fn show_overview(&mut self, shown: bool) {
        // Locked, the overview stays shut, whoever asks -- the Super key,
        // the shell: nothing but the lock screen shows (`lock`).
        if self.management.overview.shown == shown || (shown && self.is_locked()) {
            return;
        }
        self.management.overview.shown = shown;
        // Left otherwise than by a swipe's fingers letting go of its
        // passage -- a key, the shell, the lock -- the fingers hold it no
        // longer: their steps from then reopen nothing, and it leaves on
        // its own (`super::slide`).
        if !shown && self.fingers_hold(super::swipe::Axis::Along) {
            self.management.swipe = None;
        }
        // Two fingers' scroll over it holds the workspaces no longer: they
        // go back to where the scroll began, as a cancelled swipe's do.
        if !shown && self.scroll_holds() {
            self.swipe_end(self.management.frame_us, true);
        }
        // A window gripped is let go of where it was.
        self.drop_grip();
        if shown {
            // Its component is due to show: asked whether it answers.
            self.want_part_answer(ShellSurface::Overview);
        }
        // The passage starts with the next frame drawn, from where the
        // last one showed it -- opening, once the component's picture is
        // there to come with it (`ready`).
        let shown_us = self.management.frame_us;
        let (passage_us, lift_us) = (self.animated(ANIMATION_US), self.animated(LIFT_US));
        self.go_to_overview(shown, self.dispatched_us);
        if shown {
            // What is typed after Super is the search's alone: no other
            // client's menu keeps the keyboard, and no serial of before
            // grants one again (`popup`). The keyboard moves once, below.
            self.dismiss_grabs_at_opening();
        }
        // No window is highlighted while the windows move to or from their
        // slots; the pointer's is found again once they rest. Left, the
        // window highlighted settles as the windows go back.
        let overview = &mut self.management.overview;
        overview.highlighted = None;
        overview.pointed = None;
        overview.on_close = false;
        if shown {
            // Opened, every window comes from its place: no way to a slot
            // and no departure of the last time is left.
            overview.lifts.clear();
            overview.moves.clear();
            overview.departures.clear();
            overview.highlighter = Highlighter::Pointer;
            // The component's search is cleared as it opens: the windows
            // come shown, and the dock comes in with the passage.
            overview.windows_hidden = false;
            overview.windows_shown = Transition::resting(1.0, Curve::Fade);
            overview.dock.opened(shown_us, passage_us);
        } else {
            // Left while its search showed its results in their place, the
            // windows -- and the workspace's card with them -- come back
            // with the passage, fading in over it as they move back from
            // their slots, never missing while the overview closes.
            overview.windows_hidden = false;
            overview.windows_shown.go(1.0, shown_us, passage_us);
        }
        for (_, lift) in &mut overview.lifts {
            lift.go(0.0, shown_us, lift_us);
        }
        // Left, a window asked to close that is still there comes back with
        // the passage, fading in where it is drawn, as it is still there.
        for (_, departure) in &mut overview.departures {
            departure.returned = true;
            departure.opacity.go(1.0, shown_us, passage_us);
        }
        self.record(ShellChange::Overview(shown));
        if shown {
            // Opened, every slot is told anew: what the shell was told the
            // last time went with it. Left, the windows move back from
            // their slots.
            self.management.overview.slots.clear();
            self.lay_out_overview();
        }
        self.changed = Changed::Places;
        self.pointer.stale = true;
        self.focus_keyboard();
    }

    /// Opens the overview where it is left, and leaves it where it shows:
    /// the Super key.
    pub fn toggle_overview(&mut self) {
        self.show_overview(!self.management.overview.shown);
    }

    /// Lays the windows of the workspace shown out in the overview's area:
    /// while the overview is open alone. Left, it keeps the slots its
    /// windows move back from.
    pub(super) fn lay_out_overview(&mut self) {
        if !self.management.overview.shown {
            return;
        }
        let active = self.management.workspaces.active();
        let shown: Vec<(ObjectId, Rectangle<Logical>)> = self
            .windows
            .iter()
            .filter(|window| window.part.is_none() && window.workspace == active)
            .filter(|window| {
                self.departure(&window.toplevel.wl_surface().id())
                    .is_none_or(|departure| departure.returned)
            })
            .filter_map(|window| {
                let surface = window.toplevel.wl_surface();
                Some((
                    surface.id(),
                    Rectangle::new(window.location?, self.geometry(surface).size),
                ))
            })
            .collect();
        let rects: Vec<Rectangle<Logical>> = shown.iter().map(|(_, rect)| *rect).collect();
        let area = self.overview_card();
        let height = self.output_rect().size.height;
        let laid = expose::slots(&rects, area, height);
        let slots: Vec<(ObjectId, Rectangle<Logical>)> =
            shown.into_iter().map(|(id, _)| id).zip(laid).collect();
        self.move_to_slots(&slots);
        self.management.overview.slots = slots;
        // A window without a slot any more -- gone, or moved to another
        // workspace -- is highlighted and lifted no longer.
        let overview = &mut self.management.overview;
        let slotted = |id: &ObjectId| overview.slots.iter().any(|(held, _)| held == id);
        if !overview.highlighted.as_ref().is_some_and(slotted) {
            overview.highlighted = None;
            overview.on_close = false;
        }
        if !overview.pointed.as_ref().is_some_and(slotted) {
            overview.pointed = None;
        }
        overview.lifts.retain(|(id, _)| slotted(id));
        overview.moves.retain(|(id, _)| slotted(id));
        let gripped_gone = overview
            .grip
            .as_ref()
            .is_some_and(|grip| !slotted(&grip.window));
        // A window gone, or no longer shown, departs no more.
        let windows = &self.windows;
        overview.departures.retain(|(id, _)| {
            windows
                .iter()
                .any(|window| window.location.is_some() && window.toplevel.wl_surface().id() == *id)
        });
        if gripped_gone {
            // The window gripped went, or left the workspace shown.
            self.drop_grip();
        }
        self.tell_captions();
        self.changed = Changed::Places;
    }

    /// Records for the shell the windows whose captions the overview shows
    /// now, where they changed: those it lays out, each with its slot's
    /// full width, while it opens or is open ([`Self::lay_out_overview`]),
    /// and each window departing, asked to close, with the width it had,
    /// since it is drawn with its caption as it fades out and may come
    /// back; none once its leaving has ended ([`Self::end_captions`]).
    fn tell_captions(&mut self) {
        let active = self.management.workspaces.active();
        let numbered = |id: &ObjectId| {
            self.windows
                .iter()
                .find(|window| {
                    window.toplevel.wl_surface().id() == *id
                        && window.location.is_some()
                        && window.workspace == active
                })
                .map(|window| window.number)
        };
        let overview = &self.management.overview;
        let slotted = overview
            .slots
            .iter()
            .filter_map(|(id, slot)| Some((numbered(id)?, u32::try_from(slot.size.width).ok()?)));
        let departing = overview
            .departures
            .iter()
            .filter(|(id, _)| !overview.slots.iter().any(|(held, _)| held == id))
            .filter_map(|(id, _)| {
                let number = numbered(id)?;
                overview
                    .captions
                    .iter()
                    .find(|(held, _)| *held == number)
                    .copied()
            });
        let wanted: Vec<(WindowNumber, u32)> = slotted.chain(departing).collect();
        if wanted != self.management.overview.captions {
            self.management.overview.captions.clone_from(&wanted);
            self.record(ShellChange::Captions(wanted));
        }
    }

    /// The captions wanted no more once the overview's leaving has ended
    /// at the frame of `at_us`: the shell draws none while it is closed.
    pub(super) fn end_captions(&mut self, at_us: i64) {
        let overview = &self.management.overview;
        if !overview.shown && !overview.captions.is_empty() && overview.passage.value(at_us) <= 0.0
        {
            self.management.overview.captions.clear();
            self.record(ShellChange::Captions(Vec::new()));
        }
    }

    /// Each window whose slot `slots` changes sets out from where it is
    /// drawn now to its new one, over the one duration on the move's
    /// curve; a window come back from its departure, from where it was
    /// drawn as it departed. Any other window that had no slot before --
    /// the overview just opened, or the window just shown -- takes its slot
    /// at once.
    fn move_to_slots(&mut self, slots: &[(ObjectId, Rectangle<Logical>)]) {
        let (frame_us, duration_us) = (self.management.frame_us, self.animated(REARRANGE_US));
        let mut moves = Vec::new();
        for (id, slot) in slots {
            let from = match self.overview_slot(id) {
                Some(old) => (old != *slot).then(|| self.placed_slot(id)).flatten(),
                None => self
                    .departure(id)
                    .filter(|departure| departure.returned)
                    .map(|departure| departure.drawn),
            };
            if let Some(from) = from {
                let mut progress = Transition::resting(0.0, Curve::Move);
                progress.go(1.0, frame_us, duration_us);
                moves.push((id.clone(), Move { from, progress }));
            }
        }
        let overview = &mut self.management.overview;
        overview
            .moves
            .retain(|(id, _)| !moves.iter().any(|(moved, _)| moved == id));
        overview.moves.extend(moves);
    }

    /// The window of `id` goes to its slot from `from`, where it was drawn:
    /// let go where a drag takes it nowhere (`super::grip`), as gnome-shell
    /// snaps a dragged preview back.
    pub(super) fn move_from(&mut self, id: &ObjectId, from: Rectangle<Logical>) {
        let mut progress = Transition::resting(0.0, Curve::Move);
        progress.go(1.0, self.management.frame_us, self.animated(REARRANGE_US));
        let overview = &mut self.management.overview;
        overview.moves.retain(|(moved, _)| moved != id);
        overview.moves.push((id.clone(), Move { from, progress }));
    }

    /// Where the window of `id` is drawn in the overview wholly open,
    /// unlifted: on its way to its slot, or in it.
    fn placed_slot(&self, id: &ObjectId) -> Option<Rectangle<Logical>> {
        let slot = self.overview_slot(id)?;
        let at = self.management.frame_us;
        Some(
            self.management
                .overview
                .moves
                .iter()
                .find(|(held, _)| held == id)
                .map_or(slot, |(_, way)| {
                    between(way.from, slot, way.progress.value(at))
                }),
        )
    }

    /// Where `window`, placed at `at` on the desktop, is drawn in the
    /// overview `progress` of the way open, at the frame being drawn: on its
    /// way between its place and where it is drawn in the overview wholly
    /// open, lifted as far as it is; a window minimised has no place of
    /// its own to move from, and one departing is drawn where it was when
    /// it was asked to close, and goes back to its place from there as the
    /// overview is left.
    pub(super) fn overview_place(
        &self,
        window: &super::Window,
        at: Point<Logical>,
        progress: f64,
    ) -> Rectangle<Logical> {
        let root = window.toplevel.wl_surface();
        let id = root.id();
        let real = Rectangle::new(at, self.geometry(root).size);
        let placed = self
            .placed_slot(&id)
            .or_else(|| self.departure(&id).map(|departure| departure.drawn))
            .unwrap_or(real);
        // A window departing while the overview shows stays where it was
        // drawn when it was asked to close, whatever of the passage is left.
        let departing = self
            .departure(&id)
            .is_some_and(|departure| !departure.returned);
        let still = window.minimised || (self.management.overview.shown && departing);
        let from = if still { placed } else { real };
        lifted(between(from, placed, progress), self.lift_of(&id).0)
    }

    /// Where the window of `id` is drawn in the overview at the frame being
    /// drawn, and how opaque: none where it is not drawn there -- the
    /// overview left, the window on another workspace, or faded out.
    #[must_use]
    pub fn overview_drawn(&self, id: &ObjectId) -> Option<(Rectangle<Logical>, f64)> {
        let progress = self.overview_progress();
        if progress <= 0.0 {
            return None;
        }
        let window = &self.windows[self.index_of(id)?];
        let at = window.location?;
        let opacity = self.overview_opacity(id);
        (window.part.is_none()
            && window.workspace == self.management.workspaces.active()
            && opacity > 0.0)
            .then(|| (self.overview_place(window, at, progress), opacity))
    }

    /// The departure of the window of `id`, where it was asked to close
    /// from the overview.
    fn departure(&self, id: &ObjectId) -> Option<&Departure> {
        self.management
            .overview
            .departures
            .iter()
            .find(|(held, _)| held == id)
            .map(|(_, departure)| departure)
    }

    /// How opaque the window of `id` is drawn in the overview at the frame
    /// being drawn: a departing one fades out, and in again as it comes
    /// back; every one fades out while the component's search shows its
    /// results in their place.
    pub(super) fn overview_opacity(&self, id: &ObjectId) -> f64 {
        let at = self.management.frame_us;
        self.departure(id)
            .map_or(1.0, |departure| departure.opacity.value(at))
            * self.overview_windows_shown()
    }

    /// How far the windows and the workspace's card they lie on are shown
    /// in the overview at the frame being drawn: they fade out while the
    /// component's search shows its results in their place, and in again
    /// when it gives the place back or the overview is left, as
    /// gnome-shell fades its whole workspaces display while it searches
    /// (`overviewControls.js`, `_onSearchChanged`).
    pub(super) fn overview_windows_shown(&self) -> f64 {
        self.management
            .overview
            .windows_shown
            .value(self.management.frame_us)
    }

    /// The window of `id` asked to close from the overview, where it has a
    /// slot: it leaves the layout at once and fades out from where it is
    /// drawn, and the others move to their new slots, without waiting for
    /// its client. A client that has not taken it away by the end of its
    /// fade has it back ([`Self::advance_overview`]).
    pub(super) fn depart(&mut self, id: &ObjectId) {
        let Some(drawn) = self.departure_place(id) else {
            return;
        };
        let mut opacity = Transition::resting(1.0, Curve::Fade);
        opacity.go(0.0, self.management.frame_us, self.animated(REARRANGE_US));
        let overview = &mut self.management.overview;
        overview.departures.retain(|(held, _)| held != id);
        overview.departures.push((
            id.clone(),
            Departure {
                drawn,
                opacity,
                answer_us: None,
                returned: false,
            },
        ));
        // The windows moving up under a pointer that stands still are not
        // what it was aimed at.
        overview.highlighter = Highlighter::Held;
        self.lay_out_overview();
    }

    /// Where the window of `id` departs from, asked to close: where it is
    /// drawn, while the overview shows it in a slot -- from its first
    /// frame on, the passage at nought or more.
    fn departure_place(&self, id: &ObjectId) -> Option<Rectangle<Logical>> {
        self.management.overview.shown.then_some(())?;
        self.overview_slot(id)?;
        let window = &self.windows[self.index_of(id)?];
        Some(self.overview_place(window, window.location?, self.overview_progress()))
    }

    /// A dialog of the window of `parent` shown: where that window is
    /// asked to close from the overview, its client asks something before
    /// it goes, and the overview is left so that the dialog, focused for
    /// the person's act, can be answered -- as gnome-shell's `Workspace`
    /// selects a closing window's new transient. Whether it was so.
    pub(super) fn dialog_shown(&mut self, parent: &ObjectId) -> bool {
        let answering = self.management.overview.shown && self.departure(parent).is_some();
        if answering {
            self.show_overview(false);
        }
        answering
    }

    /// The slot of the window of `id`, where the overview has one.
    #[must_use]
    pub fn overview_slot(&self, id: &ObjectId) -> Option<Rectangle<Logical>> {
        self.management
            .overview
            .slots
            .iter()
            .find(|(held, _)| held == id)
            .map(|(_, rect)| *rect)
    }

    /// Each workspace's place in the strip: side by side, of the output's
    /// shape, as tall as the strip, centred in it, no wider together than
    /// it.
    #[must_use]
    pub fn thumbnails(&self) -> Vec<Rectangle<Logical>> {
        let strip = self.management.overview.strip_area;
        let count = self.management.workspaces.count();
        let output = self.output_rect().size;
        if strip.size.width <= 0 || strip.size.height <= 0 || output.height <= 0 {
            return Vec::new();
        }
        let count_i32 = i32::try_from(count).unwrap_or(i32::MAX);
        let spacing = THUMBNAIL_SPACING.saturating_mul(count_i32 - 1);
        let room = (strip.size.width - spacing) / count_i32.max(1);
        let height = strip
            .size
            .height
            .min(room.saturating_mul(output.height) / output.width.max(1));
        if height <= 0 {
            // Too narrow a strip for as many workspaces: none is shown.
            return Vec::new();
        }
        let width = height.saturating_mul(output.width) / output.height;
        let total = width.saturating_mul(count_i32).saturating_add(spacing);
        let left = strip.location.x + (strip.size.width - total) / 2;
        let top = strip.location.y + (strip.size.height - height) / 2;
        (0..count_i32)
            .map(|index| {
                Rectangle::new(
                    Point::new(left + index * (width + THUMBNAIL_SPACING), top),
                    Size::new(width, height),
                )
            })
            .collect()
    }

    /// A press of `button` at `x`, `y` while the overview shows, reaching
    /// no shell surface: a window's slot grips it -- let go, it is
    /// activated, or dragged it is dropped (`super::grip`) --, a workspace
    /// in the strip is shown, anywhere else leaves the overview. While the
    /// highlight is
    /// held after a departure, the pointer not moved since, a press on a
    /// slot or beside every window does nothing: a second click of the one
    /// that closed a window is aimed at nothing the windows moved under it.
    pub(super) fn overview_press(&mut self, button: u32, x: f64, y: f64) {
        if self.management.overview.on_close
            && let Some(window) = self.management.overview.highlighted.clone()
        {
            // The close button: the window's client is asked to close it,
            // and the overview stays.
            self.close(&window);
            return;
        }
        let point = Point::<Logical>::new(whole(x), whole(y));
        if let Some(index) = self
            .thumbnails()
            .iter()
            .position(|thumbnail| thumbnail.contains(point))
        {
            self.show_workspace(index);
            return;
        }
        if self.management.overview.highlighter == Highlighter::Held {
            return;
        }
        if self.fingers_hold(super::swipe::Axis::Across) {
            // The fingers hold the workspaces between two: a press aims at
            // none of their windows, and leaves nothing.
            return;
        }
        // The workspace shown -- the one asked for, while the desktop
        // slides there -- takes the pointer from the first frame (the
        // rulebook's R20.9): its windows where the slide draws them; none
        // where it draws nothing of it yet.
        let Some(dx) = self.active_drawn_dx() else {
            self.show_overview(false);
            return;
        };
        let aimed = Point::<Logical>::new(point.x.saturating_sub(dx), point.y);
        // A window the overview shows has its slot (`overview_window_at`).
        match self
            .overview_window_at(aimed)
            .and_then(|id| Some((self.drawn_slot(&id)?, id)))
        {
            Some((slot, id)) => {
                let drawn = Rectangle::new(
                    Point::new(slot.location.x.saturating_add(dx), slot.location.y),
                    slot.size,
                );
                self.grip(id, drawn, button, (x, y));
            }
            None => self.show_overview(false),
        }
    }

    /// How far the active workspace is drawn from its place at the frame
    /// being drawn: none at rest; while the desktop slides, as far as the
    /// slide puts it, none where it is not drawn at all.
    fn active_drawn_dx(&self) -> Option<i32> {
        if !self.is_sliding() {
            return Some(0);
        }
        let active = self.management.workspaces.active();
        self.shown_bands()
            .into_iter()
            .find(|(number, _)| *number == active)
            .map(|(_, dx)| dx)
    }

    /// Whether the overview rests wholly open: its windows may be
    /// highlighted.
    fn overview_open(&self) -> bool {
        let overview = &self.management.overview;
        overview.shown && !overview.passage.is_moving(self.management.frame_us)
    }

    /// The window highlighted in the overview, by its surface.
    #[must_use]
    pub fn overview_highlighted(&self) -> Option<&ObjectId> {
        self.management.overview.highlighted.as_ref()
    }

    /// Whether the pointer is on the close button of the window
    /// highlighted.
    #[must_use]
    pub const fn is_on_close_button(&self) -> bool {
        self.management.overview.on_close
    }

    /// How far the window of `id` is lifted at the frame being drawn, and
    /// how far its close button is shown, each from 0 to 1.
    #[must_use]
    pub(super) fn lift_of(&self, id: &ObjectId) -> (f64, f64) {
        let at = self.management.frame_us;
        self.management
            .overview
            .lifts
            .iter()
            .find(|(held, _)| held == id)
            .map_or((0.0, 0.0), |(_, lift)| {
                (lift.size.value(at), lift.overlay.value(at))
            })
    }

    /// Whether any window of the overview moves at the frame being drawn:
    /// lifting or settling, on its way to a slot laid out anew, or fading
    /// as it departs or comes back; or its component's dock, going out or
    /// coming back for the search.
    pub(super) fn overview_moving(&self) -> bool {
        let at = self.management.frame_us;
        let overview = &self.management.overview;
        overview.lifts.iter().any(|(_, lift)| lift.is_moving(at))
            || overview.windows_shown.is_moving(at)
            || overview.dock.is_moving(at)
            || overview
                .moves
                .iter()
                .any(|(_, way)| way.progress.is_moving(at))
            || overview
                .departures
                .iter()
                .any(|(_, departure)| departure.opacity.is_moving(at))
    }

    /// Whether the overview's passage moves at `at`, and whether its
    /// component's dock moves for the search then.
    pub(super) fn overview_moving_parts(&self, at: i64) -> (bool, bool) {
        let overview = &self.management.overview;
        (overview.passage.is_moving(at), overview.dock.is_moving(at))
    }

    /// Highlights the window of `window`, or none: the one highlighted
    /// before settles, the new one lifts.
    pub(super) fn set_highlight(&mut self, window: Option<ObjectId>) {
        if self.management.overview.highlighted == window {
            return;
        }
        let shown_us = self.management.frame_us;
        let lift_us = self.animated(LIFT_US);
        let overview = &mut self.management.overview;
        for (id, lift) in &mut overview.lifts {
            if overview.highlighted.as_ref() == Some(id) {
                lift.go(0.0, shown_us, lift_us);
            }
        }
        if let Some(id) = &window {
            if let Some((_, lift)) = overview.lifts.iter_mut().find(|(held, _)| held == id) {
                lift.go(1.0, shown_us, lift_us);
            } else {
                let mut lift = Lift::settled();
                lift.go(1.0, shown_us, lift_us);
                overview.lifts.push((id.clone(), lift));
            }
        }
        overview.highlighted = window;
        overview.on_close = false;
        self.changed = Changed::Places;
    }

    /// Starts the lifts, the ways to new slots and the fades asked for
    /// since the last frame -- a departure's, the windows' for a search --
    /// at `frame`, and forgets the lifts settled and
    /// the ways arrived -- a departure faded out stays,
    /// its window out of the layout until it is gone or comes back. A
    /// departure's client is given until the end of its fade from here: the
    /// one duration, with reduced motion too, which takes the fade itself
    /// at once.
    pub(super) fn start_overview_motion(&mut self, frame: FrameTime) {
        let overview = &mut self.management.overview;
        overview.windows_shown.start(frame);
        overview.dock.start(frame);
        for (_, lift) in &mut overview.lifts {
            lift.start(frame);
        }
        overview
            .lifts
            .retain(|(_, lift)| lift.lifting() || lift.is_moving(frame.at_us));
        for (_, way) in &mut overview.moves {
            way.progress.start(frame);
        }
        overview
            .moves
            .retain(|(_, way)| way.progress.is_moving(frame.at_us));
        for (_, departure) in &mut overview.departures {
            departure.opacity.start(frame);
            departure
                .answer_us
                .get_or_insert(frame.at_us.saturating_add(REARRANGE_US));
        }
    }

    /// The windows asked to close from the overview whose fades a frame
    /// has shown to the end, and when each comes back, its client not
    /// having taken it away by then, in microseconds: while the overview
    /// shows. One still fading waits for its frames, which come of
    /// themselves.
    fn faded_out(&self) -> impl Iterator<Item = i64> + '_ {
        let (overview, frame_us) = (&self.management.overview, self.management.frame_us);
        overview
            .departures
            .iter()
            .filter(move |_| overview.shown)
            .filter(move |(_, departure)| {
                !departure.returned && !departure.opacity.is_moving(frame_us)
            })
            .filter_map(|(_, departure)| departure.answer_us)
    }

    /// When a window asked to close from the overview comes back
    /// ([`Self::advance_overview`]), in microseconds.
    pub(super) fn overview_deadline(&self) -> Option<i64> {
        self.faded_out().min()
    }

    /// Does what is due at `now_us`: each window asked to close from the
    /// overview whose client has not taken it away by the end of its fade,
    /// a frame having shown it faded out, comes back into the layout,
    /// fading in, from where it was drawn to its slot, the others moving to
    /// theirs -- so that a question its client draws in it, about unsaved
    /// work, is seen.
    pub(super) fn advance_overview(&mut self, now_us: i64) {
        if !self.faded_out().any(|at| at <= now_us) {
            return;
        }
        let (frame_us, fade_us) = (self.management.frame_us, self.animated(REARRANGE_US));
        for (_, departure) in &mut self.management.overview.departures {
            if !departure.returned
                && !departure.opacity.is_moving(frame_us)
                && departure.answer_us.is_some_and(|at| at <= now_us)
            {
                departure.returned = true;
                departure.opacity.go(1.0, frame_us, fade_us);
            }
        }
        self.lay_out_overview();
    }

    /// Where the window of `id` is drawn in the overview wholly open: on
    /// its way to its slot, or in it, lifted as far as it is.
    pub(super) fn drawn_slot(&self, id: &ObjectId) -> Option<Rectangle<Logical>> {
        Some(lifted(self.placed_slot(id)?, self.lift_of(id).0))
    }

    /// Highlights the window the pointer at `x`, `y` enters -- `over_shell`
    /// where a surface of the shell's is there -- while the overview rests
    /// wholly open, as a preview shows its overlay on `enter-event`; the
    /// pointer leaving every window takes the highlight with it unless the
    /// keyboard put it there (`leave-event`). The close button, which
    /// reaches beyond the window's corner, is part of it.
    pub(super) fn hover_overview(&mut self, over_shell: bool, x: f64, y: f64) {
        if !self.overview_open() || self.management.overview.highlighter == Highlighter::Held {
            return;
        }
        let overview = &self.management.overview;
        let on_close = !over_shell
            && overview
                .highlighted
                .as_ref()
                .and_then(|id| self.drawn_slot(id))
                .is_some_and(|drawn| on_close_button(close_place(drawn), x, y));
        let point = Point::<Logical>::new(whole(x), whole(y));
        // The highlighted window's title, which holds the pointer above
        // the overview's and the top bar's surfaces too
        // (`overview_title_under`), is the window's (`overview_window_at`).
        let under = if on_close {
            overview.highlighted.clone()
        } else if over_shell {
            None
        } else {
            self.overview_window_at(point)
        };
        if under != overview.pointed {
            let keep = under.is_none() && overview.highlighter == Highlighter::Keyboard;
            self.management.overview.pointed.clone_from(&under);
            if !keep {
                self.set_highlight(under);
                self.management.overview.highlighter = Highlighter::Pointer;
            }
        }
        if self.management.overview.on_close != on_close {
            self.management.overview.on_close = on_close;
            self.changed = Changed::Places;
        }
    }

    /// Moves the highlight `direction` among the overview's windows: from
    /// the one highlighted, or, where none is, to the window with the
    /// focus, else the first.
    pub fn overview_navigate(&mut self, direction: Direction) {
        if !self.overview_open() || self.management.overview.windows_hidden {
            return;
        }
        let slots = &self.management.overview.slots;
        let Some(first) = slots.first() else {
            return;
        };
        let current = self
            .management
            .overview
            .highlighted
            .as_ref()
            .and_then(|id| slots.iter().position(|(held, _)| held == id));
        let next = match current {
            None => self
                .active
                .as_ref()
                .filter(|active| slots.iter().any(|(held, _)| held == *active))
                .cloned()
                .unwrap_or_else(|| first.0.clone()),
            Some(index) => {
                let rects: Vec<Rectangle<Logical>> = slots.iter().map(|(_, slot)| *slot).collect();
                let order = reading_order(&rects);
                let place = order.iter().position(|at| *at == index).unwrap_or(0);
                let count = order.len();
                match direction {
                    Direction::Next => slots[order[(place + 1) % count]].0.clone(),
                    Direction::Previous => slots[order[(place + count - 1) % count]].0.clone(),
                    _ => {
                        let from = slots[index].1;
                        slots
                            .iter()
                            .filter_map(|(id, slot)| {
                                Some((distance_towards(from, *slot, direction)?, id))
                            })
                            .min_by_key(|(distance, _)| *distance)
                            .map_or_else(|| slots[index].0.clone(), |(_, id)| id.clone())
                    }
                }
            }
        };
        self.set_highlight(Some(next));
        self.management.overview.highlighter = Highlighter::Keyboard;
    }

    /// Return in the overview: the window highlighted is activated and the
    /// overview left; where none is, nothing.
    pub fn overview_choose(&mut self) {
        if let Some(window) = self.management.overview.highlighted.clone() {
            self.focus(&window, super::Ground::Input);
            self.show_overview(false);
        }
    }

    /// The caption of the window of `number` from now on: `icon` and
    /// `title`, the shell's surfaces of its caption's role, drawn with it
    /// in the overview; those set before are its caption no longer. The
    /// window may be hidden: shown again, it keeps its number and its
    /// caption, as the shell sets a caption once. A number no window holds
    /// -- never 0, which no window shown ever held -- names one gone while
    /// the request travelled: ignored, as the protocol has it.
    pub(super) fn set_window_caption(
        &mut self,
        number: WindowNumber,
        icon: WlSurface,
        title: WlSurface,
    ) {
        if number.0 == 0 {
            return;
        }
        if let Some(held) = self
            .windows
            .iter_mut()
            .find(|window| window.number == number)
        {
            held.caption = Some(Caption { icon, title });
            self.changed = Changed::Places;
        }
    }

    /// Every surface of the icons of the windows laid out in the overview
    /// while it is shown, drawn yet or not -- a window a search hides keeps
    /// its slot, and its icon is read though not drawn: read with every
    /// frame, as what a frame shows is ([`Desktop::upload`]). The shell
    /// hands the captions over as the overview opens, each commit asking
    /// for a frame of its own, and those frames, at the passage's start,
    /// draw nothing new; the icons read there, the passage's first moving
    /// frame -- which draws them first, grown from nothing -- reads none.
    /// Read in that frame, ten windows' icons made it 0.7 ms dearer than
    /// the frames after it at the median, up to 3.5 ms, on the test laptop,
    /// and it missed its blank where the frame clock's estimate, measured
    /// on the frames before, left it less (roadmap M22.459, ESC-5 of the
    /// escape ledger). The overview closed, none is read here. Tree by
    /// tree, as [`Desktop::upload`] reads what a frame shows: each icon's
    /// surface with its subsurfaces, which commit as one.
    pub(super) fn icons_to_read(&self) -> Vec<Vec<ObjectId>> {
        if !self.management.overview.shown {
            return Vec::new();
        }
        self.management
            .overview
            .slots
            .iter()
            .filter_map(|(id, _)| self.windows[self.index_of(id)?].caption.as_ref())
            .map(|caption| {
                surface_tree(&caption.icon)
                    .into_iter()
                    .map(|(surface, _)| surface.id())
                    .collect()
            })
            .collect()
    }

    /// The size of `surface` as it is drawn, where it shows a buffer: a
    /// caption's.
    fn caption_size(&self, surface: &WlSurface) -> Option<Size<Logical>> {
        let size = self.geometry(surface).size;
        (size.width > 0 && size.height > 0).then_some(size)
    }

    /// Where the icon of the window of `id` is drawn with the window drawn
    /// at `window`, grown `grown` of the way: none where the window has no
    /// caption, or its icon no buffer.
    pub(super) fn caption_icon(
        &self,
        id: &ObjectId,
        window: Rectangle<Logical>,
        grown: f64,
    ) -> Option<(WlSurface, Rectangle<Logical>)> {
        let caption = self.windows[self.index_of(id)?].caption.as_ref()?;
        let size = self.caption_size(&caption.icon)?;
        Some((caption.icon.clone(), icon_place(window, size, grown)))
    }

    /// Where the title of the window of `id` is drawn with the window drawn
    /// at `window`: none where the window has no caption, or its title no
    /// buffer.
    pub(super) fn caption_title(
        &self,
        id: &ObjectId,
        window: Rectangle<Logical>,
    ) -> Option<(WlSurface, Rectangle<Logical>)> {
        let caption = self.windows[self.index_of(id)?].caption.as_ref()?;
        let size = self.caption_size(&caption.title)?;
        let icon_height = self
            .caption_size(&caption.icon)
            .map_or(0, |icon| icon.height);
        Some((
            caption.title.clone(),
            title_place(window, icon_height, size, self.output_rect()),
        ))
    }

    /// The root surface of the window whose caption's icon or title is
    /// `surface`, where it is one: a caption is its window's, drawn with it
    /// and left out with it ([`Desktop::drawn_of`]).
    pub(super) fn captioned(&self, surface: &WlSurface) -> Option<&WlSurface> {
        self.windows
            .iter()
            .find(|window| {
                window
                    .caption
                    .as_ref()
                    .is_some_and(|caption| caption.icon == *surface || caption.title == *surface)
            })
            .map(|window| window.toplevel.wl_surface())
    }

    /// The window of the overview at `point`, the overview wholly open:
    /// the highlighted one where its title shown holds it, as
    /// gnome-shell's title is a reactive child of its preview
    /// (`windowPreview.js`); else the topmost whose slot, or whose icon
    /// where it is drawn, holds it.
    fn overview_window_at(&self, point: Point<Logical>) -> Option<ObjectId> {
        if self.management.overview.windows_hidden {
            return None;
        }
        if let Some(id) = self
            .management
            .overview
            .highlighted
            .as_ref()
            .filter(|id| self.overview_title_at(id, point).is_some())
        {
            return Some(id.clone());
        }
        self.management
            .overview
            .slots
            .iter()
            .rev()
            .find(|(id, slot)| {
                slot.contains(point)
                    || self
                        .caption_icon(id, self.drawn_slot(id).unwrap_or(*slot), 1.0)
                        .is_some_and(|(_, icon)| icon.contains(point))
            })
            .map(|(id, _)| id.clone())
    }

    /// The highlighted window's title, where the overview shows it and it
    /// holds the point `x`, `y`: drawn above the overview's, the top bar's
    /// and the dock's surfaces, it takes the pointer there for its window
    /// ([`Self::pick`]), beneath the banners and the switcher, which take
    /// it where they lie over it.
    pub(super) fn overview_title_under(&self, x: f64, y: f64) -> Option<WlSurface> {
        let point = Point::<Logical>::new(whole(x), whole(y));
        let overview = &self.management.overview;
        overview.shown.then_some(())?;
        self.overview_title_at(overview.highlighted.as_ref()?, point)
    }

    /// The title of the window of `id`, where it is shown and holds
    /// `point`: shown as far as the window is lifted, where it is drawn.
    fn overview_title_at(&self, id: &ObjectId, point: Point<Logical>) -> Option<WlSurface> {
        (self.lift_of(id).1 > 0.0).then_some(())?;
        self.drawn_slot(id)
            .and_then(|drawn| self.caption_title(id, drawn))
            .filter(|(_, title)| title.contains(point))
            .map(|(title, _)| title)
    }

    /// The overview's component's window, where it is shown.
    pub(super) fn overview_surface(&self) -> Option<WlSurface> {
        self.windows
            .iter()
            .find(|window| window.part == Some(ShellSurface::Overview) && window.location.is_some())
            .map(|window| window.toplevel.wl_surface().clone())
    }

    /// Whether the overview is asked for and its passage has not moved yet:
    /// until its first frame, which waits for the component's picture
    /// (`ready`), and in it, the windows are drawn where they lie on the
    /// desktop. The overview is the person's from Super on, the keyboard at
    /// once and the pointer so too; what is given meanwhile is judged by
    /// the overview at rest, as a press held for the component is.
    pub(super) fn is_overview_before_its_passage(&self) -> bool {
        self.management.overview.shown && self.overview_progress() <= 0.0
    }

    /// Whether `root` lies beneath the overview before its passage
    /// ([`Self::is_overview_before_its_passage`]), and so takes no pointer
    /// where the desktop still places it: an application's window or a
    /// popup of one -- beneath the component and its dock as the overview
    /// draws them, the dock wholly out below at the passage's start (the
    /// brief dockclickearly: a click on the dock's place then went to the
    /// window beneath). Once the passage moves, the windows are drawn into
    /// their slots, where they take no input. The close dialog is shown
    /// with none while the overview is (`Desktop::close_dialog_window`).
    pub(super) fn is_beneath_the_overview(&self, root: &WlSurface) -> bool {
        if !self.is_overview_before_its_passage() {
            return false;
        }
        let window = match self
            .popups
            .iter()
            .find(|popup| popup.popup.wl_surface() == root)
        {
            Some(popup) => self.window_under(&popup.popup),
            None => Some(root.clone()),
        };
        self.windows
            .iter()
            .any(|held| Some(held.toplevel.wl_surface()) == window.as_ref() && held.part.is_none())
    }
}

/// The overview drawn.
impl Desktop {
    /// The overview at `progress`: its colour, the workspace shown with its
    /// windows moving to their slots, and the strip of workspaces.
    pub(super) fn place_overview(&self, progress: f64, placed: &mut Vec<Placed>) {
        let output = self.output_rect();
        placed.push(Placed::Fill {
            rect: output,
            colour: translucent(BACKDROP, progress),
        });
        // The workspace grows from the work area, as gnome-shell's from its
        // box in the hidden state (`_computeWorkspacesBoxForState`), and
        // fades with its windows while the search shows its results.
        let card = between(self.work_area(), self.overview_card(), progress);
        let active = self.management.workspaces.active();
        // While the desktop slides between workspaces, each it passes is
        // drawn where the slide puts it, its windows laid out in its card.
        if self.is_sliding() {
            for (number, dx) in self.shown_bands() {
                let mut band = Vec::new();
                if number == active {
                    self.place_overview_workspace(progress, card, &mut band);
                } else {
                    self.place_overview_neighbour(number, card, &mut band);
                }
                placed.extend(
                    band.into_iter()
                        .filter_map(|drawn| drawn.shifted(dx, output)),
                );
            }
        } else {
            self.place_overview_workspace(progress, card, placed);
        }
        if progress < 1.0 {
            return;
        }
        let thumbnails = self.thumbnails();
        for (index, thumbnail) in thumbnails.iter().copied().enumerate() {
            // A workspace shows the background, as the desktop does.
            placed.push(Placed::Fill {
                rect: thumbnail,
                colour: crate::paint::BACKGROUND,
            });
            let shown = self
                .windows
                .iter()
                .filter(|window| window.is_shown_on(index))
                .filter_map(|window| Some((window, window.location?)));
            for (window, at) in shown {
                let root = window.toplevel.wl_surface();
                let real = Rectangle::new(at, self.geometry(root).size);
                placed.push(Placed::Surface {
                    root: root.clone(),
                    at,
                    clip: Some(thumbnail),
                    shadow: false,
                    into: Some(miniature(real, output, thumbnail)),
                    opacity: 1.0,
                });
            }
        }
        // The workspace shown is outlined, the outline moving with the
        // desktop from one workspace to the next, as gnome-shell's
        // indicator follows its scroll adjustment (`_updateIndicator`,
        // `workspaceThumbnail.js`).
        if let Some(outline) = super::slide::outline(&thumbnails, self.workspace_position()) {
            placed.extend(border(outline, INDICATOR_WIDTH, ACCENT));
        }
    }

    /// The workspace shown in the overview at `progress`, in `card`: its
    /// background, and its windows moving to their slots.
    fn place_overview_workspace(
        &self,
        progress: f64,
        card: Rectangle<Logical>,
        placed: &mut Vec<Placed>,
    ) {
        placed.push(Placed::Fill {
            rect: card,
            colour: translucent(crate::paint::BACKGROUND, self.overview_windows_shown()),
        });
        let active = self.management.workspaces.active();
        let highlighted = self.management.overview.highlighted.as_ref();
        let is_highlighted =
            |window: &&Window| highlighted == Some(&window.toplevel.wl_surface().id());
        // A window dragged is drawn under the pointer alone, its place left
        // empty (`grip`).
        let dragged = self.dragged();
        let laid_out = |window: &&Window| {
            window.part.is_none()
                && window.workspace == active
                && dragged != Some(&window.toplevel.wl_surface().id())
        };
        // The window highlighted is drawn above its neighbours, as
        // gnome-shell raises a preview showing its overlay.
        let windows = self
            .windows
            .iter()
            .filter(laid_out)
            .filter(|window| !is_highlighted(window))
            .chain(self.windows.iter().filter(laid_out).filter(is_highlighted))
            .filter_map(|window| Some((window, window.location?)));
        for (window, at) in windows {
            let root = window.toplevel.wl_surface();
            let into = self.overview_place(window, at, progress);
            let opacity = self.overview_opacity(&root.id());
            if opacity <= 0.0 {
                // Faded out, asked to close: nothing of it is drawn.
                continue;
            }
            placed.push(Placed::Surface {
                root: root.clone(),
                at,
                clip: None,
                shadow: false,
                into: Some(into),
                opacity,
            });
            // Its icon, with it, grown as far as the overview is open.
            if let Some((icon, place)) = self.caption_icon(&root.id(), into, progress) {
                placed.push(Placed::Surface {
                    root: icon,
                    at: place.location,
                    clip: None,
                    shadow: false,
                    into: Some(place),
                    opacity,
                });
            }
            let overlay = self.lift_of(&root.id()).1;
            if overlay > 0.0 {
                // Its close button fades in as it lifts.
                placed.push(Placed::Close {
                    of: root.clone(),
                    place: close_place(into),
                    hovered: self.management.overview.on_close && highlighted == Some(&root.id()),
                    opacity: overlay,
                });
            }
        }
    }

    /// The workspace numbered `number`, not the one shown, as the overview
    /// shows it beside the one shown while the desktop slides: its
    /// background in `card`, and its windows in the slots the overview
    /// would lay them out in there.
    fn place_overview_neighbour(
        &self,
        number: usize,
        card: Rectangle<Logical>,
        placed: &mut Vec<Placed>,
    ) {
        placed.push(Placed::Fill {
            rect: card,
            colour: crate::paint::BACKGROUND,
        });
        let shown: Vec<(&Window, Point<Logical>)> = self
            .windows
            .iter()
            .filter(|window| window.part.is_none() && window.workspace == number)
            .filter_map(|window| Some((window, window.location?)))
            .collect();
        let rects: Vec<Rectangle<Logical>> = shown
            .iter()
            .map(|(window, at)| {
                Rectangle::new(*at, self.geometry(window.toplevel.wl_surface()).size)
            })
            .collect();
        let slots = expose::slots(&rects, card, self.output_rect().size.height);
        for ((window, at), slot) in shown.into_iter().zip(slots) {
            placed.push(Placed::Surface {
                root: window.toplevel.wl_surface().clone(),
                at,
                clip: None,
                shadow: false,
                into: Some(slot),
                opacity: 1.0,
            });
        }
    }

    /// The title of the overview's window highlighted -- or of the one
    /// settling after it, while its close button still fades -- above the
    /// overview's, the top bar's and the dock's surfaces, fading with its
    /// close button.
    pub(super) fn place_overview_titles(&self, progress: f64, placed: &mut Vec<Placed>) {
        if self.is_sliding() {
            // The windows move with their workspaces, without captions.
            return;
        }
        let active = self.management.workspaces.active();
        let dragged = self.dragged();
        for window in self.windows.iter().filter(|window| {
            window.part.is_none()
                && window.workspace == active
                && dragged != Some(&window.toplevel.wl_surface().id())
        }) {
            let root = window.toplevel.wl_surface();
            let id = root.id();
            let overlay = self.lift_of(&id).1;
            let opacity = overlay * self.overview_opacity(&id);
            let Some(at) = window.location else {
                continue;
            };
            if opacity <= 0.0 {
                continue;
            }
            let into = self.overview_place(window, at, progress);
            if let Some((title, place)) = self.caption_title(&id, into) {
                placed.push(Placed::Surface {
                    root: title,
                    at: place.location,
                    clip: None,
                    shadow: false,
                    into: Some(place),
                    opacity,
                });
            }
        }
    }
}

/// A coordinate's whole pixel, towards minus infinity.
fn whole(coordinate: f64) -> i32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a coordinate on the output, floored, is a whole pixel within i32"
    )]
    let pixel = coordinate.floor() as i32;
    pixel
}

#[cfg(test)]
mod tests {
    use atomos_graphics::Colour;
    use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};

    use super::{
        BACKDROP, Direction, bar_colour, between, close_place, distance_towards, fitted, lifted,
        on_close_button, reading_order, scaled,
    };

    /// A rectangle at `x`, `y` of `width` by `height`.
    fn rect(x: i32, y: i32, width: i32, height: i32) -> Rectangle<Logical> {
        Rectangle::new(Point::new(x, y), Size::new(width, height))
    }

    #[test]
    fn tab_reads_the_slots_row_by_row_and_left_to_right_whatever_their_heights() {
        // One row, centred on its middle: heights 120, 80 and 100 from the
        // left, so the tops are 40, 60 and 50 -- by the tops alone, Tab
        // would go left, right, middle.
        let one_row = [
            rect(0, 40, 100, 120),
            rect(110, 60, 100, 80),
            rect(220, 50, 100, 100),
        ];
        assert_eq!(reading_order(&one_row), [0, 1, 2]);
        // Two rows, bottom-aligned, given in no order: the lower row's
        // tallest starts above the upper row's bottom no more.
        let two_rows = [
            rect(150, 300, 100, 60),
            rect(0, 20, 100, 180),
            rect(0, 260, 120, 100),
            rect(120, 120, 100, 80),
        ];
        assert_eq!(reading_order(&two_rows), [1, 3, 2, 0]);
        assert_eq!(reading_order(&[]), Vec::<usize>::new());
    }

    #[test]
    fn a_shape_is_fitted_into_an_area_centred_and_a_part_scaled_with_its_whole() {
        let area = Rectangle::new(Point::new(10, 20), Size::new(400, 400));
        assert_eq!(
            fitted(Size::new(1600, 900), area),
            Rectangle::new(Point::new(10, 107), Size::new(400, 225))
        );
        assert_eq!(
            fitted(Size::new(900, 1600), area),
            Rectangle::new(Point::new(97, 20), Size::new(225, 400))
        );
        assert_eq!(fitted(Size::new(0, 5), area), area);
        let whole = Rectangle::new(Point::new(100, 100), Size::new(200, 100));
        let into = Rectangle::new(Point::new(0, 0), Size::new(100, 50));
        let part = Rectangle::new(Point::new(90, 110), Size::new(20, 10));
        assert_eq!(
            scaled(part, whole, into),
            Rectangle::new(Point::new(-5, 5), Size::new(10, 5))
        );
    }

    #[test]
    fn a_rectangle_between_two_is_rounded_to_whole_pixels() {
        let from = Rectangle::new(Point::new(0, 0), Size::new(100, 50));
        let to = Rectangle::new(Point::new(10, -10), Size::new(50, 25));
        assert_eq!(between(from, to, 0.0), from);
        assert_eq!(between(from, to, 1.0), to);
        assert_eq!(
            between(from, to, 0.5),
            Rectangle::new(Point::new(5, -5), Size::new(75, 38))
        );
    }

    #[test]
    fn no_edge_steps_back_while_a_rectangle_moves_and_shrinks() {
        // A window on its way to a slot a third its size: rounded corner
        // and size each on its own, its right edge would go 1 pixel back
        // and forth; rounded by its edges, every edge moves one way.
        let from = Rectangle::new(Point::new(103, 61), Size::new(1001, 677));
        let to = Rectangle::new(Point::new(440, 297), Size::new(334, 226));
        let mut last = from;
        for step in 0..=240 {
            let now = between(from, to, f64::from(step) / 240.0);
            let edges = |rect: Rectangle<Logical>| {
                [
                    rect.location.x,
                    rect.location.y,
                    rect.location.x + rect.size.width,
                    rect.location.y + rect.size.height,
                ]
            };
            let (before, after) = (edges(last), edges(now));
            assert!(after[0] >= before[0] && after[1] >= before[1], "{step}");
            assert!(after[2] <= before[2] && after[3] <= before[3], "{step}");
            last = now;
        }
        assert_eq!(last, to);
    }

    #[test]
    fn a_window_lifts_by_five_pixels_at_its_longer_side_about_its_centre() {
        let slot = Rectangle::new(Point::new(100, 50), Size::new(400, 200));
        assert_eq!(lifted(slot, 0.0), slot);
        // 410 / 400 of its size: 5 more each side across, 2.5 up and down.
        assert_eq!(
            lifted(slot, 1.0),
            Rectangle::new(Point::new(95, 48), Size::new(410, 205))
        );
        assert_eq!(
            lifted(slot, 0.5),
            Rectangle::new(Point::new(98, 49), Size::new(405, 202))
        );
    }

    #[test]
    fn the_close_button_sits_on_the_top_right_corner_and_is_its_disc() {
        let window = Rectangle::new(Point::new(100, 50), Size::new(400, 200));
        let place = close_place(window);
        assert_eq!(
            place,
            Rectangle::new(Point::new(476, 26), Size::new(48, 48))
        );
        assert!(on_close_button(place, 500.0, 50.0));
        assert!(on_close_button(place, 500.0 + 18.9, 50.0));
        assert!(!on_close_button(place, 500.0 + 19.1, 50.0));
        // The picture's corner is clear: no press there is the button's.
        assert!(!on_close_button(place, 477.0, 27.0));
    }

    #[test]
    fn the_nearest_window_straight_ahead_is_the_next_one_that_way() {
        let at = |x, y| Rectangle::new(Point::new(x, y), Size::new(10, 10));
        let from = at(100, 100);
        assert_eq!(
            distance_towards(from, at(150, 100), Direction::Right),
            Some(100)
        );
        assert_eq!(distance_towards(from, at(150, 100), Direction::Left), None);
        assert_eq!(
            distance_towards(from, at(100, 40), Direction::Up),
            Some(120)
        );
        assert_eq!(
            distance_towards(from, at(100, 180), Direction::Down),
            Some(160)
        );
        // Across the way weighs double: a window ahead but far aside is
        // farther than one a little further straight ahead.
        let aside = distance_towards(from, at(130, 160), Direction::Right).expect("ahead");
        let straight = distance_towards(from, at(170, 100), Direction::Right).expect("ahead");
        assert!(straight < aside);
        // Overlapping the way, it is not beyond: not that way.
        assert_eq!(distance_towards(from, at(105, 100), Direction::Right), None);
        assert_eq!(distance_towards(from, at(100, 95), Direction::Up), None);
        assert_eq!(distance_towards(from, at(0, 0), Direction::Next), None);
        assert_eq!(distance_towards(from, at(0, 0), Direction::Previous), None);
    }

    /// The bytes a screen holds of `colour`, opaque: each channel times 255,
    /// rounded, as the renderer writes it.
    fn bytes(colour: Colour) -> [u8; 3] {
        [colour.red, colour.green, colour.blue].map(|channel| {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a channel from 0 to 1, as a byte"
            )]
            let byte = (f64::from(channel) * 255.0).round() as u8;
            byte
        })
    }

    /// Verifies: R21.7. Technique: boundary and partition over the
    /// overview's progress, every hundredth. Oracle: specification (the
    /// owner, 2026-12-30 00:55: black on the desktop, the overview's grey
    /// in it, one colour with it; gnome-shell's `$panel_bg_color` and
    /// `#overviewGroup`'s `$system_base_color`) and invariant (opaque at
    /// every step, growing towards the grey, the bar's white text at 15:1
    /// or more, WCAG 2.2's enhanced contrast being 7:1).
    #[test]
    fn the_bar_goes_from_black_to_the_overview_s_grey_with_its_progress() {
        assert_eq!(bar_colour(0.0), Colour::BLACK);
        assert_eq!(bytes(bar_colour(1.0)), atomos_palette::BACKDROP);
        assert_eq!(bar_colour(1.0), BACKDROP);
        // Beyond either end, held to it.
        assert_eq!(bar_colour(-0.5), Colour::BLACK);
        assert_eq!(bar_colour(1.5), BACKDROP);
        let mut before = [0_u8; 3];
        for step in 0_u8..=100 {
            let colour = bar_colour(f64::from(step) / 100.0);
            assert!(
                (colour.alpha - 1.0).abs() < f32::EPSILON,
                "{step}: {colour:?}"
            );
            let drawn = bytes(colour);
            assert!(
                drawn.iter().zip(before).all(|(now, then)| *now >= then),
                "{step}: {drawn:?} after {before:?}"
            );
            before = drawn;
            let contrast =
                atomos_desktop_testkit::colour::contrast([255.0; 3], drawn.map(f64::from));
            assert!(contrast >= 15.0, "{step}: {contrast}");
        }
        // Half way, half of the grey over black.
        assert_eq!(bytes(bar_colour(0.5)), [0x11, 0x11, 0x13]);
    }
}
