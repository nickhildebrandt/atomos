// SPDX-License-Identifier: GPL-3.0-or-later

//! What the compositor shows: the windows, bottom to top, where each is,
//! and each surface's pixels on the GPU -- the state Mutter's
//! `MetaDisplay`, `MetaWindow` and `MetaWaylandSurface` hold, cut to what a
//! first window needs.
//!
//! The protocol is `atomos-wayland`'s; this module is its handlers. A
//! commit only records what changed -- the newest buffer, its damage, the
//! frame callbacks -- and the frame reads and uploads it ([`Desktop::upload`]),
//! so that a client committing faster than the screen refreshes costs one
//! read per frame, not one per commit. A buffer a client drew on its GPU
//! and shares as DMA-BUFs is imported once, when it is made
//! ([`Desktop::serve_dmabuf`]), and sampled where it lies: never read, and
//! held from the frame that shows it until a later buffer takes its place,
//! as Mutter holds it.
//!
//! The desktop spans every output, side by side, the primary first
//! (`outputs`). Window management follows Mutter's: a new window is told
//! the size of the output the pointer is on as its bounds, is placed when
//! it maps on that output -- over its parent, or centred and cascaded
//! (`place`) -- on the workspace shown, stacked above the others, given the
//! focus and told it is activated; one that covers most of the work area
//! is maximised. A window is maximised, tiled to a half and made full
//! screen on the output it is on, minimised and moved between GNOME's
//! dynamic workspaces (`window`, `workspace`) by its client, by GNOME's
//! keys and by a drag to an edge; the shell's parts and the activities
//! overview, which lays the windows out side by side (`overview`,
//! `expose`), are on the primary output, and the shell's components are
//! told the windows, the focus and the workspaces (`shell`). The window
//! clicked is focused and raised, and a window that goes hands the focus
//! to its parent or to the window used before it on its workspace
//! (`focus`). The pointer's focus is the surface under it, held by the
//! surface a button was pressed on until the last button is let go, and a
//! window moves with the pointer while its client asks or Super is held
//! (`pointer`). While the session is away from the front of its seat, no
//! client has the keyboard or the pointer (`focus`). Popups are placed
//! against their parent and kept on the output, stacked directly above
//! their window, drawn with a bounded margin around the geometry they were
//! configured with -- the shadow and the rounded corners a client draws
//! there, as Mutter draws a popup -- but picked only inside it, and
//! dismissed with a parent no longer shown; a popup that grabs is dismissed
//! by a click outside its client (`popup`). A window is resized from its
//! edges when its client asks (`pointer`).
//!
//! The shell's own parts are stacked above the applications' windows by
//! their role -- the overview's component, the top bar, a notification's
//! banner, the switcher, in that order, the top bar beneath a window shown
//! full screen -- and the top bar's height is taken from the work area
//! (`window`); while the session is locked, nothing but its lock screen
//! shows or takes input (`lock`). A token lets one client hand the
//! focus to another (`activation`), and a sandbox's clients connect through
//! a socket of their own (`sandbox`). Copy and paste is granted for a
//! client's own input, and a drag follows the pointer to the surface under
//! it, its icon drawn there (`transfer`).

mod activation;
mod attributed;
mod bar;
mod chrome;
mod copies;
mod expose;
mod focus;
pub mod handover;
mod input_method;
mod liveness;
mod lock;
mod motion;
mod occlusion;
mod outputs;
mod overview;
pub mod place;
mod pointer;
mod popup;
mod prompt;
pub mod responsiveness;
mod sandbox;
mod shell;
mod switcher;
mod termination;
mod transfer;
mod transition;
mod window;
mod workspace;

use std::collections::{HashMap, HashSet};
use std::mem;
use std::os::fd::AsFd as _;
use std::rc::Rc;
use std::sync::Arc;

use atomos_display_scale::Scale;
use atomos_graphics::{Colour, DmabufPlane, Format, Importer, Rect, Renderer, Texture};
use atomos_journal::Priority;
use atomos_wayland::access::{self, ClientAccess, Privilege};
use atomos_wayland::activation::ActivationState;
use atomos_wayland::alpha_modifier::{self, AlphaModifierState};
use atomos_wayland::clients::connections::Holder;
use atomos_wayland::clipboard_history::ClipboardHistoryState;
use atomos_wayland::compositor::{
    Attached, BufferAssignment, CompositorHandler, CompositorState, Damage, Operation, Role,
    SurfaceState, buffer_size, layers, role, surface_tree, with_state,
};
use atomos_wayland::data_control::DataControlState;
use atomos_wayland::data_device::DataDeviceState;
use atomos_wayland::descriptors::{DescriptorHandler, Descriptors};
use atomos_wayland::fractional_scale::{self, FractionalScaleState};
use atomos_wayland::geometry::{Buffer, Logical, Point, Rectangle, Size};
use atomos_wayland::input_method::InputMethodState;
use atomos_wayland::linux_dmabuf::{self, Dmabuf, DmabufHandler, DmabufState, FormatTable};
use atomos_wayland::motion::{MotionHandler, MotionState};
use atomos_wayland::output::Output;
use atomos_wayland::presentation::PresentationState;
use atomos_wayland::primary_selection::PrimarySelectionState;
use atomos_wayland::retained::{Retained, RetainedHandler};
use atomos_wayland::seat::{CursorImage, KeymapFile, Modifiers, Repeat, SeatHandler, SeatState};
use atomos_wayland::security_context::{SecurityContext, SecurityContextState};
use atomos_wayland::serial::{Serial, SerialCounter};
use atomos_wayland::session_lock::SessionLockState;
use atomos_wayland::shell::ShellState;
use atomos_wayland::shm::{self, ShmState};
use atomos_wayland::single_pixel_buffer::{SinglePixel, SinglePixelBufferState};
use atomos_wayland::text_input::TextInputState;
use atomos_wayland::viewporter::{self, ViewporterState};
use atomos_wayland::virtual_keyboard::VirtualKeyboardManagerState;
use atomos_wayland::xdg::{
    PopupSurface, ToplevelSurface, WindowRequest, XdgShellHandler, XdgShellState,
};
use atomos_wayland::{
    delegate_activation, delegate_alpha_modifier, delegate_clipboard_history, delegate_compositor,
    delegate_data_control, delegate_data_device, delegate_fractional_scale, delegate_input_method,
    delegate_linux_dmabuf, delegate_motion, delegate_output, delegate_presentation,
    delegate_primary_selection, delegate_seat, delegate_security_context, delegate_session_lock,
    delegate_shm, delegate_single_pixel_buffer, delegate_text_input, delegate_viewporter,
    delegate_virtual_keyboard, delegate_xdg_shell,
};
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::presentation_time::server::wp_presentation_feedback::WpPresentationFeedback;
use atomos_wayland_protocols::text_input::server::zwp_text_input_v3::ZwpTextInputV3;
use atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer;
use atomos_wayland_protocols::wayland::server::wl_callback::WlCallback;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::xdg_shell::server::xdg_toplevel;
use wayland_server::backend::{ClientId, GlobalId, ObjectId};
use wayland_server::{Client, DisplayHandle, Resource};

use crate::attribution::Attribution;
use crate::cursor;
use crate::input::composition::TextComposer;
use crate::input::keyboard::TypedBack;
use crate::scene::Opaque;
use crate::scene::region::Region as Covered;
use overview::{between, close_place, miniature, scaled};
use pointer::Pointer;

pub use bar::BAR_AWAITED_US;
pub use input_method::{INPUT_METHOD_ANSWER_BOUND_US, INPUT_METHOD_MISSES_PASSED_OVER};
pub use liveness::{ANSWER_BOUND_US, DIMMED, dimming};
pub use occlusion::{SUSPEND_AFTER_US, ShownAgain, Suspension};
pub use outputs::RETIRED_FOR;
pub use overview::{ACCENT, ANIMATION_US, BACKDROP, Caption, Direction};
pub use pointer::Cursor;
pub use popup::Popup;
pub use shell::{OutOfRange, ShellChange, ShellSurface, WindowNumber};
pub use switcher::{POPUP_DELAY_US, POPUP_FADE_US, SwitcherView};
pub use termination::Placing;
pub(crate) use transition::Transition;
pub use transition::{Before, FrameTime, PresentationTime};
pub use window::{Mode, Side, Snap, Window};
pub use workspace::{MINIMUM as MINIMUM_WORKSPACES, Workspaces};

/// How a held key repeats: GNOME's defaults, a delay of 500 ms and an
/// interval of 30 ms (`org.gnome.desktop.peripherals.keyboard`), told to
/// clients as Mutter tells them, 1000 / 30 repeats a second.
pub const REPEAT: Repeat = Repeat {
    rate: 33,
    delay: 500,
};

/// The seat's name, as logind names the one with a screen: a literal the
/// wire carries, checked as the program is compiled.
pub const SEAT: WireString = WireString::literal("seat0");

/// The most frame callbacks held for one client until a frame shows their
/// surfaces, those of surfaces nobody sees counted however long they wait.
/// Beyond it the client's callback is answered at the primary head's next
/// frame, whatever it shows -- Mutter's pace for an obscured surface, never
/// faster than the refresh: a client that asks for more than this many
/// learns nothing from waiting, and one that asks without waiting for the
/// answers is not let draw unpaced for a window nobody sees.
pub const HELD_CALLBACKS: usize = 4096;

/// The most bytes of textures one client's surfaces hold: a client past it
/// has a new buffer size refused, and keeps the pixels shown. Sixteen
/// windows of 3840x2160, four bytes a pixel.
pub const TEXTURE_BYTES: u64 = 16 * 3840 * 2160 * 4;

/// The most a client's cursor surface is drawn on each side, in logical
/// pixels: a cursor is a small picture beside the point, and one the size
/// of the output would be a window drawn above every other, the protected
/// dialog's too (roadmap M22.227; the study's attacker review, F3). A larger
/// buffer is drawn scaled into it, and a surface's viewport is no cursor's:
/// a cursor is drawn at its buffer's size and scale alone.
pub const CURSOR_MOST: i32 = 256;

/// The most bytes of one holder's shared-memory buffers a frame reads:
/// one window of 3840x2160, four bytes a pixel, whole -- the largest a
/// person sees changed at once -- which takes about 3 ms at the copy's
/// measured rate (the porting record's F-12: 0.77 ms for 1920x1080), a
/// fifth of a frame at 60 Hz. A holder is what its connections count
/// against (`atomos_wayland::clients::connections::Holder`: a process, a
/// sandboxed app's instance, a role of the shell's), so that a process
/// spreading its windows over many connections reads no more a frame than
/// over one. Each head's frame reads a holder's surface trees -- a window
/// with its subsurfaces, read whole or left whole -- until its reads reach
/// the bound, and its first whatever its size; the rest keep their buffers
/// and their damage for the next frame, the longest waiting read first, so
/// that a holder that commits more than this a frame slows its own windows
/// alone and never another's frame (desktop-quality ST-7). Two exceptions
/// share one holder's bound among several programs: the processes the
/// kernel could not name in the compositor's namespace, which count
/// together as connections do, and a sandbox's instances its engine named
/// alike. The frame's reads of all holders together are bounded by nothing
/// yet: several processes, each at its share, add theirs, and a refresh of
/// several heads reads each head's share (the porting record's D-11, roadmap
/// M22.434).
pub const READ_BYTES: u64 = 3840 * 2160 * 4;

/// The most bytes a row of a buffer may hold beyond its pixels: alignment
/// padding of up to a page. A buffer whose stride is longer is refused
/// before it is read, so that a tall, narrow buffer cannot make a frame
/// read a whole pool for a few pixels.
pub const STRIDE_PADDING: usize = 4096;

/// How far around its configured geometry a popup is drawn, in logical
/// pixels: room for the shadow and the outside of the rounded corners a
/// client draws there, which takes no input. Adwaita's popover shadow
/// reaches 19 (its widest `box-shadow`, 2 down, blurred 14 and spread 3);
/// the rest is room for a theme's, and the bound is what a menu may cover
/// of another window beyond what it was configured with (D-8, D-18).
pub const SHADOW: i32 = 32;

/// The most bytes the buffer of rows read for an upload keeps between
/// frames: a 1920x1080 frame of four bytes a pixel. A larger read is given
/// back once it is uploaded.
const KEPT_ROWS: usize = 1920 * 1080 * 4;

/// A surface's pixels: the buffer committed last and not read yet, the
/// damage since the last read, and the texture the frame draws.
#[derive(Debug, Default)]
struct Content {
    /// The buffer its last commit attached, not yet read, with the
    /// commit's release callbacks.
    pending: Option<Attached>,
    damage: Option<Rectangle<Buffer>>,
    /// Its pixels: uploaded from shared memory, or a client's DMA-BUFs
    /// imported, which the import's buffer shares until it is destroyed.
    texture: Option<Rc<Texture>>,
    /// The DMA-BUF buffer the texture samples where it lies: held, not
    /// released, until a later buffer takes its place.
    shown: Option<Attached>,
    size: Size<Buffer>,
    scale: i32,
    /// Why its last buffer was refused, as said: the same refusal again is
    /// not said again, until a buffer is shown. Until then, the texture
    /// holds an older buffer than the damage was counted from, and the
    /// next buffer is read whole.
    refused: Option<String>,
    /// The client the surface is of.
    client: Option<ClientId>,
    /// What the client's connection counts against: whose share of a
    /// frame's reads its buffers take ([`READ_BYTES`]).
    holder: Option<Holder>,
    /// The frames that left its buffer unread, its holder's reads at
    /// [`READ_BYTES`]: the longest waiting is read first.
    waited: u32,
    /// How its tree was laid out at its last commit: what a frame shows
    /// besides its pixels.
    layout: Layout,
    /// Its opaque region as its client last set it, and as the scene takes
    /// it: rectangles in the surface's logical pixels, none overlapping
    /// another, never more than the region holds ([`opaque_rectangles`]).
    opaque_from: Option<atomos_wayland::compositor::Region>,
    opaque: Vec<Rect>,
    /// The factor it was drawn at at its last commit
    /// (`wp_alpha_modifier_surface_v1`): nought before its first.
    multiplier: u32,
}

/// How a surface's level of the tree is laid out: its window geometry, its
/// scale, its size, and its own subsurfaces with their places, in their
/// order. A commit that changes it changes the screen, though no buffer
/// came, and moves what is drawn; a subsurface's place and order change
/// only with its parent's commit.
#[derive(Debug, PartialEq, Eq, Default)]
struct Layout {
    geometry: Option<Rectangle<Logical>>,
    scale: i32,
    size: Option<Size<Logical>>,
    tree: Vec<(ObjectId, Point<Logical>)>,
}

impl Layout {
    /// `surface`'s layout, as its state and tree are now, its buffer
    /// `pixels` large: its size in logical pixels among it, as
    /// [`viewporter::surface_size`] measures it.
    fn of(surface: &WlSurface, scale: i32, pixels: Size<Buffer>) -> Self {
        let (geometry, size) = with_state(surface, |state| {
            (
                state.window_geometry,
                viewporter::surface_size(state, Some(pixels)),
            )
        })
        .unwrap_or_default();
        Self {
            geometry,
            scale,
            size,
            tree: layers(surface)
                .into_iter()
                .map(|(surface, place)| (surface.id(), place))
                .collect(),
        }
    }
}

impl Content {
    /// The size in logical pixels of `surface`, whose content this is: its
    /// viewport's destination or crop where it has one, else its last
    /// committed buffer's, at its scale and transform -- as
    /// [`viewporter::surface_size`] measures every surface.
    fn logical_size(&self, surface: &WlSurface) -> Size<Logical> {
        with_state(surface, |state| {
            viewporter::surface_size(state, Some(self.size))
        })
        .flatten()
        .unwrap_or_default()
    }

    /// Takes `opaque_from`, the opaque region its last commit holds, where
    /// it changed; answers whether it did -- what it hides changed, and
    /// with it what is seen of the surfaces beneath.
    fn take_opaque(&mut self, opaque_from: Option<atomos_wayland::compositor::Region>) -> bool {
        if opaque_from == self.opaque_from {
            return false;
        }
        self.opaque = opaque_from
            .as_ref()
            .map_or_else(Vec::new, opaque_rectangles);
        self.opaque_from = opaque_from;
        true
    }
}

/// A frame callback held: the surface that asked for it, and its client,
/// whose callbacks held are counted against [`HELD_CALLBACKS`].
#[derive(Debug)]
struct Held {
    surface: WlSurface,
    client: Option<ClientId>,
    callback: WlCallback,
}

/// What on the screen changed since the last frame, the least first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Changed {
    /// Nothing: no frame is wanted for it.
    Nothing,
    /// Pixels alone -- a buffer of the same layout, the pointer's image
    /// moved --: a frame is drawn, and nothing moved.
    Pixels,
    /// Something may have moved: a frame is drawn, and each surface's
    /// outputs are followed ([`Desktop::follow_outputs`]).
    Places,
}

/// The last press of a key or a button a client was told of, until the
/// next press; every grant of a client's input reads it, each by its own
/// rule. A popup's grab and an activation token are granted for it or for
/// the release of a key since, while its client has the focus of the
/// device that serial came from ([`Press::named_by`]); a window's move or
/// resize (`Desktop::grants`) and a drag (`grants_drag`) for a button's
/// press alone, its own serial, a button still held; a selection
/// (`grants_selection`) for any serial of its client no older than it. A
/// change here changes all of them.
#[derive(Debug)]
struct Press {
    /// Its serial.
    serial: Serial,
    /// The serial of the last release of a key its client was told of
    /// since: the same input, which a popup's grab and an activation token
    /// may be asked for with too ([`Press::named_by`]).
    released: Option<Serial>,
    /// The client told of it.
    client: ClientId,
    /// Whether a button's, rather than a key's.
    button: bool,
}

impl Press {
    /// Whether `serial` names this press for a popup's grab or an
    /// activation token, and by which device's focus its client is judged:
    /// `Some(true)` the pointer's, `Some(false)` the keyboard's, `None`
    /// where it does not name it. It names it by the press's own serial,
    /// judged by the device pressed, or by the serial of a key's release
    /// its client was told of since, judged by the keyboard. GTK names the
    /// newest serial it was told of a key or a press
    /// (`_gdk_wayland_seat_get_last_implicit_grab_serial`), and a key let
    /// go before GTK shows the menu it opened is newer than the press;
    /// Mutter grants a popup for the last key's release as for a key held
    /// (`meta_wayland_keyboard_can_popup`). Refused, the menu was dismissed
    /// before it was configured, and GTK kept the popover open but never
    /// shown, its window taking no press from then on
    /// (ESC-4 in `docs/escapes.md`).
    fn named_by(&self, serial: Serial) -> Option<bool> {
        if self.serial == serial {
            Some(self.button)
        } else {
            (self.released == Some(serial)).then_some(false)
        }
    }
}

/// A window's client committed new pixels: when, which window, and where
/// it is -- what the frame record counts of a window's frames
/// ([`crate::frame_record`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Commit {
    /// When, in microseconds of `CLOCK_MONOTONIC`: the dispatch that read
    /// it.
    pub at_us: i64,
    /// The window, the topmost placed window of the committing client.
    pub window: WindowNumber,
    /// Its window geometry in the logical space.
    pub area: Rectangle<Logical>,
}

/// The compositor's Wayland state: the globals, the windows and the pixels
/// of every surface, the seat and its foci.
#[derive(Debug)]
pub struct Desktop {
    xdg: XdgShellState,
    session_lock: SessionLockState,
    lock: lock::Lock,
    activation: ActivationState,
    security_context: SecurityContextState,
    /// The sandboxes' sockets committed and not yet listened on: the
    /// session's event loop takes them (`take_security_contexts`).
    security_contexts: Vec<SecurityContext>,
    /// The presentation feedback of each surface's latest commit not yet
    /// in a frame, by the surface: told the frame it is shown in, or that
    /// its content was never shown. A later commit of the surface, with
    /// feedback or without, replaces the content, and the earlier feedback
    /// is told `discarded` there and then (Weston's
    /// `weston_surface_commit_state`): one entry a surface, however long
    /// frames wait.
    feedback: HashMap<ObjectId, (WlSurface, Vec<WpPresentationFeedback>)>,
    seat: SeatState,
    /// The outputs, the primary first.
    outputs: Vec<outputs::Shown>,
    /// The globals of outputs gone, disabled, each with when it is
    /// removed, in microseconds of `CLOCK_MONOTONIC`.
    retired: Vec<(GlobalId, i64)>,
    windows: Vec<Window>,
    popups: Vec<Popup>,
    contents: HashMap<ObjectId, Content>,
    /// The frame callbacks committed since the last frame took them.
    callbacks: Vec<Held>,
    /// The frame callbacks of surfaces nobody saw at the frames since they
    /// were committed: answered at the first frame that shows any of their
    /// surface (rules R22.29).
    unexposed: Vec<Held>,
    /// The frame callbacks held of each client, in both.
    held: HashMap<Option<ClientId>, usize>,
    /// What on the screen changed since the last frame.
    changed: Changed,
    /// How many times every surface's outputs were followed: a frame's
    /// count, as the frame statistics are.
    followed: u64,
    /// What a person sees, as the last frame of the primary output found
    /// it ([`occlusion`]).
    occlusion: occlusion::Occlusion,
    /// Where the pointer's image shows, and whether it moved since the
    /// session last put it there.
    placing: pointer::Placing,
    /// The surfaces destroyed that showed a picture, since they were last
    /// taken ([`Desktop::take_pictures_gone`]).
    pictures_gone: usize,
    rows: Vec<u8>,
    /// The surfaces whose buffers the last frame that read left unread,
    /// their holders' reads at [`READ_BYTES`]: the next frame is drawn for
    /// them ([`Self::is_damaged`]), and their presentation feedback waits
    /// with them.
    reads_waiting: HashSet<ObjectId>,
    said: Vec<(Priority, String)>,
    /// The windows by their surfaces, most recently focused first: Mutter's
    /// MRU list.
    recent: Vec<ObjectId>,
    /// The window with the focus, which is told it is activated.
    active: Option<ObjectId>,
    /// Whether the compositor holds the keyboard itself: while the
    /// switcher chooses, no client has its focus.
    holding: bool,
    /// Whether the session is away from the front of its seat: no client
    /// has the keyboard or the pointer.
    away: bool,
    /// The last press of a key or a button a client was told of: what a
    /// popup's grab and a window's move are asked for, once.
    pressed: Option<Press>,
    pointer: Pointer,
    /// What the window manager holds beyond the windows: the workspaces,
    /// the overview, and what the shell is told.
    management: window::Management,
    /// `atomos_desktop_shell_v1`'s global and what its components were told.
    shell: ShellState,
    /// A capture's flash over the scene, its area and its colour in the
    /// frame to draw ([`crate::capture::Flash`]).
    flash: Option<(Rectangle<Logical>, Colour)>,
    /// The handover frame over the content (decision 0269), and what it
    /// shows of the firmware's logo.
    handover: handover::Screen,
    /// The top bar's room in the work area, and the windows held for it.
    bar: bar::Room,
    text_input: TextInputState,
    input_method: InputMethodState,
    /// The text input the input method is active for.
    serving: Option<ZwpTextInputV3>,
    /// The keys whose presses went to the input method: their releases go
    /// there too.
    input_method_keys: Vec<u32>,
    /// The modifiers the keyboard holds, as XKB read them last.
    modifiers: Modifiers,
    /// The seat's one composer: dead keys, compose sequences and Unicode
    /// entry, for every client's keys.
    text_composer: TextComposer,
    /// The keys the input method types back, resolved with the modifiers
    /// it says.
    typed_back: TypedBack,
    /// The watchdog over the input method's answers.
    input_method_watch: input_method::Watch,
    /// When the clients' requests now read were read, in microseconds of
    /// `CLOCK_MONOTONIC`: the time a frame callback answered at once says.
    pub(crate) dispatched_us: i64,
    /// The commits of new pixels since they were last taken
    /// ([`Desktop::take_commits`]).
    commits: Vec<Commit>,
    /// The numbers of the windows destroyed since they were last taken
    /// ([`Desktop::take_destroyed`]).
    destroyed: Vec<WindowNumber>,
    /// The descriptors the clients have the compositor keep -- their
    /// pools' files and their DMA-BUF planes --, counted in one against
    /// each client's bound (`atomos_wayland::descriptors`).
    descriptors: Descriptors,
    /// The bytes of what the clients say that the compositor keeps --
    /// regions, damage, titles, mime types --, counted in one against each
    /// client's bound (`atomos_wayland::retained`).
    retained: Retained,
    /// Whom the frames are for, counted while the attribution is switched
    /// on ([`Desktop::set_attributing`]).
    attribution: Option<Attribution<ObjectId>>,
    /// When the session took the input event it hands on now, in
    /// microseconds of its screen's clock: when a key is handed to the
    /// input method, from which its answer is waited for.
    pub(crate) input_us: i64,
    /// `zwp_linux_dmabuf_v1`, once served, and the importer of clients'
    /// DMA-BUFs it is served with: the one never without the other, so a
    /// client's buffer is only ever made while the importer is held.
    dmabuf: Option<(DmabufState, Importer)>,
    /// Each DMA-BUF buffer's texture, by its id, from when it is made
    /// until it is destroyed.
    imported: HashMap<u64, Rc<Texture>>,
    /// The close button's pictures on the GPU ([`chrome`]).
    close_button: chrome::CloseButton,
    /// What is held of the protected dialog beyond its windows
    /// ([`prompt`]).
    prompting: prompt::Prompting,
    /// Whose windows these are: a desktop's, or a kiosk's -- every one
    /// without a parent full screen, and none moved, resized or floated by
    /// its client.
    profile: Profile,
    /// The clients asked whether they answer, and those that did not
    /// (`liveness`).
    unanswered: liveness::Unanswered,
    /// Where a client's process is placed, and its app's unit ended, as
    /// Force Quit ends it ([`termination`]): the machine's, unless a test
    /// names its own.
    unit_placing: Placing,
    /// `atomos_motion_manager_v1`'s global and the repeating motions each
    /// client holds.
    motion: MotionState,
    /// The motions apps' layers run (`motion`).
    motions: motion::Motions,
}

/// Whose windows a desktop lays out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Profile {
    /// A desktop's, as Mutter lays them out.
    Desktop,
    /// A kiosk's: full screen.
    Kiosk,
}

/// Something a frame shows, bottom to top: a surface's tree, or a colour.
#[derive(Debug)]
pub(crate) enum Placed {
    /// A root surface: where its window geometry's corner is, the geometry
    /// a popup was configured with, outside which nothing of it shows or
    /// takes input -- but its shadow, [`SHADOW`] around it, where `shadow`
    /// -- and, for a window laid out in the overview, the rectangle its
    /// window geometry is drawn scaled into, where it takes no input;
    /// drawn at `opacity`, from 0 to 1, as a fading switcher's pictures
    /// are. The protected dialog's surfaces are held to their clip
    /// exactly, with no shadow beyond it.
    Surface {
        root: WlSurface,
        at: Point<Logical>,
        clip: Option<Rectangle<Logical>>,
        shadow: bool,
        into: Option<Rectangle<Logical>>,
        opacity: f64,
    },
    /// A rectangle of colour, blended over what is beneath.
    Fill {
        rect: Rectangle<Logical>,
        colour: Colour,
    },
    /// A rectangle of colour over the window whose root surface is `of` --
    /// its dimming while its client does not answer --, blended over what
    /// is beneath as a fill is, and left out wherever its window is.
    Shade {
        of: WlSurface,
        rect: Rectangle<Logical>,
        colour: Colour,
    },
    /// The close button of the window whose root surface is `of`,
    /// highlighted in the overview, at `opacity`, under the pointer where
    /// `hovered`: left out wherever its window is.
    Close {
        of: WlSurface,
        place: Rectangle<Logical>,
        hovered: bool,
        opacity: f64,
    },
}

/// Something to draw, bottom to top.
#[derive(Debug)]
pub enum Drawn<'a> {
    /// A texture: where it goes on the output, and the part of the output
    /// it may show on.
    Texture {
        /// The surface it is of; none of the compositor's own.
        surface: Option<ObjectId>,
        /// The pixels.
        texture: &'a Texture,
        /// The part of the texture drawn, in its own pixels.
        source: Rect,
        /// The corner of the tree it is of, which an output's pixels are
        /// anchored at ([`crate::paint::View::placed`]): its root surface's.
        /// None where it is resampled anyway -- a window in the overview, a
        /// close button -- and placed as a region is, its edges meeting
        /// the colours and outlines drawn with it.
        anchor: Option<Point<Logical>>,
        /// Where they go, scaled to it.
        place: Rectangle<Logical>,
        /// The part of the output they may show on.
        shown: Rectangle<Logical>,
        /// How opaque they are drawn, from 0 to 1.
        alpha: f32,
        /// What of them hides what lies beneath, whatever their format.
        opaque: Opaque<'a>,
    },
    /// A rectangle of colour, blended over what is beneath.
    Fill {
        /// Where.
        rect: Rectangle<Logical>,
        /// The colour, its channels premultiplied by its alpha.
        colour: Colour,
    },
}

impl Desktop {
    /// The globals made on `display`, `outputs` shown to clients, the
    /// primary first, and a seat whose keyboard has `keymap`, its keys
    /// composed by `composer` and those an input method types back
    /// resolved by `typed_back`, both of the same keymap. The pointer
    /// starts in the middle of the primary output and shows `cursor`, the
    /// theme's cursor as [`cursor::load`] read it: the caller reads it,
    /// once for as many desktops as it makes; where it could not be had,
    /// that is said, and the pointer shows only what clients set.
    #[must_use]
    pub fn new(
        display: &DisplayHandle,
        outputs: Vec<Output>,
        keymap: KeymapFile,
        (text_composer, typed_back): (TextComposer, TypedBack),
        cursor: Result<cursor::Theme, cursor::Error>,
    ) -> Self {
        let serials = Arc::new(SerialCounter::new());
        let primary = outputs.first().map_or_default(outputs::area_of);
        let outputs = outputs
            .into_iter()
            .map(|output| outputs::Shown {
                global: output.create_global::<Self>(display),
                identity: output.identity(),
                output,
            })
            .collect();
        let _compositor = CompositorState::new::<Self>(display).compositor_global();
        let _shm = ShmState::new::<Self>(display).global();
        // The clipboard and drag and drop: public, the clipboard offered to
        // the client with the keyboard's focus alone (`transfer`, D-10).
        let _data_device = DataDeviceState::new::<Self>(display).global();
        // A surface's crop and scale, its preferred fractional scale and the
        // times frames are shown at: public globals GTK 4 uses where they
        // are served.
        let _viewporter = ViewporterState::new::<Self>(display).global();
        let _fractional_scale = FractionalScaleState::new::<Self>(display).global();
        let _presentation = PresentationState::new::<Self>(display).global();
        let motion = Self::library_globals(display);
        let mut said = Vec::new();
        let image = cursor
            .map_err(|error| {
                said.push((
                    Priority::Warning,
                    format!(
                        "the pointer has no image of its own: {}",
                        atomos_error::said(&error)
                    ),
                ));
            })
            .ok();
        let middle = outputs::centred(primary, Size::default());
        let seat = SeatState::new::<Self>(display, SEAT, keymap, REPEAT, Arc::clone(&serials));
        let input_method = Self::typing_globals(display, &seat, &serials);
        let desktop = Self {
            xdg: XdgShellState::new::<Self>(display, Arc::clone(&serials)),
            seat,
            text_input: TextInputState::new::<Self>(display),
            input_method,
            serving: None,
            input_method_keys: Vec::new(),
            modifiers: Modifiers::default(),
            text_composer,
            typed_back,
            input_method_watch: input_method::Watch::default(),
            session_lock: SessionLockState::new::<Self>(display, Arc::clone(&serials)),
            lock: lock::Lock::default(),
            activation: ActivationState::new::<Self>(display),
            security_context: SecurityContextState::new::<Self>(display),
            security_contexts: Vec::new(),
            feedback: HashMap::new(),
            outputs,
            retired: Vec::new(),
            windows: Vec::new(),
            popups: Vec::new(),
            contents: HashMap::new(),
            callbacks: Vec::new(),
            unexposed: Vec::new(),
            held: HashMap::new(),
            changed: Changed::Places,
            followed: 0,
            occlusion: occlusion::Occlusion::default(),
            placing: pointer::Placing::default(),
            pictures_gone: 0,
            rows: Vec::new(),
            reads_waiting: HashSet::new(),
            said,
            recent: Vec::new(),
            active: None,
            holding: false,
            away: false,
            pressed: None,
            pointer: Pointer::new(f64::from(middle.x), f64::from(middle.y), image),
            management: window::Management::default(),
            // The shell's components' protocol, seen by the roles the
            // access table gives it alone (`Privilege::Shell`).
            shell: ShellState::new::<Self>(display),
            flash: None,
            handover: handover::Screen::default(),
            bar: bar::Room::default(),
            dispatched_us: 0,
            commits: Vec::new(),
            destroyed: Vec::new(),
            descriptors: Descriptors::new(),
            retained: Retained::new(),
            attribution: None,
            input_us: 0,
            dmabuf: None,
            imported: HashMap::new(),
            close_button: chrome::CloseButton::default(),
            prompting: prompt::Prompting::default(),
            profile: Profile::Desktop,
            unanswered: liveness::Unanswered::default(),
            unit_placing: Placing::machine(),
            motion,
            motions: motion::Motions::default(),
        };
        // The primary selection: public, offered as the clipboard is
        // (`transfer`, D-10). Made last, so that every global before it is
        // announced at the place it had.
        let _primary_selection = PrimarySelectionState::new::<Self>(display).global();
        // Data-control, seen by the clipboard history's role alone
        // (`Privilege::DataControl`, decision 0303, items 6 and 7); made
        // after the primary selection for the same reason.
        let _data_control = DataControlState::new::<Self>(display).global();
        // The clipboard history's own, seen by its role alone
        // (`Privilege::ClipboardHistory`): its copy kept after its program
        // closed (D-20261224-1413-13); made last for the same reason.
        let _clipboard_history = ClipboardHistoryState::new::<Self>(display).global();
        desktop
    }

    /// The globals of typing beside `seat`, made on `display` in this
    /// order, and the input method's state: keys resolved and composed
    /// once, for every client that reads them so (`atomos_keys_v1`) --
    /// public, as a client learns of its own keys alone --; and the input
    /// method's globals, seen by the client served in the input method's
    /// role alone (`access::ROLES`, desktop-quality SE-16, SE-17).
    fn typing_globals(
        display: &DisplayHandle,
        seat: &SeatState,
        serials: &Arc<SerialCounter>,
    ) -> InputMethodState {
        let _keys = seat.serve_keys::<Self>(display);
        let input_method = InputMethodState::new::<Self>(
            display,
            seat.keymap(),
            seat.repeat(),
            Arc::clone(serials),
            Box::new(|client| access::permits(client, Privilege::InputMethod)),
        );
        let _virtual_keyboard = VirtualKeyboardManagerState::new::<Self>(
            display,
            seat.keymap(),
            Box::new(|client| access::permits(client, Privilege::VirtualKeyboard)),
        );
        input_method
    }

    /// A layer of one colour, the factor a surface is drawn at, and the
    /// desktop's motions run on an app's layers while it sleeps: public
    /// globals the atomos user interface library uses (decision 0393), made
    /// on `display` in this order, and the motions' state.
    fn library_globals(display: &DisplayHandle) -> MotionState {
        let _single_pixel_buffer = SinglePixelBufferState::new::<Self>(display).global();
        let _alpha_modifier = AlphaModifierState::new::<Self>(display).global();
        MotionState::new::<Self>(display)
    }

    /// Serves `zwp_linux_dmabuf_v1` on `display`: each format and modifier
    /// `importer` imports, on the DRM device its renderer draws on -- the
    /// one Mesa's clients then draw on too. Returns the line that says
    /// what is served, or, where there is no importer or nothing it
    /// imports, that clients draw into shared memory, in software.
    pub fn serve_dmabuf(
        &mut self,
        display: &DisplayHandle,
        importer: Result<Importer, atomos_graphics::Error>,
    ) -> (Priority, String) {
        let served = self.dmabuf_served(display, importer);
        match served {
            Ok((version, rows, device)) => (
                Priority::Info,
                format!(
                    "DMA-BUF buffers are served (zwp_linux_dmabuf_v1 version {version}): {rows} formats and modifiers, {}",
                    sampled_on(device)
                ),
            ),
            Err(why) => (
                Priority::Warning,
                format!(
                    "DMA-BUF buffers are not served, so clients draw in software into shared memory: {}",
                    atomos_error::said(&why)
                ),
            ),
        }
    }

    /// `zwp_linux_dmabuf_v1` made on `display` with `importer`'s formats,
    /// and the importer held: the version served, the table's rows, and
    /// the device clients are told.
    fn dmabuf_served(
        &mut self,
        display: &DisplayHandle,
        importer: Result<Importer, atomos_graphics::Error>,
    ) -> Result<(u32, usize, Option<u64>), NotServed> {
        let importer = importer?;
        let formats = importer
            .formats()
            .iter()
            .map(|format| linux_dmabuf::Format {
                fourcc: format.fourcc,
                modifier: format.modifier,
            });
        let table = FormatTable::new(formats)?;
        let rows = table.formats().len();
        let device = importer.device();
        let state = DmabufState::new::<Self>(display, table, device);
        let version = state.version();
        self.dmabuf = Some((state, importer));
        Ok((version, rows, device))
    }

    /// Lays the windows out as a kiosk's from here on: each without a
    /// parent full screen from its first configure, and kept so.
    pub const fn set_kiosk(&mut self) {
        self.profile = Profile::Kiosk;
    }

    /// Places clients' processes, and ends their apps' units, under
    /// `placing` from here on, not the machine's: a test's own files, so
    /// that what is ended is nothing of the machine it runs on.
    pub fn place_units_under(&mut self, placing: Placing) {
        self.unit_placing = placing;
    }

    /// Where `process`, the process the kernel named as a client of user
    /// `uid`'s connected, where it named one, runs: read once, as the
    /// connection is accepted, and kept with the client
    /// ([`termination::placed`]).
    pub(crate) fn placed_as_connected(
        &self,
        process: Option<&std::os::fd::OwnedFd>,
        uid: u32,
    ) -> Option<atomos_wayland::access::Placed> {
        process.and_then(|process| termination::placed(process, uid, &self.unit_placing))
    }

    /// Whether the windows are laid out as a kiosk's.
    #[must_use]
    pub fn is_kiosk(&self) -> bool {
        self.profile == Profile::Kiosk
    }

    /// The windows, bottom to top.
    #[must_use]
    pub fn windows(&self) -> &[Window] {
        &self.windows
    }

    /// The commits of new pixels by the clients of placed windows since
    /// the last call, taken.
    pub fn take_commits(&mut self) -> Vec<Commit> {
        mem::take(&mut self.commits)
    }

    /// The numbers of the windows destroyed since the last call, taken: a
    /// number is given again only once the 32-bit count of numbers has come
    /// round, past every number a window holds (`shell::next_number`), so a
    /// commit taken beside it is never another window's of the same
    /// number.
    pub fn take_destroyed(&mut self) -> Vec<WindowNumber> {
        mem::take(&mut self.destroyed)
    }

    /// The application's id of the window numbered `number`, where it is
    /// there and set one.
    #[must_use]
    pub fn app_id_of(&self, number: WindowNumber) -> Option<String> {
        self.windows
            .iter()
            .find(|window| window.number == number)
            .and_then(|window| window.toplevel.app_id())
            .map(|app_id| app_id.as_str().to_owned())
            .filter(|app_id| !app_id.is_empty())
    }

    /// The toplevel `surface` of window `index` committed -- `unmapping`
    /// where the commit took away the buffer of a window shown, a buffer
    /// where it `drew` --: a new window configured, one mapped placed, one
    /// unmapped gone, one shown laid out anew.
    fn toplevel_committed(
        &mut self,
        index: usize,
        surface: &WlSurface,
        unmapping: bool,
        drew: bool,
    ) {
        let toplevel = &self.windows[index].toplevel;
        let mapped = toplevel.is_mapped();
        if !toplevel.is_configure_sent() && !unmapping {
            // A new window, or one that unmapped and starts again with
            // the commit after the one that took its buffer away.
            self.configure_first(index);
        }
        let placed = self.windows[index].location.is_some();
        if mapped && !placed {
            self.window_mapped(index, &surface.id());
        } else if !mapped && placed {
            self.changed = Changed::Places;
            let parent = self.windows[index].toplevel.parent();
            let gone = focus::Gone::of(&mut self.windows[index]);
            self.window_gone(&gone, parent.as_ref());
        } else if mapped {
            self.window_committed(index, drew);
        }
    }

    /// Counts a commit of new pixels on `surface`, a window's frame: on a
    /// placed toplevel, its own window's; on a subsurface or a popup, the
    /// window of its client shown on top. A pointer's or a dragged icon's
    /// pixels are no window's frames.
    fn count_commit(&mut self, surface: &WlSurface) {
        if matches!(role(surface), Some(Role::Cursor | Role::DragIcon)) {
            return;
        }
        let client = surface.client().map(|client| client.id());
        let counted = self.window_of(surface).map_or_else(
            || {
                self.windows.iter().rposition(|window| {
                    window.location.is_some()
                        && window.toplevel.wl_surface().client().map(|of| of.id()) == client
                })
            },
            Some,
        );
        let Some((number, Some(location), toplevel)) = counted.map(|index| {
            let window = &self.windows[index];
            (
                window.number,
                window.location,
                window.toplevel.wl_surface().clone(),
            )
        }) else {
            return;
        };
        let area = Rectangle::new(location, self.geometry(&toplevel).size);
        self.commits.push(Commit {
            at_us: self.dispatched_us,
            window: number,
            area,
        });
    }

    /// Whether something on the screen changed since the last frame, or
    /// will at the next: a buffer its holder's share of the last frame's
    /// reads left waiting ([`READ_BYTES`]) is read and drawn then, as a
    /// buffer committed since would be.
    #[must_use]
    pub fn is_damaged(&self) -> bool {
        !matches!(self.changed, Changed::Nothing) || !self.reads_waiting.is_empty()
    }

    /// How many times every surface was told its outputs anew: at a frame
    /// after something moved, never after pixels alone changed.
    #[must_use]
    pub const fn outputs_followed(&self) -> u64 {
        self.followed
    }

    /// How many surfaces that showed a picture were destroyed since the
    /// last call, of every role -- their pictures go from the screen with
    /// the next frame.
    pub fn take_pictures_gone(&mut self) -> usize {
        std::mem::take(&mut self.pictures_gone)
    }

    /// Takes the screen as changed at the next frame, as when the session
    /// comes to the front again; what is drawn is the screen's scene's to
    /// find, and a screen whose buffers another session had draws them
    /// whole (`Screen::invalidate`).
    pub fn redraw(&mut self) {
        self.changed = Changed::Places;
    }

    /// Whether a cursor plane of the screen shows the pointer, on any of
    /// its heads.
    #[must_use]
    pub fn is_cursor_on_planes(&self) -> bool {
        !self.placing.on_planes.is_empty()
    }

    /// Whether the cursor plane of the head whose view has its corner at
    /// `origin` shows the pointer: a frame of that head then draws none
    /// ([`crate::paint::elements`]); each other head draws its own.
    #[must_use]
    pub fn is_cursor_on_plane_of(&self, origin: Point<Logical>) -> bool {
        self.placing.on_planes.contains(&origin)
    }

    /// The pointer shown on the cursor planes of the heads whose views
    /// have their corners at `origins`, and drawn into the frames of every
    /// other: a change between the two redraws where the pointer was and
    /// is, nothing having moved.
    pub fn set_cursor_on_planes(&mut self, origins: Vec<Point<Logical>>) {
        if self.placing.on_planes != origins {
            self.placing.on_planes = origins;
            self.changed = self.changed.max(Changed::Pixels);
        }
    }

    /// Whether the pointer moved, or its image changed, since the last
    /// call: the session puts it where it shows then.
    pub fn take_cursor_changed(&mut self) -> bool {
        mem::take(&mut self.placing.changed)
    }

    /// The pointer to be put where it shows again, as when the outputs
    /// were laid out anew.
    pub fn mark_cursor_changed(&mut self) {
        self.placing.changed = true;
    }

    /// The pointer moved or its image changed: put where it shows by the
    /// session; its surface, where a client set one, told the outputs it
    /// is on and its scale, on a plane or not ([`Self::follow_cursor`]);
    /// and where a head's frames draw it, pixels changed -- nothing else:
    /// on the planes alone, no frame is drawn for it.
    pub(super) fn cursor_moved(&mut self) {
        self.placing.changed = true;
        self.follow_cursor();
        let composed = self.outputs.iter().any(|shown| {
            !self
                .placing
                .on_planes
                .contains(&shown.output.state().location)
        });
        if composed {
            self.changed = self.changed.max(Changed::Pixels);
            if let Some(attribution) = &mut self.attribution {
                attribution.pointer_changed();
            }
        }
    }

    /// The pointer's image changed -- another shown, or its surface
    /// committed --: read again by a screen that shows it on its planes
    /// ([`Desktop::upload_cursor`]), and put where it shows.
    pub(super) fn cursor_image_changed(&mut self) {
        self.placing.image_changed = true;
        self.cursor_moved();
    }

    /// Whether the pointer's image changed since the last call: a move
    /// alone changes none.
    pub fn take_cursor_image_changed(&mut self) -> bool {
        mem::take(&mut self.placing.image_changed)
    }

    /// A capture's flash over the scene, its area and its colour: what the
    /// frame draws over the windows and under the pointer.
    #[must_use]
    pub const fn flash(&self) -> Option<(Rectangle<Logical>, Colour)> {
        self.flash
    }

    /// Sets the capture's flash the next frame draws, or none: the screen
    /// is drawn anew where it changed.
    pub fn set_flash(&mut self, flash: Option<(Rectangle<Logical>, Colour)>) {
        if self.flash != flash {
            self.flash = flash;
            self.changed = Changed::Places;
        }
    }

    /// Whether a frame is wanted: something changed, or a buffer waits to
    /// be read ([`Self::is_damaged`]); a client asked for a frame callback
    /// since the last frame, which that frame answers where it shows the
    /// surface and sets waiting where it does not; or a callback is to be
    /// answered at the next frame whatever it shows -- of a window told it
    /// is suspended, or past [`HELD_CALLBACKS`]. What moves asks for its
    /// own ([`Self::moving_areas`]).
    #[must_use]
    pub fn wants_frame(&self) -> bool {
        self.is_damaged() || !self.callbacks.is_empty() || !self.occlusion.released.is_empty()
    }

    /// When the desktop next has something to do of its own, in
    /// microseconds: the switcher's popup to show, or its windows; a window
    /// asked to close from the overview to come back; a hidden window to be
    /// told it is suspended.
    #[must_use]
    pub fn deadline(&self) -> Option<i64> {
        self.switcher_deadline()
            .into_iter()
            .chain(self.overview_deadline())
            .chain(self.suspension_deadline())
            .chain(self.motion_deadline())
            .min()
    }

    /// Does what is due at `now_us` ([`Self::deadline`]): the switcher's
    /// list shows, and the shell is told of it; the chosen application's
    /// windows show; a window closed from the overview that is still there
    /// comes back; a window hidden long enough is told it is suspended.
    pub fn advance(&mut self, now_us: i64) {
        self.advance_switcher(now_us);
        self.advance_overview(now_us);
        self.advance_suspension(now_us);
        self.advance_motions(now_us);
    }

    /// Whether something moves at the frame being drawn, or is to start
    /// moving with the next: the overview's passage, a window of it lifting
    /// or settling, moving to a new slot or fading as it closes, the
    /// switcher's component fading out, the handover frame revealing or
    /// concealing the content (decision 0269), or an app's layer whose
    /// motion a person sees changing (`motion`).
    #[must_use]
    pub fn is_animating(&self) -> bool {
        self.is_animating_own() || self.motion_moving()
    }

    /// Whether something of the compositor's own moves at the frame being
    /// drawn, or is to start moving with the next: [`Self::is_animating`]
    /// but the apps' layers.
    fn is_animating_own(&self) -> bool {
        self.management
            .overview
            .passage
            .is_moving(self.management.frame_us)
            || self.overview_moving()
            || self.switcher_fading()
            || self.handover_moving()
    }

    /// Where something moves ([`Self::is_animating`]), none while nothing
    /// does: the primary output, which the overview, its windows' lifts
    /// and the switcher's component are drawn on, and while the overview's
    /// passage moves, the place of each window it moves to or from its
    /// slot, on whichever monitor that is; while the handover frame's
    /// passage runs, every output, which it covers. Each frame of a head
    /// that shows any of it asks for that head's next, as Clutter's
    /// timelines keep their stage's frame clock ticking while they run; a
    /// head that shows none of it draws nothing for it. An app's layer in
    /// motion asks where its window's tree is drawn.
    #[must_use]
    pub fn moving_areas(&self) -> Vec<Rectangle<Logical>> {
        let mut areas = self.motion_areas();
        if !self.is_animating_own() {
            return areas;
        }
        areas.push(self.output_rect());
        if self.handover_moving() {
            areas.extend(self.areas());
        }
        if self
            .management
            .overview
            .passage
            .is_moving(self.management.frame_us)
        {
            let active = self.management.workspaces.active();
            areas.extend(
                self.windows
                    .iter()
                    .filter(|window| {
                        window.part.is_none() && window.workspace == active && !window.minimised
                    })
                    .filter_map(|window| {
                        let size = self.geometry(window.toplevel.wl_surface()).size;
                        Some(Rectangle::new(window.location?, size))
                    }),
            );
        }
        areas
    }

    /// Sets the frame being drawn of the head showing `area`: its predicted
    /// presentation, in microseconds of the screen's clock, and what became
    /// of the frame drawn before it on that head. What was asked to
    /// move since the last frame starts at it where the head shows the
    /// primary output, which it moves on (the module `transition`); once
    /// the overview's passage comes to rest, what is under the pointer is
    /// looked for again, to be highlighted.
    pub fn set_frame_time(&mut self, frame: FrameTime, area: Rectangle<Logical>) {
        let at_us = frame.at_us;
        let passage_was_moving = self
            .management
            .overview
            .passage
            .is_moving(self.management.frame_us);
        self.management.frame_us = at_us;
        self.start_motions(frame, area);
        if area.intersection(self.output_rect()).is_some() {
            self.management.overview.passage.start(frame);
            self.start_overview_motion(frame);
            self.start_switcher_fade(frame);
            self.set_handover_time(frame);
        }
        if passage_was_moving && !self.management.overview.passage.is_moving(at_us) {
            self.pointer.stale = true;
        }
        self.end_captions(at_us);
    }

    /// Asks every animation of the shell's to take no time, or their own
    /// again: the person's reduced motion, GNOME's
    /// `org.gnome.desktop.interface enable-animations` off, which sets
    /// each of gnome-shell's durations to 0. An animation under way goes
    /// on as it was asked.
    pub fn set_reduced_motion(&mut self, reduced: bool) {
        if self.management.reduced_motion != reduced {
            self.management.reduced_motion = reduced;
            self.reduced_motion_changed();
        }
    }

    /// `duration_us`, or none where the person asked for reduced motion.
    pub(super) const fn animated(&self, duration_us: i64) -> i64 {
        if self.management.reduced_motion {
            0
        } else {
            duration_us
        }
    }

    /// The time of the frame being drawn, its predicted presentation in
    /// microseconds of the screen's clock, as [`Desktop::set_frame_time`]
    /// set it: what each animation's value is taken at.
    #[must_use]
    pub const fn frame_time_us(&self) -> i64 {
        self.management.frame_us
    }

    /// The presentation feedback committed since the last frame, taken:
    /// that of a surface the next frame shows, to be told when that frame
    /// is presented; that of a surface it does not show is told now that
    /// its content was never shown. A surface whose buffer its holder's
    /// share of the frame's reads left waiting ([`READ_BYTES`]) shows its
    /// old pixels in this frame: its feedback waits with the buffer, for
    /// the frame that reads it. A frame that read nothing -- dropped, or
    /// drawn from what was read before -- holds back no other.
    pub fn take_feedback(&mut self) -> Vec<WpPresentationFeedback> {
        let shown = self.surfaces_of(self.placed());
        let mut presented = Vec::new();
        let mut waiting = HashMap::new();
        for (id, (surface, feedback)) in mem::take(&mut self.feedback) {
            if !surface.is_alive() || !shown.contains(&id) {
                atomos_wayland::presentation::discarded(feedback);
            } else if self.reads_waiting.contains(&id) {
                waiting.insert(id, (surface, feedback));
            } else {
                presented.extend(feedback);
            }
        }
        self.feedback = waiting;
        presented
    }

    /// Every surface of `placed`, by its id: each tree placed, a drag's
    /// icon, and the pointer's image where a client set it -- of
    /// [`Self::placed`], every surface the next frame shows.
    fn surfaces_of(&self, placed: Vec<Placed>) -> Vec<ObjectId> {
        self.trees_of(placed).into_iter().flatten().collect()
    }

    /// The surfaces of `placed` as [`Self::surfaces_of`] has them, tree by
    /// tree: each root's with its subsurfaces, which commit as one.
    fn trees_of(&self, placed: Vec<Placed>) -> Vec<Vec<ObjectId>> {
        placed
            .into_iter()
            .filter_map(|placed| match placed {
                Placed::Surface { root, .. } => Some(root),
                Placed::Fill { .. } | Placed::Shade { .. } | Placed::Close { .. } => None,
            })
            .chain(self.drag_icon().map(|(icon, _)| icon))
            .chain(self.pointer.cursor_surface())
            .map(|root| tree_ids(&root))
            .collect()
    }

    /// The primary output: the one whose frames answer the clients' frame
    /// callbacks and presentation feedback, where there is one.
    #[must_use]
    pub fn primary_output(&self) -> Option<&Output> {
        self.outputs.first().map(|shown| &shown.output)
    }

    /// The sockets sandboxes made since the last call, taken: the session's
    /// event loop listens on each.
    pub fn take_security_contexts(&mut self) -> Vec<SecurityContext> {
        mem::take(&mut self.security_contexts)
    }

    /// The lines said since the last call, taken.
    pub fn take_said(&mut self) -> Vec<(Priority, String)> {
        let mut said = mem::take(&mut self.said);
        said.append(&mut self.lock.take_said());
        said
    }

    /// Reads every buffer committed since the last frame and uploads its
    /// damaged rows; releases each buffer, whose pixels the texture now
    /// holds. A buffer that cannot be read leaves the surface's old
    /// pixels, and is said.
    pub fn upload(&mut self, renderer: &mut Renderer) {
        // Only what a frame shows is read: a surface of no window, or of a
        // window not placed, keeps its buffer until it is. A window
        // withheld is read too, though not drawn: it is reckoned as drawn
        // for what is seen ([`Desktop::update_occlusion`]), by its pixels --
        // one the dark fell on before a frame read it is seen on its return
        // only so, and only so told it is not suspended. And what the
        // overview's passage is to show from its first moving frame on --
        // its windows' icons -- is read as it comes while the overview is
        // shown, before the passage moves ([`Self::icons_to_read`]).
        let mut read = self.trees_of(self.placed_withheld_too());
        read.extend(self.icons_to_read());
        self.reads_waiting.clear();
        self.upload_surfaces(renderer, read);
        self.upload_handover(renderer);
        // What changed is drawn: each surface told where it is now where
        // something moved, the pointer's own where it did, and what moves
        // asks each head showing it for its next frame itself
        // ([`Self::moving_areas`]).
        match self.changed {
            Changed::Places => self.follow_outputs(),
            Changed::Pixels => self.follow_cursor(),
            Changed::Nothing => {}
        }
        self.changed = Changed::Nothing;
    }

    /// Reads the pointer's image alone, as [`Desktop::upload`] reads it --
    /// the theme's, or its surface's buffer committed since -- for a screen
    /// that shows it on its cursor planes between frames: every window's
    /// buffer waits for the next frame.
    pub fn upload_cursor(&mut self, renderer: &mut Renderer) {
        let shown = self
            .pointer
            .cursor_surface()
            .map(|surface| tree_ids(&surface))
            .into_iter()
            .collect();
        self.upload_surfaces(renderer, shown);
    }

    /// Reads the buffers the surfaces of the trees `shown` committed since
    /// they were last read, each holder's to [`READ_BYTES`], and the
    /// pointer's theme image. A tree is read whole or waits whole: its
    /// surfaces' buffers are one picture -- a synchronised subsurface's
    /// commit applied with its parent's --, never shown half new.
    fn upload_surfaces(&mut self, renderer: &mut Renderer, mut shown: Vec<Vec<ObjectId>>) {
        let mut rows = mem::take(&mut self.rows);
        self.pointer.upload_image(renderer, &mut self.said);
        self.close_button.upload(renderer, &mut self.said);
        let mut held: HashMap<Option<ClientId>, u64> = HashMap::new();
        for content in self.contents.values() {
            if let Some(texture) = &content.texture {
                *held.entry(content.client.clone()).or_default() += uploaded_bytes(texture);
            }
        }
        // The trees left unread longest first; else as they are shown.
        shown.sort_by_key(|tree| {
            std::cmp::Reverse(
                tree.iter()
                    .filter_map(|id| self.contents.get(id))
                    .map(|content| content.waited)
                    .max()
                    .unwrap_or(0),
            )
        });
        let mut read: HashMap<Option<Holder>, u64> = HashMap::new();
        for tree in shown {
            // Its holder's share of the frame read before it, the whole tree
            // waits for the next, its buffers and their damage kept.
            let waits = tree
                .iter()
                .filter_map(|id| self.contents.get(id))
                .find(|content| content.pending.is_some())
                .is_some_and(|content| {
                    read.get(&content.holder)
                        .is_some_and(|reads| *reads >= READ_BYTES)
                });
            for id in tree {
                let Some(content) = self.contents.get_mut(&id) else {
                    continue;
                };
                let Some(buffer) = content.pending.take() else {
                    continue;
                };
                if waits {
                    content.pending = Some(buffer);
                    content.waited = content.waited.saturating_add(1);
                    self.reads_waiting.insert(id);
                    continue;
                }
                content.waited = 0;
                let damage = content.damage.take();
                let holding = held.entry(content.client.clone()).or_default();
                // The pointer picks by what is drawn: a surface's new size is
                // under it from this frame on.
                self.pointer.stale = true;
                match refresh(
                    renderer,
                    content,
                    (buffer.buffer(), &self.imported),
                    damage,
                    &mut rows,
                    holding,
                ) {
                    Ok(refreshed) => {
                        let reads = read.entry(content.holder.clone()).or_default();
                        *reads = reads.saturating_add(refreshed.read);
                        content.refused = None;
                        // The buffer shown before is done with -- released unless
                        // this one is it again, or another surface holds it; this
                        // one is held while it is sampled.
                        if let Some(before) = content.shown.take() {
                            before.release();
                        }
                        if refreshed.sampled {
                            content.shown = Some(buffer);
                        } else {
                            buffer.release();
                        }
                    }
                    Err(why) => {
                        let line = format!("a surface's buffer was not shown: {why}");
                        if content.refused.as_ref() != Some(&line) {
                            self.said.push((Priority::Warning, line.clone()));
                        }
                        content.refused = Some(line);
                        buffer.release();
                    }
                }
            }
        }
        rows.clear();
        rows.shrink_to(KEPT_ROWS);
        self.rows = rows;
    }

    /// Everything a frame shows, bottom to top: while the session is
    /// locked, its lock screen alone; else the windows and the shell's parts
    /// above them ([`Self::placed_windows`]). A window withheld is left out,
    /// and its popups with it ([`ShownAgain::Withheld`]). Above all of it,
    /// the protected dialog's layer, where a question is shown
    /// ([`Self::placed_prompt`]).
    pub(crate) fn placed(&self) -> Vec<Placed> {
        let mut placed = self.placed_withheld_too();
        let withheld = self.withheld_roots();
        if !withheld.is_empty() {
            placed.retain(|placed| match placed {
                Placed::Surface { root, .. } => !withheld.contains(&root.id()),
                Placed::Fill { .. } | Placed::Shade { .. } | Placed::Close { .. } => true,
            });
        }
        placed
    }

    /// Everything a frame would show were no window withheld: what is
    /// seen is reckoned by it ([`Desktop::update_occlusion`]), and what is
    /// read for a frame -- the protected dialog's layer above all of it.
    fn placed_withheld_too(&self) -> Vec<Placed> {
        let mut placed = if self.lock.is_engaged() {
            self.placed_lock()
        } else {
            self.placed_windows()
        };
        placed.extend(self.placed_prompt());
        placed
    }

    /// The surfaces of the windows withheld, and of the popups over them.
    fn withheld_roots(&self) -> Vec<ObjectId> {
        let mut roots: Vec<ObjectId> = self
            .windows
            .iter()
            .filter(|window| window.is_withheld())
            .map(|window| window.toplevel.wl_surface().id())
            .collect();
        if roots.is_empty() {
            return roots;
        }
        let popups: Vec<ObjectId> = self
            .popups
            .iter()
            .filter(|popup| {
                self.window_under(&popup.popup)
                    .is_some_and(|window| roots.contains(&window.id()))
            })
            .map(|popup| popup.popup.wl_surface().id())
            .collect();
        roots.extend(popups);
        roots
    }

    /// Whether the window with the focus is shown full screen, over the
    /// desktop and not in the overview: the top bar is beneath it.
    fn fullscreen_shown(&self) -> bool {
        self.overview_progress() == 0.0
            && self
                .active
                .as_ref()
                .and_then(|id| self.index_of(id))
                .is_some_and(|index| self.windows[index].fullscreen)
    }

    /// The windows shown, bottom to top: the applications' windows of the
    /// workspace shown as they are stacked -- one whose client does not
    /// answer darkened, and the close dialog directly above the one with
    /// the focus -- or, while the overview shows, laid out in it; then the
    /// shell's own, the switcher's component as
    /// far as the switch has faded out. Each window is directly followed by
    /// its popups, a child above its parent -- as Mutter stacks a popup in
    /// its window's layer, so that a window above covers its menus too.
    pub(crate) fn placed_windows(&self) -> Vec<Placed> {
        let mut placed = Vec::new();
        let progress = self.overview_progress();
        if progress > 0.0 {
            self.place_overview(progress, &mut placed);
        } else {
            self.place_desktop(&mut placed);
        }
        // Each part, whether it is hidden, and its opacity; the close dialog
        // is placed directly above the window it is shown over, there alone
        // (`place_desktop`), and the protected dialog's windows are its own
        // layer's, above all (`Desktop::placed_prompt`).
        for (part, hidden, opacity) in [
            (ShellSurface::Overview, !self.management.overview.shown, 1.0),
            (ShellSurface::Panel, self.fullscreen_shown(), 1.0),
            (ShellSurface::Notifications, false, 1.0),
            (ShellSurface::Switcher, false, self.switcher_opacity()),
        ] {
            if part == ShellSurface::Notifications && progress > 0.0 {
                // The highlighted window's title, above the overview's,
                // the top bar's and the dock's surfaces, which it may
                // cover, and beneath the banners and the switcher.
                self.place_overview_titles(progress, &mut placed);
            }
            if hidden {
                continue;
            }
            for window in self
                .windows
                .iter()
                .filter(|window| window.part == Some(part))
            {
                self.place_with_popups(window, opacity, &mut placed);
            }
        }
        placed
    }

    /// The applications' windows of the workspace shown, as stacked, and
    /// the place a dragged window would go beneath it.
    fn place_desktop(&self, placed: &mut Vec<Placed>) {
        let active = self.management.workspaces.active();
        let moving = self.moving_window();
        for window in self
            .windows
            .iter()
            .filter(|window| window.is_shown_on(active))
        {
            if moving.as_ref() == Some(&window.toplevel.wl_surface().id()) {
                self.place_snap(placed);
            }
            self.place_with_popups(window, 1.0, placed);
            if self.is_unanswered(window) {
                self.place_unanswered(window, placed);
            }
        }
    }

    /// `window` and its popups, at `opacity`.
    fn place_with_popups(&self, window: &Window, opacity: f64, placed: &mut Vec<Placed>) {
        let Some(at) = window.location else {
            return;
        };
        let root = window.toplevel.wl_surface();
        placed.push(Placed::Surface {
            root: root.clone(),
            at,
            clip: None,
            shadow: false,
            into: None,
            opacity,
        });
        self.place_popups_of(root, opacity, placed);
    }

    /// The popups shown over the window `root`, oldest first, each with its
    /// configured geometry, at `root`'s `opacity`, added to `placed`.
    fn place_popups_of(&self, root: &WlSurface, opacity: f64, placed: &mut Vec<Placed>) {
        placed.extend(self.popups.iter().filter_map(|popup| {
            let at = popup.location?;
            (self.window_under(&popup.popup).as_ref() == Some(root)).then(|| Placed::Surface {
                root: popup.popup.wl_surface().clone(),
                at,
                clip: Some(Rectangle::new(at, popup.size)),
                shadow: true,
                into: None,
                opacity,
            })
        }));
    }

    /// Where a window dragged to an edge would go, on the output the
    /// pointer is on: the accent colour, half seen through, with a border
    /// of it (`.tile-preview`).
    fn place_snap(&self, placed: &mut Vec<Placed>) {
        let Some(snap) = self.management.snap else {
            return;
        };
        let work = self.work_area_in(self.home());
        let half = work.size.width / 2;
        let rect = match snap {
            Snap::Maximise => work,
            Snap::Tile(Side::Left) => {
                Rectangle::new(work.location, Size::new(half, work.size.height))
            }
            Snap::Tile(Side::Right) => Rectangle::new(
                Point::new(work.location.x.saturating_add(half), work.location.y),
                Size::new(work.size.width - half, work.size.height),
            ),
        };
        placed.push(Placed::Fill {
            rect,
            colour: translucent(ACCENT, 0.5),
        });
        placed.extend(border(rect, 1, ACCENT));
    }

    /// The overview at `progress`: its colour, the workspace shown with its
    /// windows moving to their slots, and the strip of workspaces.
    fn place_overview(&self, progress: f64, placed: &mut Vec<Placed>) {
        let output = self.output_rect();
        placed.push(Placed::Fill {
            rect: output,
            colour: translucent(BACKDROP, progress),
        });
        let card = between(output, self.overview_card(), progress);
        placed.push(Placed::Fill {
            rect: card,
            colour: crate::paint::BACKGROUND,
        });
        let active = self.management.workspaces.active();
        let highlighted = self.management.overview.highlighted.as_ref();
        let is_highlighted =
            |window: &&Window| highlighted == Some(&window.toplevel.wl_surface().id());
        // The window highlighted is drawn above its neighbours, as
        // gnome-shell raises a preview showing its overlay.
        let windows = self
            .windows
            .iter()
            .filter(|window| window.part.is_none() && window.workspace == active)
            .filter(|window| !is_highlighted(window))
            .chain(
                self.windows
                    .iter()
                    .filter(|window| window.part.is_none() && window.workspace == active)
                    .filter(is_highlighted),
            )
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
        if progress < 1.0 {
            return;
        }
        for (index, thumbnail) in self.thumbnails().into_iter().enumerate() {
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
            if index == active {
                placed.extend(border(thumbnail, overview::INDICATOR_WIDTH, ACCENT));
            }
        }
    }

    /// The title of the overview's window highlighted -- or of the one
    /// settling after it, while its close button still fades -- above the
    /// overview's, the top bar's and the dock's surfaces, fading with its
    /// close button.
    fn place_overview_titles(&self, progress: f64, placed: &mut Vec<Placed>) {
        let active = self.management.workspaces.active();
        for window in self
            .windows
            .iter()
            .filter(|window| window.part.is_none() && window.workspace == active)
        {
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

    /// Every surface and colour to draw on `area` of the logical space --
    /// an output's -- bottom to top: a surface with its texture, where it
    /// goes in logical pixels, scaled to it, and the part of `area` it may
    /// show on: all of it, what of an overview's slot or thumbnail is on
    /// it, or, for a popup, what of its configured geometry grown by
    /// [`SHADOW`] is on it. What a client
    /// draws around a popup's geometry -- its shadow, and the outside of its
    /// rounded corners -- is drawn with it, as Mutter draws it: cut to the
    /// geometry, a popover's shadow stopped at a hard edge, and each corner
    /// showed a square of it (the live demo, 2026-12-21). Bounded, so that
    /// no client's menu covers another window further than its shadow
    /// reaches (D-8). A drag's icon comes last, above every window.
    pub fn visible(&self, area: Rectangle<Logical>) -> impl Iterator<Item = Drawn<'_>> {
        self.drawn_of(self.placed(), area, every_surface)
    }

    /// What `placed` draws on `area`, as [`Desktop::visible`] draws what a
    /// frame shows, of the surfaces' trees whose root `kept` keeps -- a
    /// window's, a popup's, a lock surface's and a drag's icon's -- alone,
    /// with what is drawn for a window kept -- its dimming, its close
    /// button: nothing else of a window is drawn, and what lies beneath it
    /// shows in its place (what a capture leaves out,
    /// [`crate::capture::elements`]).
    pub(crate) fn drawn_of(
        &self,
        placed: Vec<Placed>,
        area: Rectangle<Logical>,
        kept: fn(&WlSurface) -> bool,
    ) -> impl Iterator<Item = Drawn<'_>> {
        let output = area;
        placed
            .into_iter()
            .filter(move |placed| match placed {
                Placed::Surface { root, .. } => kept(root),
                Placed::Shade { of, .. } | Placed::Close { of, .. } => kept(of),
                Placed::Fill { .. } => true,
            })
            .flat_map(move |placed| -> Vec<Drawn<'_>> {
                match placed {
                    Placed::Fill { rect, colour } | Placed::Shade { rect, colour, .. } => {
                        vec![Drawn::Fill { rect, colour }]
                    }
                    Placed::Close {
                        place,
                        hovered,
                        opacity,
                        ..
                    } => self
                        .close_button
                        .textures()
                        .map(|[plain, under]| {
                            let texture = if hovered { under } else { plain };
                            Drawn::Texture {
                                surface: None,
                                texture,
                                source: Rect::of(texture.size()),
                                anchor: None,
                                place,
                                shown: output,
                                alpha: alpha(opacity),
                                opaque: Opaque::NONE,
                            }
                        })
                        .into_iter()
                        .collect(),
                    Placed::Surface {
                        root,
                        at,
                        clip,
                        shadow,
                        into,
                        opacity,
                    } => {
                        let shown = match into {
                            None if shadow => clip.map(|clip| grown(clip, SHADOW)),
                            None => clip,
                            Some(into) => clip.or(Some(into)),
                        };
                        self.drawn_tree(&root, at, shown, into, output, alpha(opacity))
                    }
                }
            })
            .chain(
                // A drag's icon, above every window and under the pointer;
                // it takes no input, so is in no list `pick` reads. None
                // while the pointer is the compositor's own.
                self.drag_icon()
                    .filter(|(icon, _)| !self.guards_pointer() && kept(icon))
                    .into_iter()
                    .flat_map(move |(icon, at)| {
                        self.drawn_tree(&icon, at, None, None, output, alpha(1.0))
                    }),
            )
    }

    /// The textures of `root`'s tree, its window geometry's corner at `at`,
    /// shown inside `clip` on `output`, scaled so that the window geometry
    /// fills `into` where there is one, drawn at `alpha`.
    fn drawn_tree(
        &self,
        root: &WlSurface,
        at: Point<Logical>,
        clip: Option<Rectangle<Logical>>,
        into: Option<Rectangle<Logical>>,
        output: Rectangle<Logical>,
        alpha: f32,
    ) -> Vec<Drawn<'_>> {
        // A clip off the output shows nothing: drawn into no room.
        let shown = clip
            .map_or(Some(output), |clip| clip.intersection(output))
            .unwrap_or_default();
        let geometry = self.geometry(root);
        let origin = Point::<Logical>::new(
            at.x.saturating_sub(geometry.location.x),
            at.y.saturating_sub(geometry.location.y),
        );
        let window = Rectangle::new(at, geometry.size);
        surface_tree(root)
            .into_iter()
            .filter_map(|(surface, offset)| {
                let (texture, size) = self.drawn(&surface)?;
                // Its motion and those of the layers above it, at the frame's
                // time, and the factor its client set (`alpha_modifier`).
                let moved = self.motion_effect(&surface);
                let multiplier = with_state(&surface, |state| state.alpha_multiplier)
                    .unwrap_or(alpha_modifier::OPAQUE);
                let natural = Rectangle::new(origin.offset(offset).offset(moved.offset), size);
                // A window in the overview is drawn scaled into its slot,
                // each of its surfaces resampled anyway: placed as a region,
                // its edges where its slot's outline has them.
                let (anchor, place) = into.map_or((Some(origin), natural), |into| {
                    (None, scaled(natural, window, into))
                });
                let factor = moved.factor(multiplier);
                Some(Drawn::Texture {
                    texture,
                    source: self.source_of(&surface, texture),
                    anchor,
                    place,
                    shown,
                    alpha: alpha * factor,
                    opaque: self.opaque_of(&surface, size),
                    surface: Some(surface.id()),
                })
            })
            .collect()
    }

    /// What the pointer shows on an output of `scale`, where it shows
    /// anything: the surface its client set, or the theme's cursor -- the
    /// theme's alone while the pointer is the compositor's own
    /// ([`Self::guards_pointer`]).
    #[must_use]
    pub fn cursor(&self, scale: Scale) -> Option<Cursor<'_>> {
        self.cursor_of(scale, every_surface)
    }

    /// What the pointer shows on an output of `scale`, as
    /// [`Desktop::cursor`] says, where a client's cursor surface shows only
    /// where `kept` keeps it: none in its place, as nothing of a surface
    /// left out of a capture is drawn ([`crate::capture::elements`]).
    pub(crate) fn cursor_of(
        &self,
        scale: Scale,
        kept: fn(&WlSurface) -> bool,
    ) -> Option<Cursor<'_>> {
        self.pointer.drawn(
            self.guards_pointer(),
            |surface| self.cursor_drawn(surface).filter(|_| kept(surface)),
            scale,
        )
    }

    /// What the pointer shows on an output of `scale`, where it has an
    /// image, whether or not a pointer was used yet: what a cursor plane
    /// draws ahead of the first move.
    #[must_use]
    pub fn cursor_image(&self, scale: Scale) -> Option<Cursor<'_>> {
        self.pointer.shows(
            self.guards_pointer(),
            |surface| self.cursor_drawn(surface),
            scale,
        )
    }

    /// The texture a client's cursor surface `surface` shows and its size
    /// in logical pixels: its buffer's at its scale, its viewport not
    /// honoured, at most [`CURSOR_MOST`] on each side.
    fn cursor_drawn(&self, surface: &WlSurface) -> Option<(&Texture, Size<Logical>)> {
        let content = self.contents.get(&surface.id())?;
        let texture = content.texture.as_deref()?;
        let pixels = texture.size();
        let scale = content.scale.max(1);
        let logical =
            |count: u32| (i32::try_from(count).unwrap_or(i32::MAX) / scale).min(CURSOR_MOST);
        Some((
            texture,
            Size::new(logical(pixels.width), logical(pixels.height)),
        ))
    }

    /// Whether `surface` has something to draw at the frame being drawn:
    /// its texture, or a buffer committed since, which the frame reads
    /// before it draws ([`Desktop::upload`]).
    fn has_pixels(&self, surface: &WlSurface) -> bool {
        self.contents
            .get(&surface.id())
            .is_some_and(|content| content.texture.is_some() || content.pending.is_some())
    }

    /// The texture `surface` shows and its size in logical pixels: the
    /// texture's own size, since a buffer refused since leaves the pixels
    /// shown at the size they have.
    fn drawn(&self, surface: &WlSurface) -> Option<(&Texture, Size<Logical>)> {
        let content = self.contents.get(&surface.id())?;
        let texture = content.texture.as_deref()?;
        let size = texture.size();
        let pixels = Size::<Buffer>::new(
            i32::try_from(size.width).unwrap_or(i32::MAX),
            i32::try_from(size.height).unwrap_or(i32::MAX),
        );
        // The viewport's destination, or its crop, where the client set
        // one; the texture at its scale and transform otherwise -- one rule
        // for every surface (`viewporter::surface_size`); a surface gone
        // measures nothing.
        let logical = with_state(surface, |state| {
            viewporter::surface_size(state, Some(pixels))
        })
        .flatten()
        .unwrap_or_default();
        Some((texture, logical))
    }

    /// What of `surface`, drawn at `size`, its client said is opaque.
    fn opaque_of(&self, surface: &WlSurface, size: Size<Logical>) -> Opaque<'_> {
        let length = |value: i32| u32::try_from(value).unwrap_or_default();
        self.contents
            .get(&surface.id())
            .map_or(Opaque::NONE, |content| Opaque {
                region: &content.opaque,
                size: atomos_graphics::Size {
                    width: length(size.width),
                    height: length(size.height),
                },
            })
    }

    /// The part of `surface`'s texture shown, in its pixels: the viewport's
    /// source, at the buffer's scale, where the client cropped it; all of
    /// it otherwise.
    fn source_of(&self, surface: &WlSurface, texture: &Texture) -> Rect {
        let whole = Rect::of(texture.size());
        let scale = self
            .contents
            .get(&surface.id())
            .map_or(1, |content| i64::from(content.scale.max(1)));
        let Some(source) = with_state(surface, |state| state.viewport.source).flatten() else {
            return whole;
        };
        let one = i64::from(viewporter::FIXED_ONE);
        let pixels = |value: i32| i64::from(value) * scale;
        let x = pixels(source.x) / one;
        let y = pixels(source.y) / one;
        // A source's numbers are never negative (wp_viewport.bad_value):
        // its far edges rounded up, its near ones down.
        let ceiling = |value: i64| (value + one - 1) / one;
        let right = ceiling(pixels(source.x) + pixels(source.width));
        let bottom = ceiling(pixels(source.y) + pixels(source.height));
        let clamp =
            |value: i64, most: u32| u32::try_from(value.clamp(0, i64::from(most))).unwrap_or(0);
        let (x, y) = (clamp(x, whole.width), clamp(y, whole.height));
        Rect {
            x: i32::try_from(x).unwrap_or(0),
            y: i32::try_from(y).unwrap_or(0),
            width: clamp(right, whole.width).saturating_sub(x),
            height: clamp(bottom, whole.height).saturating_sub(y),
        }
    }

    /// The window geometry of `surface`: what the client set, held to its
    /// surfaces, or the whole surface where it set none.
    fn geometry(&self, surface: &WlSurface) -> Rectangle<Logical> {
        let size_of = |member: &WlSurface| {
            self.contents
                .get(&member.id())
                .map_or_else(Size::default, |content| content.logical_size(member))
        };
        let Some(set) = with_state(surface, |state| state.window_geometry).flatten() else {
            return Rectangle::from_size(size_of(surface));
        };
        // What the client set, held to its surfaces, as xdg-shell has it:
        // "clamped to the bounding rectangle of the combined geometry of
        // the surface of the xdg_surface and the associated subsurfaces".
        let mut extent = Rectangle::from_size(size_of(surface));
        for (member, offset) in surface_tree(surface) {
            extent = extent.union(Rectangle::new(offset, size_of(&member)));
        }
        set.intersection(extent).unwrap_or(extent)
    }

    fn window_of(&self, surface: &WlSurface) -> Option<usize> {
        self.windows
            .iter()
            .position(|window| window.toplevel.wl_surface() == surface)
    }
}

/// Every surface is kept: what the person in front of the screen is shown,
/// where a capture keeps only what it does not leave out
/// ([`crate::capture::elements`]).
const fn every_surface(_surface: &WlSurface) -> bool {
    true
}

/// An opacity from 0 to 1 as the painter's alpha.
fn alpha(opacity: f64) -> f32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "an opacity from 0 to 1; a float's precision is enough"
    )]
    let alpha = opacity.clamp(0.0, 1.0) as f32;
    alpha
}

/// `colour` at `alpha`, its channels premultiplied, as the renderer blends.
#[must_use]
pub fn translucent(colour: Colour, alpha: f64) -> Colour {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "an alpha between 0 and 1, a channel's precision is enough"
    )]
    let alpha = alpha.clamp(0.0, 1.0) as f32;
    Colour {
        red: colour.red * alpha,
        green: colour.green * alpha,
        blue: colour.blue * alpha,
        alpha: colour.alpha * alpha,
    }
}

/// A border `width` wide inside `rect`, of `colour`: four rectangles.
fn border(rect: Rectangle<Logical>, width: i32, colour: Colour) -> [Placed; 4] {
    let (x, y) = (rect.location.x, rect.location.y);
    let (w, h) = (rect.size.width, rect.size.height);
    let fill = |x, y, width, height| Placed::Fill {
        rect: Rectangle::new(Point::new(x, y), Size::new(width, height)),
        colour,
    };
    [
        fill(x, y, w, width),
        fill(x, y + h - width, w, width),
        fill(x, y + width, width, h - 2 * width),
        fill(x + w - width, y + width, width, h - 2 * width),
    ]
}

/// `rectangle` grown by `margin` on every side.
fn grown(rectangle: Rectangle<Logical>, margin: i32) -> Rectangle<Logical> {
    let twice = margin.saturating_mul(2);
    Rectangle::new(
        Point::new(
            rectangle.location.x.saturating_sub(margin),
            rectangle.location.y.saturating_sub(margin),
        ),
        Size::new(
            rectangle.size.width.saturating_add(twice),
            rectangle.size.height.saturating_add(twice),
        ),
    )
}

impl Desktop {
    /// What `surface`, of `client`, asked to be told of the next frame:
    /// its frame callbacks, held up to [`HELD_CALLBACKS`] for its client --
    /// those of surfaces nobody sees counted, however long they wait -- and
    /// past it answered at the primary head's next frame whatever it
    /// shows, and its presentation feedback, which replaces the feedback of
    /// the surface's earlier commit, told `discarded`.
    fn hold_for_frame(
        &mut self,
        surface: &WlSurface,
        client: Option<&ClientId>,
        mut callbacks: Vec<WlCallback>,
        feedback: Vec<WpPresentationFeedback>,
    ) {
        let earlier = if feedback.is_empty() {
            self.feedback.remove(&surface.id())
        } else {
            self.feedback
                .insert(surface.id(), (surface.clone(), feedback))
        };
        if let Some((_, earlier)) = earlier {
            atomos_wayland::presentation::discarded(earlier);
        }
        let held = self.held.entry(client.cloned()).or_default();
        let room = HELD_CALLBACKS.saturating_sub(*held);
        let held_for = |callback| Held {
            surface: surface.clone(),
            client: client.cloned(),
            callback,
        };
        self.occlusion
            .released
            .extend(callbacks.drain(room.min(callbacks.len())..).map(held_for));
        *held += callbacks.len();
        self.callbacks.extend(callbacks.into_iter().map(held_for));
    }
}

/// The rectangles of `region`, its client's additions and subtractions
/// in order, none overlapping another: never a pixel more than the region
/// holds, and past what a region of the scene holds, less
/// ([`Covered::add_exact`]): what the scene takes as hidden is never more
/// than what is.
fn opaque_rectangles(region: &atomos_wayland::compositor::Region) -> Vec<Rect> {
    let mut covered = Covered::new();
    for (operation, rectangle) in &region.rectangles {
        let rect = Rect {
            x: rectangle.location.x,
            y: rectangle.location.y,
            width: u32::try_from(rectangle.size.width).unwrap_or_default(),
            height: u32::try_from(rectangle.size.height).unwrap_or_default(),
        };
        match operation {
            Operation::Add => {
                covered.add_exact(rect);
            }
            Operation::Subtract => covered.subtract(rect),
        }
    }
    covered.rectangles().to_vec()
}

/// The bytes `texture` holds of the compositor's own: what was uploaded
/// into it, and nothing of a client's buffer imported, which is the
/// client's memory.
fn uploaded_bytes(texture: &Texture) -> u64 {
    let size = texture.size();
    texture.format().map_or(0, |format| {
        u64::from(size.width) * u64::from(size.height) * format.bytes_per_pixel() as u64
    })
}

/// Where DMA-BUF buffers are sampled, as the line that says they are
/// served says it: on the DRM device numbered `device`, by its major and
/// minor numbers, or on none.
fn sampled_on(device: Option<u64>) -> String {
    device.map_or_else(
        || String::from("on no DRM device, so clients draw in software"),
        |device| {
            format!(
                "sampled on the DRM device {}:{}",
                atomos_syscall::fs::major(device),
                atomos_syscall::fs::minor(device)
            )
        },
    )
}

/// What [`refresh`] did with a buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Refreshed {
    /// Whether the texture samples the buffer where it lies, which is held
    /// until another takes its place: a DMA-BUF buffer's.
    sampled: bool,
    /// The bytes of it read: a shared-memory buffer's damaged rows, or all
    /// of it.
    read: u64,
}

/// Makes `buffer` `content`'s texture. A DMA-BUF buffer is the texture
/// imported when it was made, looked up in `imported`, and is sampled
/// where it lies, nothing of it read. A shared-memory buffer is read: the
/// damaged rows where the texture has the buffer's size and format and
/// holds the buffer before it, the whole buffer otherwise; `holding` is
/// what its client's textures hold, kept up to date; the buffer is done
/// with.
fn refresh(
    renderer: &mut Renderer,
    content: &mut Content,
    (buffer, imported): (&WlBuffer, &HashMap<u64, Rc<Texture>>),
    damage: Option<Rectangle<Buffer>>,
    rows: &mut Vec<u8>,
    holding: &mut u64,
) -> Result<Refreshed, Refused> {
    if let Some(dmabuf) = buffer.data::<Dmabuf>() {
        let texture = imported.get(&dmabuf.id()).ok_or(Refused::Destroyed)?;
        let old = content.texture.as_deref().map_or(0, uploaded_bytes);
        *holding = holding.saturating_sub(old);
        // The client drew into the buffer before it committed it: what it
        // damaged is the texture's next revision, which the scene repaints
        // (`crate::scene`), as it does a shared-memory buffer's update.
        if let Some(damage) = damage {
            texture.drawn_into(Rect {
                x: damage.location.x,
                y: damage.location.y,
                width: u32::try_from(damage.size.width).unwrap_or_default(),
                height: u32::try_from(damage.size.height).unwrap_or_default(),
            });
        }
        content.texture = Some(Rc::clone(texture));
        return Ok(Refreshed {
            sampled: true,
            read: 0,
        });
    }
    if let Some(pixel) = buffer.data::<SinglePixel>() {
        return single_pixel(renderer, content, pixel, holding);
    }
    let layout = buffer
        .data::<shm::BufferData>()
        .ok_or(Refused::Foreign)?
        .layout();
    let format = Format::from_wl_shm(layout.format.into()).ok_or(Refused::Format)?;
    let size = atomos_graphics::Size {
        width: u32::try_from(layout.size.width).unwrap_or_default(),
        height: u32::try_from(layout.size.height).unwrap_or_default(),
    };
    let stride = usize::try_from(layout.stride).unwrap_or(usize::MAX);
    let largest = renderer.maximum_texture();
    if size.width > largest || size.height > largest {
        // Refused before a byte of it is read.
        return Err(Refused::Large { size, largest });
    }
    let row = usize::try_from(size.width)
        .unwrap_or(usize::MAX)
        .saturating_mul(format.bytes_per_pixel());
    if stride > row.saturating_add(STRIDE_PADDING) {
        return Err(Refused::Padded { stride, row });
    }
    let reusable = content
        .texture
        .as_ref()
        .filter(|texture| texture.size() == size && texture.format() == Some(format))
        .filter(|_| content.refused.is_none());
    let read = match (reusable, damage) {
        (Some(texture), Some(damage)) => {
            let (_, band) = shm::read_rows(buffer, Some(damage), rows)?;
            let region = Rect {
                x: damage.location.x,
                y: band.location.y,
                width: u32::try_from(damage.size.width).unwrap_or_default(),
                height: u32::try_from(damage.size.height).unwrap_or_default(),
            };
            renderer.update(texture, region, stride, rows)?;
            rows.len()
        }
        (Some(_), None) => 0,
        (None, _) => {
            let old = content.texture.as_deref().map_or(0, uploaded_bytes);
            let new = u64::from(size.width) * u64::from(size.height) * 4;
            if holding.saturating_sub(old).saturating_add(new) > TEXTURE_BYTES {
                return Err(Refused::Budget { held: *holding });
            }
            shm::read_rows(buffer, None, rows)?;
            content.texture = Some(Rc::new(renderer.upload(format, size, stride, rows)?));
            *holding = holding.saturating_sub(old).saturating_add(new);
            rows.len()
        }
    };
    Ok(Refreshed {
        sampled: false,
        read: u64::try_from(read).unwrap_or(u64::MAX),
    })
}

/// Makes a single-pixel buffer `content`'s texture: one pixel of its
/// colour, uploaded once and drawn scaled to the surface's size -- the
/// pixel of four bytes the renderer samples, its colour rounded to them
/// (Mutter's and wlroots' single-pixel buffers hold the same), and without
/// alpha where its alpha is full, so that the scene takes it for opaque.
/// `holding` is what its client's textures hold, kept up to date. The
/// buffer is done with: nothing of it is sampled where it lies, and no byte
/// of a client's memory is read, its colour told in the request.
fn single_pixel(
    renderer: &mut Renderer,
    content: &mut Content,
    pixel: &SinglePixel,
    holding: &mut u64,
) -> Result<Refreshed, Refused> {
    let colour = pixel.colour();
    let format = if colour.is_opaque() {
        Format::Xbgr8888
    } else {
        Format::Abgr8888
    };
    let one = atomos_graphics::Size {
        width: 1,
        height: 1,
    };
    let old = content.texture.as_deref().map_or(0, uploaded_bytes);
    let texture = renderer.upload(format, one, 4, &colour.bytes())?;
    *holding = holding
        .saturating_sub(old)
        .saturating_add(uploaded_bytes(&texture));
    content.texture = Some(Rc::new(texture));
    Ok(Refreshed {
        sampled: false,
        read: 0,
    })
}

/// Why a buffer was not shown.
#[derive(Debug, thiserror::Error)]
enum Refused {
    /// It is of no protocol the compositor serves buffers of.
    #[error("it is neither a shared-memory, a DMA-BUF nor a single-pixel buffer")]
    Foreign,
    /// Its client destroyed it, a DMA-BUF buffer, before a frame showed it:
    /// what was imported of it went with it.
    #[error("its client destroyed it before it was shown")]
    Destroyed,
    /// It is larger than a texture GL takes.
    #[error("its size, {}x{}, is larger than the largest texture, {largest}", size.width, size.height)]
    Large {
        /// Its size.
        size: atomos_graphics::Size,
        /// The largest side of a texture.
        largest: u32,
    },
    /// Its rows hold more padding than a page.
    #[error("its stride, {stride} bytes, is longer than its row of {row} bytes and a page")]
    Padded {
        /// Its stride.
        stride: usize,
        /// The bytes of its pixels in a row.
        row: usize,
    },
    /// Its client's textures would hold more than a client may.
    #[error(
        "its client's textures hold {held} bytes, and a new one would pass the most a client may"
    )]
    Budget {
        /// What they hold.
        held: u64,
    },
    /// Its format is one the renderer does not draw.
    #[error("its format is not one the renderer draws")]
    Format,
    /// Its pixels could not be read.
    #[error(transparent)]
    Unreadable(#[from] shm::Unreadable),
    /// The renderer refused them.
    #[error(transparent)]
    Renderer(#[from] atomos_graphics::Error),
}

/// The ids of the surfaces of `root`'s tree: it and its subsurfaces,
/// bottom to top.
fn tree_ids(root: &WlSurface) -> Vec<ObjectId> {
    surface_tree(root)
        .into_iter()
        .map(|(surface, _)| surface.id())
        .collect()
}

/// The damage of a commit in the buffer's pixels, as one rectangle that
/// holds all of it, inside the buffer: damage in the surface's coordinates
/// through the surface's viewport, scale and transform, as `state` holds
/// them after the commit ([`viewporter::surface_to_buffer`]).
fn buffer_damage(
    damage: &[Damage],
    size: Size<Buffer>,
    state: &SurfaceState,
) -> Option<Rectangle<Buffer>> {
    let whole = Rectangle::<Buffer>::from_size(size);
    damage
        .iter()
        .filter_map(|damage| match damage {
            Damage::Buffer(rect) => Some(*rect),
            Damage::Surface(rect) => viewporter::surface_to_buffer(*rect, state, size),
            Damage::Whole => Some(whole),
        })
        .filter_map(|rect| rect.intersection(whole))
        .reduce(Rectangle::union)
}

/// The size of the buffer a surface shows once a commit of `buffer` is
/// applied: a new buffer's, none once it is taken away, else `shown`.
fn committed_size(buffer: Option<&BufferAssignment>, shown: Size<Buffer>) -> Size<Buffer> {
    match buffer {
        Some(BufferAssignment::New(held)) => buffer_size(held.buffer()).unwrap_or_default(),
        Some(BufferAssignment::Removed) => Size::default(),
        None => shown,
    }
}

impl Desktop {
    /// What a commit of `surface` does for its role beyond a window's: a
    /// popup's, a lock surface's, the cursor's and a drag's icon's.
    fn role_committed(&mut self, surface: &WlSurface) {
        match role(surface) {
            Some(Role::XdgPopup) => self.popup_committed(surface),
            Some(Role::LockSurface) => self.lock_committed(surface),
            Some(Role::Cursor) => {
                let delta = with_state(surface, |state| state.buffer_delta.take()).flatten();
                self.cursor_committed(surface, delta);
            }
            Some(Role::DragIcon) => {
                let delta = with_state(surface, |state| state.buffer_delta.take()).flatten();
                self.drag_icon_committed(surface, delta);
            }
            _ => {}
        }
    }

    /// What a commit of `surface` applied of how it is drawn, not of what:
    /// a motion run with it, which runs from it (`motion`); the factor it
    /// is drawn at and its opaque region, whose change changes its pixels,
    /// as the scene finds -- and where it is seen anew.
    fn commit_drawing(&mut self, surface: &WlSurface) {
        if let Some(running) = with_state(surface, |state| state.motion.take()).flatten() {
            self.apply_motion(surface, running);
        }
        let multiplier =
            with_state(surface, |state| state.alpha_multiplier).unwrap_or(alpha_modifier::OPAQUE);
        let opaque_from = with_state(surface, |state| state.opaque_region.clone()).flatten();
        let content = self.contents.entry(surface.id()).or_default();
        let factor_changed = mem::replace(&mut content.multiplier, multiplier) != multiplier;
        if content.take_opaque(opaque_from) || factor_changed {
            self.changed = self.changed.max(Changed::Pixels);
        }
    }

    /// Whether `buffer`, committed to `surface`, unmaps a window that
    /// showed a buffer.
    fn unmaps(&self, surface: &WlSurface, buffer: Option<&BufferAssignment>) -> bool {
        matches!(buffer, Some(BufferAssignment::Removed))
            && self
                .window_of(surface)
                .is_some_and(|index| self.windows[index].location.is_some())
    }
}

impl CompositorHandler for Desktop {
    fn commit(&mut self, surface: &WlSurface) {
        // A cursor rectangle a field held aside for this commit applies
        // with it (text-input version 2).
        self.text_surface_committed(surface);
        // A surface is always the compositor's own here: the module calls
        // this for its own surfaces alone.
        let (buffer, releases, damage, scale, callbacks, feedback) = with_state(surface, |state| {
            (
                state.buffer.take(),
                mem::take(&mut state.release_callbacks),
                mem::take(&mut state.damage),
                state.buffer_scale,
                mem::take(&mut state.frame_callbacks),
                mem::take(&mut state.presentation_feedback),
            )
        })
        .unwrap_or_default();
        // A committing surface's client is alive; the key holds it as the
        // module hands it.
        let committer = surface.client();
        let client = committer.as_ref().map(Client::id);
        let holder = committer.as_ref().map(access::holder_of);
        let asked = !callbacks.is_empty();
        self.hold_for_frame(surface, client.as_ref(), callbacks, feedback);
        // What this commit changes, reckoned from nothing and joined to
        // what changed before it once reckoned: the commit's own, for the
        // attribution of the frame it wants.
        let before = mem::replace(&mut self.changed, Changed::Nothing);
        // How the commit draws the surface -- a motion, the factor, the
        // opaque region -- is this commit's own change too.
        self.commit_drawing(surface);
        // This commit unmaps a window that showed a buffer: Mutter answers
        // the commit after it, not this one.
        let unmapping = self.unmaps(surface, buffer.as_ref());
        let drew = matches!(buffer, Some(BufferAssignment::New(_)));
        let content = self.contents.entry(surface.id()).or_default();
        content.scale = scale;
        content.client = client;
        content.holder = holder;
        let pixels = committed_size(buffer.as_ref(), content.size);
        let layout = Layout::of(surface, scale, pixels);
        if layout != content.layout {
            // A subsurface moved, restacked or went, or the geometry, the
            // size or the scale changed: the screen changes without a
            // buffer, and what is drawn moved.
            content.layout = layout;
            self.changed = Changed::Places;
        }
        match buffer {
            Some(BufferAssignment::New(held)) => {
                let size = buffer_size(held.buffer()).unwrap_or_default();
                let fresh =
                    with_state(surface, |state| buffer_damage(&damage, size, state)).flatten();
                content.damage = if size == content.size {
                    match (content.damage, fresh) {
                        (Some(old), Some(new)) => Some(old.union(new)),
                        (old, new) => old.or(new),
                    }
                } else {
                    // A buffer of another size than the last is new
                    // throughout, whatever its client said was damaged.
                    Some(Rectangle::from_size(size))
                };
                content.size = size;
                // Never read for its commit: done with, and released where
                // nothing else -- this commit, the buffer shown, another
                // surface -- holds it.
                if let Some(replaced) = content.pending.take() {
                    replaced.release();
                }
                content.pending = Some(Attached::new(held, releases));
                // New pixels where they were: nothing moved, unless the
                // layout said so above.
                self.changed = self.changed.max(Changed::Pixels);
                self.count_commit(surface);
            }
            Some(BufferAssignment::Removed) => {
                for done in [content.pending.take(), content.shown.take()]
                    .into_iter()
                    .flatten()
                {
                    done.release();
                }
                content.texture = None;
                content.damage = None;
                content.size = Size::default();
                self.changed = Changed::Places;
            }
            None => {}
        }
        if role(surface) == Some(Role::XdgToplevel)
            && let Some(index) = self.window_of(surface)
        {
            self.toplevel_committed(index, surface, unmapping, drew);
        }
        self.role_committed(surface);
        let changed = self.changed != Changed::Nothing;
        self.changed = self.changed.max(before);
        if self.changed == Changed::Places {
            // What is under the pointer may have moved with what was drawn.
            self.pointer.stale = true;
        }
        self.attribute_commit(surface, changed, asked);
    }

    fn subsurface_destroyed(&mut self, surface: &WlSurface) {
        // It left its parent's tree: what was drawn of it goes.
        if self.contents.contains_key(&surface.id()) {
            self.changed = Changed::Places;
        }
    }

    fn new_surface(&mut self, surface: &WlSurface) {
        // Drawn at once at the scale of the output it opens on, until its
        // first frame tells it where it is ([`outputs`]).
        fractional_scale::set_preferred_scale(surface, self.scale_at_pointer());
    }

    fn destroyed(&mut self, surface: &WlSurface) {
        self.pointer_lost(surface);
        self.attribution_forgets(surface);
        self.stop_motion(&surface.id());
        for shown in &self.outputs {
            shown.output.forget(surface);
        }
        // The protocol module discards what the surface's state holds;
        // what the compositor took from it waits here.
        if let Some((_, feedback)) = self.feedback.remove(&surface.id()) {
            atomos_wayland::presentation::discarded(feedback);
        }
        if let Some(content) = self.contents.remove(&surface.id()) {
            // Its client may keep the buffers, and reuse them.
            for done in [content.pending, content.shown].into_iter().flatten() {
                done.release();
            }
            // Its pixels go, and its subsurfaces' with it from the tree.
            if content.texture.is_some() || content.layout.tree.len() > 1 {
                self.changed = Changed::Places;
            }
            self.pictures_gone += usize::from(content.texture.is_some());
        }
    }
}

impl XdgShellHandler for Desktop {
    fn xdg_shell_state(&mut self) -> &mut XdgShellState {
        &mut self.xdg
    }

    fn new_toplevel(&mut self, toplevel: ToplevelSurface) {
        let role = Self::role_of(&toplevel);
        self.windows.push(Window::new(toplevel, role));
    }

    fn new_popup(&mut self, popup: PopupSurface) {
        self.popup_made(popup);
    }

    fn popup_destroyed(&mut self, popup: PopupSurface) {
        self.popup_gone(&popup);
    }

    fn popup_repositioned(&mut self, popup: PopupSurface) {
        self.configure_popup(&popup);
    }

    fn popup_grab(&mut self, popup: PopupSurface, serial: Serial) {
        self.grant_grab(&popup, serial);
    }

    fn window_request(&mut self, toplevel: ToplevelSurface, request: WindowRequest) {
        let id = toplevel.wl_surface().id();
        let mode = self.index_of(&id).map(|index| self.windows[index].mode);
        let laid_out = match Answer::to(&request, self.profile) {
            Answer::Kept => false,
            Answer::Move(serial) => {
                self.start_move(toplevel.wl_surface(), serial);
                return;
            }
            Answer::Resize(serial, edges) => {
                self.start_resize(toplevel.wl_surface(), serial, edges);
                return;
            }
            Answer::Minimise => {
                self.minimise(&id);
                return;
            }
            Answer::Ignored => return,
            Answer::Maximise => self.set_mode(&id, Mode::Maximised),
            Answer::Unmaximise => {
                mode == Some(Mode::Maximised) && self.set_mode(&id, Mode::Floating)
            }
            Answer::Fullscreen(full) => self.set_fullscreen(&id, full),
        };
        // A request xdg-shell answers with a configure that changes nothing
        // is answered with the window's state as it is; before its first
        // configure, the first configure answers it.
        if !laid_out && toplevel.is_configure_sent() {
            let _serial = toplevel.send_configure();
        }
    }

    fn acts_on(&self, request: &WindowRequest) -> bool {
        !matches!(
            Answer::to(request, self.profile),
            Answer::Ignored | Answer::Kept
        )
    }

    fn answered(&mut self, client: &Client) {
        self.client_answered(&client.id());
    }

    fn toplevel_destroyed(&mut self, toplevel: ToplevelSurface) {
        let mut gone = Vec::new();
        self.windows.retain_mut(|window| {
            let kept = window.toplevel != toplevel;
            if !kept {
                self.destroyed.push(window.number);
                gone.push((window.location.is_some(), focus::Gone::of(window)));
            }
            kept
        });
        for (shown, gone) in gone {
            if shown {
                self.changed = Changed::Places;
            }
            self.window_gone(&gone, toplevel.parent().as_ref());
        }
        self.forget_gone_clients(self.dispatched_us);
    }
}

/// What the desktop does with a window's request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// The window follows the pointer, for the press of the serial.
    Move(Serial),
    /// The window is resized by the pointer from the edges.
    Resize(Serial, xdg_toplevel::ResizeEdge),
    /// The window is hidden until asked for.
    Minimise,
    /// The window fills the work area.
    Maximise,
    /// A maximised window floats again.
    Unmaximise,
    /// The window enters full screen, or leaves it.
    Fullscreen(bool),
    /// Nothing.
    Ignored,
    /// Nothing changes, and the window is told its state as it is: a
    /// kiosk's, which stays as it is laid out -- full screen, unmoved --
    /// and is told it may ask for nothing.
    Kept,
}

impl Answer {
    /// The answer to `request` of a window of `profile`: the one place
    /// that decides what the desktop does when a window asks, and so what a
    /// window is told it may ask ([`XdgShellHandler::acts_on`]).
    fn to(request: &WindowRequest, profile: Profile) -> Self {
        if profile == Profile::Kiosk {
            return Self::Kept;
        }
        match *request {
            WindowRequest::Move(serial) => Self::Move(serial),
            WindowRequest::Resize(serial, edges) => Self::Resize(serial, edges),
            WindowRequest::Minimise => Self::Minimise,
            WindowRequest::Maximise => Self::Maximise,
            WindowRequest::Unmaximise => Self::Unmaximise,
            WindowRequest::Fullscreen => Self::Fullscreen(true),
            WindowRequest::Unfullscreen => Self::Fullscreen(false),
            // The window menu comes with the shell's own menu.
            WindowRequest::WindowMenu(..) => Self::Ignored,
        }
    }
}

impl MotionHandler for Desktop {
    fn motion_state(&mut self) -> &mut MotionState {
        &mut self.motion
    }

    fn motion_stopped(&mut self, surface: &WlSurface) {
        self.stop_motion(&surface.id());
    }
}

impl SeatHandler for Desktop {
    fn cursor_image(&mut self, image: CursorImage) {
        self.set_cursor(image);
    }
}

/// Why `zwp_linux_dmabuf_v1` is not served.
#[derive(Debug, thiserror::Error)]
enum NotServed {
    /// The renderer has no importer.
    #[error(transparent)]
    Importer(#[from] atomos_graphics::Error),
    /// Its formats make no table.
    #[error(transparent)]
    Table(#[from] linux_dmabuf::Untabled),
}

impl DmabufHandler for Desktop {
    type Unimported = atomos_graphics::Error;

    fn import_dmabuf(
        &mut self,
        client: &Client,
        dmabuf: &Dmabuf,
    ) -> Option<Result<(), atomos_graphics::Error>> {
        let (_, importer) = self.dmabuf.as_ref()?;
        let planes: Vec<DmabufPlane<'_>> = dmabuf
            .planes()
            .iter()
            .map(|plane| DmabufPlane {
                fd: plane.fd().as_fd(),
                offset: plane.offset(),
                stride: plane.stride(),
            })
            .collect();
        let size = dmabuf.size();
        let texture = importer.import(&atomos_graphics::Dmabuf {
            // The protocol took only positive sides.
            size: atomos_graphics::Size {
                width: u32::try_from(size.width).unwrap_or_default(),
                height: u32::try_from(size.height).unwrap_or_default(),
            },
            fourcc: dmabuf.format().fourcc,
            modifier: dmabuf.format().modifier,
            planes: &planes,
            y_inverted: dmabuf.is_y_inverted(),
        });
        Some(match texture {
            Ok(texture) => {
                self.imported.insert(dmabuf.id(), Rc::new(texture));
                Ok(())
            }
            Err(error) => {
                // Said of each client once, whatever it sends after: what
                // a client chooses never floods the journal.
                if client
                    .get_data::<ClientAccess>()
                    .is_some_and(ClientAccess::first_dmabuf_refusal)
                {
                    self.said.push((
                        Priority::Warning,
                        format!(
                            "a client's DMA-BUF buffer was refused: {}",
                            atomos_error::said(&error)
                        ),
                    ));
                }
                Err(error)
            }
        })
    }

    fn dmabuf_destroyed(&mut self, dmabuf: &Dmabuf) {
        // A surface showing it keeps its texture until a later buffer
        // takes its place.
        self.imported.remove(&dmabuf.id());
    }
}

impl DescriptorHandler for Desktop {
    fn descriptors(&self) -> &Descriptors {
        &self.descriptors
    }
}

impl RetainedHandler for Desktop {
    fn retained(&self) -> &Retained {
        &self.retained
    }
}

delegate_compositor!(Desktop);
delegate_shm!(Desktop);
delegate_linux_dmabuf!(Desktop);
delegate_output!(Desktop);
delegate_xdg_shell!(Desktop);
delegate_data_device!(Desktop);
delegate_primary_selection!(Desktop);
delegate_data_control!(Desktop);
delegate_clipboard_history!(Desktop);
delegate_seat!(Desktop);
delegate_text_input!(Desktop);
delegate_input_method!(Desktop);
delegate_virtual_keyboard!(Desktop);
delegate_session_lock!(Desktop);
delegate_activation!(Desktop);
delegate_security_context!(Desktop);
delegate_presentation!(Desktop);
delegate_viewporter!(Desktop);
delegate_fractional_scale!(Desktop);
delegate_single_pixel_buffer!(Desktop);
delegate_alpha_modifier!(Desktop);
delegate_motion!(Desktop);
atomos_wayland::delegate_shell!(Desktop);

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;
    use atomos_wayland::compositor::{Damage, SurfaceState};
    use atomos_wayland::geometry::{Point, Rectangle, Size, Transform};
    use atomos_wayland::output::{Identity, Mode, Output, State};
    use atomos_wayland::seat::KeymapFile;
    use atomos_wayland::viewporter::Viewport;
    use wayland_server::Display;

    use super::{Desktop, WireString, buffer_damage, grown, sampled_on};

    #[test]
    fn a_device_is_named_by_its_major_and_minor_numbers_and_none_is_said_too() {
        // glibc's makedev(226, 128): the first render node.
        assert_eq!(
            sampled_on(Some((226 << 8) | 128)),
            "sampled on the DRM device 226:128"
        );
        assert_eq!(
            sampled_on(None),
            "on no DRM device, so clients draw in software"
        );
    }

    #[test]
    fn without_an_importer_no_dmabuf_is_served_and_that_is_said() {
        let display = Display::<Desktop>::new().expect("a display");
        let output = Output::new(
            Identity {
                name: WireString::new("HEADLESS-1").expect("no NUL"),
                description: WireString::new("a screen of no device").expect("no NUL"),
                make: WireString::new("atomos").expect("no NUL"),
                model: WireString::new("headless").expect("no NUL"),
                size_millimetres: Size::default(),
            },
            State {
                mode: Mode {
                    size: Size::new(64, 48),
                    refresh: 60_000,
                },
                transform: Transform::Normal,
                scale: atomos_display_scale::Scale::ONE,
                location: Point::default(),
            },
        );
        let keymap = KeymapFile::new("xkb_keymap {};").expect("a keymap");
        // No cursor theme read: what is served does not depend on one.
        let cursor = Err(crate::cursor::Error::Missing);
        let mut desktop = Desktop::new(
            &display.handle(),
            vec![output],
            keymap,
            crate::input::keyboard::Keyboard::new(&crate::input::layout::Layout::default())
                .expect("us")
                .typing(),
            cursor,
        );
        let said = desktop.serve_dmabuf(
            &display.handle(),
            Err(atomos_graphics::Error::EglExtension {
                name: "EGL_EXT_image_dma_buf_import_modifiers",
            }),
        );
        assert_eq!(
            said,
            (
                Priority::Warning,
                String::from(
                    "DMA-BUF buffers are not served, so clients draw in software into shared memory: the EGL display lacks EGL_EXT_image_dma_buf_import_modifiers"
                )
            )
        );
        assert!(desktop.dmabuf.is_none());
    }

    #[test]
    fn a_rectangle_grows_by_its_margin_on_every_side_and_saturates() {
        let menu = Rectangle::new(Point::new(10, 20), Size::new(40, 30));
        assert_eq!(
            grown(menu, 5),
            Rectangle::new(Point::new(5, 15), Size::new(50, 40))
        );
        let far = Rectangle::new(Point::new(i32::MIN, 0), Size::new(i32::MAX, 1));
        let huge = grown(far, 32);
        assert_eq!(huge.location.x, i32::MIN);
        assert_eq!(huge.size.width, i32::MAX);
    }

    #[test]
    fn damage_is_bounded_and_kept_inside_the_buffer() {
        let size = Size::new(100, 50);
        let at = |scale: i32| SurfaceState {
            buffer_scale: scale,
            ..SurfaceState::default()
        };
        assert_eq!(buffer_damage(&[], size, &at(1)), None);
        let surface = Damage::Surface(Rectangle::new(Point::new(10, 10), Size::new(5, 5)));
        assert_eq!(
            buffer_damage(&[surface], size, &at(2)),
            Some(Rectangle::new(Point::new(20, 20), Size::new(10, 10)))
        );
        let buffer = Damage::Buffer(Rectangle::new(Point::new(90, 40), Size::new(50, 50)));
        assert_eq!(
            buffer_damage(&[buffer], size, &at(1)),
            Some(Rectangle::new(Point::new(90, 40), Size::new(10, 10)))
        );
        assert_eq!(
            buffer_damage(&[buffer, Damage::Whole], size, &at(1)),
            Some(Rectangle::from_size(size))
        );
        let outside = Damage::Buffer(Rectangle::new(Point::new(200, 200), Size::new(5, 5)));
        assert_eq!(buffer_damage(&[outside], size, &at(1)), None);
    }

    /// Verifies: the porting record's W2-3 (damage through the viewport).
    /// Technique: partition -- a viewport that halves, a quarter turn.
    /// Oracle: wlroots' and Weston's mapping, worked by hand.
    #[test]
    fn surface_damage_names_the_pixels_through_the_viewport_and_the_transform() {
        let size = Size::new(200, 200);
        let halved = SurfaceState {
            viewport: Viewport {
                source: None,
                destination: Some(Size::new(100, 100)),
            },
            ..SurfaceState::default()
        };
        let lower_right = Damage::Surface(Rectangle::new(Point::new(50, 50), Size::new(50, 50)));
        assert_eq!(
            buffer_damage(&[lower_right], size, &halved),
            Some(Rectangle::new(Point::new(100, 100), Size::new(100, 100)))
        );
        let turned = SurfaceState {
            buffer_transform: Transform::Rotated90,
            ..SurfaceState::default()
        };
        let wide = Size::new(200, 100);
        // The surface is 100 wide and 200 high; its top left square of 10
        // is the buffer's bottom left: the buffer turned 90 degrees
        // counter-clockwise shows its left edge at the surface's top
        // (Weston's `weston_transformed_coord`).
        let corner = Damage::Surface(Rectangle::new(Point::new(0, 0), Size::new(10, 10)));
        assert_eq!(
            buffer_damage(&[corner], wide, &turned),
            Some(Rectangle::new(Point::new(0, 90), Size::new(10, 10)))
        );
    }
}
