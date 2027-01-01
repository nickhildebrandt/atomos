// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The harness of `atomos-wayland` (CONTRIBUTING §5d rule 3): a reference
//! compositor and a wire driver, only ever a development dependency --
//! of `atomos-wayland`'s own tests, of the pair tests of other crates whose
//! clients meet a compositor, and of the fuzz targets that drive each
//! protocol of `atomos-wayland` from a client's side (§7: every parser
//! boundary). atomos-notifications' `tests/activation.rs` relies on
//! [`Harness`] granting an activation token for its latest serial, the
//! press the token was asked for, and activating the surface it is handed
//! back with. No program has it.
//!
//! - [`Harness`] is a compositor state that serves every protocol of
//!   `atomos-wayland` and answers as a compositor would: it configures what
//!   asks to be configured, presents what was committed, grants what may
//!   be granted. What it does is driven by [`Harness::act`], so that a fuzz
//!   input reaches the states a real compositor's answers open.
//! - [`Driver`](wire::Driver) speaks to it over a socket pair as a client
//!   whose messages are read from the fuzz input: each request well framed,
//!   on an object the client holds, with arguments of its signature's
//!   types but of any value -- so that the input reaches the handlers
//!   rather than the backend's refusal of a malformed frame, which the
//!   backend's own parser answers.
//!
//! The oracle is the compositor's: whatever a client sends, a dispatch
//! ends in the request served or the client ended with a protocol error,
//! never in a panic, and a second client of the same display is still
//! served.
//!
//! ```
//! use atomos_wayland::access::Access;
//! use atomos_wayland_harness::wire::{Driver, Ending};
//!
//! // A client that may bind `wl_compositor` alone, and an input that asks
//! // nothing of it: served, and a second client is served on.
//! let mut driver = Driver::new(Access::Public, &["wl_compositor"])?;
//! assert_eq!(driver.run(&[]), Ending::Served);
//! assert!(driver.is_still_serving());
//! # Ok::<(), std::io::Error>(())
//! ```

#![forbid(unsafe_code)]

mod dmabuf;
mod handlers;
mod lock;
pub mod wire;

use std::cell::RefCell;
use std::sync::Arc;

use atomos_display_scale::Scale;
use atomos_wayland::activation::{ActivationState, TokenData};
use atomos_wayland::clipboard_history::ClipboardHistoryState;
use atomos_wayland::commit_timing::CommitTimingState;
use atomos_wayland::compositor::{CompositorHandler as _, CompositorState, Unready};
use atomos_wayland::data_control::DataControlState;
use atomos_wayland::data_device::DataDeviceState;
use atomos_wayland::dialog::DialogState;
use atomos_wayland::fifo::FifoState;
use atomos_wayland::fractional_scale::FractionalScaleState;
use atomos_wayland::geometry::{Point, Size, Transform};
use atomos_wayland::linux_dmabuf::{DmabufState, FormatTable};
use atomos_wayland::motion::{MotionState, Running};
use atomos_wayland::output::{Identity, Mode, Output, State};
use atomos_wayland::presentation::PresentationState;
use atomos_wayland::primary_selection::PrimarySelectionState;
use atomos_wayland::protected_surface::ProtectedSurfaceState;
use atomos_wayland::retained::Retained;
use atomos_wayland::seat::{
    CursorImage, Gesture, GestureUpdate, Hold, KeymapFile, KeysData, PointerConstraintsState,
    PointerGesturesState, RelativeMotion, RelativePointerState, Repeat, SeatData, SeatState,
};
use atomos_wayland::security_context::{SecurityContext, SecurityContextState};
use atomos_wayland::selection::SecretTerms;
use atomos_wayland::serial::{Serial, SerialCounter};
use atomos_wayland::session_lock::{LockSurface, SessionLockState, SessionLocker};
use atomos_wayland::session_management::SessionManagementState;
use atomos_wayland::shell::{Area, ShellState};
use atomos_wayland::shm::ShmState;
use atomos_wayland::tablet::{TabletState, ToolId};
use atomos_wayland::tearing_control::TearingControlState;
use atomos_wayland::text_input::TextInputState;
use atomos_wayland::toplevel_tag::ToplevelTagState;
use atomos_wayland::viewporter::ViewporterState;
use atomos_wayland::xdg::{PopupSurface, ToplevelSurface, WindowRequest, XdgShellState};
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::atomos_keys::server::atomos_keys_v1::AtomosKeysV1;
use atomos_wayland_protocols::wayland::server::wl_seat::WlSeat;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{ClientId, Descriptors, DisplayHandle, GlobalDispatch, Resource};

pub use dmabuf::{AR24, DEVICE, FORMATS, IMPLICIT, Imported, NV12, Refused, X_TILED, XR24};

/// What the compositor does between two of the client's requests, chosen
/// by the input: each opens states a client alone cannot reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// Every window, popup and role surface that waits for a configure is
    /// sent one.
    Configure,
    /// A frame is shown: every content update whose time has come for it
    /// is applied, every surface's frame callbacks and presentation
    /// feedback are answered, and then every fifo barrier is cleared and
    /// what waited for it applied.
    Present,
    /// Every popup is dismissed and every window asked to close.
    Dismiss,
    /// The last surface made is given the keyboard and the pointer.
    Focus,
    /// The keyboard and the pointer leave every surface, and the drag
    /// going on, if one does, is over none.
    Unfocus,
    /// The drag going on, if one does, is moved over the last surface
    /// made, a pixel further each time: a motion, or an enter where it was
    /// over another or none.
    DragOver,
    /// The drag going on, if one does, is dropped where it is: the last
    /// button let go.
    Drop,
    /// The drag going on, if one does, is cancelled: the session leaves
    /// the front of its seat.
    CancelDrag,
    /// The field with the focus turns sensitive, or plain again: a
    /// selection set while it is sensitive is marked, as one copied from a
    /// password's field is (decision 0303, item 7).
    Sensitive,
    /// A touchpad's gesture moves on a step: a swipe, a pinch and a hold
    /// in turn begin, are updated where they have updates, and end --
    /// cancelled every other time --, one step each time, to the surface
    /// with the pointer's focus, if one has it.
    Gesture,
    /// A device moves the pointer a step over the surface with its focus:
    /// told to its client as relative motion, and as motion where no lock
    /// holds the pointer, held to a confinement's region where one does.
    Motion,
    /// The importer's verdict on the DMA-BUF buffers asked for next moves
    /// on, round: imported, refused with why, or not imported at all, as a
    /// compositor whose renderer lost its importer answers
    /// ([`Verdict`]).
    Verdict,
}

impl Act {
    /// Every act, in the order the input's byte picks them by.
    pub const ALL: [Self; 12] = [
        Self::Configure,
        Self::Present,
        Self::Dismiss,
        Self::Focus,
        Self::Unfocus,
        Self::DragOver,
        Self::Drop,
        Self::CancelDrag,
        Self::Sensitive,
        Self::Gesture,
        Self::Motion,
        Self::Verdict,
    ];
}

/// What the compositor answers a selection, a drag, a popup's grab or an
/// activation token asked for with a serial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grants {
    /// Granted for the latest serial alone, as a compositor grants one for
    /// its focused client's last press; a grab of another is dismissed.
    Latest,
    /// Granted, as for the client's own input, whatever the serial.
    Input,
    /// Refused, as for a serial of no input of the client's; a grab is
    /// dismissed.
    Nothing,
}

impl Grants {
    /// Whether `serial` is granted, the latest serial being `latest`.
    #[must_use]
    pub fn grant(self, serial: Serial, latest: Serial) -> bool {
        match self {
            Self::Latest => serial == latest,
            Self::Input => true,
            Self::Nothing => false,
        }
    }
}

/// The kind of field a client copies from, as the compositor reads it of
/// the client's enabled text input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// A field of any text but a secret, or none.
    Plain,
    /// A field `TextState::is_sensitive` names: a password's.
    Sensitive,
}

/// Whether the compositor shows the surfaces, as a frame finds them seen
/// or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// Every surface is shown.
    Shown,
    /// None is: covered, minimised, or on a workspace not shown.
    Hidden,
}

/// Whether the compositor does what it is told, or only keeps it for a
/// test to read: every call is kept either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conduct {
    /// As a compositor does: a buffer applied is read and let go of at its
    /// commit, a window maximised or made full screen is given the
    /// screen's size, the pointer is put where a released lock's client
    /// said, and a surface activated is given the keyboard.
    Acting,
    /// Nothing is done beyond what the crate does itself: a test reads
    /// what the compositor was told and answers for it.
    Recording,
}

/// How the compositor names a new session of xdg-session-management.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Naming {
    /// By a count that never goes back, each session made kept until it
    /// is removed, so that a client that asks for it again is restored --
    /// a count of the sessions kept would repeat an id in use once one
    /// before the latest was removed (the fuzz target
    /// `drive_session_management`, 2026-12-29).
    Counted,
    /// By these ids, first first, none once they are used up: as a test
    /// gives them.
    Listed(Vec<String>),
}

/// What the importer answers the DMA-BUF buffers asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Each is imported.
    Imported,
    /// Each is refused, with why.
    Refused(&'static str),
    /// None is imported at all, and no refusal is said: the compositor
    /// imports none any more.
    Unimported,
}

/// A request of `atomos_desktop_shell_v1` the compositor was told of, as
/// it came: what a shell's component asked of the desktop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellRequest {
    /// A component bound the global.
    Bound,
    /// The component that held it let it go.
    Unbound,
    /// The overview shown, or hidden.
    Overview(bool),
    /// An application, by its ID, to be brought forward or started.
    Application(String),
    /// A window, by its number, to be activated.
    Activate(u32),
    /// A window to be closed.
    Close(u32),
    /// The workspace of this index to be switched to.
    Workspace(u32),
    /// A window moved to the workspace of an index.
    MoveToWorkspace(u32, u32),
    /// The overview's areas: its windows', its strip's and its dock's.
    OverviewAreas(Option<Area>, Option<Area>, Option<Area>),
    /// The switcher's application of a window clicked.
    SwitcherApplication(u32),
    /// The switcher's window clicked.
    SwitcherWindow(u32),
    /// A window not answering to be waited for.
    Wait(u32),
    /// A window not answering to be ended.
    ForceQuit(u32),
}

/// The reference compositor: every protocol of `atomos-wayland` served,
/// every call it is told of kept for a test to read, and its answers to
/// each its fields' to set.
#[derive(Debug)]
pub struct Harness {
    /// `wl_compositor` and `wl_subcompositor`.
    pub compositor: CompositorState,
    /// `wl_shm`.
    pub shm: ShmState,
    /// The descriptors its clients have it keep, counted.
    pub descriptors: Descriptors,
    /// The bytes of what its clients say that it keeps, counted.
    pub retained: Retained,
    /// xdg-shell.
    pub xdg: XdgShellState,
    /// `wl_data_device_manager`.
    pub data_device: DataDeviceState,
    /// `zwp_primary_selection_device_manager_v1`.
    pub primary_selection: PrimarySelectionState,
    /// `ext_data_control_manager_v1`, the clipboard history's: made after
    /// every global but the history's own and those the tests of
    /// `atomos-wayland` never bind, so that the names of those before it
    /// stay.
    pub data_control: DataControlState,
    /// `atomos_clipboard_history_v1`, the clipboard history's own.
    pub clipboard_history: ClipboardHistoryState,
    /// The one output.
    pub output: Output,
    /// `seat0`, its keys resolved for the clients that ask
    /// (`atomos_keys_v1`).
    pub seat: SeatState,
    /// The session lock.
    pub session_lock: SessionLockState,
    /// Whether a lock asked for is accepted at once.
    pub accept_locks: bool,
    /// Each lock asked for, in order.
    pub lockers: Vec<SessionLocker>,
    /// Each lock surface made, in order.
    pub lock_surfaces: Vec<LockSurface>,
    /// How often the session was unlocked.
    pub unlocks: usize,
    /// How often the lock holding the session was abandoned.
    pub abandonments: usize,
    /// Security contexts.
    pub security_context: SecurityContextState,
    /// Each security context committed, kept accepting.
    pub contexts: Vec<SecurityContext>,
    /// The compositor's one counter of serials: its latest is what a
    /// client's request naming "the last serial" names.
    pub serials: Arc<SerialCounter>,
    /// What it does with what it is told.
    pub conduct: Conduct,
    /// Each surface made, oldest first.
    pub surfaces: Vec<WlSurface>,
    /// Each surface whose state was applied, in the order it was.
    pub committed: Vec<WlSurface>,
    /// Each surface destroyed.
    pub destroyed: Vec<WlSurface>,
    /// Each surface whose `wl_subsurface` was destroyed, with the parent it
    /// had as the compositor was told.
    pub subsurfaces_destroyed: Vec<(WlSurface, Option<WlSurface>)>,
    /// Each commit applied without its buffer's writers waited for, with
    /// why, as the compositor was told.
    pub unready: Vec<(WlSurface, Unready)>,
    /// Each window made.
    pub toplevels: Vec<ToplevelSurface>,
    /// Each popup made.
    pub popups: Vec<PopupSurface>,
    /// Each window whose role object was destroyed.
    pub toplevels_destroyed: Vec<ToplevelSurface>,
    /// Each popup whose role object was destroyed.
    pub popups_destroyed: Vec<PopupSurface>,
    /// Each client that answered a ping, in order.
    pub answered: Vec<ClientId>,
    /// What the windows asked for, in order.
    pub requests: Vec<WindowRequest>,
    /// Which requests it acts on: every one unless a test says otherwise,
    /// so that every capability is told and every request driven.
    pub acting: fn(&WindowRequest) -> bool,
    /// Each grab a popup asked for, with its serial, in order.
    pub grabs: Vec<(PopupSurface, Serial)>,
    /// What a selection, a drag and a popup's grab asked for are
    /// answered.
    pub grants: Grants,
    /// Each client and serial a selection was asked for with, in order.
    pub selection_grants: RefCell<Vec<(ClientId, Serial)>>,
    /// Each client, origin and serial a drag was asked for with, in order.
    pub drag_grants: RefCell<Vec<(ClientId, WlSurface, Serial)>>,
    /// How often a drag began.
    pub drags_started: usize,
    /// How often a drag ended by itself, its source gone.
    pub drags_ended: usize,
    /// How often a drag was refused.
    pub drags_refused: usize,
    /// How often a drag was moved over a surface: where the next
    /// [`Act::DragOver`] puts it.
    pub drag_moves: u32,
    /// The field the client setting a selection does so from: what
    /// [`Act::Sensitive`] turns.
    pub field: Field,
    /// Whether the clipboard history may set a selection: never while the
    /// session is locked, and never where [`Grants::Nothing`].
    pub grants_control: Grants,
    /// The client the compositor tells as a program whose copies go with
    /// it, as it tells Chromium.
    pub unkept: Option<ClientId>,
    /// Each client whose read of a copied secret was withheld, before any
    /// act of the person's reached it, in order: the harness keeps no
    /// journal.
    pub secrets_withheld: Vec<ClientId>,
    /// The terms the compositor gives a secret whose source offers the
    /// mime type named, as it would give a dialog's copy meant to be
    /// pasted once; every other secret's are the default.
    pub narrowed: Option<(&'static str, SecretTerms)>,
    /// Each cursor a client asked for, in order.
    pub cursors: Vec<CursorImage>,
    /// Each lock let go of where its client said its cursor is: the
    /// surface and the point, in order.
    pub unlocked_at: Vec<(WlSurface, (f64, f64))>,
    /// How many steps of gestures were made: which the next
    /// [`Act::Gesture`] makes.
    pub gesture_steps: u32,
    /// How many pointer motions were made: how far the next
    /// [`Act::Motion`] moves.
    pub pointer_motions: u32,
    /// Where on the surface with the pointer's focus the pointer is, as
    /// the harness put it.
    pub pointer_at: (f64, f64),
    /// xdg-activation, and the tokens held.
    pub activation: ActivationState,
    /// The compositor's monotonic clock, in microseconds: a frame's length
    /// on at each frame shown.
    pub now_us: i64,
    /// How many of the person's presses the compositor told clients of:
    /// what a token made is stamped with.
    pub inputs: u64,
    /// What a token asked for is answered.
    pub tokens: Grants,
    /// Each token's request committed, in order.
    pub token_requests: Vec<TokenData>,
    /// Each activation asked for with a token held, in order.
    pub activations: Vec<(TokenData, WlSurface)>,
    /// `zwp_linux_dmabuf_v1`.
    pub dmabuf: DmabufState,
    /// What the importer answers the buffers asked for next.
    pub verdict: Verdict,
    /// Each DMA-BUF buffer imported, in order.
    pub imported: Vec<Imported>,
    /// Each DMA-BUF buffer's id whose buffer was destroyed, in order.
    pub dmabufs_destroyed: Vec<u64>,
    /// `atomos_desktop_shell_v1`'s global, shown to the roles the access
    /// table gives it.
    pub shell: ShellState,
    /// Each caption the shell set: its window, its icon and its title.
    pub captions: Vec<(u32, WlSurface, WlSurface)>,
    /// Every other request of the shell's, in order.
    pub shell_requests: Vec<ShellRequest>,
    /// `zwp_text_input_manager_v3`.
    pub text_input: TextInputState,
    /// Whether every surface is shown: a fifo barrier is waited for only
    /// then.
    pub seen: Seen,
    /// Each surface told paced, its content updates waiting or its fifo
    /// barrier standing, until a frame finds it neither.
    pub paced: Vec<WlSurface>,
    /// `xdg_toplevel_tag_manager_v1`.
    pub toplevel_tag: ToplevelTagState,
    /// xdg-session-management's sessions in use.
    pub sessions: SessionManagementState,
    /// The sessions it keeps layouts of, by their ids: a client that asks
    /// for one again is restored.
    pub sessions_kept: Vec<String>,
    /// How it names a new session.
    pub naming: Naming,
    /// How many sessions it made under [`Naming::Counted`]: the next one's
    /// number.
    pub sessions_made: u64,
    /// What the compositor was told to forget or rename, in order:
    /// `removed <session>`, `window removed <session> <name>`, `renamed
    /// <session> <from> <to>`.
    pub sessions_told: Vec<String>,
    /// `atomos_motion_manager_v1`.
    pub motion: MotionState,
    /// Each motion a commit applied that has not ended, a surface's last.
    pub motions: Vec<(WlSurface, Running)>,
    /// `atomos_protected_surface_manager_v1`.
    pub protection: ProtectedSurfaceState,
    /// How many marks of a surface as protected were granted.
    pub protections_granted: u64,
    /// How many marks of a surface as protected were refused.
    pub protections_refused: u64,
    /// tablet-v2's global and its devices.
    pub tablets: TabletState,
    /// Each tool's cursor a client asked for, in order.
    pub tool_cursors: Vec<(ToolId, CursorImage)>,
    /// `xdg_wm_dialog_v1`.
    pub dialog: DialogState,
    /// The windows modal, as the compositor was told of each change
    /// (`modal_changed`): the fuzz target holds it to what each window
    /// says.
    pub modal: Vec<WlSurface>,
    /// Each window told modal or no longer so (`modal_changed`), in order,
    /// with what it then said.
    pub modal_told: Vec<(WlSurface, bool)>,
    /// Each window told it was given another parent (`parent_changed`), in
    /// order.
    pub parents_told: Vec<WlSurface>,
}

/// The globals made last of all, so that the names of those before them
/// stay where they were: the single-pixel buffers and the alpha modifier,
/// globals alone, and then xdg-dialog's, whose state it answers.
fn last_globals(handle: &DisplayHandle) -> DialogState {
    let _ = atomos_wayland::single_pixel_buffer::SinglePixelBufferState::new::<Harness>(handle);
    let _ = atomos_wayland::alpha_modifier::AlphaModifierState::new::<Harness>(handle);
    DialogState::new::<Harness>(handle)
}

/// The keymap of the reference compositor's seat: a text no client
/// compiles, handed over as it is.
pub const KEYMAP: &str = "xkb_keymap { the tests' };";

/// How the reference compositor's keyboard repeats: GNOME's defaults.
pub const REPEAT: Repeat = Repeat {
    rate: 33,
    delay: 500,
};

/// The screen the reference compositor has.
#[must_use]
pub fn screen() -> Output {
    Output::new(
        Identity {
            name: const { WireString::literal("HEADLESS-1") },
            description: const { WireString::literal("the tests' screen") },
            make: const { WireString::literal("atomos") },
            model: const { WireString::literal("headless") },
            size_millimetres: Size::new(300, 200),
        },
        State {
            mode: Mode {
                size: Size::new(1920, 1080),
                refresh: 60_000,
            },
            transform: Transform::Normal,
            scale: Scale::ONE,
            location: Point::new(0, 0),
        },
    )
}

/// The reference compositor's seat, `seat0`, with [`KEYMAP`] and
/// [`REPEAT`], its keys resolved for the clients that ask
/// (`atomos_keys_v1`), on `handle`, for the compositor `D`.
///
/// # Errors
///
/// Where the keymap cannot be put in a sealed file: memory the kernel
/// refuses.
pub fn seat<D>(
    handle: &DisplayHandle,
    serials: Arc<SerialCounter>,
) -> Result<SeatState, std::io::Error>
where
    D: GlobalDispatch<WlSeat, SeatData> + GlobalDispatch<AtomosKeysV1, KeysData> + 'static,
{
    let seat = SeatState::new::<D>(
        handle,
        const { WireString::literal("seat0") },
        KeymapFile::new(KEYMAP)?,
        REPEAT,
        serials,
    );
    let _keys = seat.serve_keys::<D>(handle);
    Ok(seat)
}

/// The globals of the protocols the compositor is told nothing by, made on
/// `handle`: their globals alone.
fn announce_alone(handle: &DisplayHandle) {
    let _ = PresentationState::new::<Harness>(handle);
    let _ = ViewporterState::new::<Harness>(handle);
    let _ = FractionalScaleState::new::<Harness>(handle);
    let _ = FifoState::new::<Harness>(handle);
    let _ = CommitTimingState::new::<Harness>(handle);
    let _ = TearingControlState::new::<Harness>(handle);
}

impl Harness {
    /// The compositor, its globals made on `handle`, acting as a
    /// compositor does ([`Conduct::Acting`]): it grants a selection, a
    /// drag, a grab and a token for the latest serial alone, names each
    /// session by a count, and imports every DMA-BUF buffer.
    ///
    /// # Errors
    ///
    /// Where the seat's keymap cannot be put in a sealed file, or the
    /// formats' table in a sealed file of its own: memory the kernel
    /// refuses, which no input changes.
    pub fn new(handle: &DisplayHandle) -> Result<Self, std::io::Error> {
        let serials = Arc::new(SerialCounter::new());
        let output = screen();
        let _ = output.create_global::<Self>(handle);
        announce_alone(handle);
        let seat = seat::<Self>(handle, serials.clone())?;
        let _ = PointerGesturesState::new::<Self>(handle, &seat);
        let _ = PointerConstraintsState::new::<Self>(handle, &seat);
        let _ = RelativePointerState::new::<Self>(handle, &seat);
        let formats = FormatTable::new(FORMATS).map_err(std::io::Error::other)?;
        let harness = Self {
            seat,
            compositor: CompositorState::new::<Self>(handle),
            shm: ShmState::new::<Self>(handle),
            descriptors: handle.descriptors(),
            retained: Retained::new(),
            xdg: XdgShellState::new::<Self>(handle, serials.clone()),
            data_device: DataDeviceState::new::<Self>(handle),
            primary_selection: PrimarySelectionState::new::<Self>(handle),
            activation: ActivationState::new::<Self>(handle),
            session_lock: SessionLockState::new::<Self>(handle, serials.clone()),
            security_context: SecurityContextState::new::<Self>(handle),
            dmabuf: DmabufState::new::<Self>(handle, formats, Some(DEVICE)),
            shell: ShellState::new::<Self>(handle),
            toplevel_tag: ToplevelTagState::new::<Self>(handle),
            sessions: {
                let _ = SessionManagementState::global::<Self>(handle);
                SessionManagementState::default()
            },
            // Made after every other the tests bind, so that the names of
            // those before them stay; then those only the fuzz targets and
            // other crates' tests bind.
            data_control: DataControlState::new::<Self>(handle),
            clipboard_history: ClipboardHistoryState::new::<Self>(handle),
            motion: MotionState::new::<Self>(handle),
            text_input: TextInputState::new::<Self>(handle),
            protection: ProtectedSurfaceState::new::<Self>(handle),
            tablets: TabletState::new::<Self>(handle, serials.clone()),
            dialog: last_globals(handle),
            output,
            serials,
            conduct: Conduct::Acting,
            surfaces: Vec::new(),
            committed: Vec::new(),
            destroyed: Vec::new(),
            subsurfaces_destroyed: Vec::new(),
            unready: Vec::new(),
            toplevels: Vec::new(),
            popups: Vec::new(),
            toplevels_destroyed: Vec::new(),
            popups_destroyed: Vec::new(),
            answered: Vec::new(),
            requests: Vec::new(),
            acting: |_| true,
            grabs: Vec::new(),
            grants: Grants::Latest,
            selection_grants: RefCell::new(Vec::new()),
            drag_grants: RefCell::new(Vec::new()),
            drags_started: 0,
            drags_ended: 0,
            drags_refused: 0,
            drag_moves: 0,
            field: Field::Plain,
            grants_control: Grants::Latest,
            unkept: None,
            secrets_withheld: Vec::new(),
            narrowed: None,
            cursors: Vec::new(),
            unlocked_at: Vec::new(),
            gesture_steps: 0,
            pointer_motions: 0,
            pointer_at: (1.0, 1.0),
            accept_locks: true,
            lockers: Vec::new(),
            lock_surfaces: Vec::new(),
            unlocks: 0,
            abandonments: 0,
            contexts: Vec::new(),
            now_us: 0,
            inputs: 0,
            tokens: Grants::Latest,
            token_requests: Vec::new(),
            activations: Vec::new(),
            verdict: Verdict::Imported,
            imported: Vec::new(),
            dmabufs_destroyed: Vec::new(),
            captions: Vec::new(),
            shell_requests: Vec::new(),
            seen: Seen::Shown,
            paced: Vec::new(),
            sessions_kept: Vec::new(),
            naming: Naming::Counted,
            sessions_made: 0,
            sessions_told: Vec::new(),
            motions: Vec::new(),
            protections_granted: 0,
            protections_refused: 0,
            tool_cursors: Vec::new(),
            modal: Vec::new(),
            modal_told: Vec::new(),
            parents_told: Vec::new(),
        };
        Ok(harness)
    }

    /// The compositor does `act`.
    pub fn act(&mut self, act: Act) {
        match act {
            Act::Configure => {
                self.configure();
                self.configure_lock();
            }
            Act::Present => {
                self.present();
                self.present_lock();
            }
            Act::Dismiss => {
                for popup in &self.popups {
                    popup.send_popup_done();
                }
                for toplevel in &self.toplevels {
                    toplevel.send_close();
                }
            }
            Act::Focus => {
                if let Some(surface) = self.surfaces.iter().rev().find(|s| s.is_alive()) {
                    self.seat.set_keyboard_focus(Some(surface));
                    self.pointer_at = (1.0, 1.0);
                    self.seat.set_pointer_focus(Some((surface, 1.0, 1.0)), 0);
                }
            }
            Act::Unfocus => {
                self.seat.set_keyboard_focus(None);
                self.seat.set_pointer_focus(None, 0);
                self.seat.drag_to(None, 0);
            }
            Act::DragOver => {
                if let Some(surface) = self.surfaces.iter().rev().find(|s| s.is_alive()) {
                    self.drag_moves = self.drag_moves.wrapping_add(1);
                    let at = f64::from(self.drag_moves % 64);
                    self.seat.drag_to(Some((surface, at, at)), self.drag_moves);
                }
            }
            Act::Drop => {
                let _dropped = self.seat.drop_drag();
            }
            Act::CancelDrag => self.seat.cancel_drag(),
            Act::Sensitive => {
                self.field = match self.field {
                    Field::Plain => Field::Sensitive,
                    Field::Sensitive => Field::Plain,
                };
            }
            Act::Gesture => self.gesture_step(),
            Act::Motion => self.motion(),
            Act::Verdict => {
                self.verdict = match self.verdict {
                    Verdict::Imported => Verdict::Refused("the harness's importer refuses it"),
                    Verdict::Refused(_) => Verdict::Unimported,
                    Verdict::Unimported => Verdict::Imported,
                };
            }
        }
    }

    /// The motion [`Act::Motion`] makes: a step of up to three pixels each
    /// way, changing with each, as the compositor makes it of a device's --
    /// the pointer left where a lock holds it and held to a confinement's
    /// region --, and told as relative motion.
    fn motion(&mut self) {
        let step = self.pointer_motions;
        self.pointer_motions = step.wrapping_add(1);
        let (dx, dy) = (f64::from(step % 7) - 3.0, f64::from(step % 5) - 2.0);
        self.seat.relative_motion(RelativeMotion {
            time_us: u64::from(step) * 1000,
            dx,
            dy,
            dx_unaccelerated: dx,
            dy_unaccelerated: dy,
        });
        if self.seat.pointer_hold() != Hold::Locked {
            let (moved_x, moved_y) = self.seat.confined_motion(dx, dy);
            self.pointer_at = (self.pointer_at.0 + moved_x, self.pointer_at.1 + moved_y);
            self.seat
                .pointer_motion(step, self.pointer_at.0, self.pointer_at.1);
        }
        self.seat.relative_motion_end();
    }

    /// The next step of the gestures [`Act::Gesture`] makes: of every
    /// eight, a swipe's begin, update and end, a pinch's begin, update and
    /// end, and a hold's begin and end, each end cancelled every other
    /// round.
    fn gesture_step(&mut self) {
        let step = self.gesture_steps;
        self.gesture_steps = step.wrapping_add(1);
        let cancelled = (step / 8) % 2 == 1;
        let update = f64::from(step % 64);
        match step % 8 {
            0 => self.seat.gesture_begin(Gesture::Swipe, step, 3),
            1 => self.seat.gesture_update(
                step,
                GestureUpdate::Swipe {
                    dx: update,
                    dy: -update,
                },
            ),
            3 => self.seat.gesture_begin(Gesture::Pinch, step, 2),
            4 => self.seat.gesture_update(
                step,
                GestureUpdate::Pinch {
                    dx: update,
                    dy: update,
                    scale: 1.0 + update / 32.0,
                    rotation: -update,
                },
            ),
            6 => self.seat.gesture_begin(Gesture::Hold, step, 2),
            _ => self.seat.gesture_end(step, cancelled),
        }
    }

    /// Every window and popup not yet configured, configured; a window
    /// named in a session to be restored told so first, as a compositor
    /// that keeps its layout tells it.
    fn configure(&mut self) {
        self.toplevels.retain(ToplevelSurface::is_alive);
        self.popups.retain(PopupSurface::is_alive);
        for toplevel in &self.toplevels {
            toplevel.tell_restored();
            let _serial = toplevel.send_configure();
        }
        for popup in &self.popups {
            let _serial = popup.send_configure();
        }
        // Each configure moves every surface to the next of three scales.
        for surface in &self.surfaces {
            let next = match atomos_wayland::fractional_scale::preferred_scale(surface)
                .map(Scale::in_120ths)
            {
                Some(120) => 150,
                Some(150) => 240,
                _ => 120,
            };
            atomos_wayland::fractional_scale::set_preferred_scale(
                surface,
                Scale::from_120ths(next).unwrap_or(Scale::ONE),
            );
        }
    }

    /// A frame shown: a copied secret whose time is up unset, as a
    /// compositor's loop unsets it; each motion that ends told it ended, as
    /// though its end had come, what waited for its time applied, each live
    /// surface's callbacks answered, then every barrier cleared after the
    /// frame latched it and what waited for one applied.
    fn present(&mut self) {
        self.now_us = self.now_us.saturating_add(16_667);
        let now_us = self.now_us;
        let _ended = self.seat.end_secrets(now_us);
        self.motions.retain(|(_, running)| {
            if running.request.motion.ends_us().is_none() {
                return running.object.is_alive();
            }
            atomos_wayland::motion::done(&running.object, now_us);
            false
        });
        self.surfaces.retain(Resource::is_alive);
        let presented = self.monotonic();
        for surface in self.paced.clone() {
            atomos_wayland::compositor::release(&surface, presented, self);
        }
        for surface in &self.surfaces {
            let (callbacks, feedback) = atomos_wayland::compositor::with_state(surface, |state| {
                state.buffer = None;
                (
                    std::mem::take(&mut state.frame_callbacks),
                    std::mem::take(&mut state.presentation_feedback),
                )
            })
            .unwrap_or_default();
            for callback in callbacks {
                callback.done(0);
            }
            let now = u64::try_from(self.now_us).unwrap_or_default();
            atomos_wayland::presentation::presented(
                feedback,
                Some(&self.output),
                &atomos_wayland::presentation::Presented {
                    time: std::time::Duration::from_micros(now),
                    refresh: atomos_wayland::presentation::Refresh::Fixed(16_666_667),
                    sequence: now / 16_667,
                    flags: atomos_wayland_protocols::presentation_time::server::wp_presentation_feedback::Kind::VSYNC,
                },
            );
        }
        for surface in std::mem::take(&mut self.paced) {
            let _stood = atomos_wayland::compositor::clear_barrier(&surface);
            let waiting = atomos_wayland::compositor::release(&surface, presented, self);
            if surface.is_alive() && waiting.updates > 0 {
                self.paced(&surface);
            }
        }
    }

    /// The compositor's clock, as a time on `CLOCK_MONOTONIC`.
    fn monotonic(&self) -> std::time::Duration {
        std::time::Duration::from_micros(u64::try_from(self.now_us).unwrap_or_default())
    }
}

/// The reference compositor's copy and paste and drag and drop, driven as
/// the fuzz targets drive it: its grants for the latest serial, a drag
/// begun, refused and ended.
#[cfg(test)]
mod tests {
    use atomos_wayland::access::Access;
    use atomos_wayland::session_management::SessionManagementHandler;
    use atomos_wayland::shell::{Area, ShellHandler as _};
    use atomos_wayland_protocols::selection::SECRET_MARK;
    use atomos_wayland_server::Display;

    use super::{Act, Harness, ShellRequest, Verdict};
    use crate::wire::{ACT_BASE, Driver, Ending};

    /// The client's globals, in the order it holds them: the compositor (0),
    /// the seat (1), the data device manager (2), the primary selection's
    /// manager (3).
    fn transferring() -> Driver {
        Driver::new(
            Access::Public,
            &[
                "wl_compositor",
                "wl_seat",
                "wl_data_device_manager",
                "zwp_primary_selection_device_manager_v1",
            ],
        )
        .expect("the harness")
    }

    /// A record offering `text/plain` on the source the client holds at
    /// `source`.
    fn offered(source: u8) -> Vec<u8> {
        let mut record = vec![source, 0, 10];
        record.extend(b"text/plain");
        record
    }

    /// Verifies: R22.37. Technique: state-transition. Oracle: specification.
    ///
    /// The selections set for the latest serial, after the surface took the
    /// focus; a drag for it begun and ended with its source; a drag for an
    /// older serial refused, and never begun.
    #[test]
    fn the_harness_grants_the_latest_serial_and_a_drag_ends_with_its_source() {
        let mut driver = transferring();
        // A surface (4), given the focus; a data device (5) and a source (6),
        // made the clipboard for the latest serial: its offer to the client,
        // which has the focus, held (7).
        let mut input = vec![0, 0, ACT_BASE + 3, 2, 1, 1, 2, 0];
        input.extend(offered(6));
        input.extend([5, 1, 6, 1]);
        // Another source (8), dragged from the surface for the latest serial.
        input.extend([2, 0]);
        input.extend(offered(8));
        input.extend([5, 0, 8, 4, 0, 1]);
        assert_eq!(driver.run(&input), Ending::Served);
        assert!(driver.harness().seat.is_dragging());
        // Its source destroyed: the drag ends. Another (8 again), for serial
        // 0, is refused.
        let mut input = vec![8, 1, 2, 0];
        input.extend(offered(8));
        input.extend([5, 0, 8, 4, 0, 0, 0, 0, 0, 0]);
        assert_eq!(driver.run(&input), Ending::Served);
        assert!(!driver.harness().seat.is_dragging());
        // The primary selection: a device (9), a source (10), set.
        let mut input = vec![3, 1, 1, 3, 0];
        input.extend(offered(10));
        input.extend([9, 0, 10, 1]);
        assert_eq!(driver.run(&input), Ending::Served);
    }

    /// Verifies: R22.37. Technique: state-transition. Oracle: specification
    /// (D-20261227-2253-3: "a program gets a copied secret only after a
    /// click or key in it").
    ///
    /// A secret the client copied -- its source offers the mark -- read
    /// twice through its offer before any act of the person's reached the
    /// client, which has no keyboard or pointer: both reads withheld, and
    /// told to the harness once, for the one offer.
    #[test]
    fn a_read_of_a_secret_before_any_act_is_withheld_and_told_once() {
        let mut driver = transferring();
        // A surface (4), given the focus; a data device (5) and a source (6)
        // offering the text and the mark, made the clipboard for the latest
        // serial: its offer held (7).
        let mut input = vec![0, 0, ACT_BASE + 3, 2, 1, 1, 2, 0];
        input.extend(offered(6));
        input.extend([6, 0, u8::try_from(SECRET_MARK.len()).expect("a short type")]);
        input.extend(SECRET_MARK.as_bytes());
        input.extend([5, 1, 6, 1]);
        // `receive` of `text/plain` on the offer, into a pipe, twice.
        for _ in 0..2 {
            input.extend([7, 1, 10]);
            input.extend(b"text/plain");
            input.push(2);
        }
        assert_eq!(driver.run(&input), Ending::Served);
        assert_eq!(driver.harness().secrets_withheld.len(), 1);
    }

    /// Verifies: M0.611. Technique: state-transition. Oracle: specification.
    ///
    /// A session's id is never one in use or kept (the trait's contract):
    /// two made, the first removed, a third made -- three ids apart, the
    /// third not the second's again, as it was while the harness counted
    /// the sessions it kept (`drive_session_management`'s crash of
    /// 2026-12-29, "session-1 in use twice").
    #[test]
    fn a_session_s_id_is_never_made_twice() {
        let display = Display::<Harness>::new(atomos_wayland::quota::IDS).expect("a display");
        let mut harness = Harness::new(&display.handle()).expect("the harness");
        let first = harness.new_session_id();
        let second = harness.new_session_id();
        harness.session_removed(first.as_deref().unwrap_or_default());
        let third = harness.new_session_id();
        assert_eq!(
            [first, second, third],
            [
                Some("session-0".to_owned()),
                Some("session-1".to_owned()),
                Some("session-2".to_owned()),
            ]
        );
        assert_eq!(harness.sessions_kept, ["session-1", "session-2"]);
    }

    /// Verifies: M22.294. Technique: state transition -- the importer's
    /// verdict moved on by its act from each of its states. Oracle:
    /// specification (`Act::Verdict`) -- imported, refused with why, none
    /// imported, and imported again: round, so that an input reaches each.
    #[test]
    fn the_importer_s_verdict_moves_on_round() {
        let display = Display::<Harness>::new(atomos_wayland::quota::IDS).expect("a display");
        let mut harness = Harness::new(&display.handle()).expect("the harness");
        let mut seen = vec![harness.verdict];
        for _ in 0..3 {
            harness.act(Act::Verdict);
            seen.push(harness.verdict);
        }
        assert_eq!(
            seen,
            [
                Verdict::Imported,
                Verdict::Refused("the harness's importer refuses it"),
                Verdict::Unimported,
                Verdict::Imported,
            ]
        );
    }

    /// Verifies: M22.294. Technique: partition -- each request of
    /// `atomos_desktop_shell_v1` the compositor is told of, one of each.
    /// Oracle: specification -- the harness keeps every call it is told of
    /// for a test to read, as it came and in order.
    #[test]
    fn every_request_of_the_shell_is_kept_as_it_came() {
        let display = Display::<Harness>::new(atomos_wayland::quota::IDS).expect("a display");
        let mut harness = Harness::new(&display.handle()).expect("the harness");
        let area = Area::default();
        harness.bound();
        harness.set_overview(true);
        harness.activate_application("org.atomos.Files");
        harness.activate_window(1);
        harness.close_window(2);
        harness.switch_workspace(3);
        harness.move_window_to_workspace(4, 5);
        harness.set_overview_areas(Some(area), None, Some(area));
        harness.click_switcher_application(6);
        harness.click_switcher_window(7);
        harness.wait_for_window(8);
        harness.force_quit_window(9);
        harness.unbound();
        assert_eq!(
            harness.shell_requests,
            [
                ShellRequest::Bound,
                ShellRequest::Overview(true),
                ShellRequest::Application("org.atomos.Files".to_owned()),
                ShellRequest::Activate(1),
                ShellRequest::Close(2),
                ShellRequest::Workspace(3),
                ShellRequest::MoveToWorkspace(4, 5),
                ShellRequest::OverviewAreas(Some(area), None, Some(area)),
                ShellRequest::SwitcherApplication(6),
                ShellRequest::SwitcherWindow(7),
                ShellRequest::Wait(8),
                ShellRequest::ForceQuit(9),
                ShellRequest::Unbound,
            ]
        );
    }
}
