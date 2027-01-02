// SPDX-License-Identifier: Apache-2.0

//! The compositor's side of a test: a state type that implements each
//! handler of the crate and delegates each protocol to it, as a compositor
//! does.

use std::cell::RefCell;
use std::sync::{Arc, Mutex};

use atomos_display_scale::Scale;
use atomos_wayland::activation::{ActivationHandler, ActivationState, TokenData};
use atomos_wayland::clipboard_history::ClipboardHistoryState;
use atomos_wayland::commit_timing::CommitTimingState;
use atomos_wayland::compositor::{self, CompositorHandler, CompositorState, Pace, Unready};
use atomos_wayland::data_control::DataControlState;
use atomos_wayland::data_device::{DataDeviceHandler, DataDeviceState};
use atomos_wayland::dialog::DialogState;
use atomos_wayland::fifo::FifoState;
use atomos_wayland::fractional_scale::FractionalScaleState;
use atomos_wayland::geometry::{Buffer, Point, Size, Transform};
use atomos_wayland::linux_dmabuf::{Dmabuf, DmabufHandler, DmabufState, Format, FormatTable};
use atomos_wayland::output::{Identity, Mode, Output, State};
use atomos_wayland::presentation::PresentationState;
use atomos_wayland::primary_selection::PrimarySelectionState;
use atomos_wayland::retained::{Retained, RetainedHandler};
use atomos_wayland::seat::{
    CursorImage, KeymapFile, KeysData, PointerConstraintsState, PointerGesturesState,
    RelativePointerState, Repeat, ResolvedKey, SeatData, SeatHandler, SeatState,
};
use atomos_wayland::security_context::{SecurityContext, SecurityContextState};
use atomos_wayland::selection::{SecretTerms, SelectionHandler};
use atomos_wayland::serial::{Serial, SerialCounter};
use atomos_wayland::session_lock::{LockSurface, SessionLockState, SessionLocker};
use atomos_wayland::session_management::{SessionManagementHandler, SessionManagementState};
use atomos_wayland::shell::{Area, ShellHandler, ShellState};
use atomos_wayland::shm::ShmState;
use atomos_wayland::tablet::{TabletHandler, TabletState, ToolId};
use atomos_wayland::tearing_control::TearingControlState;
use atomos_wayland::toplevel_tag::ToplevelTagState;
use atomos_wayland::viewporter::ViewporterState;
use atomos_wayland::xdg::{
    PopupSurface, ToplevelSurface, WindowRequest, XdgShellHandler, XdgShellState,
};
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::atomos_keys::server::atomos_keyboard_v1::{Handling, Modifier};
use atomos_wayland_protocols::atomos_keys::server::atomos_keys_v1::AtomosKeysV1;
use atomos_wayland_protocols::wayland::server::wl_seat::{self, WlSeat};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{Client, DisplayHandle, GlobalDispatch, Resource};
use atomos_wayland_server::{ClientData, ClientId, Descriptors, DisconnectReason};

/// The keymap of the tests' seat: a text no client of the tests compiles,
/// handed over as it is.
pub(crate) const KEYMAP: &str = "xkb_keymap { the tests' };";

/// How the tests' keyboard repeats: GNOME's defaults.
pub(crate) const REPEAT: Repeat = Repeat {
    rate: 33,
    delay: 500,
};

/// A key that means nothing: no keysym, no modifier, no text, the
/// client's -- what a test that is not about its meaning sends it as.
pub(crate) const fn unresolved_key() -> ResolvedKey {
    ResolvedKey {
        keysym: 0,
        latin_keysym: 0,
        modifiers: Modifier::empty(),
        consumed: Modifier::empty(),
        handling: Handling::Client,
        text: String::new(),
        composing: None,
    }
}

/// The tests' seat, `seat0`, its keys resolved for the clients that ask
/// (`atomos_keys_v1`).
pub(crate) fn seat<D>(handle: &DisplayHandle, serials: Arc<SerialCounter>) -> SeatState
where
    D: GlobalDispatch<WlSeat, SeatData> + GlobalDispatch<AtomosKeysV1, KeysData> + 'static,
{
    let seat = SeatState::new::<D>(
        handle,
        super::wire("seat0"),
        KeymapFile::new(KEYMAP).expect("the keymap's file"),
        REPEAT,
        serials,
    );
    let _keys = seat.serve_keys::<D>(handle);
    seat
}

/// `DRM_FORMAT_ARGB8888`, `DRM_FORMAT_XRGB8888` and `DRM_FORMAT_NV12`.
pub(crate) const AR24: u32 = u32::from_le_bytes(*b"AR24");
pub(crate) const XR24: u32 = u32::from_le_bytes(*b"XR24");
pub(crate) const NV12: u32 = u32::from_le_bytes(*b"NV12");

/// `I915_FORMAT_MOD_X_TILED`: a tiled layout, one modifier among many.
pub(crate) const X_TILED: u64 = (1 << 56) | 1;

/// `DRM_FORMAT_MOD_INVALID`: the layout its creator chose.
pub(crate) const IMPLICIT: u64 = 0x00ff_ffff_ffff_ffff;

/// What the tests' compositor imports: linear ARGB, XRGB and NV12, ARGB
/// tiled, and XRGB in its creator's layout.
pub(crate) const FORMATS: [Format; 5] = [
    Format {
        fourcc: AR24,
        modifier: 0,
    },
    Format {
        fourcc: AR24,
        modifier: X_TILED,
    },
    Format {
        fourcc: XR24,
        modifier: 0,
    },
    Format {
        fourcc: XR24,
        modifier: IMPLICIT,
    },
    Format {
        fourcc: NV12,
        modifier: 0,
    },
];

/// The DRM device the tests' compositor samples on: the first render node,
/// major 226 and minor 128, as glibc's `makedev` numbers it.
pub(crate) const DEVICE: u64 = (226 << 8) | 128;

/// A DMA-BUF buffer the tests' compositor imported, as it was described.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Imported {
    pub(crate) id: u64,
    pub(crate) size: Size<Buffer>,
    pub(crate) format: Format,
    /// Each plane's offset and stride.
    pub(crate) planes: Vec<(u32, u32)>,
    pub(crate) y_inverted: bool,
}

/// A state type a test's display serves: its globals made on `handle`.
pub(crate) trait Served: Sized + 'static {
    /// The state, its globals made.
    fn made(handle: &DisplayHandle) -> Self;
}

/// The screen every test's display has.
pub(crate) fn screen() -> Output {
    Output::new(
        Identity {
            name: super::wire("HEADLESS-1"),
            description: super::wire("the tests' screen"),
            make: super::wire("atomos"),
            model: super::wire("headless"),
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

/// The kind of field a client copies from, as the compositor reads it of
/// the client's enabled text input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Field {
    /// A field of any text but a secret, or none.
    Plain,
    /// A field `TextState::is_sensitive` names: a password's.
    Sensitive,
}

/// What the test's compositor answers a selection or a drag asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Grants {
    /// Granted, as for the client's own input.
    Input,
    /// Refused, as for a serial of no input of the client's.
    Nothing,
}

/// Whether the tests' compositor shows the surfaces, as a frame finds
/// them seen or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Seen {
    /// Every surface is shown.
    Shown,
    /// None is: covered, minimised, or on a workspace not shown.
    Hidden,
}

/// The compositor of the tests: every handler, each call it is told of kept
/// for the test to read.
pub(crate) struct Server {
    pub(crate) compositor: CompositorState,
    pub(crate) shm: ShmState,
    pub(crate) descriptors: Descriptors,
    pub(crate) retained: Retained,
    pub(crate) xdg: XdgShellState,
    pub(crate) data_device: DataDeviceState,
    pub(crate) output: Output,
    pub(crate) seat: SeatState,
    pub(crate) serials: Arc<SerialCounter>,
    /// Each surface made, oldest first.
    pub(crate) created: Vec<WlSurface>,
    /// Each surface whose state was applied, in the order it was.
    pub(crate) committed: Vec<WlSurface>,
    /// Each surface destroyed.
    pub(crate) destroyed: Vec<WlSurface>,
    /// Each surface whose `wl_subsurface` was destroyed, with the parent it
    /// had as the compositor was told.
    pub(crate) subsurfaces_destroyed: Vec<(WlSurface, Option<WlSurface>)>,
    /// Each commit applied without its buffer's writers waited for, with
    /// why, as the compositor was told.
    pub(crate) unready: Vec<(WlSurface, Unready)>,
    /// Each window made.
    pub(crate) toplevels: Vec<ToplevelSurface>,
    /// Each popup made.
    pub(crate) popups: Vec<PopupSurface>,
    /// Each window whose role object was destroyed.
    pub(crate) toplevels_destroyed: Vec<ToplevelSurface>,
    /// Each popup whose role object was destroyed.
    pub(crate) popups_destroyed: Vec<PopupSurface>,
    /// Each client that answered a ping, in order.
    pub(crate) answered: Vec<ClientId>,
    /// What the windows asked for, in order.
    pub(crate) requests: Vec<WindowRequest>,
    /// Which requests it acts on: by default every one.
    pub(crate) acting: fn(&WindowRequest) -> bool,
    /// `zwp_primary_selection_device_manager_v1`.
    pub(crate) primary_selection: PrimarySelectionState,
    /// `ext_data_control_manager_v1`, made after every other but the
    /// history's own.
    pub(crate) data_control: Option<DataControlState>,
    /// `atomos_clipboard_history_v1`, made last.
    pub(crate) clipboard_history: Option<ClipboardHistoryState>,
    /// The field the client setting a selection does so from: the
    /// compositor's answer, set by a test.
    pub(crate) field: Field,
    /// Whether the clipboard history may set a selection: refused
    /// ([`Grants::Nothing`]) as while the session is locked.
    pub(crate) grants_control: Grants,
    /// The client the compositor tells as a program whose copies go with
    /// it, as it tells Chromium: set by a test.
    pub(crate) unkept: Option<ClientId>,
    /// Each client whose read of a secret was withheld, in order.
    pub(crate) secrets_withheld: Vec<ClientId>,
    /// The terms the compositor gives a secret whose source offers the
    /// mime type named, as it would give a dialog's copy meant to be
    /// pasted once; every other secret's are the default: set by a test.
    pub(crate) narrowed: Option<(&'static str, SecretTerms)>,
    /// Whether a selection or a drag asked for is granted: the
    /// compositor's answer to whether the serial names the client's input.
    pub(crate) grants: Grants,
    /// Each client and serial a selection was asked for with, in order.
    pub(crate) selection_grants: RefCell<Vec<(ClientId, Serial)>>,
    /// Each client, origin and serial a drag was asked for with, in order.
    pub(crate) drag_grants: RefCell<Vec<(ClientId, WlSurface, Serial)>>,
    /// How often a drag began.
    pub(crate) drags_started: usize,
    /// How often a drag ended by itself, its source gone.
    pub(crate) drags_ended: usize,
    /// How often a drag was refused.
    pub(crate) drags_refused: usize,
    /// Each cursor a client asked for, in order.
    pub(crate) cursors: Vec<CursorImage>,
    /// Each lock let go of where its client said its cursor is: the
    /// surface and the point, in order.
    pub(crate) unlocked_at: Vec<(WlSurface, (f64, f64))>,
    /// Each caption the shell set: its window, its icon and its title.
    pub(crate) captions: Vec<(u32, WlSurface, WlSurface)>,
    /// Each grab a popup asked for, with its serial, in order: granted.
    pub(crate) grabs: Vec<(PopupSurface, Serial)>,
    /// xdg-activation's global and the tokens held.
    pub(crate) activation: ActivationState,
    /// The compositor's monotonic clock, in microseconds, as a test sets it.
    pub(crate) now_us: i64,
    /// How many of the person's presses the compositor told clients of,
    /// as a test sets it: what a token made is stamped with.
    pub(crate) inputs: u64,
    /// Whether a token asked for is granted.
    pub(crate) grant_tokens: bool,
    /// Each token's request committed, in order.
    pub(crate) token_requests: Vec<TokenData>,
    /// Each activation asked for with a token held, in order.
    pub(crate) activations: Vec<(TokenData, WlSurface)>,
    /// The session lock (`lock`).
    pub(crate) session_lock: SessionLockState,
    /// Whether a lock asked for is accepted at once.
    pub(crate) accept_locks: bool,
    /// Each lock asked for, in order.
    pub(crate) lockers: Vec<SessionLocker>,
    /// Each lock surface made, in order.
    pub(crate) lock_surfaces: Vec<LockSurface>,
    /// How often the session was unlocked.
    pub(crate) unlocks: usize,
    /// How often the lock holding the session was abandoned.
    pub(crate) abandonments: usize,
    /// Security contexts (`lock`).
    pub(crate) security_context: SecurityContextState,
    /// Each security context committed, in order.
    pub(crate) contexts: Vec<SecurityContext>,
    pub(crate) dmabuf: DmabufState,
    /// Each DMA-BUF buffer imported, in order.
    pub(crate) imported: Vec<Imported>,
    /// Each DMA-BUF buffer's id whose buffer was destroyed, in order.
    pub(crate) dmabufs_destroyed: Vec<u64>,
    /// Why the next imports are refused; none imports each.
    pub(crate) refusing: Option<&'static str>,
    /// Whether DMA-BUFs are imported at all: where not, none is, and no
    /// refusal is said.
    pub(crate) importing: bool,
    /// `atomos_desktop_shell_v1`'s global, shown by the access table as the
    /// compositor shows it: its protocol is tested with its own compositor
    /// (`desktop_shell`).
    pub(crate) shell: ShellState,
    /// Whether every surface is shown: a fifo barrier is waited for only
    /// then.
    pub(crate) seen: Seen,
    /// Each surface told paced, in the order it first was.
    pub(crate) paced: Vec<WlSurface>,
    /// `xdg_toplevel_tag_manager_v1`.
    pub(crate) toplevel_tag: ToplevelTagState,
    /// xdg-session-management's sessions in use.
    pub(crate) sessions: SessionManagementState,
    /// tablet-v2's global and its devices, made after every other.
    pub(crate) tablets: Option<TabletState>,
    /// Each tool's cursor a client asked for, in order.
    pub(crate) tool_cursors: Vec<(ToolId, CursorImage)>,
    /// The sessions the compositor keeps layouts of, by their ids.
    pub(crate) sessions_kept: Vec<String>,
    /// The ids the next new sessions are given, first first: none is given
    /// once they are used up.
    pub(crate) session_ids: Vec<String>,
    /// What the compositor was told to forget or rename, in order:
    /// `removed <session>`, `window removed <session> <name>`, `renamed
    /// <session> <from> <to>`.
    pub(crate) sessions_told: Vec<String>,
    /// Each window told modal or no longer so (`modal_changed`), in order,
    /// with what it then said.
    pub(crate) modal_told: Vec<(WlSurface, bool)>,
    /// Each window told it was given another parent (`parent_changed`), in
    /// order.
    pub(crate) parents_told: Vec<WlSurface>,
}

/// The globals of the protocols the compositor is told nothing by, made on
/// `handle`: their globals alone.
fn announce_alone(handle: &DisplayHandle) {
    let _ = PresentationState::new::<Server>(handle);
    let _ = ViewporterState::new::<Server>(handle);
    let _ = FractionalScaleState::new::<Server>(handle);
    let _ = FifoState::new::<Server>(handle);
    let _ = CommitTimingState::new::<Server>(handle);
    let _ = TearingControlState::new::<Server>(handle);
}

impl Served for Server {
    fn made(handle: &DisplayHandle) -> Self {
        let serials = Arc::new(SerialCounter::new());
        let output = screen();
        let _ = output.create_global::<Self>(handle);
        let serials_for_lock = serials.clone();
        announce_alone(handle);
        let seat = seat::<Self>(handle, serials.clone());
        let _ = PointerGesturesState::new::<Self>(handle, &seat);
        let _ = PointerConstraintsState::new::<Self>(handle, &seat);
        let _ = RelativePointerState::new::<Self>(handle, &seat);
        Self {
            seat,
            compositor: CompositorState::new::<Self>(handle),
            shm: ShmState::new::<Self>(handle),
            descriptors: handle.descriptors(),
            retained: Retained::new(),
            xdg: XdgShellState::new::<Self>(handle, serials.clone()),
            data_device: DataDeviceState::new::<Self>(handle),
            primary_selection: PrimarySelectionState::new::<Self>(handle),
            output,
            serials,
            created: Vec::new(),
            committed: Vec::new(),
            destroyed: Vec::new(),
            subsurfaces_destroyed: Vec::new(),
            unready: Vec::new(),
            toplevels: Vec::new(),
            popups: Vec::new(),
            toplevels_destroyed: Vec::new(),
            answered: Vec::new(),
            popups_destroyed: Vec::new(),
            requests: Vec::new(),
            acting: |_| true,
            grants: Grants::Input,
            selection_grants: RefCell::new(Vec::new()),
            drag_grants: RefCell::new(Vec::new()),
            drags_started: 0,
            drags_ended: 0,
            drags_refused: 0,
            cursors: Vec::new(),
            unlocked_at: Vec::new(),
            captions: Vec::new(),
            grabs: Vec::new(),
            activation: ActivationState::new::<Self>(handle),
            now_us: 1_000_000,
            inputs: 0,
            grant_tokens: true,
            token_requests: Vec::new(),
            activations: Vec::new(),
            session_lock: SessionLockState::new::<Self>(handle, serials_for_lock),
            accept_locks: true,
            lockers: Vec::new(),
            lock_surfaces: Vec::new(),
            unlocks: 0,
            abandonments: 0,
            security_context: SecurityContextState::new::<Self>(handle),
            contexts: Vec::new(),
            dmabuf: DmabufState::new::<Self>(
                handle,
                FormatTable::new(FORMATS).expect("the tests' format table"),
                Some(DEVICE),
            ),
            imported: Vec::new(),
            dmabufs_destroyed: Vec::new(),
            refusing: None,
            importing: true,
            shell: ShellState::new::<Self>(handle),
            data_control: None,
            clipboard_history: None,
            field: Field::Plain,
            grants_control: Grants::Input,
            unkept: None,
            secrets_withheld: Vec::new(),
            narrowed: None,
            seen: Seen::Shown,
            paced: Vec::new(),
            toplevel_tag: ToplevelTagState::new::<Self>(handle),
            sessions: {
                let _ = SessionManagementState::global::<Self>(handle);
                SessionManagementState::default()
            },
            sessions_kept: Vec::new(),
            session_ids: vec!["first".to_owned(), "second".to_owned(), "third".to_owned()],
            sessions_told: Vec::new(),
            tablets: None,
            tool_cursors: Vec::new(),
            modal_told: Vec::new(),
            parents_told: Vec::new(),
        }
        .with_data_control(handle)
        .with_dialog(handle)
    }
}

impl Server {
    /// Data-control's global made, and the clipboard history's own after
    /// it, after every other, so that the names of those before them stay
    /// where they were.
    fn with_data_control(mut self, handle: &DisplayHandle) -> Self {
        self.data_control = Some(DataControlState::new::<Self>(handle));
        self.clipboard_history = Some(ClipboardHistoryState::new::<Self>(handle));
        self.tablets = Some(TabletState::new::<Self>(handle, self.serials.clone()));
        self
    }

    /// tablet-v2's state.
    pub(crate) fn tablets(&self) -> &TabletState {
        self.tablets.as_ref().expect("made with the server")
    }

    /// xdg-dialog's global made last of all, so that the names of those
    /// before it stay where they were.
    fn with_dialog(self, handle: &DisplayHandle) -> Self {
        let _ = DialogState::new::<Self>(handle);
        self
    }
}

impl CompositorHandler for Server {
    fn new_surface(&mut self, surface: &WlSurface) {
        self.created.push(surface.clone());
    }

    fn commit(&mut self, surface: &WlSurface) {
        self.committed.push(surface.clone());
    }

    fn pace(&self, _surface: &WlSurface) -> Pace {
        Pace {
            now: std::time::Duration::from_micros(
                u64::try_from(self.now_us).expect("a time after the clock's start"),
            ),
            shown: self.seen == Seen::Shown,
        }
    }

    fn paced(&mut self, surface: &WlSurface) {
        if !self.paced.contains(surface) {
            self.paced.push(surface.clone());
        }
    }

    fn destroyed(&mut self, surface: &WlSurface) {
        self.destroyed.push(surface.clone());
    }

    fn subsurface_destroyed(&mut self, surface: &WlSurface) {
        self.subsurfaces_destroyed
            .push((surface.clone(), compositor::parent(surface)));
    }

    fn unready(&mut self, surface: &WlSurface, unready: Unready) {
        self.unready.push((surface.clone(), unready));
    }
}

impl XdgShellHandler for Server {
    fn xdg_shell_state(&mut self) -> &mut XdgShellState {
        &mut self.xdg
    }

    fn new_toplevel(&mut self, toplevel: ToplevelSurface) {
        self.toplevels.push(toplevel);
    }

    fn new_popup(&mut self, popup: PopupSurface) {
        self.popups.push(popup);
    }

    fn toplevel_destroyed(&mut self, toplevel: ToplevelSurface) {
        self.toplevels_destroyed.push(toplevel);
    }

    fn answered(&mut self, client: &Client) {
        self.answered.push(client.id());
    }

    fn popup_destroyed(&mut self, popup: PopupSurface) {
        self.popups_destroyed.push(popup);
    }

    fn window_request(&mut self, _toplevel: ToplevelSurface, request: WindowRequest) {
        self.requests.push(request);
    }

    fn acts_on(&self, request: &WindowRequest) -> bool {
        (self.acting)(request)
    }

    fn popup_grab(&mut self, popup: PopupSurface, serial: Serial) {
        self.grabs.push((popup, serial));
    }

    fn parent_changed(&mut self, toplevel: ToplevelSurface) {
        self.parents_told.push(toplevel.wl_surface().clone());
    }

    fn modal_changed(&mut self, toplevel: ToplevelSurface) {
        self.modal_told
            .push((toplevel.wl_surface().clone(), toplevel.is_modal()));
    }
}

impl SeatHandler for Server {
    fn cursor_image(&mut self, image: CursorImage) {
        self.cursors.push(image);
    }

    fn unlocked_at(&mut self, surface: &WlSurface, at: (f64, f64)) {
        self.unlocked_at.push((surface.clone(), at));
    }
}

impl TabletHandler for Server {
    fn tool_cursor(&mut self, tool: ToolId, image: CursorImage) {
        self.tool_cursors.push((tool, image));
    }
}

impl SelectionHandler for Server {
    fn grants_selection(&self, client: &ClientId, serial: Serial) -> bool {
        self.selection_grants
            .borrow_mut()
            .push((client.clone(), serial));
        self.grants == Grants::Input
    }

    fn copies_from_sensitive_field(&self, _client: &ClientId) -> bool {
        self.field == Field::Sensitive
    }

    fn grants_control(&self) -> bool {
        self.grants_control == Grants::Input
    }

    fn stands_in_for(&self, client: &Client) -> bool {
        self.unkept.as_ref() != Some(&client.id())
    }

    fn monotonic_us(&self) -> i64 {
        self.now_us
    }

    fn secret_withheld(&mut self, client: &Client) {
        self.secrets_withheld.push(client.id());
    }

    fn secret_terms(&self, _client: &ClientId, mime_types: &[WireString]) -> SecretTerms {
        self.narrowed
            .filter(|(marker, _)| mime_types.iter().any(|offered| offered.as_str() == *marker))
            .map_or(SecretTerms::DEFAULT, |(_, terms)| terms)
    }
}

impl DataDeviceHandler for Server {
    fn grants_drag(&self, client: &ClientId, origin: &WlSurface, serial: Serial) -> bool {
        self.drag_grants
            .borrow_mut()
            .push((client.clone(), origin.clone(), serial));
        self.grants == Grants::Input
    }

    fn drag_started(&mut self) {
        self.drags_started += 1;
    }

    fn drag_ended(&mut self) {
        self.drags_ended += 1;
    }

    fn drag_refused(&mut self, _origin: &WlSurface, _serial: Serial) {
        self.drags_refused += 1;
    }
}

impl RetainedHandler for Server {
    fn retained(&self) -> &Retained {
        &self.retained
    }
}

atomos_error::error! {
    /// Why the tests' compositor refused a buffer: what the test said.
    #[error("{0}")]
    #[derive(Debug)]
    pub(crate) struct Refused(&'static str);
}

impl DmabufHandler for Server {
    type Unimported = Refused;

    fn import_dmabuf(&mut self, _client: &Client, dmabuf: &Dmabuf) -> Option<Result<(), Refused>> {
        if !self.importing {
            return None;
        }
        if let Some(why) = self.refusing {
            return Some(Err(Refused(why)));
        }
        self.imported.push(Imported {
            id: dmabuf.id(),
            size: dmabuf.size(),
            format: dmabuf.format(),
            planes: dmabuf
                .planes()
                .iter()
                .map(|plane| (plane.offset(), plane.stride()))
                .collect(),
            y_inverted: dmabuf.is_y_inverted(),
        });
        Some(Ok(()))
    }

    fn dmabuf_destroyed(&mut self, dmabuf: &Dmabuf) {
        self.dmabufs_destroyed.push(dmabuf.id());
    }
}

/// A compositor that keeps every handler's default: what the crate does when
/// the compositor asks to be told only what it must. It grants no selection
/// and no drag.
pub(crate) struct Quiet {
    pub(crate) compositor: CompositorState,
    pub(crate) shm: ShmState,
    pub(crate) descriptors: Descriptors,
    pub(crate) retained: Retained,
    pub(crate) xdg: XdgShellState,
    pub(crate) data_device: DataDeviceState,
    pub(crate) primary_selection: PrimarySelectionState,
    pub(crate) seat: SeatState,
    pub(crate) committed: usize,
    pub(crate) session_lock: SessionLockState,
    pub(crate) toplevels: Vec<ToplevelSurface>,
}

impl Served for Quiet {
    fn made(handle: &DisplayHandle) -> Self {
        let _ = screen().create_global::<Self>(handle);
        let serials = Arc::new(SerialCounter::new());
        // fifo-v1 served, its pacing left to the handlers' defaults.
        let _ = FifoState::new::<Self>(handle);
        let quiet = Self {
            compositor: CompositorState::new::<Self>(handle),
            shm: ShmState::new::<Self>(handle),
            descriptors: handle.descriptors(),
            retained: Retained::new(),
            xdg: XdgShellState::new::<Self>(handle, serials.clone()),
            data_device: DataDeviceState::new::<Self>(handle),
            primary_selection: PrimarySelectionState::new::<Self>(handle),
            seat: seat::<Self>(handle, serials.clone()),
            committed: 0,
            session_lock: SessionLockState::new::<Self>(handle, serials),
            toplevels: Vec::new(),
        };
        // xdg-dialog served last, its hints left to the handlers' defaults.
        let _ = DialogState::new::<Self>(handle);
        quiet
    }
}

impl CompositorHandler for Quiet {
    fn commit(&mut self, _surface: &WlSurface) {
        self.committed += 1;
    }
}

impl SelectionHandler for Quiet {
    fn grants_selection(&self, _client: &ClientId, _serial: Serial) -> bool {
        false
    }

    fn copies_from_sensitive_field(&self, _client: &ClientId) -> bool {
        false
    }

    fn grants_control(&self) -> bool {
        false
    }

    fn stands_in_for(&self, _client: &Client) -> bool {
        false
    }

    fn monotonic_us(&self) -> i64 {
        0
    }

    fn secret_withheld(&mut self, _client: &Client) {}
}

impl DataDeviceHandler for Quiet {
    fn grants_drag(&self, _client: &ClientId, _origin: &WlSurface, _serial: Serial) -> bool {
        false
    }

    fn drag_started(&mut self) {}

    fn drag_ended(&mut self) {}

    fn drag_refused(&mut self, _origin: &WlSurface, _serial: Serial) {}
}

impl RetainedHandler for Quiet {
    fn retained(&self) -> &Retained {
        &self.retained
    }
}

impl SeatHandler for Quiet {
    fn cursor_image(&mut self, _image: CursorImage) {}

    fn unlocked_at(&mut self, _surface: &WlSurface, _at: (f64, f64)) {}
}

impl XdgShellHandler for Quiet {
    fn xdg_shell_state(&mut self) -> &mut XdgShellState {
        &mut self.xdg
    }

    fn new_toplevel(&mut self, toplevel: ToplevelSurface) {
        self.toplevels.push(toplevel);
    }

    fn new_popup(&mut self, _popup: PopupSurface) {}

    fn acts_on(&self, _request: &WindowRequest) -> bool {
        false
    }
}

/// Each protocol of the crate delegated.
macro_rules! served {
    ($state:ty) => {
        atomos_wayland::delegate_compositor!($state);
        atomos_wayland::delegate_shm!($state);
        atomos_wayland::delegate_output!($state);
        atomos_wayland::delegate_xdg_shell!($state);
        atomos_wayland::delegate_data_device!($state);
        atomos_wayland::delegate_primary_selection!($state);
        atomos_wayland::delegate_seat!($state);
        atomos_wayland::delegate_pointer_gestures!($state);
        atomos_wayland::delegate_pointer_constraints!($state);
        atomos_wayland::delegate_relative_pointer!($state);
        atomos_wayland::delegate_presentation!($state);
        atomos_wayland::delegate_viewporter!($state);
        atomos_wayland::delegate_fractional_scale!($state);
    };
}

served!(Server);
served!(Quiet);
atomos_wayland::delegate_fifo!(Server);
atomos_wayland::delegate_fifo!(Quiet);
atomos_wayland::delegate_dialog!(Quiet);
atomos_wayland::delegate_commit_timing!(Server);
atomos_wayland::delegate_tearing_control!(Server);
atomos_wayland::delegate_data_control!(Server);
atomos_wayland::delegate_clipboard_history!(Server);
atomos_wayland::delegate_toplevel_tag!(Server);
atomos_wayland::delegate_dialog!(Server);
atomos_wayland::delegate_session_management!(Server);
atomos_wayland::delegate_tablet!(Server);

impl SessionManagementHandler for Server {
    fn session_management_state(&mut self) -> &mut SessionManagementState {
        &mut self.sessions
    }

    fn knows_session(&self, session: &str) -> bool {
        self.sessions_kept.iter().any(|kept| kept == session)
    }

    fn new_session_id(&mut self) -> Option<String> {
        (!self.session_ids.is_empty()).then(|| self.session_ids.remove(0))
    }

    fn session_removed(&mut self, session: &str) {
        self.sessions_told.push(format!("removed {session}"));
    }

    fn window_removed(&mut self, session: &str, name: &str) {
        self.sessions_told
            .push(format!("window removed {session} {name}"));
    }

    fn window_renamed(&mut self, session: &str, from: &str, to: &str) {
        self.sessions_told
            .push(format!("renamed {session} {from} {to}"));
    }
}

atomos_wayland::delegate_shell!(Server);

// The shell's global is shown and bound here, and a caption set kept;
// nothing else is asked of it.
impl ShellHandler for Server {
    fn shell_state(&mut self) -> &mut ShellState {
        &mut self.shell
    }

    fn bound(&mut self) {}

    fn unbound(&mut self) {}

    fn set_overview(&mut self, _shown: bool) {}

    fn activate_application(&mut self, _app_id: &str) {}

    fn activate_window(&mut self, _window: u32) {}

    fn close_window(&mut self, _window: u32) {}

    fn switch_workspace(&mut self, _index: u32) {}

    fn move_window_to_workspace(&mut self, _window: u32, _index: u32) {}

    fn set_overview_areas(
        &mut self,
        _windows: Option<Area>,
        _strip: Option<Area>,
        _dock: Option<Area>,
    ) {
    }

    fn click_switcher_application(&mut self, _window: u32) {}

    fn click_switcher_window(&mut self, _window: u32) {}

    fn wait_for_window(&mut self, _window: u32) {}

    fn force_quit_window(&mut self, _window: u32) {}

    fn set_caption(&mut self, window: u32, icon: WlSurface, title: WlSurface) {
        self.captions.push((window, icon, title));
    }
}

atomos_wayland::delegate_activation!(Server);

impl ActivationHandler for Server {
    fn activation_state(&mut self) -> &mut ActivationState {
        &mut self.activation
    }

    fn monotonic_us(&self) -> i64 {
        self.now_us
    }

    fn inputs(&self) -> u64 {
        self.inputs
    }

    fn token_requested(&mut self, data: &TokenData) -> bool {
        self.token_requests.push(data.clone());
        self.grant_tokens
    }

    fn activation_requested(&mut self, data: TokenData, surface: WlSurface) {
        self.activations.push((data, surface));
    }
}
atomos_wayland::delegate_linux_dmabuf!(Server);

/// What the display knows of the test's client: why it was disconnected,
/// once it was.
#[derive(Debug, Default)]
pub(crate) struct Kept {
    pub(crate) reason: Mutex<Option<DisconnectReason>>,
}

impl ClientData for Kept {
    // The backend's own empty answer to the client's start is kept: the
    // tests read only why it ended.
    fn disconnected(&self, _client: ClientId, reason: DisconnectReason) {
        *self.reason.lock().expect("the reason's lock") = Some(reason);
    }
}

/// What a `wl_seat` of no seat of the crate's carries: a seat another
/// implementation serves on the display, which this compositor never does.
pub(crate) struct ForeignSeat;

impl atomos_wayland_server::GlobalDispatch<WlSeat, ForeignSeat> for Server {
    fn bind(
        _state: &mut Self,
        _handle: &atomos_wayland_server::DisplayHandle,
        _client: &atomos_wayland_server::Client,
        resource: atomos_wayland_server::New<WlSeat>,
        _global_data: &ForeignSeat,
        data_init: &mut atomos_wayland_server::DataInit<'_, Self>,
    ) -> atomos_wayland_server::Taken {
        data_init.init(resource, ForeignSeat).1
    }
}

impl atomos_wayland_server::Dispatch<WlSeat, ForeignSeat> for Server {
    fn request(
        _state: &mut Self,
        _client: &atomos_wayland_server::Client,
        _seat: &WlSeat,
        _request: wl_seat::Request,
        _data: &ForeignSeat,
        _handle: &atomos_wayland_server::DisplayHandle,
        _data_init: &mut atomos_wayland_server::DataInit<'_, Self>,
    ) {
    }
}

impl atomos_wayland_server::Make<WlSeat, ForeignSeat> for Server {
    // A seat of none of the crate's has no device of any kind: what it is
    // asked for, it never had, as the protocol words it.
    fn make(
        _state: &mut Self,
        _client: &atomos_wayland_server::Client,
        seat: &WlSeat,
        making: wl_seat::Making,
        _data: &ForeignSeat,
        _handle: &atomos_wayland_server::DisplayHandle,
        data_init: &mut atomos_wayland_server::DataInit<'_, Self>,
    ) -> atomos_wayland_server::Taken {
        let code = wl_seat::Error::MissingCapability;
        match making {
            wl_seat::Making::GetPointer { id } => {
                data_init.refuse_on(id, &seat.id(), code, "the seat has no pointer")
            }
            wl_seat::Making::GetKeyboard { id } => {
                data_init.refuse_on(id, &seat.id(), code, "the seat has no keyboard")
            }
            wl_seat::Making::GetTouch { id } => {
                data_init.refuse_on(id, &seat.id(), code, "the seat has no touch")
            }
        }
    }
}
