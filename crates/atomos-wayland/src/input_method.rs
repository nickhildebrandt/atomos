// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `zwp_input_method_manager_v2`, `zwp_input_method_v2`,
//! `zwp_input_method_keyboard_grab_v2` and `zwp_input_popup_surface_v2`:
//! the input method's side of text input (decision 0222) -- the program
//! that turns keys into text a field takes, a composed character, a
//! preedit of a word not yet chosen, a candidate of a CJK input method.
//!
//! The compositor tells the input method when a field wants text
//! ([`InputMethodState::activate`]) and what the field said of itself -- the
//! text around its cursor, why it changed, what kind of text it takes --
//! each batch closed by a `done`. The input method answers with a preedit,
//! text to enter and text to delete, applied together at its `commit`
//! ([`InputMethodHandler::input_method_committed`]), which the compositor
//! hands to the field's text input. While a field takes text, the input
//! method may hold the keyboard ([`InputMethodState::key`]): the keys go to
//! it instead of the field, and the keys it does not take it types back
//! through a virtual keyboard ([`crate::virtual_keyboard`]). It may make a
//! popup to show beside the field's cursor, its candidates; the surface
//! takes the popup's role here, and is shown once popups are drawn
//! (roadmap M22.89).
//!
//! **A popup is told where the field's text is** (`text_input_rectangle`):
//! the field's cursor rectangle, exactly as its client said it in its
//! surface's coordinates, moved into the coordinates of the popup by the
//! origin the popup is placed at ([`in_popup`]), one computation for both.
//! No popup is placed yet: placing and drawing them is roadmap M22.89,
//! which constrains a popup to its output and hands [`in_popup`] the
//! origin it places it at. Until then the origin is the unconstrained one
//! ([`popup_origin`]: the popup's top-left corner at the cursor's
//! bottom-left, below the text). Each popup is told at its making while a
//! field takes text, and every popup again where that area changes: at an
//! activation, and where the cursor's size changes
//! ([`InputMethodState::cursor_moved`] for one applied by a surface's
//! commit).
//!
//! **No input method atomos ships makes such a popup today:** fcitx5 runs
//! without its classic interface, and the shell draws its candidates
//! (04-inputmethodstart, through fcitx5's kimpanel), placed by the served
//! field's applied cursor in output coordinates, which that block has the
//! compositor hand the shell over `atomos_shell_v1`. The popup's rectangle
//! is the protocol's answer for an input method that draws its own popup.
//!
//! **One input method a seat.** The protocol's rule: an input method made
//! while another is there is told it is `unavailable` at once, and is inert
//! -- every request but its destruction passed over, the objects it asks
//! for made inert too.
//!
//! **The global is the compositor's to show** ([`InputMethodState::new`]'s
//! filter): the input method reads every key typed into a field and writes
//! into any, so only the client the compositor started as the input method
//! sees it (desktop-quality SE-16, SE-17), and a client that names it
//! unseen is refused by the protocol's backend.
//!
//! **Every bound of [`crate::quota`] holds**: a preedit or a committed text
//! longer than [`quota::INPUT_METHOD_TEXT_BYTES`] is cut at a character's
//! boundary, a preedit's cursor outside its text or inside a character is
//! not shown ([`Preedit::checked`]), and an input method makes at most
//! [`quota::INPUT_POPUPS`] popups.

use std::os::fd::AsFd;
use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::input_method::server::zwp_input_method_keyboard_grab_v2::{
    self, ZwpInputMethodKeyboardGrabV2,
};
use atomos_wayland_protocols::input_method::server::zwp_input_method_manager_v2::{
    self, ZwpInputMethodManagerV2,
};
use atomos_wayland_protocols::input_method::server::zwp_input_method_v2::{self, ZwpInputMethodV2};
use atomos_wayland_protocols::input_method::server::zwp_input_popup_surface_v2::{
    self, ZwpInputPopupSurfaceV2,
};
use atomos_wayland_protocols::wayland::server::wl_keyboard::{KeyState, KeymapFormat};
use atomos_wayland_server::protocol::WEnum;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::compositor::{Role, exhausted, give_role};
use crate::geometry::{Logical, Point, Rectangle};
use crate::locking::locked;
use crate::quota;
use crate::seat::{KeymapFile, Modifiers, Repeat};
use crate::serial::{Serial, SerialCounter};
use crate::text_input::{Preedit, Sent, TextState};

/// The version of the input method's interfaces served: 1, the only one.
pub const INPUT_METHOD_VERSION: u32 = 1;

/// The protocol error an input method is ended with when it asks for a
/// popup on a surface that is something else already. The protocol names
/// no code; this is the first.
pub const ROLE_ERROR: u32 = 0;

/// Which clients see the global: the compositor's own judgement of each.
pub type Filter = Box<dyn Fn(&Client) -> bool + Send + Sync>;

/// What the module holds: the input method there is, the keyboard it
/// holds, its popups, and what every keyboard is handed.
#[derive(Debug)]
struct Inner {
    method: Option<ZwpInputMethodV2>,
    grab: Option<ZwpInputMethodKeyboardGrabV2>,
    popups: Vec<ZwpInputPopupSurfaceV2>,
    /// The `done` events sent to the input method there is.
    dones: u32,
    /// The count of them its last activation ended with: a commit of an
    /// older serial was made for the field before.
    activated_at: u32,
    /// The count of them its last [`InputMethodState::supersede`] ended with,
    /// or its activation where none came since: a commit of an older
    /// serial answers keys the field was given without it, and is late.
    answers_from: u32,
    /// Whether a field takes text from it now.
    active: bool,
    /// What it was last told of the field: told again with every `done`,
    /// which sets what it does not repeat back to nothing.
    described: TextState,
    /// What it set and has not committed.
    pending: Sent,
    /// Where the field's text is in its popups' coordinates, as they were
    /// told last while a field takes text.
    area: Option<Rectangle<Logical>>,
    keymap: Arc<KeymapFile>,
    repeat: Repeat,
    serials: Arc<SerialCounter>,
}

impl Inner {
    /// No input method yet; a keyboard grab is handed `keymap`, repeats as
    /// `repeat` says, and takes its serials from `serials`.
    fn new(keymap: Arc<KeymapFile>, repeat: Repeat, serials: Arc<SerialCounter>) -> Self {
        Self {
            method: None,
            grab: None,
            popups: Vec::new(),
            dones: 0,
            activated_at: 0,
            answers_from: 0,
            active: false,
            described: TextState::default(),
            pending: Sent::default(),
            area: None,
            keymap,
            repeat,
            serials,
        }
    }
}

/// What the compositor is told by this module.
pub trait InputMethodHandler {
    /// The input method committed `sent`, for the field that takes text.
    fn input_method_committed(&mut self, sent: Sent);

    /// The input method committed on what it knew before the last
    /// [`InputMethodState::supersede`]: it answers keys the field was given
    /// without it, late, and its commit applies nothing.
    fn input_method_answered_late(&mut self);

    /// An input method came: it is to be activated where a field takes
    /// text.
    fn input_method_arrived(&mut self);

    /// The input method took the keyboard: it is to be told the modifiers
    /// as they are.
    fn keyboard_grabbed(&mut self);

    /// The input method went, or let the keyboard go.
    fn input_method_left(&mut self);
}

/// The `zwp_input_method_manager_v2` global and the input method made of
/// it.
#[derive(Debug)]
pub struct InputMethodState {
    global: GlobalId,
    inner: Arc<Mutex<Inner>>,
}

/// What the global carries: the module's state and the filter of who sees
/// it.
pub struct InputMethodGlobalData {
    inner: Arc<Mutex<Inner>>,
    filter: Filter,
}

impl std::fmt::Debug for InputMethodGlobalData {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InputMethodGlobalData")
            .finish_non_exhaustive()
    }
}

/// What a manager, an input method, a keyboard grab and a popup carry: the
/// module's state, and whether the object is inert -- of an input method
/// told it is unavailable.
#[derive(Debug)]
pub struct InputMethodData {
    inner: Arc<Mutex<Inner>>,
    inert: bool,
}

impl InputMethodData {
    fn new(inner: &Arc<Mutex<Inner>>, inert: bool) -> Self {
        Self {
            inner: Arc::clone(inner),
            inert,
        }
    }
}

impl InputMethodState {
    /// The global, made on `display`, seen only by the clients `filter`
    /// lets see it; a keyboard grab is handed `keymap` and repeats as
    /// `repeat` says, its serials from `serials`, the compositor's one
    /// counter.
    #[must_use]
    pub fn new<D>(
        display: &DisplayHandle,
        keymap: Arc<KeymapFile>,
        repeat: Repeat,
        serials: Arc<SerialCounter>,
        filter: Filter,
    ) -> Self
    where
        D: GlobalDispatch<ZwpInputMethodManagerV2, InputMethodGlobalData> + 'static,
    {
        let inner = Arc::new(Mutex::new(Inner::new(keymap, repeat, serials)));
        let global = display.create_global::<D, ZwpInputMethodManagerV2, InputMethodGlobalData>(
            INPUT_METHOD_VERSION,
            InputMethodGlobalData {
                inner: Arc::clone(&inner),
                filter,
            },
        );
        Self { global, inner }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }

    /// Whether a field takes text from the input method now.
    #[must_use]
    pub fn is_active(&self) -> bool {
        let inner = locked(&self.inner);
        inner.active && inner.method.is_some()
    }

    /// Whether the input method holds the keyboard.
    #[must_use]
    pub fn is_grabbing(&self) -> bool {
        locked(&self.inner).grab.is_some()
    }

    /// Tells the input method a field takes text, and what `text` says of
    /// it; its popups are shown again.
    pub fn activate(&self, text: &TextState) {
        let mut inner = locked(&self.inner);
        let Some(method) = inner.method.clone() else {
            return;
        };
        method.activate();
        // Activation begins the input method's state anew.
        inner.pending = Sent::default();
        inner.active = true;
        described(&method, text);
        inner.described = text.clone();
        placed(&mut inner, text);
        done(&mut inner, &method);
        inner.activated_at = inner.dones;
        inner.answers_from = inner.dones;
    }

    /// Tells the input method active for a field what it was last told of
    /// the field, again, and a `done`: the keys it was handed before went
    /// to the field without it, and a commit it makes on what it knew
    /// before this -- by the protocol's serial, the count of `done` events
    /// it had read -- answers them late and applies nothing
    /// ([`InputMethodHandler::input_method_answered_late`]). The field is
    /// described again because a `done` sets what it does not repeat back
    /// to nothing.
    pub fn supersede(&self) {
        let mut inner = locked(&self.inner);
        let Some(method) = inner.method.clone().filter(|_| inner.active) else {
            return;
        };
        described(&method, &inner.described);
        done(&mut inner, &method);
        inner.answers_from = inner.dones;
    }

    /// Tells the input method what the field that takes text said of
    /// itself now.
    pub fn update(&self, text: &TextState) {
        let mut inner = locked(&self.inner);
        let Some(method) = inner.method.clone().filter(|_| inner.active) else {
            return;
        };
        described(&method, text);
        inner.described = text.clone();
        placed(&mut inner, text);
        done(&mut inner, &method);
    }

    /// Tells the input method's popups where the text of the field it
    /// serves is, now that `text` says its cursor anew -- applied by the
    /// commit of the field's surface, at text-input version 2 -- and
    /// nothing else: the input method's own description of the field is
    /// unchanged. Nothing is told where no field takes text.
    pub fn cursor_moved(&self, text: &TextState) {
        let mut inner = locked(&self.inner);
        if inner.active {
            placed(&mut inner, text);
        }
    }

    /// Tells the input method no field takes text from it now.
    pub fn deactivate(&self) {
        let mut inner = locked(&self.inner);
        let Some(method) = inner.method.clone().filter(|_| inner.active) else {
            return;
        };
        inner.active = false;
        inner.area = None;
        method.deactivate();
        done(&mut inner, &method);
    }

    /// The key `key` -- the kernel's code -- pressed or released at `time`,
    /// in milliseconds, told to the input method that holds the keyboard.
    /// Returns its serial, where one was told.
    #[must_use = "a key no grab was told of is the field's"]
    pub fn key(&self, time: u32, key: u32, pressed: bool) -> Option<Serial> {
        let inner = locked(&self.inner);
        let grab = inner.grab.as_ref()?;
        let serial = inner.serials.next_serial();
        let state = if pressed {
            KeyState::Pressed
        } else {
            KeyState::Released
        };
        grab.key(serial.into(), time, key, state);
        Some(serial)
    }

    /// The modifiers and layout `modifiers` told to the input method that
    /// holds the keyboard.
    pub fn modifiers(&self, modifiers: Modifiers) {
        let inner = locked(&self.inner);
        if let Some(grab) = &inner.grab {
            grab.modifiers(
                inner.serials.next_serial().into(),
                modifiers.depressed,
                modifiers.latched,
                modifiers.locked,
                modifiers.group,
            );
        }
    }
}

/// What a popup carries: the module's state.
#[derive(Debug)]
pub struct PopupData {
    inner: Arc<Mutex<Inner>>,
}

/// `method` told what `text` says of its field: the surrounding text where
/// the field said it, why it changed, and the kind of text it takes.
fn described(method: &ZwpInputMethodV2, text: &TextState) {
    if let Some(surrounding) = &text.surrounding {
        method.surrounding_text(
            surrounding.told().clone(),
            surrounding.cursor(),
            surrounding.anchor(),
        );
    }
    method.text_change_cause(text.change_cause);
    // A purpose this version does not name cannot be said: such a field is
    // sensitive (`TextState::is_sensitive`), and an input method is not
    // told of it at all where the compositor withholds it.
    if let WEnum::Value(purpose) = text.purpose {
        method.content_type(text.hint, purpose);
    }
}

/// Where an input method's popup is placed for a field whose cursor is
/// `cursor`, in the field surface's coordinates, before it is constrained
/// to its output (roadmap M22.89): its top-left corner at the cursor's
/// bottom-left corner, below the text. None where that corner lies beyond
/// the coordinates' range.
#[must_use]
pub fn popup_origin(cursor: Rectangle<Logical>) -> Option<Point<Logical>> {
    let y = cursor.location.y.checked_add(cursor.size.height)?;
    Some(Point::new(cursor.location.x, y))
}

/// Where the text of a field whose cursor is `cursor` lies in an input
/// method's popup placed at `origin`, both in the field surface's
/// coordinates: the cursor moved by the origin, as wide and as high as the
/// field said -- exactly, nothing rounded or scaled. None where it lies
/// beyond the coordinates' range.
#[must_use]
pub fn in_popup(cursor: Rectangle<Logical>, origin: Point<Logical>) -> Option<Rectangle<Logical>> {
    Some(Rectangle {
        location: Point::new(
            cursor.location.x.checked_sub(origin.x)?,
            cursor.location.y.checked_sub(origin.y)?,
        ),
        size: cursor.size,
    })
}

/// Every popup told where the text of the field `text` describes is, where
/// that moved: nothing where the field says no cursor, or where the popup
/// could not be placed for it.
fn placed(inner: &mut Inner, text: &TextState) {
    let area = text
        .cursor_rectangle
        .and_then(|cursor| in_popup(cursor, popup_origin(cursor)?));
    if area == inner.area {
        return;
    }
    inner.area = area;
    if let Some(area) = area {
        for popup in &inner.popups {
            told_area(popup, area);
        }
    }
}

/// `popup` told the field's text lies at `area`, in its coordinates.
fn told_area(popup: &ZwpInputPopupSurfaceV2, area: Rectangle<Logical>) {
    popup.text_input_rectangle(
        area.location.x,
        area.location.y,
        area.size.width,
        area.size.height,
    );
}

/// `method` sent its `done`, and the count of them kept.
fn done(inner: &mut Inner, method: &ZwpInputMethodV2) {
    method.done();
    inner.dones = inner.dones.wrapping_add(1);
}

impl<D> GlobalDispatch<ZwpInputMethodManagerV2, InputMethodGlobalData, D> for InputMethodState
where
    D: GlobalDispatch<ZwpInputMethodManagerV2, InputMethodGlobalData>
        + Dispatch<ZwpInputMethodManagerV2, InputMethodData>
        + Make<ZwpInputMethodManagerV2, InputMethodData>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<ZwpInputMethodManagerV2>,
        global_data: &InputMethodGlobalData,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init
            .init(resource, InputMethodData::new(&global_data.inner, false))
            .1
    }

    fn can_view(client: Client, global_data: &InputMethodGlobalData) -> bool {
        (global_data.filter)(&client)
    }
}

impl<D> Dispatch<ZwpInputMethodManagerV2, InputMethodData, D> for InputMethodState
where
    D: Dispatch<ZwpInputMethodManagerV2, InputMethodData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &ZwpInputMethodManagerV2,
        request: zwp_input_method_manager_v2::Request,
        _data: &InputMethodData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // The manager's destructor holds nothing.
            zwp_input_method_manager_v2::Request::Destroy => {}
        }
    }
}

impl<D> Make<ZwpInputMethodManagerV2, InputMethodData, D> for InputMethodState
where
    D: Make<ZwpInputMethodManagerV2, InputMethodData>
        + Dispatch<ZwpInputMethodV2, InputMethodData>
        + Make<ZwpInputMethodV2, InputMethodData>
        + InputMethodHandler
        + 'static,
{
    fn make(
        state: &mut D,
        _client: &Client,
        _manager: &ZwpInputMethodManagerV2,
        making: zwp_input_method_manager_v2::Making,
        data: &InputMethodData,
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let zwp_input_method_manager_v2::Making::GetInputMethod { input_method, .. } = making;
        let mut inner = locked(&data.inner);
        let taken = inner.method.as_ref().is_some_and(Resource::is_alive);
        let (method, made) = data_init.init(input_method, InputMethodData::new(&data.inner, taken));
        if taken {
            method.unavailable();
            return made;
        }
        inner.method = Some(method);
        inner.active = false;
        inner.dones = 0;
        inner.activated_at = 0;
        inner.answers_from = 0;
        inner.pending = Sent::default();
        inner.area = None;
        drop(inner);
        state.input_method_arrived();
        made
    }
}

impl<D> Dispatch<ZwpInputMethodV2, InputMethodData, D> for InputMethodState
where
    D: Dispatch<ZwpInputMethodV2, InputMethodData> + InputMethodHandler + 'static,
{
    fn request(
        state: &mut D,
        _client: &Client,
        _method: &ZwpInputMethodV2,
        request: zwp_input_method_v2::Request,
        data: &InputMethodData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            zwp_input_method_v2::Request::CommitString { text } if !data.inert => {
                locked(&data.inner).pending.commit =
                    Some(text.truncated(quota::INPUT_METHOD_TEXT_BYTES));
            }
            zwp_input_method_v2::Request::SetPreeditString {
                text,
                cursor_begin,
                cursor_end,
            } if !data.inert => {
                locked(&data.inner).pending.preedit =
                    Some(Preedit::checked(text, cursor_begin, cursor_end));
            }
            zwp_input_method_v2::Request::DeleteSurroundingText {
                before_length,
                after_length,
            } if !data.inert => {
                locked(&data.inner).pending.delete = Some((before_length, after_length));
            }
            // A commit whose serial is older than the field's activation
            // was made for the field before, and applies nothing: the
            // protocol's overview has the serial keep it from the next
            // field. One older than the latest `done` but not the
            // activation's answers an older description of the same field,
            // and applies as the protocol says -- but where it is older than
            // the last `supersede`, which answers keys the field had
            // already, and is late.
            zwp_input_method_v2::Request::Commit { serial } if !data.inert => {
                let mut inner = locked(&data.inner);
                let sent = std::mem::take(&mut inner.pending);
                let age = inner.dones.wrapping_sub(serial);
                if inner.active && age <= inner.dones.wrapping_sub(inner.activated_at) {
                    let late = age > inner.dones.wrapping_sub(inner.answers_from);
                    drop(inner);
                    if late {
                        state.input_method_answered_late();
                    } else {
                        state.input_method_committed(sent);
                    }
                }
            }
            // The destructor, and what an inert input method asks: passed
            // over, as the protocol says.
            zwp_input_method_v2::Request::CommitString { .. }
            | zwp_input_method_v2::Request::SetPreeditString { .. }
            | zwp_input_method_v2::Request::DeleteSurroundingText { .. }
            | zwp_input_method_v2::Request::Commit { .. }
            | zwp_input_method_v2::Request::Destroy => {}
        }
    }

    fn destroyed(
        state: &mut D,
        _client: ClientId,
        method: &ZwpInputMethodV2,
        data: &InputMethodData,
    ) {
        let mut inner = locked(&data.inner);
        if inner
            .method
            .as_ref()
            .is_some_and(|held| held.id() == method.id())
        {
            inner.method = None;
            inner.active = false;
            inner.grab = None;
            // Its popups go with it, and count against no input method.
            inner.popups.clear();
            drop(inner);
            state.input_method_left();
        }
    }
}

impl<D> Make<ZwpInputMethodV2, InputMethodData, D> for InputMethodState
where
    D: Make<ZwpInputMethodV2, InputMethodData>
        + Dispatch<ZwpInputMethodKeyboardGrabV2, InputMethodData>
        + Dispatch<ZwpInputPopupSurfaceV2, PopupData>
        + InputMethodHandler
        + 'static,
{
    fn make(
        state: &mut D,
        client: &Client,
        method: &ZwpInputMethodV2,
        making: zwp_input_method_v2::Making,
        data: &InputMethodData,
        handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        match making {
            zwp_input_method_v2::Making::GetInputPopupSurface { id, surface } => {
                let (popup, taken) = data_init.init(
                    id,
                    PopupData {
                        inner: Arc::clone(&data.inner),
                    },
                );
                if data.inert {
                    return taken;
                }
                if let Err(role) = give_role(&surface, Role::InputPopup) {
                    method.post_error(
                        ROLE_ERROR,
                        format!(
                            "an input method's popup cannot be made of a surface: {}",
                            atomos_error::said(&role)
                        ),
                    );
                    return taken;
                }
                let mut inner = locked(&data.inner);
                if inner.popups.len() >= quota::INPUT_POPUPS {
                    drop(inner);
                    exhausted(
                        client,
                        handle,
                        &format!("an input method may make {} popups", quota::INPUT_POPUPS),
                    );
                    return taken;
                }
                // Where it is shown comes with the drawing of popups
                // (roadmap M22.89); where the field's text is, it is told at
                // once.
                if let Some(area) = inner.area {
                    told_area(&popup, area);
                }
                inner.popups.push(popup);
                taken
            }
            zwp_input_method_v2::Making::GrabKeyboard { keyboard } => {
                let (grab, taken) =
                    data_init.init(keyboard, InputMethodData::new(&data.inner, data.inert));
                if data.inert {
                    return taken;
                }
                let mut inner = locked(&data.inner);
                // The keymap is a descriptor: it waits where the input
                // method holds a message's worth passed it unread, or the
                // clients all they may (`crate::clients::passing`). The
                // grab holds the keyboard only once its keymap went, so that
                // no key comes to it before: the keys go where they would
                // without it meanwhile, and its modifiers are told at their
                // next change.
                let later = || {
                    let (grab, method) = (grab.clone(), Arc::clone(&data.inner));
                    Some(Box::new(move || {
                        let mut inner = locked(&method);
                        if grab.is_alive() {
                            grabbing(&grab, &mut inner);
                        }
                    }) as crate::clients::passing::Later)
                };
                if crate::clients::passing::passes_now(grab.client(), 1, later) {
                    grabbing(&grab, &mut inner);
                }
                drop(inner);
                state.keyboard_grabbed();
                taken
            }
        }
    }
}

/// `grab` told the keymap and how keys repeat, and holding the keyboard:
/// the keys go to it from now on.
fn grabbing(grab: &ZwpInputMethodKeyboardGrabV2, inner: &mut Inner) {
    grab.keymap(
        KeymapFormat::XkbV1,
        inner.keymap.file().as_fd(),
        inner.keymap.size(),
    );
    grab.repeat_info(inner.repeat.rate, inner.repeat.delay);
    inner.grab = Some(grab.clone());
}

impl<D> Dispatch<ZwpInputMethodKeyboardGrabV2, InputMethodData, D> for InputMethodState
where
    D: Dispatch<ZwpInputMethodKeyboardGrabV2, InputMethodData> + InputMethodHandler + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _grab: &ZwpInputMethodKeyboardGrabV2,
        _request: zwp_input_method_keyboard_grab_v2::Request,
        _data: &InputMethodData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        // Release, the one request: the destructor lets the keyboard go.
    }

    fn destroyed(
        state: &mut D,
        _client: ClientId,
        grab: &ZwpInputMethodKeyboardGrabV2,
        data: &InputMethodData,
    ) {
        let mut inner = locked(&data.inner);
        if inner
            .grab
            .as_ref()
            .is_some_and(|held| held.id() == grab.id())
        {
            inner.grab = None;
            drop(inner);
            state.input_method_left();
        }
    }
}

impl<D> Dispatch<ZwpInputPopupSurfaceV2, PopupData, D> for InputMethodState
where
    D: Dispatch<ZwpInputPopupSurfaceV2, PopupData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _popup: &ZwpInputPopupSurfaceV2,
        _request: zwp_input_popup_surface_v2::Request,
        _data: &PopupData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        // Destroy, the one request: the destructor forgets the popup.
    }

    fn destroyed(
        _state: &mut D,
        _client: ClientId,
        popup: &ZwpInputPopupSurfaceV2,
        data: &PopupData,
    ) {
        locked(&data.inner)
            .popups
            .retain(|held| held.id() != popup.id());
    }
}

/// Delegates the input method's interfaces to [`InputMethodState`] for the
/// compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_input_method {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::input_method::server::zwp_input_method_manager_v2::ZwpInputMethodManagerV2: $crate::input_method::InputMethodGlobalData] => $crate::input_method::InputMethodState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::input_method::server::zwp_input_method_manager_v2::ZwpInputMethodManagerV2: $crate::input_method::InputMethodData] => $crate::input_method::InputMethodState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::input_method::server::zwp_input_method_manager_v2::ZwpInputMethodManagerV2: $crate::input_method::InputMethodData] => $crate::input_method::InputMethodState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::input_method::server::zwp_input_method_v2::ZwpInputMethodV2: $crate::input_method::InputMethodData] => $crate::input_method::InputMethodState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::input_method::server::zwp_input_method_v2::ZwpInputMethodV2: $crate::input_method::InputMethodData] => $crate::input_method::InputMethodState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::input_method::server::zwp_input_method_keyboard_grab_v2::ZwpInputMethodKeyboardGrabV2: $crate::input_method::InputMethodData] => $crate::input_method::InputMethodState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::input_method::server::zwp_input_popup_surface_v2::ZwpInputPopupSurfaceV2: $crate::input_method::PopupData] => $crate::input_method::InputMethodState);
    };
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::{Inner, InputMethodGlobalData, in_popup, popup_origin};
    use crate::geometry::{Point, Rectangle, Size};
    use crate::seat::{KeymapFile, Repeat};
    use crate::serial::SerialCounter;

    #[test]
    fn the_field_s_text_lies_just_above_the_popup_as_wide_and_high_as_its_cursor() {
        let cursor = Rectangle {
            location: Point::new(120, 48),
            size: Size::new(2, 17),
        };
        let origin = popup_origin(cursor).expect("a place");
        assert_eq!(origin, Point::new(120, 65));
        assert_eq!(
            in_popup(cursor, origin),
            Some(Rectangle {
                location: Point::new(0, -17),
                size: Size::new(2, 17),
            })
        );
        // A popup M22.89 slid left and flipped above the cursor is told
        // where the text is from where it was placed.
        assert_eq!(
            in_popup(cursor, Point::new(100, 20)),
            Some(Rectangle {
                location: Point::new(20, 28),
                size: Size::new(2, 17),
            })
        );
    }

    #[test]
    fn a_popup_beyond_the_coordinates_range_is_placed_nowhere_and_told_nothing() {
        let lowest = Rectangle {
            location: Point::new(0, i32::MAX),
            size: Size::new(2, 1),
        };
        assert_eq!(popup_origin(lowest), None);
        let leftmost = Rectangle {
            location: Point::new(i32::MIN, i32::MIN),
            size: Size::new(2, 17),
        };
        assert_eq!(in_popup(leftmost, Point::new(1, 0)), None);
        assert_eq!(in_popup(leftmost, Point::new(0, 1)), None);
    }

    mod properties {
        //! Wherever the cursor is, the popup placed at its bottom-left
        //! corner is told exactly the cursor's rectangle.

        use proptest::prelude::*;

        use crate::geometry::{Point, Rectangle, Size};
        use crate::input_method::{in_popup, popup_origin};

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn the_popup_s_origin_and_its_area_give_back_the_cursor_exactly(
                x in -100_000i32..100_000,
                y in -100_000i32..100_000,
                width in 0i32..10_000,
                height in 0i32..10_000,
            ) {
                let cursor = Rectangle { location: Point::new(x, y), size: Size::new(width, height) };
                // The popup's origin, in the field's surface, and an origin
                // M22.89 might constrain it to anywhere near.
                let origin = popup_origin(cursor).expect("a place");
                prop_assert_eq!(origin, Point::new(x, y + height));
                for placed in [origin, Point::new(origin.x - width, origin.y - 2 * height)] {
                    let area = in_popup(cursor, placed).expect("an area");
                    prop_assert_eq!(
                        (placed.x + area.location.x, placed.y + area.location.y, area.size.width, area.size.height),
                        (x, y, width, height)
                    );
                }
            }
        }
    }

    #[test]
    fn the_global_s_data_is_shown_without_its_filter_or_state() {
        let data = InputMethodGlobalData {
            inner: Arc::new(Mutex::new(Inner::new(
                Arc::new(KeymapFile::new("xkb_keymap { };").expect("a keymap's file")),
                Repeat { rate: 1, delay: 1 },
                Arc::new(SerialCounter::new()),
            ))),
            filter: Box::new(|_| true),
        };
        assert_eq!(format!("{data:?}"), "InputMethodGlobalData { .. }");
    }
}
