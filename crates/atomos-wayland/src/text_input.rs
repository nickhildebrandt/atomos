// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `zwp_text_input_manager_v3` and `zwp_text_input_v3`: a client's text
//! field as the input method sees it, and the text the input method sends
//! back (decision 0222).
//!
//! A client makes one text input for the seat and, while one of its
//! surfaces has the keyboard's focus, enables it on the field the person
//! types in: it says the text around the cursor, why that text changed,
//! what kind of text the field takes and where its cursor is, each state
//! double-buffered until a `commit`. The compositor answers with text to
//! show as not yet entered (the preedit), text to enter, text to delete
//! around the cursor, and a `done` that names how many commits it has seen,
//! so that a client can tell an answer to an old state from one to its
//! newest.
//!
//! A text input takes text only on the surface it was told it entered:
//! told it left, its state is the initial one again, and every request
//! before the next entry is passed over, a commit only counted. One text
//! input of the seat takes text at a time: one enabled while another is
//! stays disabled. A change's cause holds for the one commit it was said
//! for. Each is the protocol's own rule.
//!
//! This module is the protocol alone, as [`crate::seat`] is: which text
//! input is the active one and what reaches the input method is the
//! compositor's, which reads each committed state ([`TextInputData::current`])
//! and sends text with [`TextInputState::send`].
//!
//! **Version 2 is served** ([`TEXT_INPUT_VERSION`], decision 0222 as
//! amended by 0393's plan): a client binds version 1 or 2, and a text
//! input speaks the version of the manager it was made of -- the
//! protocol's backend refuses a request of version 2 on one of version 1.
//! What version 2 adds, and where each goes:
//!
//! - **The actions a field offers** (`set_available_actions`) are checked
//!   ([`available_actions`]: a whole number of actions, each one version 2
//!   names, none of them `none`, none twice; anything else is the
//!   protocol's `invalid_action`) and not kept: only a person's on-screen
//!   panel performs an action, and sends the `action` event -- the input
//!   method cannot, as its own protocol (`zwp_input_method_v2`,
//!   [`crate::input_method`]) has none -- and there is no panel yet (its
//!   on-screen keyboard is the owner's open question, roadmap M22.13). Its
//!   carrier keeps the actions with the reader that needs them.
//! - **The input panel's show and hide** are hints a compositor may pass
//!   over, the protocol says, and are passed over: there is no panel to
//!   show, and the input method's protocol carries none either.
//! - **The cursor rectangle takes two steps** at version 2, as the
//!   protocol says: a `commit` holds it aside, and the next commit of the
//!   focused surface ([`TextInputState::surface_committed`]) applies it, so
//!   that the input method's popup moves in the frame that moves the text.
//!   A committed `enable` or `disable`, and a move of the focus, drop both
//!   the rectangle held and the one applied. At version 1 a `commit`
//!   applies it, as before.
//! - **The language and the preedit's hints** are the input method's to
//!   say, which `zwp_input_method_v2` cannot: its preedit carries a cursor
//!   and no style, and it names no language. The compositor knows neither
//!   -- a keyboard's layout is not the language typed -- so neither event
//!   is sent; a client shows a preedit without hints in the plain style,
//!   as the protocol says.
//! - **The content hints `on_screen_input_provided`, `no_emoji` and
//!   `preedit_shown`** are kept with the others, and the input method told
//!   them as every hint (`zwp_input_method_v2.content_type` takes the same
//!   enumeration).
//!
//! The protocol's code is generated at version 2 (its pin's `version`), so
//! a version 3 of the XML adds no request this module would leave
//! unanswered.
//!
//! **Every bound of [`crate::quota`] holds.** A client makes at most
//! [`quota::TEXT_INPUTS`] text inputs. Surrounding text longer than the
//! protocol's 4000 bytes ([`quota::SURROUNDING_TEXT_BYTES`]), or whose
//! cursor or anchor is outside it or inside a character, is not kept: the
//! input method is told no surrounding text rather than a wrong one.
//!
//! **A field says whether it is sensitive** ([`TextState::is_sensitive`]):
//! a password or a PIN, hidden text, sensitive data -- or a purpose this
//! version does not know, which is taken as sensitive, so that a field the
//! compositor cannot read is withheld rather than shown (desktop-quality
//! SE-31).

use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::text_input::server::zwp_text_input_manager_v3::{
    self, ZwpTextInputManagerV3,
};
use atomos_wayland_protocols::text_input::server::zwp_text_input_v3::{
    self, Action, ChangeCause, ContentHint, ContentPurpose, ZwpTextInputV3,
};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::protocol::WEnum;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::compositor::exhausted;
use crate::geometry::{Logical, Point, Rectangle, Size};
use crate::locking::locked;
use crate::quota;

/// The version of `zwp_text_input_manager_v3` and `zwp_text_input_v3`
/// served: 2, the newest (the module's documentation says what of it
/// reaches the input method).
pub const TEXT_INPUT_VERSION: u32 = 2;

/// Why a client's list of the actions its field offers
/// (`set_available_actions`) was refused: the protocol's `invalid_action`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ActionRefused {
    /// The array is no whole number of actions.
    #[error("an array of {0} bytes holds no whole number of actions")]
    Torn(usize),
    /// `none`, which is no action to offer.
    #[error("the action none is offered")]
    Nothing,
    /// An action offered twice.
    #[error("the action {0} is offered twice")]
    Repeated(u32),
    /// A number version 2 names no action by.
    #[error("{0} is no action of version 2")]
    Unknown(u32),
}

/// The actions a field offers, read from the array a client sent with
/// `set_available_actions`: each in the client's byte order, as the wire
/// carries an array, in the client's order. Refused, as the protocol has
/// it, where the array holds `none`, an action twice, or anything else
/// than whole actions version 2 names.
///
/// # Errors
///
/// [`ActionRefused`] names the first fault, in the array's order.
pub fn available_actions(array: &[u8]) -> Result<Vec<Action>, ActionRefused> {
    let (actions, rest) = array.as_chunks::<4>();
    if !rest.is_empty() {
        return Err(ActionRefused::Torn(array.len()));
    }
    let mut offered = Vec::with_capacity(Action::ALL.len());
    for bytes in actions {
        let number = u32::from_ne_bytes(*bytes);
        let action = Action::try_from(number).map_err(|()| ActionRefused::Unknown(number))?;
        if action == Action::None {
            return Err(ActionRefused::Nothing);
        }
        if offered.contains(&action) {
            return Err(ActionRefused::Repeated(number));
        }
        offered.push(action);
    }
    Ok(offered)
}

/// The text around a field's cursor, as its client said it: the cursor and
/// the anchor of the selection are byte offsets into the text, each at a
/// character's boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Surrounding {
    text: WireString,
    cursor: u32,
    anchor: u32,
}

impl Surrounding {
    /// The text.
    #[must_use]
    pub fn text(&self) -> &str {
        self.text.as_str()
    }

    /// The text, as the input method is told it.
    #[must_use]
    pub fn told(&self) -> &WireString {
        &self.text
    }

    /// The cursor's offset.
    #[must_use]
    pub const fn cursor(&self) -> u32 {
        self.cursor
    }

    /// The anchor's offset; the cursor's where nothing is selected.
    #[must_use]
    pub const fn anchor(&self) -> u32 {
        self.anchor
    }

    /// The surrounding text a client said, where it holds to the protocol:
    /// no longer than [`quota::SURROUNDING_TEXT_BYTES`], the cursor and the
    /// anchor inside it, each at a character's boundary.
    #[must_use]
    pub fn checked(text: WireString, cursor: i32, anchor: i32) -> Option<Self> {
        if text.as_str().len() > quota::SURROUNDING_TEXT_BYTES {
            return None;
        }
        let offset = |at: i32| {
            usize::try_from(at)
                .ok()
                .filter(|at| text.as_str().is_char_boundary(*at))
                .and_then(|at| u32::try_from(at).ok())
        };
        let cursor = offset(cursor)?;
        let anchor = offset(anchor)?;
        Some(Self {
            text,
            cursor,
            anchor,
        })
    }
}

/// A text input's state, as its client committed it: a record of what the
/// protocol's requests set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextState {
    /// Whether the field takes text from the input method.
    pub enabled: bool,
    /// The text around the cursor, where the client said it and it held to
    /// the protocol.
    pub surrounding: Option<Surrounding>,
    /// Why the surrounding text changed: the input method's doing, or
    /// another's.
    pub change_cause: ChangeCause,
    /// The hints on the text the field takes, bits this version does not
    /// name kept.
    pub hint: ContentHint,
    /// The kind of text the field takes, or the number of one this version
    /// does not name.
    pub purpose: WEnum<ContentPurpose>,
    /// Where the cursor is, in the coordinates of the surface with the
    /// focus, exactly as the client said it; none where it said none, or a
    /// rectangle of a negative width or height ([`cursor_rectangle`]).
    pub cursor_rectangle: Option<Rectangle<Logical>>,
}

impl Default for TextState {
    /// The protocol's initial state: disabled, no surrounding text, a
    /// change of the input method's, no hint, a normal field, no cursor.
    fn default() -> Self {
        Self {
            enabled: false,
            surrounding: None,
            change_cause: ChangeCause::InputMethod,
            hint: ContentHint::NONE,
            purpose: WEnum::Value(ContentPurpose::Normal),
            cursor_rectangle: None,
        }
    }
}

/// The cursor's rectangle a client said with `set_cursor_rectangle`, in
/// its surface's coordinates, unchanged; none where its width or height is
/// negative, which no rectangle has.
#[must_use]
pub fn cursor_rectangle(x: i32, y: i32, width: i32, height: i32) -> Option<Rectangle<Logical>> {
    (width >= 0 && height >= 0).then(|| Rectangle {
        location: Point::new(x, y),
        size: Size::new(width, height),
    })
}

impl TextState {
    /// Whether the field holds what no one but its client may read: a
    /// password or a PIN, hidden text or sensitive data -- or a purpose the
    /// protocol's version served does not know, taken as sensitive, so that
    /// a field the compositor cannot read is withheld.
    #[must_use]
    pub fn is_sensitive(&self) -> bool {
        self.hint
            .intersects(ContentHint::SENSITIVE_DATA | ContentHint::HIDDEN_TEXT)
            || !matches!(
                self.purpose,
                WEnum::Value(
                    ContentPurpose::Normal
                        | ContentPurpose::Alpha
                        | ContentPurpose::Digits
                        | ContentPurpose::Number
                        | ContentPurpose::Phone
                        | ContentPurpose::Url
                        | ContentPurpose::Email
                        | ContentPurpose::Name
                        | ContentPurpose::Date
                        | ContentPurpose::Time
                        | ContentPurpose::Datetime
                        | ContentPurpose::Terminal
                )
            )
    }

    /// Whether the field takes a secret by its purpose: a password or a
    /// PIN, as the protocol names them -- what lets its client mark its
    /// surface protected ([`crate::protected_surface`]). Unlike
    /// [`Self::is_sensitive`], which withholds what it cannot read, a
    /// purpose this version does not know grants nothing.
    #[must_use]
    pub const fn is_secret(&self) -> bool {
        matches!(
            self.purpose,
            WEnum::Value(ContentPurpose::Password | ContentPurpose::Pin)
        )
    }
}

/// Text sent to a client's field in one `done`: what the protocol's
/// events carry, applied by the client in the protocol's order -- the old
/// preedit replaced, the text around the cursor deleted, the commit
/// inserted, the new preedit shown.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sent {
    /// The text shown as not yet entered, with the byte range of its
    /// cursor; `None` for none.
    pub preedit: Option<Preedit>,
    /// The text entered.
    pub commit: Option<WireString>,
    /// Bytes deleted before and after the cursor.
    pub delete: Option<(u32, u32)>,
}

/// Text shown at the cursor as not yet entered, and where in it the cursor
/// is: byte offsets, or -1 for a cursor not shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preedit {
    text: WireString,
    cursor_begin: i32,
    cursor_end: i32,
}

impl Preedit {
    /// The text.
    #[must_use]
    pub fn text(&self) -> &str {
        self.text.as_str()
    }

    /// Where the cursor begins.
    #[must_use]
    pub const fn cursor_begin(&self) -> i32 {
        self.cursor_begin
    }

    /// Where it ends.
    #[must_use]
    pub const fn cursor_end(&self) -> i32 {
        self.cursor_end
    }

    /// A preedit as an input method set it, held to its bound: its text
    /// cut at a character's boundary past
    /// [`quota::INPUT_METHOD_TEXT_BYTES`], a cursor outside the text or
    /// inside a character not shown.
    #[must_use]
    pub fn checked(text: WireString, cursor_begin: i32, cursor_end: i32) -> Self {
        let text = text.truncated(quota::INPUT_METHOD_TEXT_BYTES);
        let inside =
            |at: i32| usize::try_from(at).is_ok_and(|at| text.as_str().is_char_boundary(at));
        let (cursor_begin, cursor_end) = if inside(cursor_begin) && inside(cursor_end) {
            (cursor_begin, cursor_end)
        } else {
            (-1, -1)
        };
        Self {
            text,
            cursor_begin,
            cursor_end,
        }
    }
}

/// One text input's state: what its client set and not yet committed,
/// what it committed last, how many commits it made, and the surface it
/// was told it entered.
#[derive(Debug, Default)]
struct Instance {
    pending: TextState,
    current: TextState,
    commits: u32,
    entered: Option<WlSurface>,
    /// At version 2, the cursor rectangle committed and not yet applied:
    /// the next commit of the focused surface applies it.
    staged: Staged,
    /// Whether an `enable` or a `disable` came since the last commit.
    toggled: bool,
}

/// What a text input of version 2 holds aside of its cursor for the next
/// commit of its surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Staged {
    /// Nothing: the surface's commit applies nothing.
    #[default]
    Nothing,
    /// The rectangle its last commit said, or that it said none.
    Cursor(Option<Rectangle<Logical>>),
}

/// What a `zwp_text_input_v3` carries: its state, and the module's it is
/// one of.
#[derive(Debug)]
pub struct TextInputData {
    inner: Arc<Mutex<Inner>>,
    instance: Arc<Mutex<Instance>>,
}

impl TextInputData {
    /// The state its client committed last.
    #[must_use]
    pub fn current(&self) -> TextState {
        locked(&self.instance).current.clone()
    }
}

/// The module's state: every text input with its state, and the surface
/// with the keyboard's focus.
#[derive(Debug, Default)]
struct Inner {
    inputs: Vec<(ZwpTextInputV3, Arc<Mutex<Instance>>)>,
    focus: Option<WlSurface>,
}

impl Inner {
    /// Whether a text input other than `input` takes text: told it
    /// entered, and enabled at its last commit. A seat has one such, as the
    /// protocol says.
    fn another_enabled(&self, input: &ZwpTextInputV3) -> bool {
        self.inputs.iter().any(|(other, instance)| {
            other.id() != input.id() && {
                let instance = locked(instance);
                instance.current.enabled && instance.entered.is_some()
            }
        })
    }
}

/// What the compositor is told by this module.
pub trait TextInputHandler {
    /// A client committed the state of `text_input`.
    fn text_input_committed(&mut self, text_input: &ZwpTextInputV3);

    /// `text_input` was destroyed.
    fn text_input_destroyed(&mut self, text_input: &ZwpTextInputV3);
}

/// The `zwp_text_input_manager_v3` global and the text inputs made of it.
#[derive(Debug)]
pub struct TextInputState {
    global: GlobalId,
    inner: Arc<Mutex<Inner>>,
}

/// What the global carries: the module's state, shared with the
/// compositor's handle on it.
#[derive(Debug)]
pub struct TextInputGlobalData {
    inner: Arc<Mutex<Inner>>,
}

/// What a `zwp_text_input_manager_v3` carries: the same.
#[derive(Debug)]
pub struct TextInputManagerData {
    inner: Arc<Mutex<Inner>>,
}

impl TextInputState {
    /// The global, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<ZwpTextInputManagerV3, TextInputGlobalData> + 'static,
    {
        let inner = Arc::new(Mutex::new(Inner::default()));
        let global = display.create_global::<D, ZwpTextInputManagerV3, TextInputGlobalData>(
            TEXT_INPUT_VERSION,
            TextInputGlobalData {
                inner: Arc::clone(&inner),
            },
        );
        Self { global, inner }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }

    /// Moves the text inputs' focus with the keyboard's to `surface`, or to
    /// none: each text input that entered the old surface told it left,
    /// each of the new surface's client told it entered. Nothing is said
    /// where the focus does not move.
    pub fn set_focus(&self, surface: Option<&WlSurface>) {
        let mut inner = locked(&self.inner);
        if inner.focus.as_ref() == surface {
            return;
        }
        for (input, instance) in &inner.inputs {
            let mut instance = locked(instance);
            if let Some(old) = instance.entered.take() {
                // Left, a field takes no text until its client enables it
                // again on the surface it enters next, as the protocol has
                // it.
                instance.current = TextState::default();
                instance.pending = TextState::default();
                instance.staged = Staged::Nothing;
                instance.toggled = false;
                if old.is_alive() {
                    input.leave(&old);
                }
            }
            if let Some(surface) = surface
                && surface.id().same_client_as(&input.id())
            {
                input.enter(surface);
                instance.entered = Some(surface.clone());
            }
        }
        inner.focus = surface.cloned();
    }

    /// The text input that takes text now: told it entered the surface
    /// with the focus, and enabled at its last commit -- one at most, as a
    /// second is not enabled while one is.
    #[must_use]
    pub fn active(&self) -> Option<ZwpTextInputV3> {
        let inner = locked(&self.inner);
        let focus = inner.focus.as_ref()?;
        inner
            .inputs
            .iter()
            .find(|(_, instance)| {
                let instance = locked(instance);
                instance.current.enabled && instance.entered.as_ref() == Some(focus)
            })
            .map(|(input, _)| input.clone())
    }

    /// The state, as its client committed it last, of the text input that
    /// takes text ([`Self::active`]) where it entered `surface`: none
    /// where `surface` has not the focus, or no text input of its client
    /// is enabled on it.
    #[must_use]
    pub fn field_on(&self, surface: &WlSurface) -> Option<TextState> {
        let inner = locked(&self.inner);
        if inner.focus.as_ref() != Some(surface) {
            return None;
        }
        inner.inputs.iter().find_map(|(_, instance)| {
            let instance = locked(instance);
            (instance.current.enabled && instance.entered.as_ref() == Some(surface))
                .then(|| instance.current.clone())
        })
    }

    /// `surface` committed: where it has the focus, each text input of
    /// version 2 that entered it applies the cursor rectangle its last
    /// commit held aside. Returns whether a rectangle applied changed. Every
    /// client's every commit comes here, and only the focused surface's can
    /// apply anything: any other is answered at once, no text input looked
    /// at.
    #[must_use = "a cursor that moved is the input method's popups' to be told"]
    pub fn surface_committed(&self, surface: &WlSurface) -> bool {
        let inner = locked(&self.inner);
        if inner.focus.as_ref() != Some(surface) {
            return false;
        }
        let mut moved = false;
        for (_, instance) in &inner.inputs {
            let mut instance = locked(instance);
            if instance.entered.as_ref() != Some(surface) {
                continue;
            }
            if let Staged::Cursor(cursor) = std::mem::take(&mut instance.staged) {
                moved |= instance.current.cursor_rectangle != cursor;
                instance.current.cursor_rectangle = cursor;
            }
        }
        moved
    }

    /// Sends `sent` to `field`, then a `done` naming the commits it made:
    /// one answer, which its client applies whole. Nothing is sent where
    /// there is no field, or it was destroyed.
    pub fn send(&self, field: Option<&ZwpTextInputV3>, sent: &Sent) {
        let inner = locked(&self.inner);
        let Some((text_input, commits)) = inner
            .inputs
            .iter()
            .find(|(input, _)| field.is_some_and(|field| field.id() == input.id()))
            .map(|(input, instance)| (input.clone(), locked(instance).commits))
        else {
            return;
        };
        drop(inner);
        if let Some(preedit) = &sent.preedit {
            text_input.preedit_string(
                Some(preedit.text.clone()),
                preedit.cursor_begin,
                preedit.cursor_end,
            );
        }
        if let Some((before, after)) = sent.delete {
            text_input.delete_surrounding_text(before, after);
        }
        if let Some(commit) = &sent.commit {
            text_input.commit_string(Some(commit.clone()));
        }
        text_input.done(commits);
    }
}

/// The text inputs in `inputs` of `client`.
fn count_of(inputs: &[(ZwpTextInputV3, Arc<Mutex<Instance>>)], client: &ClientId) -> usize {
    inputs
        .iter()
        .filter(|(input, _)| input.client().is_some_and(|its| &its.id() == client))
        .count()
}

impl<D> GlobalDispatch<ZwpTextInputManagerV3, TextInputGlobalData, D> for TextInputState
where
    D: GlobalDispatch<ZwpTextInputManagerV3, TextInputGlobalData>
        + Dispatch<ZwpTextInputManagerV3, TextInputManagerData>
        + Make<ZwpTextInputManagerV3, TextInputManagerData>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<ZwpTextInputManagerV3>,
        global_data: &TextInputGlobalData,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init
            .init(
                resource,
                TextInputManagerData {
                    inner: Arc::clone(&global_data.inner),
                },
            )
            .1
    }
}

impl<D> Dispatch<ZwpTextInputManagerV3, TextInputManagerData, D> for TextInputState
where
    D: Dispatch<ZwpTextInputManagerV3, TextInputManagerData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &ZwpTextInputManagerV3,
        request: zwp_text_input_manager_v3::Request,
        _data: &TextInputManagerData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // The manager's destructor holds nothing.
            zwp_text_input_manager_v3::Request::Destroy => {}
        }
    }
}

impl<D> Make<ZwpTextInputManagerV3, TextInputManagerData, D> for TextInputState
where
    D: Dispatch<ZwpTextInputV3, TextInputData> + 'static,
{
    fn make(
        _state: &mut D,
        client: &Client,
        _manager: &ZwpTextInputManagerV3,
        making: zwp_text_input_manager_v3::Making,
        data: &TextInputManagerData,
        handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let zwp_text_input_manager_v3::Making::GetTextInput { id, .. } = making;
        let instance = Arc::new(Mutex::new(Instance::default()));
        let (input, taken) = data_init.init(
            id,
            TextInputData {
                inner: Arc::clone(&data.inner),
                instance: Arc::clone(&instance),
            },
        );
        let mut inner = locked(&data.inner);
        if count_of(&inner.inputs, &client.id()) >= quota::TEXT_INPUTS {
            drop(inner);
            exhausted(
                client,
                handle,
                &format!("a client may make {} text inputs", quota::TEXT_INPUTS),
            );
            return taken;
        }
        // A text input made while its client has the focus is told so, as a
        // keyboard made then is.
        if let Some(focus) = &inner.focus
            && focus.id().same_client_as(&input.id())
        {
            input.enter(focus);
            locked(&instance).entered = Some(focus.clone());
        }
        inner.inputs.push((input, instance));
        taken
    }
}

impl<D> Dispatch<ZwpTextInputV3, TextInputData, D> for TextInputState
where
    D: Dispatch<ZwpTextInputV3, TextInputData> + TextInputHandler + 'static,
{
    fn request(
        state: &mut D,
        _client: &Client,
        input: &ZwpTextInputV3,
        request: zwp_text_input_v3::Request,
        data: &TextInputData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let mut instance = locked(&data.instance);
        // Off any surface, a request is passed over, as the protocol says,
        // and a commit only counted: `done` names it.
        if instance.entered.is_none() {
            if matches!(request, zwp_text_input_v3::Request::Commit) {
                instance.commits = instance.commits.wrapping_add(1);
            }
            return;
        }
        match request {
            // Enabling begins the state anew, as the protocol says.
            zwp_text_input_v3::Request::Enable => {
                instance.pending = TextState {
                    enabled: true,
                    ..TextState::default()
                };
                instance.toggled = true;
            }
            zwp_text_input_v3::Request::Disable => {
                instance.pending.enabled = false;
                instance.toggled = true;
            }
            zwp_text_input_v3::Request::SetSurroundingText {
                text,
                cursor,
                anchor,
            } => instance.pending.surrounding = Surrounding::checked(text, cursor, anchor),
            zwp_text_input_v3::Request::SetTextChangeCause { cause } => {
                // A cause the version does not know is another's doing.
                instance.pending.change_cause = match cause {
                    WEnum::Value(cause) => cause,
                    WEnum::Unknown(_) => ChangeCause::Other,
                };
            }
            zwp_text_input_v3::Request::SetContentType { hint, purpose } => {
                instance.pending.hint = ContentHint::from_bits_retain(u32::from(hint));
                instance.pending.purpose = purpose;
            }
            zwp_text_input_v3::Request::SetCursorRectangle {
                x,
                y,
                width,
                height,
            } => instance.pending.cursor_rectangle = cursor_rectangle(x, y, width, height),
            // Checked and not kept (the module's documentation): a list the
            // protocol refuses is its error.
            zwp_text_input_v3::Request::SetAvailableActions {
                available_actions: array,
            } => {
                if let Err(refused) = available_actions(&array) {
                    drop(instance);
                    input.post_error(
                        zwp_text_input_v3::Error::InvalidAction,
                        atomos_error::said(&refused),
                    );
                }
            }
            zwp_text_input_v3::Request::Commit => {
                instance.commits = instance.commits.wrapping_add(1);
                let mut committed = instance.pending.clone();
                // At version 2 the cursor waits for the surface's commit; a
                // committed enable or disable drops the one applied, and a
                // disable the one held too.
                if input.version() >= 2 {
                    let applied = if instance.toggled {
                        None
                    } else {
                        instance.current.cursor_rectangle
                    };
                    instance.staged = if committed.enabled {
                        Staged::Cursor(committed.cursor_rectangle)
                    } else {
                        Staged::Nothing
                    };
                    committed.cursor_rectangle = applied;
                }
                instance.toggled = false;
                // A text input enabled while another of the seat is stays
                // disabled: the protocol has the enable passed over.
                if committed.enabled && !instance.current.enabled {
                    drop(instance);
                    let refused = locked(&data.inner).another_enabled(input);
                    instance = locked(&data.instance);
                    committed.enabled &= !refused;
                }
                instance.current = committed;
                // The cause holds for one commit, as the protocol says.
                instance.pending.change_cause = ChangeCause::InputMethod;
                drop(instance);
                state.text_input_committed(input);
            }
            // The input panel's show and hide, hints the protocol lets a
            // compositor pass over: there is no panel (the module's
            // documentation). The destructor: the instance is forgotten
            // below.
            zwp_text_input_v3::Request::ShowInputPanel
            | zwp_text_input_v3::Request::HideInputPanel
            | zwp_text_input_v3::Request::Destroy => {}
        }
    }

    fn destroyed(state: &mut D, _client: ClientId, input: &ZwpTextInputV3, data: &TextInputData) {
        locked(&data.inner)
            .inputs
            .retain(|(held, _)| held.id() != input.id());
        state.text_input_destroyed(input);
    }
}

/// Delegates the text input's interfaces to [`TextInputState`] for the
/// compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_text_input {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::text_input::server::zwp_text_input_manager_v3::ZwpTextInputManagerV3: $crate::text_input::TextInputGlobalData] => $crate::text_input::TextInputState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::text_input::server::zwp_text_input_manager_v3::ZwpTextInputManagerV3: $crate::text_input::TextInputManagerData] => $crate::text_input::TextInputState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::text_input::server::zwp_text_input_manager_v3::ZwpTextInputManagerV3: $crate::text_input::TextInputManagerData] => $crate::text_input::TextInputState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::text_input::server::zwp_text_input_v3::ZwpTextInputV3: $crate::text_input::TextInputData] => $crate::text_input::TextInputState);
    };
}

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::WireString;
    use atomos_wayland_protocols::text_input::server::zwp_text_input_v3::{
        Action, ContentHint, ContentPurpose,
    };
    use atomos_wayland_server::protocol::WEnum;

    use super::{
        ActionRefused, Preedit, Surrounding, TextState, available_actions, cursor_rectangle,
    };

    /// `text` as the wire carries it.
    fn wire(text: &str) -> WireString {
        WireString::new(text).expect("no NUL")
    }

    /// `numbers` as an array on the wire: each in this machine's order.
    fn array(numbers: &[u32]) -> Vec<u8> {
        numbers
            .iter()
            .flat_map(|number| number.to_ne_bytes())
            .collect()
    }

    #[test]
    fn a_list_of_actions_is_read_whole() {
        assert_eq!(available_actions(&[]), Ok(Vec::new()));
        assert_eq!(available_actions(&array(&[1])), Ok(vec![Action::Submit]));
    }

    #[test]
    fn none_an_action_twice_an_unnamed_number_or_a_torn_array_is_refused() {
        assert_eq!(available_actions(&array(&[0])), Err(ActionRefused::Nothing));
        assert_eq!(
            available_actions(&array(&[1, 1])),
            Err(ActionRefused::Repeated(1))
        );
        assert_eq!(
            available_actions(&array(&[1, 2])),
            Err(ActionRefused::Unknown(2))
        );
        // The first fault in the array's order is the one said.
        assert_eq!(
            available_actions(&array(&[7, 0])),
            Err(ActionRefused::Unknown(7))
        );
        let mut torn = array(&[1]);
        torn.push(0);
        assert_eq!(available_actions(&torn), Err(ActionRefused::Torn(5)));
        assert_eq!(
            [
                ActionRefused::Torn(5),
                ActionRefused::Nothing,
                ActionRefused::Repeated(1),
                ActionRefused::Unknown(2),
            ]
            .map(|refused| refused.to_string()),
            [
                "an array of 5 bytes holds no whole number of actions",
                "the action none is offered",
                "the action 1 is offered twice",
                "2 is no action of version 2",
            ]
        );
    }

    #[test]
    fn a_cursor_rectangle_is_kept_exactly_and_one_of_a_negative_size_is_none() {
        let kept = cursor_rectangle(-3, 7, 0, 16).expect("a rectangle");
        assert_eq!(
            (
                kept.location.x,
                kept.location.y,
                kept.size.width,
                kept.size.height
            ),
            (-3, 7, 0, 16)
        );
        assert_eq!(cursor_rectangle(0, 0, -1, 16), None);
        assert_eq!(cursor_rectangle(0, 0, 2, -1), None);
    }

    #[test]
    fn a_preedit_keeps_a_cursor_inside_its_text() {
        assert_eq!(
            Preedit::checked(wire("nihao"), 2, 5),
            Preedit {
                text: wire("nihao"),
                cursor_begin: 2,
                cursor_end: 5,
            }
        );
        // A cursor at the end of a whole character is shown.
        let shown = Preedit::checked(wire("\u{65e5}"), 3, 3);
        assert_eq!(
            (shown.text(), shown.cursor_begin(), shown.cursor_end()),
            ("\u{65e5}", 3, 3)
        );
    }

    #[test]
    fn a_preedit_s_cursor_outside_or_inside_a_character_is_not_shown() {
        for (begin, end) in [(-1, 0), (0, 7), (1, 3), (7, 7)] {
            assert_eq!(
                Preedit::checked(wire("\u{65e5}\u{672c}"), begin, end),
                Preedit {
                    text: wire("\u{65e5}\u{672c}"),
                    cursor_begin: -1,
                    cursor_end: -1,
                },
                "{begin}..{end}"
            );
        }
    }

    #[test]
    fn a_preedit_past_its_bound_is_cut_at_a_character() {
        let long = "\u{e4}".repeat(crate::quota::INPUT_METHOD_TEXT_BYTES);
        let cut = Preedit::checked(wire(&long), 0, 0);
        assert_eq!(cut.text().len(), crate::quota::INPUT_METHOD_TEXT_BYTES);
        assert!(cut.text().chars().all(|character| character == '\u{e4}'));
    }

    #[test]
    fn surrounding_text_is_kept_where_it_holds_to_the_protocol() {
        assert_eq!(
            Surrounding::checked(wire("a\u{e4}b"), 3, 0),
            Some(Surrounding {
                text: wire("a\u{e4}b"),
                cursor: 3,
                anchor: 0,
            })
        );
        // At the end is inside.
        assert!(Surrounding::checked(wire("ab"), 2, 2).is_some());
        // Outside, negative, or inside the two bytes of the umlaut.
        for (cursor, anchor) in [(5, 0), (0, 5), (-1, 0), (0, -1), (2, 0), (0, 2)] {
            assert_eq!(
                Surrounding::checked(wire("a\u{e4}b"), cursor, anchor),
                None,
                "{cursor}, {anchor}"
            );
        }
        let longest = "x".repeat(crate::quota::SURROUNDING_TEXT_BYTES);
        assert!(Surrounding::checked(wire(&longest), 0, 0).is_some());
        assert_eq!(Surrounding::checked(wire(&(longest + "x")), 0, 0), None);
    }

    #[test]
    fn a_password_a_pin_hidden_or_sensitive_text_and_an_unnamed_purpose_are_sensitive() {
        let field = |hint: ContentHint, purpose: WEnum<ContentPurpose>| TextState {
            hint,
            purpose,
            ..TextState::default()
        };
        for purpose in [
            ContentPurpose::Normal,
            ContentPurpose::Alpha,
            ContentPurpose::Digits,
            ContentPurpose::Number,
            ContentPurpose::Phone,
            ContentPurpose::Url,
            ContentPurpose::Email,
            ContentPurpose::Name,
            ContentPurpose::Date,
            ContentPurpose::Time,
            ContentPurpose::Datetime,
            ContentPurpose::Terminal,
        ] {
            assert!(
                !field(ContentHint::SPELLCHECK, WEnum::Value(purpose)).is_sensitive(),
                "{purpose:?}"
            );
        }
        for purpose in [ContentPurpose::Password, ContentPurpose::Pin] {
            assert!(field(ContentHint::NONE, WEnum::Value(purpose)).is_sensitive());
        }
        assert!(field(ContentHint::NONE, WEnum::Unknown(14)).is_sensitive());
        for hint in [ContentHint::SENSITIVE_DATA, ContentHint::HIDDEN_TEXT] {
            assert!(
                field(
                    hint | ContentHint::LATIN,
                    WEnum::Value(ContentPurpose::Normal)
                )
                .is_sensitive()
            );
        }
        assert!(!TextState::default().is_sensitive());
    }

    /// Verifies: REQ-COMPOSITOR-26. Technique: partition, of the purposes
    /// and hints. Oracle: specification -- the user interface library's
    /// design, section 12 A10, a password-purpose field grants its client
    /// the protected mark: a password and a PIN alone, whatever the hint; a
    /// purpose this version does not name, hidden or sensitive text of
    /// another purpose grant nothing.
    #[test]
    fn a_password_or_a_pin_alone_is_a_secret() {
        let field = |hint: ContentHint, purpose: WEnum<ContentPurpose>| TextState {
            hint,
            purpose,
            ..TextState::default()
        };
        for purpose in [ContentPurpose::Password, ContentPurpose::Pin] {
            for hint in [ContentHint::NONE, ContentHint::HIDDEN_TEXT] {
                assert!(
                    field(hint, WEnum::Value(purpose)).is_secret(),
                    "{purpose:?}"
                );
            }
        }
        for purpose in [
            WEnum::Value(ContentPurpose::Normal),
            WEnum::Value(ContentPurpose::Digits),
            WEnum::Value(ContentPurpose::Terminal),
            WEnum::Unknown(14),
        ] {
            for hint in [ContentHint::SENSITIVE_DATA, ContentHint::HIDDEN_TEXT] {
                assert!(!field(hint, purpose).is_secret(), "{purpose:?}");
            }
        }
        assert!(!TextState::default().is_secret());
    }

    mod properties {
        //! Whatever a client says, surrounding text kept lies inside its
        //! bound, with its offsets at characters' boundaries.

        use atomos_wayland_protocols::WireString;
        use atomos_wayland_protocols::text_input::server::zwp_text_input_v3::Action;
        use proptest::prelude::*;

        use crate::text_input::{Surrounding, available_actions};

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn kept_surrounding_text_has_its_offsets_at_boundaries(
                text in "\\PC{0,40}",
                cursor in -4i32..200,
                anchor in -4i32..200,
            ) {
                let told = WireString::new(&text).expect("no NUL");
                if let Some(kept) = Surrounding::checked(told, cursor, anchor) {
                    prop_assert_eq!(kept.text(), text.as_str());
                    prop_assert!(kept.text().is_char_boundary(kept.cursor() as usize));
                    prop_assert!(kept.text().is_char_boundary(kept.anchor() as usize));
                } else {
                    let inside = |at: i32| usize::try_from(at).is_ok_and(|at| text.is_char_boundary(at));
                    prop_assert!(!(inside(cursor) && inside(anchor)));
                }
            }

            #[test]
            fn an_action_list_taken_is_submit_alone_or_none_as_the_client_said(
                numbers in proptest::collection::vec(0u32..4, 0..6),
                torn in 0usize..4,
            ) {
                // Numbers near the named ones, and at times a torn tail.
                let mut array: Vec<u8> = numbers.iter().flat_map(|number| number.to_ne_bytes()).collect();
                array.extend(std::iter::repeat_n(1, torn));
                // Submit is the one action version 2 offers: a list is taken
                // exactly where it is whole and none or Submit alone, and is
                // what the client said.
                let wanted = torn == 0 && (numbers.is_empty() || numbers == [1]);
                let taken = available_actions(&array);
                prop_assert_eq!(taken.is_ok(), wanted);
                if let Ok(actions) = taken {
                    prop_assert_eq!(actions, vec![Action::Submit; numbers.len()]);
                }
            }
        }
    }
}
