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
//! **Version 1 is served.** Version 2 adds actions, the language of the
//! text and preedit hints, which an input method cannot send: the input
//! method's own protocol (`zwp_input_method_v2`, [`crate::input_method`])
//! has none of them, so a compositor that offered version 2 would promise
//! what no input method delivers. GTK 4 speaks version 1. The protocol's
//! code is generated at version 1 too (its pin's `version`), so no request
//! of version 2 is one this module answers.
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
    self, ChangeCause, ContentHint, ContentPurpose, ZwpTextInputV3,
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
/// served: 1 (the module's documentation says why not 2).
pub const TEXT_INPUT_VERSION: u32 = 1;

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
    /// Where the cursor is, relative to the surface with the focus.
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
            }
            zwp_text_input_v3::Request::Disable => instance.pending.enabled = false,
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
            } => {
                instance.pending.cursor_rectangle = Some(Rectangle {
                    location: Point::new(x, y),
                    size: Size::new(width, height),
                });
            }
            zwp_text_input_v3::Request::Commit => {
                instance.commits = instance.commits.wrapping_add(1);
                let mut committed = instance.pending.clone();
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
            // The destructor: the instance is forgotten below.
            zwp_text_input_v3::Request::Destroy => {}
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
        ContentHint, ContentPurpose,
    };
    use atomos_wayland_server::protocol::WEnum;

    use super::{Preedit, Surrounding, TextState};

    /// `text` as the wire carries it.
    fn wire(text: &str) -> WireString {
        WireString::new(text).expect("no NUL")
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

    mod properties {
        //! Whatever a client says, surrounding text kept lies inside its
        //! bound, with its offsets at characters' boundaries.

        use atomos_wayland_protocols::WireString;
        use proptest::prelude::*;

        use crate::text_input::Surrounding;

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
        }
    }
}
