// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `zwp_text_input_manager_v3` and `zwp_text_input_v3`: a client's text
//! field, and whether it holds what no one but its client may read
//! (decision 0303, item 7).
//!
//! A client makes one text input for the seat and, while one of its
//! surfaces has the keyboard's focus, enables it on the field the person
//! types in, saying what kind of text the field takes, each state
//! double-buffered until a `commit`. The desktop serves no input method
//! (D-20261227-2016, decision 0222 as amended): no text is ever sent to a
//! field, so the compositor answers with nothing but the focus -- `enter`
//! and `leave` -- and of what a field says keeps only whether it is enabled
//! and its content type. The text around its cursor, why that text
//! changed and where its cursor is are an input method's to read, and are
//! taken and kept nowhere.
//!
//! A text input takes text only on the surface it was told it entered:
//! told it left, its state is the initial one again, and every request
//! before the next entry is passed over. One text input of the seat is
//! enabled at a time: one enabled while another is stays disabled. Each is
//! the protocol's own rule.
//!
//! This module is the protocol alone, as [`crate::seat`] is: which text
//! input is the active one is the compositor's to ask
//! ([`TextInputState::active`]), and what it said its last commit
//! ([`TextInputData::current`]).
//!
//! **Version 1 is served.** Version 2 adds actions, the language of the
//! text and preedit hints, which only an input method acts on. GTK 4 speaks
//! version 1. The protocol's code is generated at version 1 too (its pin's
//! `version`), so no request of version 2 is one this module answers.
//!
//! **A client makes at most [`quota::TEXT_INPUTS`] text inputs**, each
//! told of every move of the focus: counted by a ticket each holds, given
//! back as it goes ([`quota::Count`]).
//!
//! **A field says whether it is sensitive** ([`TextState::is_sensitive`]):
//! a password or a PIN, hidden text, sensitive data -- or a purpose this
//! version does not know, which is taken as sensitive, so that a field the
//! compositor cannot read is treated as a secret's (desktop-quality SE-31).
//! What is copied from such a field never enters the clipboard history.

use std::sync::{Arc, Mutex};

use atomos_wayland_protocols::text_input::server::zwp_text_input_manager_v3::{
    self, ZwpTextInputManagerV3,
};
use atomos_wayland_protocols::text_input::server::zwp_text_input_v3::{
    self, ContentHint, ContentPurpose, ZwpTextInputV3,
};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::protocol::WEnum;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId, Ticket};

use crate::locking::locked;
use crate::quota::{self, Count, Ending, refuse};

/// The version of `zwp_text_input_manager_v3` and `zwp_text_input_v3`
/// served: 1 (the module's documentation says why not 2).
pub const TEXT_INPUT_VERSION: u32 = 1;

/// A text input's state, as its client committed it: what the compositor
/// reads of what the protocol's requests set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextState {
    /// Whether the field takes text.
    pub enabled: bool,
    /// The hints on the text the field takes, bits this version does not
    /// name kept.
    pub hint: ContentHint,
    /// The kind of text the field takes, or the number of one this version
    /// does not name.
    pub purpose: WEnum<ContentPurpose>,
}

impl Default for TextState {
    /// The protocol's initial state: disabled, no hint, a normal field.
    fn default() -> Self {
        Self {
            enabled: false,
            hint: ContentHint::NONE,
            purpose: WEnum::Value(ContentPurpose::Normal),
        }
    }
}

impl TextState {
    /// Whether the field holds what no one but its client may read: a
    /// password or a PIN, hidden text or sensitive data -- or a purpose the
    /// protocol's version served does not know, taken as sensitive, so that
    /// a field the compositor cannot read is treated as a secret's.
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

/// One text input's state: what its client set and not yet committed,
/// what it committed last, and the surface it was told it entered.
#[derive(Debug, Default)]
struct Instance {
    pending: TextState,
    current: TextState,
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

/// The module's state: every text input with its state and its place in
/// its client's count, and the surface with the keyboard's focus.
#[derive(Debug)]
struct Inner {
    inputs: Vec<(ZwpTextInputV3, Arc<Mutex<Instance>>, Ticket)>,
    focus: Option<WlSurface>,
    /// The text inputs each client holds, against [`quota::TEXT_INPUTS`].
    count: Count,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            inputs: Vec::new(),
            focus: None,
            count: Count::new(quota::TEXT_INPUTS, "text inputs of one client"),
        }
    }
}

impl Inner {
    /// Whether a text input other than `input` takes text: told it
    /// entered, and enabled at its last commit. A seat has one such, as the
    /// protocol says.
    fn another_enabled(&self, input: &ZwpTextInputV3) -> bool {
        self.inputs.iter().any(|(other, instance, _)| {
            other.id() != input.id() && {
                let instance = locked(instance);
                instance.current.enabled && instance.entered.is_some()
            }
        })
    }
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
        for (input, instance, _) in &inner.inputs {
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
            .find(|(_, instance, _)| {
                let instance = locked(instance);
                instance.current.enabled && instance.entered.as_ref() == Some(focus)
            })
            .map(|(input, _, _)| input.clone())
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
        inner.inputs.iter().find_map(|(_, instance, _)| {
            let instance = locked(instance);
            (instance.current.enabled && instance.entered.as_ref() == Some(surface))
                .then(|| instance.current.clone())
        })
    }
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
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let zwp_text_input_manager_v3::Making::GetTextInput { id, .. } = making;
        let count = locked(&data.inner).count.clone();
        let Some(ticket) = count.take(&client.id()) else {
            return refuse(data_init, id, count.bound(), Ending::NoMemory);
        };
        let instance = Arc::new(Mutex::new(Instance::default()));
        let (input, taken) = data_init.init(
            id,
            TextInputData {
                inner: Arc::clone(&data.inner),
                instance: Arc::clone(&instance),
            },
        );
        let mut inner = locked(&data.inner);
        // A text input made while its client has the focus is told so, as a
        // keyboard made then is.
        if let Some(focus) = &inner.focus
            && focus.id().same_client_as(&input.id())
        {
            input.enter(focus);
            locked(&instance).entered = Some(focus.clone());
        }
        inner.inputs.push((input, instance, ticket));
        taken
    }
}

impl<D> Dispatch<ZwpTextInputV3, TextInputData, D> for TextInputState
where
    D: Dispatch<ZwpTextInputV3, TextInputData> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        input: &ZwpTextInputV3,
        request: zwp_text_input_v3::Request,
        data: &TextInputData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let mut instance = locked(&data.instance);
        // Off any surface, a request is passed over, as the protocol says.
        if instance.entered.is_none() {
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
            zwp_text_input_v3::Request::SetContentType { hint, purpose } => {
                instance.pending.hint = ContentHint::from_bits_retain(u32::from(hint));
                instance.pending.purpose = purpose;
            }
            zwp_text_input_v3::Request::Commit => {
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
            }
            // What only an input method reads, and the destructor: the
            // instance is forgotten below.
            zwp_text_input_v3::Request::SetSurroundingText { .. }
            | zwp_text_input_v3::Request::SetTextChangeCause { .. }
            | zwp_text_input_v3::Request::SetCursorRectangle { .. }
            | zwp_text_input_v3::Request::Destroy => {}
        }
    }

    fn destroyed(_state: &mut D, _client: ClientId, input: &ZwpTextInputV3, data: &TextInputData) {
        locked(&data.inner)
            .inputs
            .retain(|(held, _, _)| held.id() != input.id());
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
    use atomos_wayland_protocols::text_input::server::zwp_text_input_v3::{
        ContentHint, ContentPurpose,
    };
    use atomos_wayland_server::protocol::WEnum;

    use super::TextState;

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
}
