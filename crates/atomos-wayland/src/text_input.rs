// SPDX-License-Identifier: Apache-2.0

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
//!   panel performs an action, and sends the `action` event, and there is
//!   none (no screen keyboard in 1.0, D-20261227-2253-8).
//! - **The input panel's show and hide** are hints a compositor may pass
//!   over, the protocol says, and are passed over: there is no panel to
//!   show.
//! - **The cursor rectangle, the language and the preedit's hints** are an
//!   input method's to read or say, and so are taken and kept nowhere, nor
//!   sent; a client shows no preedit, as none is sent.
//! - **The content hints `on_screen_input_provided`, `no_emoji` and
//!   `preedit_shown`** are kept with the others.
//!
//! The protocol's code is generated at version 2 (its pin's `version`), so
//! a version 3 of the XML adds no request this module would leave
//! unanswered.
//!
//! **A client makes at most [`quota::TEXT_INPUTS`] text inputs**, each
//! told of every move of the focus.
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
    self, Action, ContentHint, ContentPurpose, ZwpTextInputV3,
};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::protocol::WEnum;
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId};

use crate::compositor::exhausted;
use crate::locking::locked;
use crate::quota;

/// The version of `zwp_text_input_manager_v3` and `zwp_text_input_v3`
/// served: 2, the newest (the module's documentation says what of it is
/// kept, and what passed over).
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
            // The input panel's show and hide, hints the protocol lets a
            // compositor pass over: there is no panel (the module's
            // documentation). What only an input method reads, and the
            // destructor: the instance is forgotten below.
            zwp_text_input_v3::Request::ShowInputPanel
            | zwp_text_input_v3::Request::HideInputPanel
            | zwp_text_input_v3::Request::SetSurroundingText { .. }
            | zwp_text_input_v3::Request::SetTextChangeCause { .. }
            | zwp_text_input_v3::Request::SetCursorRectangle { .. }
            | zwp_text_input_v3::Request::Destroy => {}
        }
    }

    fn destroyed(_state: &mut D, _client: ClientId, input: &ZwpTextInputV3, data: &TextInputData) {
        locked(&data.inner)
            .inputs
            .retain(|(held, _)| held.id() != input.id());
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
        Action, ContentHint, ContentPurpose,
    };
    use atomos_wayland_server::protocol::WEnum;

    use super::{ActionRefused, TextState, available_actions};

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
        //! Whatever a client offers, an action list is taken exactly as
        //! version 2 allows.

        use atomos_wayland_protocols::text_input::server::zwp_text_input_v3::Action;
        use proptest::prelude::*;

        use crate::text_input::available_actions;

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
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
