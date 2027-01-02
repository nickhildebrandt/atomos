// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! `xdg_activation_v1`: one client hands another the right to be shown
//! (xdg-activation-v1, staging, version 1).
//!
//! The dock launching an app, a chat client opening a link in the browser,
//! a notification's button raising its app: each time, the client the
//! person acted in asks the compositor for a token
//! (`get_activation_token`), says what it knows of the action -- the
//! serial and seat of the click, the app it launches, its own surface --
//! and commits; the compositor answers with the token (`done`). The token
//! travels to the other client, through `XDG_ACTIVATION_TOKEN` in its
//! environment or over D-Bus, which hands it back with the surface to show
//! (`activate`). The compositor decides twice:
//!
//! - **when a token is asked for** ([`ActivationHandler::token_requested`]):
//!   whether the action is one it believes -- a serial of a recent input
//!   event of the focused client, or a client of the shell's. A token
//!   refused is still answered, with a token that was never held, as the
//!   protocol says: a client cannot tell a refusal from a token, so it
//!   cannot probe the compositor's policy;
//! - **when a token is used** ([`ActivationHandler::activation_requested`]):
//!   what it does with the surface, told what the token was made for.
//!
//! A token is 128 bits from the one place atomos draws randomness (Q-204),
//! written as 32 lowercase hexadecimal digits ([`Token`]), so that no client
//! guesses another's. It is used once, and lives [`TOKEN_LIFETIME_US`] at
//! most. A token outlives the object it was asked for by and its client,
//! as the protocol says: a launcher may end before its app starts. So the
//! tokens held are counted against what asked for them as the connections
//! are ([`Holder`]): a process -- however many connections it asks
//! through, one after another or at once --, a sandboxed app's instance,
//! a role of the shell's. Each holds at most
//! [`quota::ACTIVATION_TOKENS_PER_PROCESS`], past which its own oldest is
//! forgotten; the apps together hold at most [`quota::ACTIVATION_TOKENS`]
//! less [`quota::ROLE_ACTIVATION_TOKENS`], the shell's roles and the
//! compositor all of [`quota::ACTIVATION_TOKENS`]. At its share, an asker
//! forgets its own oldest, or, holding none, is refused -- answered with a
//! token never held. So a process asking without end ends its own tokens'
//! lives early and never another's, and the shell's launches are in front
//! whatever the apps ask. A token held holds its tickets of these counts
//! ([`quota::Count`]), given back as it is used, forgotten or too old.
//!
//! The compositor makes tokens of its own too ([`ActivationState::mint`]),
//! for what it launches itself. Time is the compositor's: every check of a
//! token's age reads [`ActivationHandler::monotonic_us`], never a clock of
//! this module's.

use std::fmt;
use std::sync::Mutex;

use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::wayland::server::wl_seat::WlSeat;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_protocols::xdg_activation::server::xdg_activation_token_v1::{
    self, XdgActivationTokenV1,
};
use atomos_wayland_protocols::xdg_activation::server::xdg_activation_v1::{self, XdgActivationV1};
use atomos_wayland_server::{
    Client, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource, Taken,
};
use atomos_wayland_server::{ClientId, GlobalId, Ticket};

use crate::access::{Access, access_of, holder_of};
use crate::clients::connections::Holder;
use crate::locking::locked;
use crate::quota::{self, Count};
use crate::retained::{Kept, RetainedHandler, put};
use crate::serial::Serial;

/// The version of `xdg_activation_v1` served: 1, the only one.
pub const ACTIVATION_VERSION: u32 = 1;

/// How long a token may wait for its use, in microseconds: 30 seconds,
/// enough for an app started cold on a slow machine to show its window.
pub const TOKEN_LIFETIME_US: i64 = 30_000_000;

/// Bytes of a token's randomness.
const TOKEN_BYTES: usize = 16;

/// An activation token: 128 random bits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Token([u8; TOKEN_BYTES]);

impl Token {
    /// A token drawn from the machine's randomness; `None` where the
    /// machine produced none.
    fn drawn() -> Option<Self> {
        let mut bytes = [0u8; TOKEN_BYTES];
        atomos_cryptography::random::private(&mut bytes).ok()?;
        Some(Self(bytes))
    }

    /// The token `text` is, as a client hands it back: exactly 32
    /// lowercase hexadecimal digits, as a token is written. Anything else
    /// -- another length, a capital, a sign, a space -- is no token of this
    /// compositor's, so that one token has one text.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        atomos_hexadecimal::decode(text).ok().map(Self)
    }
}

/// A token is written as 32 lowercase hexadecimal digits.
impl fmt::Display for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
    }
}

/// Not the token itself: a log line or a panic message never carries one.
impl fmt::Debug for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Token(..)")
    }
}

/// What a token was made for: everything its client said before it
/// committed, who that client is, and when.
#[derive(Debug, Clone)]
pub struct TokenData {
    /// The serial of the input event the token was asked for, and its
    /// seat (`set_serial`).
    pub serial: Option<(Serial, WlSeat)>,
    /// The app the token is for (`set_app_id`); an id longer than
    /// [`quota::APP_ID_BYTES`] names no app, and is not kept.
    pub app_id: Option<String>,
    /// The surface the action was taken in (`set_surface`).
    pub surface: Option<WlSurface>,
    /// Who asked: the client's access, or the compositor's chosen one for
    /// a token it made itself.
    pub access: Access,
    /// The client that asked; `None` for a token the compositor made.
    pub client: Option<ClientId>,
    /// What the client's connection counts against, which its tokens are
    /// counted against too; `None` for a token the compositor made.
    pub holder: Option<Holder>,
    /// When the token was made, on the compositor's monotonic clock, in
    /// microseconds.
    pub created_us: i64,
    /// How many presses of the person's -- keys, buttons and gestures begun,
    /// whatever they reached -- the compositor had counted when the token
    /// was made ([`ActivationHandler::inputs`]): the
    /// compositor can tell a token used before the person's next act from
    /// one used after it.
    pub inputs: u64,
}

/// The `xdg_activation_v1` global and the tokens held.
#[derive(Debug)]
pub struct ActivationState {
    global: GlobalId,
    /// The tokens not yet used, oldest first, each with its tickets.
    tokens: Vec<(Token, TokenData, Tickets)>,
    /// The tokens each asker holds, against
    /// [`quota::ACTIVATION_TOKENS_PER_PROCESS`]: the compositor's own
    /// counted as one asker's, of none.
    of_asker: Count<Option<Holder>>,
    /// The tokens the apps hold together, against
    /// [`quota::ACTIVATION_TOKENS`] less [`quota::ROLE_ACTIVATION_TOKENS`].
    of_apps: Count<()>,
    /// The tokens held together, against [`quota::ACTIVATION_TOKENS`].
    of_all: Count<()>,
}

/// A token's places in the counts of the tokens held: its asker's, all
/// tokens', and the apps' where an app asked for it.
#[derive(Debug)]
struct Tickets {
    /// Held for their drop alone.
    _counted: (Ticket<Option<Holder>>, Ticket<()>, Option<Ticket<()>>),
}

impl ActivationState {
    /// The global, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<XdgActivationV1, ()> + 'static,
    {
        Self {
            global: display.create_global::<D, XdgActivationV1, ()>(ACTIVATION_VERSION, ()),
            tokens: Vec::new(),
            of_asker: Count::new(
                quota::ACTIVATION_TOKENS_PER_PROCESS,
                "activation tokens of one process, app or role",
            ),
            of_apps: Count::new(
                quota::ACTIVATION_TOKENS - quota::ROLE_ACTIVATION_TOKENS,
                "activation tokens of the apps together",
            ),
            of_all: Count::new(quota::ACTIVATION_TOKENS, "activation tokens"),
        }
    }

    /// The global.
    #[must_use]
    pub fn global(&self) -> GlobalId {
        self.global.clone()
    }

    /// How many tokens are held, not yet used, at `now_us`.
    #[must_use]
    pub fn held(&self, now_us: i64) -> usize {
        self.tokens
            .iter()
            .filter(|(_, data, _)| is_fresh(data, now_us))
            .count()
    }

    /// A token for `data`, held from now on until it is used or too old,
    /// written as a client is handed it; `None` where the machine produced
    /// no randomness. What the compositor launches itself is handed one. A
    /// token past its asker's share ([`Holder`]) ends the asker's own
    /// oldest, or where it holds none, is refused: written as any other,
    /// but never held, as a client is answered whose action the compositor
    /// does not believe.
    pub fn mint(&mut self, data: TokenData) -> Option<String> {
        let token = Token::drawn()?;
        let now_us = data.created_us;
        self.tokens.retain(|(_, held, _)| is_fresh(held, now_us));
        let asker = data.holder.clone();
        // Short of room in a count, its own oldest, never another's, gives
        // back a place in each; with none, it is refused.
        let tickets = self.tickets(asker.as_ref()).or_else(|| {
            let oldest = self
                .tokens
                .iter()
                .position(|(_, held, _)| held.holder == asker)?;
            self.tokens.remove(oldest);
            self.tickets(asker.as_ref())
        });
        let Some(tickets) = tickets else {
            return Some(token.to_string());
        };
        self.tokens.push((token, data, tickets));
        Some(token.to_string())
    }

    /// A token's tickets for `asker`, where each count has room: the apps'
    /// tokens stop short of the shell's reserve; the shell's roles and the
    /// compositor itself may take all.
    fn tickets(&self, asker: Option<&Holder>) -> Option<Tickets> {
        let own = self.of_asker.take(&asker.cloned())?;
        let all = self.of_all.take(&())?;
        let is_shells = asker.is_none_or(Holder::is_role);
        let apps = if is_shells {
            None
        } else {
            Some(self.of_apps.take(&())?)
        };
        Some(Tickets {
            _counted: (own, all, apps),
        })
    }

    /// What `token` was made for, where it is held and not too old at
    /// `now_us`; it is used up.
    pub fn take(&mut self, token: &str, now_us: i64) -> Option<TokenData> {
        let token = Token::read(token)?;
        let index = self.tokens.iter().position(|(held, _, _)| *held == token)?;
        let (_, data, _) = self.tokens.remove(index);
        is_fresh(&data, now_us).then_some(data)
    }
}

/// Whether a token made with `data` may still be used at `now_us`.
const fn is_fresh(data: &TokenData, now_us: i64) -> bool {
    now_us.saturating_sub(data.created_us) <= TOKEN_LIFETIME_US
}

/// What the compositor is told by xdg-activation.
pub trait ActivationHandler {
    /// The module's state.
    fn activation_state(&mut self) -> &mut ActivationState;

    /// The compositor's monotonic clock, in microseconds: what a token's
    /// age is read against.
    fn monotonic_us(&self) -> i64;

    /// How many presses of the person's -- keys, buttons and gestures
    /// begun, whatever they reached -- the compositor has counted so far: a
    /// token made is stamped with it ([`TokenData::inputs`]).
    fn inputs(&self) -> u64;

    /// A client committed a token's request: whether the compositor
    /// believes the action it names. A token refused is answered with one
    /// that is never held.
    fn token_requested(&mut self, data: &TokenData) -> bool;

    /// A client handed back a token held and not too old, with the
    /// surface it asks to be shown; the token is used up.
    fn activation_requested(&mut self, data: TokenData, surface: WlSurface);
}

/// What an `xdg_activation_token_v1` carries: what its client said, until
/// it commits.
#[derive(Debug, Default)]
pub struct TokenRequest {
    inner: Mutex<Requested>,
}

/// What a token's request was told, and whether it was committed.
#[derive(Debug, Default)]
struct Requested {
    serial: Option<(Serial, WlSeat)>,
    /// The application id, counted against the client's
    /// [`quota::RETAINED_BYTES`] until the commit hands it to the token,
    /// whose count bounds it from then on
    /// ([`quota::ACTIVATION_TOKENS_PER_PROCESS`]).
    app_id: Option<Kept<String>>,
    surface: Option<WlSurface>,
    committed: bool,
}

impl<D> GlobalDispatch<XdgActivationV1, (), D> for ActivationState
where
    D: GlobalDispatch<XdgActivationV1, ()>
        + Dispatch<XdgActivationV1, ()>
        + Make<XdgActivationV1, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<XdgActivationV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<XdgActivationV1, (), D> for ActivationState
where
    D: Dispatch<XdgActivationV1, ()>
        + Dispatch<XdgActivationTokenV1, TokenRequest>
        + ActivationHandler
        + 'static,
{
    fn request(
        state: &mut D,
        _client: &Client,
        _activation: &XdgActivationV1,
        request: xdg_activation_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            xdg_activation_v1::Request::Activate { token, surface } => {
                let now_us = state.monotonic_us();
                // An unknown token is ignored, as the protocol allows.
                if let Some(data) = state.activation_state().take(token.as_str(), now_us) {
                    state.activation_requested(data, surface);
                }
            }
            // The tokens asked for through the object stay, as the protocol
            // says.
            xdg_activation_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<XdgActivationV1, (), D> for ActivationState
where
    D: Make<XdgActivationV1, ()> + Dispatch<XdgActivationTokenV1, TokenRequest> + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        _activation: &XdgActivationV1,
        making: xdg_activation_v1::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        match making {
            xdg_activation_v1::Making::GetActivationToken { id } => {
                data_init.init(id, TokenRequest::default()).1
            }
        }
    }
}

impl<D> Dispatch<XdgActivationTokenV1, TokenRequest, D> for ActivationState
where
    D: Dispatch<XdgActivationTokenV1, TokenRequest> + ActivationHandler + RetainedHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        token: &XdgActivationTokenV1,
        request: xdg_activation_token_v1::Request,
        data: &TokenRequest,
        handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let mut requested = locked(&data.inner);
        let is_destroy = !matches!(
            request,
            xdg_activation_token_v1::Request::SetSerial { .. }
                | xdg_activation_token_v1::Request::SetAppId { .. }
                | xdg_activation_token_v1::Request::SetSurface { .. }
                | xdg_activation_token_v1::Request::Commit
        );
        if requested.committed && !is_destroy {
            token.post_error(
                xdg_activation_token_v1::Error::AlreadyUsed,
                "a token's request was changed or committed after its commit",
            );
            return;
        }
        match request {
            xdg_activation_token_v1::Request::SetSerial { serial, seat } => {
                requested.serial = Some((Serial::from(serial), seat));
            }
            xdg_activation_token_v1::Request::SetAppId { app_id } => {
                let app_id =
                    (app_id.as_str().len() <= quota::APP_ID_BYTES).then(|| String::from(app_id));
                put(
                    state.retained(),
                    &mut requested.app_id,
                    client,
                    handle,
                    app_id,
                );
            }
            xdg_activation_token_v1::Request::SetSurface { surface } => {
                requested.surface = Some(surface);
            }
            xdg_activation_token_v1::Request::Commit => {
                requested.committed = true;
                let asked = TokenData {
                    serial: requested.serial.take(),
                    app_id: requested.app_id.take().map(Kept::release),
                    surface: requested.surface.take(),
                    access: access_of(client),
                    client: Some(client.id()),
                    holder: Some(holder_of(client)),
                    created_us: state.monotonic_us(),
                    inputs: state.inputs(),
                };
                drop(requested);
                let granted = state.token_requested(&asked);
                let answer = if granted {
                    state.activation_state().mint(asked)
                } else {
                    // A token never held: indistinguishable from one that
                    // is, and good for nothing.
                    Token::drawn().map(|token| token.to_string())
                };
                // Where the machine produced no randomness the client is
                // answered with no token at all, which reads as none; so
                // would it be for a token the wire could not carry, which
                // 32 hexadecimal digits never are. `done` is always sent.
                token.done(
                    answer
                        .and_then(|answer| WireString::new(&answer).ok())
                        .unwrap_or_default(),
                );
            }
            // A token handed out stays valid, as the protocol says.
            xdg_activation_token_v1::Request::Destroy => {}
        }
    }
}

/// Delegates xdg-activation's interfaces to [`ActivationState`] for the
/// compositor's state type `$state`.
#[macro_export]
macro_rules! delegate_activation {
    ($state:ty) => {
        atomos_wayland_server::delegate_global_dispatch!($state: [atomos_wayland_protocols::xdg_activation::server::xdg_activation_v1::XdgActivationV1: ()] => $crate::activation::ActivationState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::xdg_activation::server::xdg_activation_v1::XdgActivationV1: ()] => $crate::activation::ActivationState);
        atomos_wayland_server::delegate_make!($state: [atomos_wayland_protocols::xdg_activation::server::xdg_activation_v1::XdgActivationV1: ()] => $crate::activation::ActivationState);
        atomos_wayland_server::delegate_dispatch!($state: [atomos_wayland_protocols::xdg_activation::server::xdg_activation_token_v1::XdgActivationTokenV1: $crate::activation::TokenRequest] => $crate::activation::ActivationState);
    };
}

#[cfg(test)]
mod tests {
    use super::Token;

    #[test]
    fn a_token_is_written_as_32_lowercase_hexadecimal_digits_and_read_back() {
        let token = Token([
            0x00, 0x01, 0x7f, 0x80, 0xab, 0xcd, 0xef, 0xff, 9, 10, 11, 12, 13, 14, 15, 16,
        ]);
        let written = token.to_string();
        assert_eq!(written, "00017f80abcdefff090a0b0c0d0e0f10");
        assert_eq!(Token::read(&written), Some(token));
        assert_eq!(format!("{token:?}"), "Token(..)");
        let drawn = Token::drawn().expect("randomness");
        assert_ne!(Some(drawn), Token::drawn(), "two draws of 128 bits alike");
    }

    #[test]
    fn anything_but_32_lowercase_digits_is_no_token() {
        for text in [
            "",
            "00017f80abcdefff090a0b0c0d0e0f1",
            "00017f80abcdefff090a0b0c0d0e0f100",
            "00017F80ABCDEFFF090A0B0C0D0E0F10",
            "00017f80abcdefff090a0b0c0d0e0f1g",
            "+0017f80abcdefff090a0b0c0d0e0f10",
            " 0017f80abcdefff090a0b0c0d0e0f10",
            "\u{e9}017f80abcdefff090a0b0c0d0e0f1",
        ] {
            assert_eq!(Token::read(text), None, "{text:?}");
        }
    }

    mod properties {
        //! A token read is written as the very text it was read from, and
        //! every token written reads back as itself.

        use proptest::prelude::*;

        use super::super::Token;

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn a_token_reads_back_as_its_text(text in "\\PC{0,40}") {
                if let Some(token) = Token::read(&text) {
                    prop_assert_eq!(token.to_string(), text);
                }
            }

            #[test]
            fn every_token_written_reads_as_itself(bytes in any::<[u8; 16]>()) {
                let token = Token(bytes);
                prop_assert_eq!(Token::read(&token.to_string()), Some(token));
            }
        }
    }
}
