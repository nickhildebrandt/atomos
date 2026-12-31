// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! protected surface: a surface its client marks protected is left out of
//! every capture of the screen (`atomos_protected_surface_v1`, atomos's
//! own; the user interface library's design, decision 0393, section 2.3).
//!
//! A client makes the `atomos_protected_surface_v1` of a surface -- one at
//! most for each (`already_constructed`) -- and marks the surface with it,
//! or clears the mark. The mark is double-buffered state of the surface
//! ([`crate::compositor::SurfaceState::protected`]), applied by its commit
//! as the rest -- a synchronised subsurface's with its parent's -- and kept
//! until a commit clears it; destroying the object clears it at the next
//! commit, as `clear` would. A mark is the tree's it was granted in: a
//! surface that leaves that tree -- its `wl_subsurface` destroyed, or it or
//! a surface above it made a subsurface of another -- loses its mark, and
//! the surfaces under it theirs, the moment it leaves, whether the mark
//! applied or still waits for a commit ([`is_marked`]; the coordinator's
//! ruling on the design's review, section 12 A10). A request after the surface was destroyed is
//! `no_surface`. What the compositor reads is which surface a request
//! names, and nothing else (decision 0113's line: a flag, nothing parsed).
//!
//! **Who may mark** ([`ground`], the design's review, section 12 A10): a
//! client of a security role -- the trusted path's, the protected dialog,
//! the lock screen and the login screen ([`ShellRole::is_trusted`]) -- any
//! surface of its own; any other client a surface of a tree whose root has
//! the keyboard's focus, with a text input of the client enabled on it
//! whose content purpose, as its last commit said, is a password or a PIN
//! ([`TextState::is_secret`]), so that no program can hide itself from
//! captures without a secret to show. The reason is asked for when the
//! mark is, at its request, and not again while the surface stays in its
//! tree: a password field revealed keeps its mark after the focus moves
//! on. A mark granted, the compositor says so, with its ground
//! ([`ProtectedSurfaceHandler::mark_granted`]), so that a program that
//! hides itself is on the record. A mark refused
//! changes nothing of the surface's state; the client is told (`refused`)
//! and the compositor says it ([`ProtectedSurfaceHandler::mark_refused`]).
//! Clearing is always granted.
//!
//! **What it leaves out** is the compositor's to draw, by one predicate:
//! [`is_protected`] -- the surface or a surface above it in its tree of
//! subsurfaces is marked ([`is_marked`]) -- which the compositor's capture
//! asks of every surface it draws.

use atomos_wayland_protocols::atomos_protected_surface::server::atomos_protected_surface_manager_v1::{
    self, AtomosProtectedSurfaceManagerV1,
};
use atomos_wayland_protocols::atomos_protected_surface::server::atomos_protected_surface_v1::{
    self, AtomosProtectedSurfaceV1,
};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{
    Client, ClientId, DataInit, Dispatch, DisplayHandle, GlobalDispatch, Make, New, Resource,
    Taken,
};

use crate::access;
use crate::compositor::{is_alive, parent, root_of, with_inner};
use crate::text_input::TextState;

/// The version of `atomos_protected_surface_manager_v1` served: 1.
pub const PROTECTED_SURFACE_VERSION: u32 = 1;

/// Why a client may mark a surface protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ground {
    /// The client plays this security role, one of the trusted path's.
    SecurityRole(ShellRole),
    /// The surface's tree has the focus, with a password or a PIN field of
    /// the client's enabled on it.
    SecretField,
}

/// Why a client served in `role` (none for an app) may mark a surface whose
/// tree's root takes text in `field` -- the state of the client's text
/// input enabled there, where the root has the focus and one is: its role,
/// where it is a security role; else the field, where it takes a secret;
/// none otherwise, and the mark is refused.
#[must_use]
pub fn ground(role: Option<ShellRole>, field: Option<&TextState>) -> Option<Ground> {
    match role {
        Some(role) if role.is_trusted() => Some(Ground::SecurityRole(role)),
        _ => field
            .filter(|field| field.is_secret())
            .map(|_| Ground::SecretField),
    }
}

/// Whether `surface` is marked: its last commit applied a mark granted in
/// the tree it is still in. A mark of a tree it has left since applies no
/// more, nor ever again.
#[must_use]
pub fn is_marked(surface: &WlSurface) -> bool {
    with_inner(surface, |inner| {
        inner.current.protected == Some(inner.trees_left)
    })
    .unwrap_or(false)
}

/// Whether `surface` is left out of every capture as protected: it, or a
/// surface above it in its tree of subsurfaces, is marked ([`is_marked`]).
/// The tree's depth is bounded, so the walk is
/// ([`crate::quota::SUBSURFACE_DEPTH`]).
#[must_use]
pub fn is_protected(surface: &WlSurface) -> bool {
    let mut member = Some(surface.clone());
    while let Some(current) = member {
        if is_marked(&current) {
            return true;
        }
        member = parent(&current);
    }
    false
}

/// The compositor's part in the protocol.
pub trait ProtectedSurfaceHandler {
    /// The state of the text input of `surface`'s client that takes text
    /// where `surface` has the keyboard's focus, as its client committed it
    /// last; none where `surface` has not the focus or no text input of its
    /// client is enabled on it ([`crate::text_input::TextInputState::field_on`]).
    fn field_on(&self, surface: &WlSurface) -> Option<TextState>;

    /// `client`'s mark of `surface` was granted on `ground`, to apply with
    /// the surface's next commit: the compositor says so, once of each
    /// client's connection at most ([`access::SaidOnce::ProtectionGranted`]).
    fn mark_granted(&mut self, client: &Client, surface: &WlSurface, ground: Ground);

    /// `client`'s mark of `surface` was refused: the compositor says so,
    /// once of each client's connection at most, so that one refused again
    /// and again fills no journal ([`access::SaidOnce::ProtectionRefused`]).
    fn mark_refused(&mut self, client: &Client, surface: &WlSurface);
}

/// The `atomos_protected_surface_manager_v1` global's state: a global
/// lives until it is removed, which this one never is.
#[derive(Debug)]
pub struct ProtectedSurfaceState;

impl ProtectedSurfaceState {
    /// The global, made on `display`.
    #[must_use]
    pub fn new<D>(display: &DisplayHandle) -> Self
    where
        D: GlobalDispatch<AtomosProtectedSurfaceManagerV1, ()> + 'static,
    {
        let _global = display
            .create_global::<D, AtomosProtectedSurfaceManagerV1, ()>(PROTECTED_SURFACE_VERSION, ());
        Self
    }
}

/// What an `atomos_protected_surface_v1` carries: the surface it marks.
#[derive(Debug)]
pub struct ProtectedSurfaceData {
    surface: WlSurface,
}

impl<D> GlobalDispatch<AtomosProtectedSurfaceManagerV1, (), D> for ProtectedSurfaceState
where
    D: GlobalDispatch<AtomosProtectedSurfaceManagerV1, ()>
        + Dispatch<AtomosProtectedSurfaceManagerV1, ()>
        + Make<AtomosProtectedSurfaceManagerV1, ()>
        + 'static,
{
    fn bind(
        _state: &mut D,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<AtomosProtectedSurfaceManagerV1>,
        _global_data: &(),
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        data_init.init(resource, ()).1
    }
}

impl<D> Dispatch<AtomosProtectedSurfaceManagerV1, (), D> for ProtectedSurfaceState
where
    D: Dispatch<AtomosProtectedSurfaceManagerV1, ()> + 'static,
{
    fn request(
        _state: &mut D,
        _client: &Client,
        _manager: &AtomosProtectedSurfaceManagerV1,
        request: atomos_protected_surface_manager_v1::Request,
        _data: &(),
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        match request {
            // Destroy: the objects it made live on.
            atomos_protected_surface_manager_v1::Request::Destroy => {}
        }
    }
}

impl<D> Make<AtomosProtectedSurfaceManagerV1, (), D> for ProtectedSurfaceState
where
    D: Dispatch<AtomosProtectedSurfaceV1, ProtectedSurfaceData> + 'static,
{
    fn make(
        _state: &mut D,
        _client: &Client,
        manager: &AtomosProtectedSurfaceManagerV1,
        making: atomos_protected_surface_manager_v1::Making,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, D>,
    ) -> Taken {
        let atomos_protected_surface_manager_v1::Making::GetProtectedSurface { id, surface } =
            making;
        if with_inner(&surface, |inner| inner.protection.is_some()).unwrap_or(false) {
            return data_init.refuse_on(
                id,
                &manager.id(),
                atomos_protected_surface_manager_v1::Error::AlreadyConstructed,
                "the surface has a protection object already",
            );
        }
        let (protection, taken) = data_init.init(
            id,
            ProtectedSurfaceData {
                surface: surface.clone(),
            },
        );
        with_inner(&surface, |inner| inner.protection = Some(protection));
        taken
    }
}

impl<D> Dispatch<AtomosProtectedSurfaceV1, ProtectedSurfaceData, D> for ProtectedSurfaceState
where
    D: Dispatch<AtomosProtectedSurfaceV1, ProtectedSurfaceData> + ProtectedSurfaceHandler + 'static,
{
    fn request(
        state: &mut D,
        client: &Client,
        protection: &AtomosProtectedSurfaceV1,
        request: atomos_protected_surface_v1::Request,
        data: &ProtectedSurfaceData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, D>,
    ) {
        let marked = match request {
            atomos_protected_surface_v1::Request::Mark => true,
            atomos_protected_surface_v1::Request::Clear => false,
            // The destructor clears the mark as the object goes.
            atomos_protected_surface_v1::Request::Destroy => return,
        };
        if !is_alive(&data.surface) {
            protection.post_error(
                atomos_protected_surface_v1::Error::NoSurface,
                "the protection object's surface was destroyed",
            );
            return;
        }
        if marked {
            let field = state.field_on(&root_of(&data.surface));
            let Some(ground) = ground(access::role_of(client), field.as_ref()) else {
                protection.refused();
                state.mark_refused(client, &data.surface);
                return;
            };
            state.mark_granted(client, &data.surface, ground);
        }
        // Marked for the tree the surface is in now.
        with_inner(&data.surface, |inner| {
            inner.pending.protected = marked.then_some(inner.trees_left);
        });
    }

    fn destroyed(
        _state: &mut D,
        _client: ClientId,
        _protection: &AtomosProtectedSurfaceV1,
        data: &ProtectedSurfaceData,
    ) {
        // Captured again from the surface's next commit, as a clear would
        // have it.
        with_inner(&data.surface, |inner| {
            inner.protection = None;
            inner.pending.protected = None;
        });
    }
}

#[cfg(test)]
mod tests {
    use atomos_wayland_protocols::role::ShellRole;
    use atomos_wayland_protocols::text_input::server::zwp_text_input_v3::{
        ContentHint, ContentPurpose,
    };
    use atomos_wayland_server::protocol::WEnum;

    use super::{Ground, ground};
    use crate::text_input::TextState;

    /// A field enabled as `purpose`.
    fn field(purpose: ContentPurpose) -> TextState {
        TextState {
            enabled: true,
            hint: ContentHint::NONE,
            purpose: WEnum::Value(purpose),
            ..TextState::default()
        }
    }

    /// Verifies: REQ-COMPOSITOR-26. Technique: partition, of the roles by
    /// trust crossed with no field, a plain field and a secret one.
    /// Oracle: specification -- the user interface library's design,
    /// section 12 A10: only a surface with a password-purpose text input,
    /// or a program of a declared security role, may mark itself.
    #[test]
    fn a_security_role_or_a_secret_field_alone_grants_the_mark() {
        let secret = field(ContentPurpose::Password);
        let pin = field(ContentPurpose::Pin);
        let plain = field(ContentPurpose::Normal);
        for role in ShellRole::ALL {
            for given in [None, Some(&plain), Some(&secret)] {
                let expected = if role.is_trusted() {
                    Some(Ground::SecurityRole(role))
                } else {
                    given
                        .filter(|field| field.is_secret())
                        .map(|_| Ground::SecretField)
                };
                assert_eq!(ground(Some(role), given), expected, "{role:?} {given:?}");
            }
        }
        // The roles granted are exactly the trusted path's three.
        let granted: Vec<ShellRole> = ShellRole::ALL
            .into_iter()
            .filter(|role| ground(Some(*role), None).is_some())
            .collect();
        assert_eq!(
            granted,
            [ShellRole::Lock, ShellRole::Greeter, ShellRole::Prompt]
        );
        // An app: a secret field alone.
        assert_eq!(ground(None, None), None);
        assert_eq!(ground(None, Some(&plain)), None);
        assert_eq!(ground(None, Some(&secret)), Some(Ground::SecretField));
        assert_eq!(ground(None, Some(&pin)), Some(Ground::SecretField));
    }
}
