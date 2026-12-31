// SPDX-License-Identifier: GPL-3.0-or-later

//! The protected surfaces (`atomos_protected_surface_v1`, roadmap M22.491):
//! who may mark a surface -- a client with a password or a PIN field
//! enabled where its window has the keyboard, or one of the desktop's
//! security roles, and no other (the user interface library's design,
//! section 12 A10) --, a mark refused told to its client and said once of
//! it, and when a mark applies: with the commit of its surface, a
//! synchronised subsurface's with its parent's, until a commit clears it.
//! What every capture then leaves out is held in `capture.rs`, by
//! pictures through every capture path.

mod common;

use std::ptr;

use atomos_compositor::capture::{self, Shown};
use atomos_compositor::desktop::Drawn;
use atomos_compositor::scene::Content;
use atomos_journal::Priority;
use atomos_journal::message::Message;
use atomos_journal::message::compositor::{
    COMPOSITOR_PROTECTION_GRANTED, COMPOSITOR_PROTECTION_REFUSED,
};
use atomos_wayland_protocols::atomos_protected_surface::client::atomos_protected_surface_v1::AtomosProtectedSurfaceV1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::text_input::client::zwp_text_input_v3::{
    ContentHint, ContentPurpose, ZwpTextInputV3,
};
use atomos_wayland_server::Resource as _;
use proptest::prelude::*;
use wayland_client::protocol::wl_subcompositor::WlSubcompositor;
use wayland_client::protocol::wl_subsurface::WlSubsurface;
use wayland_client::protocol::wl_surface::WlSurface;

use common::captures::SCREEN;
use common::desktop::held;
use common::protected::refused_line;
use common::world::{Window, World, drawn, id};

/// The colours, ARGB.
const RED: u32 = 0xffff_0000;
const BLUE: u32 = 0xff00_00ff;

/// A window of the client with the keyboard and a field of it, as a
/// toolkit lays a field out: a subsurface the mark is asked for.
struct FieldWindow {
    /// The window, 200 x 160 in red.
    window: Window,
    /// The field, a subsurface of the window: 40 x 40 in blue at its 10,
    /// 10, desynchronised.
    field: WlSurface,
    /// Its role.
    role: WlSubsurface,
    /// The client's text input, enabled on the window where `purpose`
    /// named one.
    input: Option<ZwpTextInputV3>,
}

/// A window of `world`'s client shown with the keyboard and a field on it,
/// a text input enabled on the window as a field of `purpose` where it
/// names one.
fn shown(world: &mut World, purpose: Option<ContentPurpose>) -> FieldWindow {
    let (seat, keyboard, pointer) = world.seat();
    let window = world.shown(200, 160, RED);
    let input = purpose.map(|purpose| world.enabled_field(&seat, &window.surface, purpose));
    let (field, role) = world.subsurface(&window.surface, 10, 10);
    world.committed(&field, 40, 40, BLUE);
    drawn(world, &window.surface);
    std::mem::forget((seat, keyboard, pointer));
    FieldWindow {
        window,
        field,
        role,
        input,
    }
}

/// Whether a capture of the screen in the frame `world` showed last draws
/// `surface` ([`captured_in`]).
fn captured(world: &World, surface: &WlSurface) -> bool {
    captured_in(world, surface, &Shown::Screen)
}

/// Whether a capture of what `shown` names, in the frame `world` showed
/// last, draws `surface`, a surface of its client the person sees: its
/// texture, which the frame draws, is among the elements every capture --
/// a screenshot's and a cast's -- draws by (`capture::elements`), the
/// pointer asked for too.
fn captured_in(world: &World, surface: &WlSurface, shown: &Shown) -> bool {
    let desktop = world.session.desktop();
    let wanted = id(surface);
    let seen: Vec<_> = desktop
        .visible(SCREEN.area())
        .filter_map(|drawn| match drawn {
            Drawn::Texture {
                surface: Some(of),
                texture,
                ..
            } if of.protocol_id() == wanted => Some(ptr::from_ref(texture)),
            Drawn::Texture { .. } | Drawn::Fill { .. } => None,
        })
        .collect();
    assert_eq!(seen.len(), 1, "the person sees the surface");
    capture::elements(desktop, shown, &SCREEN, true)
        .as_slice()
        .iter()
        .any(|element| match element.content {
            Content::Texture { texture, .. } => seen.contains(&ptr::from_ref(texture)),
            Content::Fill(_) => false,
        })
}

/// How many refusals `protection`'s client heard of it.
fn refusals(world: &World, protection: &AtomosProtectedSurfaceV1) -> usize {
    let line = refused_line(protection);
    world
        .told
        .heard
        .iter()
        .filter(|heard| **heard == line)
        .count()
}

/// The lines of `message` said, each with its priority, of those
/// `world`'s session said until one of it opened with `opening`, after one
/// more mark of `protection` none of it is said again: said once of its
/// client.
fn said_once(
    world: &mut World,
    message: &Message,
    opening: &str,
    protection: &AtomosProtectedSurfaceV1,
) -> Vec<(Priority, String)> {
    let lines: Vec<(Priority, String)> = world
        .said_until(message, opening)
        .into_iter()
        .filter(|(_, name, _)| *name == message.name)
        .map(|(priority, _, line)| (priority, line))
        .collect();
    protection.mark();
    world.round_trip();
    let again = common::named(world.session.take_said());
    assert!(
        again.iter().all(|(_, name, _)| *name != message.name),
        "said again: {again:?}"
    );
    lines
}

/// Who asks for a mark in a row of the decision table below.
#[derive(Debug, Clone, Copy)]
enum Asker {
    /// A program of no role of the shell's.
    App,
    /// A part of the shell in this role.
    Role(ShellRole),
}

/// Verifies: REQ-COMPOSITOR-26. Technique: decision-table. Oracle: specification.
///
/// The design of the user interface library, section 12 A10: only a
/// surface with a password-purpose text input, or a program of a declared
/// security role, may mark itself protected; any other request is refused
/// and logged. Its conditions: who asks (an app; the launcher, a role of
/// the shell's but no security role; the lock screen and the login screen,
/// security roles), and the field enabled where the window has the
/// keyboard (none, a plain one, a password's, a PIN's). Each row's mark of
/// the window's field: granted, the field captured no more -- a security
/// role's is left out by its role already, and its grant told by no
/// refusal --, and said in the journal with its ground; or refused, the
/// refusal told at once, the field captured as before, and said in the
/// journal. Each is said naming the client, once of it: a second grant is
/// not said again, a second refusal is told and not said again. A clear is
/// granted to every row.
#[test]
fn a_mark_is_granted_to_a_password_or_pin_field_s_window_and_a_security_role_alone_and_a_refusal_said_once()
 {
    // The grant, and the ground the journal names, by the design's rule:
    // the security roles by their role, whatever the field; any other
    // asker by a password's or a PIN's field alone.
    let secret = |purpose: Option<ContentPurpose>| {
        matches!(
            purpose,
            Some(ContentPurpose::Password | ContentPurpose::Pin)
        )
    };
    let granted = |asker: Asker, purpose: Option<ContentPurpose>| match asker {
        Asker::Role(ShellRole::Lock) => Some("as the lock role"),
        Asker::Role(ShellRole::Greeter) => Some("as the greeter role"),
        Asker::Role(_) | Asker::App => secret(purpose).then_some("for its password or PIN field"),
    };
    for (asker, named) in [
        (Asker::App, "claimed=\"\""),
        (Asker::Role(ShellRole::Launcher), "role=launcher"),
        (
            Asker::Role(ShellRole::ClipboardHistory),
            "role=clipboard-history",
        ),
        (Asker::Role(ShellRole::Lock), "role=lock"),
        (Asker::Role(ShellRole::Greeter), "role=greeter"),
    ] {
        for purpose in [
            None,
            Some(ContentPurpose::Normal),
            Some(ContentPurpose::Password),
            Some(ContentPurpose::Pin),
        ] {
            decided(asker, named, purpose, granted(asker, purpose));
        }
    }
}

/// A row of the decision table above: `asker`, named `journal_name` in the
/// journal,
/// shows its window's field with a text input of `purpose`, marks it and
/// clears it; `ground` is the grant's reason the journal names, none where
/// the mark is refused.
fn decided(
    asker: Asker,
    journal_name: &str,
    purpose: Option<ContentPurpose>,
    ground: Option<&str>,
) {
    let case = format!("{asker:?} with {purpose:?}");
    let mut world = World::new(60_000);
    let mut guest = match asker {
        Asker::App => world.guest(),
        Asker::Role(role) => world.shell(role),
    };
    // A security role's surfaces are left out by its role whether
    // marked or not: its rows are told by the refusal alone.
    let by_role = matches!(asker, Asker::Role(role) if role.is_left_out_of_captures());
    world.as_guest(&mut guest, |world| {
        let shown = shown(world, purpose);
        assert_eq!(captured(world, &shown.field), !by_role, "{case}: before");
        let protection = world.protection(&shown.field);
        protection.mark();
        shown.field.commit();
        world.round_trip();
        let expected = ground.is_some();
        assert_eq!(
            refusals(world, &protection),
            usize::from(!expected),
            "{case}"
        );
        assert_eq!(
            captured(world, &shown.field),
            !expected && !by_role,
            "{case}: marked"
        );
        let request_said = format!(
            "{journal_name} asked to leave its wl_subsurface wl_surface@{} out of captures",
            id(&shown.field)
        );
        let (message, opening, priority) = match ground {
            // A grant at Notice (the coordinator's ruling on A10), a
            // refusal at Warning.
            Some(ground) => (
                &COMPOSITOR_PROTECTION_GRANTED,
                format!("{request_said} {ground}: granted"),
                Priority::Notice,
            ),
            None => (
                &COMPOSITOR_PROTECTION_REFUSED,
                format!("{request_said} with no"),
                Priority::Warning,
            ),
        };
        // Asked again: said no more; a refusal told again.
        let lines = said_once(world, message, &opening, &protection);
        assert_eq!(lines.len(), 1, "{case}: {lines:?}");
        assert_eq!(lines[0].0, priority, "{case}: {lines:?}");
        assert_eq!(
            refusals(world, &protection),
            usize::from(!expected) * 2,
            "{case}"
        );
        // A clear is granted to every row, and captures the field.
        protection.clear();
        shown.field.commit();
        world.round_trip();
        assert_eq!(
            refusals(world, &protection),
            usize::from(!expected) * 2,
            "{case}"
        );
        assert_eq!(captured(world, &shown.field), !by_role, "{case}: cleared");
        std::mem::forget((shown, protection));
    });
    std::mem::forget(guest);
}

/// Verifies: REQ-COMPOSITOR-26. Technique: partition. Oracle: specification.
///
/// The mark is granted for the tree that has the keyboard alone: a client
/// whose password field is enabled on one of its windows may not mark a
/// surface of another of its windows, which has not the keyboard -- the
/// refusal told and the surface captured --, and may mark the one with the
/// keyboard.
#[test]
fn a_password_field_grants_the_mark_on_its_own_window_alone() {
    let mut world = World::new(60_000);
    let other = world.shown(100, 80, BLUE);
    let shown = shown(&mut world, Some(ContentPurpose::Password));
    let (layer, layer_role) = world.subsurface(&other.surface, 5, 5);
    world.committed(&layer, 10, 10, RED);
    drawn(&mut world, &other.surface);
    let protection = world.protection(&layer);
    protection.mark();
    layer.commit();
    world.round_trip();
    assert_eq!(refusals(&world, &protection), 1);
    assert!(captured(&world, &layer));
    let granted = world.protection(&shown.field);
    world.marked(&shown.field, &granted);
    assert!(!captured(&world, &shown.field));
    std::mem::forget((other, shown, layer, layer_role, protection, granted));
}

/// Verifies: REQ-COMPOSITOR-8, REQ-COMPOSITOR-25. Technique: partition.
/// Oracle: specification.
///
/// A screen cast is a capture (the coordinator's ruling of 2027-01-01 on
/// the join of the casts and the protected surfaces): every cast draws by
/// `capture::elements`, whose one predicate, `capture::leaves_out`, holds
/// the mark. Its partitions: a cast of the window, and of the screen -- an
/// output's or an area's. A marked password field is out of both while
/// its window is in both; its mark cleared, it is in both again.
#[test]
fn a_protected_surface_is_out_of_every_cast() {
    let mut world = World::new(60_000);
    let shown = shown(&mut world, Some(ContentPurpose::Password));
    let window = held(&world, &shown.window).toplevel.wl_surface().id();
    let casts = [Shown::Window(window), Shown::Screen];
    let protection = world.protection(&shown.field);
    world.marked(&shown.field, &protection);
    for cast in &casts {
        assert!(!captured_in(&world, &shown.field, cast), "{cast:?}: marked");
        assert!(
            captured_in(&world, &shown.window.surface, cast),
            "{cast:?}: its window"
        );
    }
    protection.clear();
    shown.field.commit();
    world.round_trip();
    for cast in &casts {
        assert!(captured_in(&world, &shown.field, cast), "{cast:?}: cleared");
    }
    assert_eq!(refusals(&world, &protection), 0);
    std::mem::forget((shown, protection));
}

/// `surface`, its `wl_subsurface` destroyed before, made a subsurface of
/// `parent` again at its 10, 10, desynchronised, and drawn there with its
/// parent's next commit, 40 x 40 in blue.
fn rejoined(world: &mut World, surface: &WlSurface, parent: &WlSurface) -> WlSubsurface {
    let subcompositor: WlSubcompositor = world.bind("wl_subcompositor", 1);
    let role = subcompositor.get_subsurface(surface, parent, &world.handle(), ());
    role.set_position(10, 10);
    role.set_desync();
    world.committed(surface, 40, 40, BLUE);
    drawn(world, parent);
    role
}

/// Verifies: REQ-COMPOSITOR-26. Technique: state-transition. Oracle:
/// specification.
///
/// The coordinator's ruling on the design's review, section 12 A10
/// (2026-12-31): a mark is the tree's it was granted in, and is cleared
/// when the marked surface leaves that tree. A marked field whose
/// `wl_subsurface` is destroyed loses its mark: made a subsurface of its
/// window again, it is captured, its own commit applying no mark; marked
/// anew there -- the window has the keyboard and its password field -- it
/// is left out again; its `wl_subsurface` destroyed again and made a
/// subsurface of another window of its client, which has not the
/// keyboard, it is captured. States: marked, its tree left, back in its
/// window, marked anew, its tree left again, in the other window.
#[test]
fn a_mark_is_cleared_as_its_surface_leaves_the_tree_it_was_granted_in() {
    let mut world = World::new(60_000);
    let other = world.shown(100, 80, BLUE);
    let shown = shown(&mut world, Some(ContentPurpose::Password));
    let field = &shown.field;
    let protection = world.protection(field);
    world.marked(field, &protection);
    assert!(!captured(&world, field), "marked");
    shown.role.destroy();
    let back = rejoined(&mut world, field, &shown.window.surface);
    assert!(captured(&world, field), "back in its window");
    world.marked(field, &protection);
    assert!(!captured(&world, field), "marked anew");
    back.destroy();
    let there = rejoined(&mut world, field, &other.surface);
    assert!(captured(&world, field), "in the other window");
    assert_eq!(refusals(&world, &protection), 0);
    std::mem::forget((other, shown, protection, there));
}

/// Verifies: REQ-COMPOSITOR-25. Technique: state-transition. Oracle: specification.
///
/// The mark is the surface's double-buffered state: a mark and a clear
/// apply with the surface's commit, not before; destroying the object
/// clears the mark with the next commit; a synchronised subsurface's mark
/// applies with its parent's commit. And the reason is asked for when the
/// mark is: a mark granted stays after the field is disabled and the
/// keyboard has gone to another window. States: the field captured, a
/// mark asked, committed, a clear asked, committed, marked again, the
/// object destroyed, committed, the field synchronised and marked, its
/// commit, its window's commit, the field disabled, the keyboard on
/// another window.
#[test]
fn a_mark_applies_with_its_commit_and_stays_until_a_commit_clears_it() {
    let mut world = World::new(60_000);
    let shown = shown(&mut world, Some(ContentPurpose::Password));
    let field = &shown.field;
    let protection = world.protection(field);
    protection.mark();
    world.round_trip();
    assert!(captured(&world, field), "asked, not committed");
    field.commit();
    world.round_trip();
    assert!(!captured(&world, field), "committed");
    protection.clear();
    world.round_trip();
    assert!(!captured(&world, field), "a clear asked, not committed");
    field.commit();
    world.round_trip();
    assert!(captured(&world, field), "cleared");
    world.marked(field, &protection);
    protection.destroy();
    world.round_trip();
    assert!(!captured(&world, field), "the object gone, not committed");
    field.commit();
    world.round_trip();
    assert!(captured(&world, field), "the object gone");
    // Synchronised: its commit waits for its window's.
    let protection = world.protection(field);
    shown.role.set_sync();
    protection.mark();
    field.commit();
    world.round_trip();
    assert!(captured(&world, field), "synchronised, its own commit");
    shown.window.surface.commit();
    world.round_trip();
    assert!(!captured(&world, field), "its window's commit");
    // The reason asked once: the field disabled, the keyboard elsewhere.
    let input = shown.input.as_ref().expect("the field");
    input.disable();
    input.commit();
    world.round_trip();
    assert!(!captured(&world, field), "the field disabled");
    let other = world.shown(60, 40, BLUE);
    world.launch(&other.surface);
    let left = format!("text leave {}", id(&shown.window.surface));
    world.until(|told| told.heard.contains(&left), "the keyboard gone");
    world.round_trip();
    assert!(!captured(&world, field), "the keyboard elsewhere");
    assert_eq!(refusals(&world, &protection), 0);
    std::mem::forget((shown, protection, other));
}

/// One step of a client with its protected field, in the tests below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkStep {
    /// The field marked.
    Mark,
    /// The mark cleared.
    Clear,
    /// The field's surface committed.
    CommitField,
    /// The window's surface committed: a synchronised field's commits
    /// waiting for it apply.
    CommitWindow,
    /// The text input set to a password's field and committed.
    Secret,
    /// The text input set to a plain field and committed.
    Plain,
}

impl MarkStep {
    /// Every step, in the order of the enumeration.
    const ALL: [Self; 6] = [
        Self::Mark,
        Self::Clear,
        Self::CommitField,
        Self::CommitWindow,
        Self::Secret,
        Self::Plain,
    ];
}

/// What the tests' model holds: the field's mark pending, waiting for
/// the window in a synchronised subsurface's cache and applied, whether the
/// text input takes a secret, and how many marks were refused.
#[derive(Debug, Default)]
struct Model {
    pending: bool,
    cached: Option<bool>,
    applied: bool,
    plain: bool,
    refused: usize,
}

impl Model {
    /// `step` applied to the model of a field synchronised or not.
    fn take(&mut self, step: MarkStep, synchronised: bool) {
        match step {
            MarkStep::Mark if self.plain => self.refused += 1,
            MarkStep::Mark => self.pending = true,
            MarkStep::Clear => self.pending = false,
            MarkStep::CommitField if synchronised => self.cached = Some(self.pending),
            MarkStep::CommitField => self.applied = self.pending,
            MarkStep::CommitWindow => {
                if let Some(cached) = self.cached.take() {
                    self.applied = cached;
                }
            }
            MarkStep::Secret => self.plain = false,
            MarkStep::Plain => self.plain = true,
        }
    }
}

/// A password's field of a window, synchronised or not, stepped through
/// `steps`, a round trip each: after every step a capture leaves the field
/// out exactly where the model of double-buffered state -- a pending mark,
/// a synchronised subsurface's cache, the state applied -- says the mark
/// applied, and every mark asked while the field is plain is refused, the
/// state unchanged.
fn held_to_the_model(synchronised: bool, steps: &[MarkStep]) {
    let mut world = World::new(60_000);
    let shown = shown(&mut world, Some(ContentPurpose::Password));
    if synchronised {
        shown.role.set_sync();
    }
    let input = shown.input.as_ref().expect("the field");
    let protection = world.protection(&shown.field);
    let mut model = Model::default();
    for (index, step) in steps.iter().enumerate() {
        match step {
            MarkStep::Mark => protection.mark(),
            MarkStep::Clear => protection.clear(),
            MarkStep::CommitField => shown.field.commit(),
            MarkStep::CommitWindow => shown.window.surface.commit(),
            MarkStep::Secret | MarkStep::Plain => {
                let purpose = if matches!(step, MarkStep::Secret) {
                    ContentPurpose::Password
                } else {
                    ContentPurpose::Normal
                };
                input.set_content_type(ContentHint::NONE, purpose);
                input.commit();
            }
        }
        model.take(*step, synchronised);
        world.round_trip();
        let at = format!("step {index} of {steps:?}, synchronised {synchronised}");
        assert_eq!(captured(&world, &shown.field), !model.applied, "{at}");
        assert_eq!(refusals(&world, &protection), model.refused, "{at}");
    }
    std::mem::forget((shown, protection));
}

/// Every step after every step, each ordered pair once: the de Bruijn
/// sequence of the steps of order 2 -- the Lyndon words of one and two
/// steps in their order, joined -- its first step again at its end, so that
/// the pair closing its cycle is in it too.
fn every_pair() -> Vec<MarkStep> {
    let count = MarkStep::ALL.len();
    let mut indices = Vec::new();
    for first in 0..count {
        indices.push(first);
        for second in first + 1..count {
            indices.extend([first, second]);
        }
    }
    indices.push(0);
    indices
        .into_iter()
        .map(|index| MarkStep::ALL[index])
        .collect()
}

/// Verifies: REQ-COMPOSITOR-25, REQ-COMPOSITOR-26. Technique:
/// state-transition, every pair of transitions (de Bruijn of order 2).
/// Oracle: model.
///
/// As the property below holds over sequences drawn at random, every step
/// after every other -- and after itself -- in one sequence, of a field
/// synchronised and of one not: after every step a capture leaves the
/// field out exactly where the model says the mark applied, and every mark
/// asked while the field is plain is refused.
#[test]
fn every_step_after_every_step_leaves_the_field_out_exactly_where_the_mark_applied() {
    let steps = every_pair();
    let pairs: std::collections::BTreeSet<(usize, usize)> = steps
        .windows(2)
        .map(|pair| {
            let index = |step| MarkStep::ALL.iter().position(|of| *of == step);
            (
                index(pair[0]).expect("a step"),
                index(pair[1]).expect("a step"),
            )
        })
        .collect();
    assert_eq!(
        pairs.len(),
        MarkStep::ALL.len() * MarkStep::ALL.len(),
        "{steps:?}"
    );
    assert_eq!(steps.len(), pairs.len() + 1, "each pair once");
    for synchronised in [false, true] {
        held_to_the_model(synchronised, &steps);
    }
}

proptest! {
    // Each case builds a whole session, a window, its field and its text
    // input, each drawn and pumped, and steps it through a round trip
    // each: 12 keep it among the window tests' durations.
    #![proptest_config(atomos_testkit::properties::with_cases(12))]

    /// Verifies: REQ-COMPOSITOR-25, REQ-COMPOSITOR-26. Technique: property.
    /// Oracle: model.
    ///
    /// Over sequences of marks and clears, the field's and its window's
    /// commits and the text input turned plain and back, of a field
    /// synchronised or not, held to the model ([`held_to_the_model`]).
    #[test]
    fn a_capture_leaves_the_field_out_exactly_where_the_mark_applied(
        synchronised in any::<bool>(),
        steps in prop::collection::vec(
            prop::sample::select(MarkStep::ALL.to_vec()),
            1..12,
        ),
    ) {
        held_to_the_model(synchronised, &steps);
    }
}
