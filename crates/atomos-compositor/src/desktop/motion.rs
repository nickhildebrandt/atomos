// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The motions apps' layers run while the apps sleep (`atomos_motion_v1`,
//! the user interface library's design; decision 0393): a caret's blink,
//! a fade, a move, a pulse, each one of the desktop's own
//! (`atomos_motion::Motion`, decision 0257's table).
//!
//! A layer's motion is a pure function of the time since its start
//! (roadmap M22.6's rule for every animation): each frame draws the layer
//! and its subtree at the value the motion has at the frame's predicted
//! presentation ([`Desktop::motion_effect`]), its opacity multiplied or
//! its place displaced, so that the scene repaints the layer's damage
//! alone. A motion that starts at its first frame counts from the
//! presentation of the first frame drawn, with the layer something to
//! draw, on a monitor that shows its window: a buffer that frame or one
//! before it read. A layer's first buffer the turn of reads leaves waiting
//! ([`Desktop::grant_reads`]) starts its motion at the frame that reads
//! it, whole, and is not drawn before.
//!
//! **Frames only where the value changes.** Where a motion's value
//! changes from one moment to the next -- a fade under way -- it asks the
//! monitors that show it for their next frame, as the overview's passage
//! does ([`Desktop::moving_areas`]); where it stays -- the caret's shown and
//! hidden quarters, a fade over -- it asks for none, and wakes the
//! compositor once, at the time it changes next ([`Desktop::deadline`]),
//! for the frame that shows the change. Its end is told to the app at its
//! time, whether or not a person sees the layer then; nothing more is
//! woken for it after.
//!
//! **Only while it is seen** (the user interface library's review, A10):
//! a motion asks for frames and wakes the compositor only while a person
//! can see its window -- its window placed and a surface of it exposed at
//! the last frame, and the monitors lit -- so that no app keeps the
//! compositor drawing for a window nobody sees. Its value is a function of
//! time alone, so that seen again it is where it would have been. The
//! repeating motions a client may hold are bounded by the protocol
//! (`atomos_wayland::quota::REPEATING_MOTIONS`). The window decides, not
//! the layer -- a departure from A10, which named the layer's surface: a
//! layer at opacity 0, a caret in its hidden quarter, never counts as
//! exposed. A motion waiting for its first frame asks for one only while
//! its layer has something to draw.
//!
//! **Counted per monitor.** A monitor's frame counts as a motion frame
//! where a layer it shows drew at another value than its last frame there,
//! or where a stopped motion's window meets it.
//!
//! **Reduced motion** (decision 0257, R20.10): read at each frame, so that
//! a pulse that runs without end stops as the person asks for it.

use std::collections::HashMap;

use atomos_motion::{Motion, Property, Span};
use atomos_wayland::alpha_modifier;
use atomos_wayland::compositor::{parent, surface_tree};
use atomos_wayland::geometry::{Logical, Point, Rectangle};
use atomos_wayland::motion::{Running, Start};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::ObjectId;
use atomos_wayland_server::Resource;

use super::pointer::root_of;
use super::{Changed, Desktop, FrameTime, Placed, outputs};

/// A layer's motion as the compositor runs it.
#[derive(Debug)]
pub(super) struct Layer {
    /// The layer.
    surface: WlSurface,
    /// What its client asked.
    running: Running,
    /// When it starts, in microseconds of the screen's clock; `None` while
    /// it waits for its first frame.
    start_us: Option<i64>,
    /// Whether its end was told.
    ended: bool,
    /// What the last frame of each monitor that drew it showed of its
    /// motion, by the monitor's area: a frame that shows another counts as
    /// one drawn for a motion.
    drawn: Vec<(Rectangle<Logical>, Effect)>,
}

impl Layer {
    /// What its own motion does to it at `at_us` under `reduced`.
    fn effect(&self, at_us: i64, reduced: bool) -> Effect {
        let request = self.running.request;
        effect_of(
            request.motion,
            request.offset,
            self.elapsed_us(at_us),
            reduced,
        )
    }

    /// How far from its start `at_us` is.
    fn elapsed_us(&self, at_us: i64) -> Option<i64> {
        Some(at_us.saturating_sub(self.start_us?))
    }

    /// When its end is to be told, where it ends and was not told yet.
    fn end_us(&self) -> Option<i64> {
        if self.ended {
            return None;
        }
        Some(
            self.start_us?
                .saturating_add(self.running.request.motion.ends_us()?),
        )
    }
}

/// What the motions of a layer and the layers above it in its tree do to
/// it at a frame: the factor its opacity is drawn at, and how far it is
/// displaced.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Effect {
    /// The factor of its opacity, from 0 to 1.
    pub(super) opacity: f64,
    /// Its displacement, in logical pixels.
    pub(super) offset: Point<Logical>,
}

impl Effect {
    /// No motion's.
    pub(super) const NONE: Self = Self {
        opacity: 1.0,
        offset: Point::new(0, 0),
    };

    /// This effect within `outer`, a surface's above it: the opacities
    /// multiplied, the displacements added.
    fn within(self, outer: Self) -> Self {
        Self {
            opacity: self.opacity * outer.opacity,
            offset: self.offset.offset(outer.offset),
        }
    }

    /// The factor a surface is drawn at under this effect and the factor
    /// `multiplier` its client set (`wp_alpha_modifier_v1`).
    pub(super) fn factor(self, multiplier: u32) -> f32 {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "factors from 0 to 1; a float's precision is enough"
        )]
        let factor = (self.opacity * alpha_modifier::share(multiplier)) as f32;
        factor
    }
}

/// What the motions of `surface` and of the surfaces above it do to it:
/// `own` a member's own motion's effect, where it runs one, `parent` its
/// parent -- each member's once, from the surface to its root.
fn chained<S>(
    surface: S,
    parent: impl Fn(&S) -> Option<S>,
    own: impl Fn(&S) -> Option<Effect>,
) -> Effect {
    let mut effect = Effect::NONE;
    let mut current = Some(surface);
    while let Some(member) = current {
        effect = own(&member).map_or(effect, |own| effect.within(own));
        current = parent(&member);
    }
    effect
}

/// The motions of every layer, by its surface, and what the compositor
/// counted of them.
#[derive(Debug, Default)]
pub(super) struct Motions {
    layers: HashMap<ObjectId, Layer>,
    /// The time the loop was last woken for a motion: a change no later
    /// than it is due already, and wakes nothing again.
    woken_us: i64,
    /// The windows of layers whose motion stopped, until a frame of each
    /// monitor that shows one drew it as committed.
    stopped: Vec<Rectangle<Logical>>,
    /// Whether the loop was woken for a motion since it was last asked.
    woken: bool,
    /// The frame being drawn and the area of the monitor drawing it, from
    /// its time on until its reads are done: where the motions waiting for
    /// their first frame start ([`Desktop::start_motions`]).
    starting: Option<(FrameTime, Rectangle<Logical>)>,
}

/// The value `motion`, from `offset` where it moves, gives `elapsed_us`
/// after its start under `reduced`, as the effect on its layer: none
/// elapsed before its first frame, any time before its start, its start
/// value.
fn effect_of(
    motion: Motion,
    offset: Point<Logical>,
    elapsed_us: Option<i64>,
    reduced: bool,
) -> Effect {
    let value = motion.value(elapsed_us.unwrap_or(-1), reduced);
    match motion.property() {
        Property::Opacity => Effect {
            opacity: value,
            ..Effect::NONE
        },
        Property::Offset => {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "an offset within 8192 pixels times a share from 0 to 1"
            )]
            let part = |whole: i32| (f64::from(whole) * value).round() as i32;
            Effect {
                opacity: 1.0,
                offset: Point::new(part(offset.x), part(offset.y)),
            }
        }
    }
}

impl Desktop {
    /// `surface`'s motion from now on, as its commit applied it: one whose
    /// object was destroyed before the commit runs nothing.
    pub(super) fn apply_motion(&mut self, surface: &WlSurface, running: Running) {
        if !running.object.is_alive() {
            return;
        }
        let start_us = match running.request.start {
            Start::FirstFrame => None,
            Start::At(at_us) => Some(at_us),
        };
        self.motions.layers.insert(
            surface.id(),
            Layer {
                surface: surface.clone(),
                running,
                start_us,
                ended: false,
                drawn: Vec::new(),
            },
        );
        self.changed = self.changed.max(Changed::Pixels);
    }

    /// `surface`'s motion stopped, its object destroyed or the surface
    /// gone: the layer is drawn as it was committed from the next frame.
    pub(super) fn stop_motion(&mut self, surface: &ObjectId) {
        let windows = self.layer_windows();
        if let Some(layer) = self.motions.layers.remove(surface) {
            if let Some(window) = windows.get(&root_of(&layer.surface).id())
                && !self.motions.stopped.contains(window)
            {
                self.motions.stopped.push(*window);
            }
            self.changed = self.changed.max(Changed::Pixels);
        }
    }

    /// What the motions of `surface` and of the surfaces above it in its
    /// tree do to it at the frame being drawn.
    pub(super) fn motion_effect(&self, surface: &WlSurface) -> Effect {
        if self.motions.layers.is_empty() {
            return Effect::NONE;
        }
        let at_us = self.management.frame_us;
        let reduced = self.management.reduced_motion;
        chained(surface.clone(), parent, |member| {
            self.motions
                .layers
                .get(&member.id())
                .map(|layer| layer.effect(at_us, reduced))
        })
    }

    /// Where the layers' windows are placed on the desktop, by their root
    /// surfaces: each window's own rectangle, or its slot in the overview
    /// -- what decides the monitors that show it.
    fn layer_windows(&self) -> HashMap<ObjectId, Rectangle<Logical>> {
        let roots: Vec<ObjectId> = self
            .motions
            .layers
            .values()
            .map(|layer| root_of(&layer.surface).id())
            .collect();
        self.placed()
            .into_iter()
            .filter_map(|placed| match placed {
                Placed::Surface { root, at, into, .. } if roots.contains(&root.id()) => {
                    let window = Rectangle::new(at, self.geometry(&root).size);
                    Some((root.id(), into.unwrap_or(window)))
                }
                Placed::Surface { .. }
                | Placed::Fill { .. }
                | Placed::Shade { .. }
                | Placed::Close { .. } => None,
            })
            .collect()
    }

    /// The layers whose window a person sees now, each with the place of
    /// its window: its window placed and a surface of its tree exposed at
    /// the last frame of the primary monitor, which none is while the
    /// monitors are dark.
    fn seen_layers(&self) -> Vec<(&Layer, Rectangle<Logical>)> {
        if self.motions.layers.is_empty() {
            return Vec::new();
        }
        let windows = self.layer_windows();
        // Whether a window's tree shows, looked at once a window however
        // many of its layers move.
        let mut seen: HashMap<ObjectId, bool> = HashMap::new();
        self.motions
            .layers
            .values()
            .filter_map(|layer| {
                let root = root_of(&layer.surface);
                let area = *windows.get(&root.id())?;
                let shown = *seen.entry(root.id()).or_insert_with(|| {
                    surface_tree(&root)
                        .iter()
                        .any(|(member, _)| self.is_exposed(&member.id()))
                });
                shown.then_some((layer, area))
            })
            .collect()
    }

    /// Whether a motion a person sees changes at the frame being drawn, or
    /// waits for its first frame.
    pub(super) fn motion_moving(&self) -> bool {
        !self.motion_areas().is_empty()
    }

    /// Where a motion a person sees changes at the frame being drawn, or
    /// waits for its first frame: the place of its window.
    pub(super) fn motion_areas(&self) -> Vec<Rectangle<Logical>> {
        let at_us = self.management.frame_us;
        let reduced = self.management.reduced_motion;
        self.seen_layers()
            .into_iter()
            .filter(|(layer, _)| match layer.elapsed_us(at_us) {
                // Waiting for its first frame: one that draws its layer,
                // which a layer with nothing to draw never has. The commit
                // that gives it something asks for that frame, and a
                // buffer the reads left waiting asks for the next.
                None => self.has_pixels(&layer.surface),
                Some(elapsed) => {
                    layer.running.request.motion.span(elapsed, reduced) == Span::Changing
                }
            })
            .map(|(_, area)| area)
            .collect()
    }

    /// When a motion next wants the loop: a motion a person sees changes
    /// at once after a span it stays in, or a motion's end is to be told,
    /// seen or not.
    pub(super) fn motion_deadline(&self) -> Option<i64> {
        self.next_change()
            .into_iter()
            .chain(self.motions.layers.values().filter_map(Layer::end_us))
            .min()
    }

    /// When a motion a person sees changes next after a span it stays in,
    /// at the frame being drawn: a change not woken for already. (An end
    /// is told once and is no deadline after: it needs no such guard.)
    fn next_change(&self) -> Option<i64> {
        let at_us = self.management.frame_us;
        let reduced = self.management.reduced_motion;
        self.seen_layers()
            .into_iter()
            .filter_map(|(layer, _)| {
                let elapsed = layer.elapsed_us(at_us)?;
                match layer.running.request.motion.span(elapsed, reduced) {
                    Span::Still { until_us } => Some(layer.start_us?.saturating_add(until_us?)),
                    Span::Changing => None,
                }
            })
            .filter(|due| *due > self.motions.woken_us)
            .min()
    }

    /// Does what the motions have due at `now_us`: each end come told to
    /// its app, and a change come drawn by the next frame -- an end alone
    /// asks for no frame.
    pub(super) fn advance_motions(&mut self, now_us: i64) {
        if self.motion_deadline().is_none_or(|due| due > now_us) {
            return;
        }
        self.motions.woken = true;
        if self.next_change().is_some_and(|due| due <= now_us) {
            self.motions.woken_us = now_us;
            self.changed = self.changed.max(Changed::Pixels);
        }
        for layer in self.motions.layers.values_mut() {
            if let Some(end_us) = layer.end_us().filter(|end| *end <= now_us) {
                atomos_wayland::motion::done(&layer.running.object, end_us);
                layer.ended = true;
            }
        }
    }

    /// Whether the loop was woken for a motion since the last call: what
    /// the session counts.
    pub fn take_motion_woken(&mut self) -> bool {
        std::mem::take(&mut self.motions.woken)
    }

    /// Whether the frame just drawn on the monitor showing `area` drew a
    /// motion: a layer of a window it shows, drawn other than that
    /// monitor's last frame drew it -- a change under way, the one that
    /// shows a change's end, a run or reduced motion begun -- or the window
    /// of a motion stopped since, as committed. Asked once a drawn frame
    /// of each monitor, as the session counts the frames drawn for motions.
    pub fn take_motion_frame(&mut self, area: Rectangle<Logical>) -> bool {
        let at_us = self.management.frame_us;
        let reduced = self.management.reduced_motion;
        let windows = self.layer_windows();
        let shown: Vec<ObjectId> = self
            .motions
            .layers
            .values()
            .filter(|layer| {
                self.drawn(&layer.surface).is_some()
                    && windows
                        .get(&root_of(&layer.surface).id())
                        .is_some_and(|window| window.intersection(area).is_some())
            })
            .map(|layer| layer.surface.id())
            .collect();
        // A stopped motion's window this monitor shows is drawn as
        // committed now; one no monitor shows any more never is.
        let outputs: Vec<Rectangle<Logical>> = self
            .outputs
            .iter()
            .map(|shown| outputs::area_of(&shown.output))
            .collect();
        let mut drew = false;
        self.motions.stopped.retain(|window| {
            let here = window.intersection(area).is_some();
            let shown = outputs
                .iter()
                .any(|output| output.intersection(*window).is_some());
            drew |= here;
            shown && !here
        });
        for layer in self
            .motions
            .layers
            .values_mut()
            .filter(|layer| shown.contains(&layer.surface.id()))
        {
            let effect = layer.effect(at_us, reduced);
            let before = layer
                .drawn
                .iter()
                .find(|(on, _)| *on == area)
                .map(|(_, effect)| *effect);
            layer.drawn.retain(|(on, _)| *on != area);
            layer.drawn.push((area, effect));
            drew |= before != Some(effect);
        }
        drew
    }

    /// The frame being drawn at `frame` on the monitor showing `area`:
    /// the motions waiting for their first frame start at it once its
    /// reads are done ([`Desktop::start_motions`]).
    pub(super) fn motions_start_at(&mut self, frame: FrameTime, area: Rectangle<Logical>) {
        self.motions.starting = Some((frame, area));
    }

    /// The motions that wait for their first frame start at the frame
    /// being drawn ([`Desktop::motions_start_at`]), its reads done, where
    /// the monitor drawing it shows their layer with something to draw: a
    /// motion's clock starts with the first frame that can show it. A layer
    /// whose first buffer the reads leave waiting for frames
    /// ([`Desktop::grant_reads`]) starts its motion at the frame that reads
    /// it, whole, and is not drawn before.
    pub(super) fn start_motions(&mut self) {
        let Some((frame, area)) = self.motions.starting.take() else {
            return;
        };
        if self
            .motions
            .layers
            .values()
            .all(|layer| layer.start_us.is_some())
        {
            return;
        }
        // Those whose layer has something to draw, in a window the
        // monitor shows.
        let windows = self.layer_windows();
        let starting: Vec<ObjectId> = self
            .motions
            .layers
            .values()
            .filter(|layer| {
                layer.start_us.is_none()
                    && self.has_pixels(&layer.surface)
                    && windows
                        .get(&root_of(&layer.surface).id())
                        .is_some_and(|window| window.intersection(area).is_some())
            })
            .map(|layer| layer.surface.id())
            .collect();
        for layer in self
            .motions
            .layers
            .values_mut()
            .filter(|layer| starting.contains(&layer.surface.id()))
        {
            layer.start_us = Some(frame.at_us);
        }
    }

    /// The person's reduced motion asked for or given up: every layer in
    /// motion is drawn in the form it asks from the next frame.
    pub(super) fn reduced_motion_changed(&mut self) {
        if !self.motions.layers.is_empty() {
            self.changed = self.changed.max(Changed::Pixels);
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_motion::Motion;
    use atomos_wayland::geometry::Point;
    use proptest::prelude::*;

    use super::{chained, effect_of};

    /// A layer of a chain: its motion's number in the table, its offset
    /// and the time since its start, or none where it runs nothing.
    type Member = Option<(usize, (i32, i32), Option<i64>)>;

    /// The effect each member's motion has, by `atomos_motion`'s own
    /// function: the product of the opacities and the sum of the rounded
    /// shares of the offsets, said apart from `effect_of`, `within` and
    /// `chained`.
    fn expected(members: &[Member], reduced: bool, multiplier: u32) -> (f64, (i32, i32)) {
        let mut opacity = 1.0;
        let mut offset = (0, 0);
        for (number, (x, y), elapsed) in members.iter().flatten() {
            let motion = Motion::ALL[*number];
            let value = motion.value(elapsed.unwrap_or(-1), reduced);
            if motion == Motion::Move {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "an offset within 8192 pixels times a share from 0 to 1"
                )]
                let part = |whole: i32| (f64::from(whole) * value).round() as i32;
                offset = (offset.0 + part(*x), offset.1 + part(*y));
            } else {
                opacity *= value;
            }
        }
        (
            opacity * f64::from(multiplier) / f64::from(u32::MAX),
            offset,
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_surface_s_effect_is_its_and_its_parents_motions_each_once(
            members in proptest::collection::vec(
                proptest::option::of((
                    0_usize..Motion::ALL.len(),
                    (-8192_i32..=8192, -8192_i32..=8192),
                    proptest::option::of(-1_000_000_i64..12_000_000),
                )),
                1..5,
            ),
            reduced in any::<bool>(),
            multiplier in any::<u32>(),
        ) {
            // The surfaces are the members' indices, each the parent of the
            // one after it: the last is the surface drawn.
            let effect = chained(
                members.len() - 1,
                |member| member.checked_sub(1),
                |member| {
                    members[*member].map(|(number, (x, y), elapsed)| {
                        effect_of(Motion::ALL[number], Point::new(x, y), elapsed, reduced)
                    })
                },
            );
            let (opacity, offset) = expected(&members, reduced, multiplier);
            prop_assert_eq!((effect.offset.x, effect.offset.y), offset);
            prop_assert!(
                (f64::from(effect.factor(multiplier)) - opacity).abs() < 1e-6,
                "{} drawn, {} asked",
                effect.factor(multiplier),
                opacity
            );
        }
    }
}
