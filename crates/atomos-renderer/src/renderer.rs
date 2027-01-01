// SPDX-License-Identifier: Apache-2.0

//! The renderer: a scene drawn into a target, only where it changed.

use std::collections::{BTreeMap, BTreeSet};

use atomos_graphics::{
    Blend, Colour, Context, Display, Draw, Instances, Offscreen, Pass, Program, Texture,
    TextureTarget,
};
use atomos_scene::{Scene, TextureHandle};

use crate::bounds::Bounds;
use crate::damage::Damage;
use crate::error::Error;
use crate::plan::{self, Piece, Plan, Source, Textures};
use crate::program::{ATTRIBUTES, Kind, STRIDE, VERTEX};

/// What drawing a frame took: the budgets a test counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    /// Draw calls: one instanced draw each.
    pub draws: u32,
    /// How often a draw used another program than the draw before it.
    pub programs_bound: u32,
    /// Quads drawn, every instance of every draw.
    pub quads: u64,
    /// Draws that replaced what was there rather than blend over it: the
    /// opaque interiors and fills.
    pub unblended: u32,
    /// The pixels of the target drawn again: the damage's area.
    pub damaged_area: u64,
    /// Groups drawn apart into textures of their own.
    pub groups: u32,
}

/// The renderer of scenes on an OpenGL ES 3 context, current on the thread
/// that made it. It is `!Send`, as its context is.
#[derive(Debug)]
pub struct Renderer {
    context: Context,
    instances: Instances,
    programs: [Option<Program>; Kind::ALL.len()],
    textures: Textures,
    damage: Damage,
    /// The identity of the target the last frame was drawn into.
    drawn_into: Option<u64>,
    targets: Vec<TextureTarget>,
    bytes: Vec<u8>,
}

impl Renderer {
    /// A renderer on `display`, its context made and current; no program is
    /// linked until a frame needs it ([`Renderer::prepare`]).
    ///
    /// # Errors
    ///
    /// When the context cannot be made -- [`atomos_graphics::Error::BelowFloor`]
    /// where the graphics unit has no OpenGL ES 3.0 -- or its instance array.
    pub fn new(display: &Display) -> Result<Self, Error> {
        let mut context = Context::new(display)?;
        let instances = context.instances(STRIDE, &ATTRIBUTES)?;
        Ok(Self {
            context,
            instances,
            programs: [None, None, None, None],
            textures: BTreeMap::new(),
            damage: Damage::default(),
            drawn_into: None,
            targets: Vec::new(),
            bytes: Vec::new(),
        })
    }

    /// Its context: what the textures it draws are uploaded in, and its
    /// targets made in.
    pub fn context(&mut self) -> &mut Context {
        &mut self.context
    }

    /// `texture` handed over as what `handle` draws, in place of the one
    /// before, which is returned.
    pub fn insert_texture(&mut self, handle: TextureHandle, texture: Texture) -> Option<Texture> {
        self.textures.insert(handle, texture)
    }

    /// The texture `handle` draws, taken back.
    pub fn remove_texture(&mut self, handle: TextureHandle) -> Option<Texture> {
        self.textures.remove(&handle)
    }

    /// The programs given to the driver so far -- linked, or being linked
    /// on the driver's threads until a draw needs them -- in the order of
    /// their numbers.
    #[must_use]
    pub fn issued(&self) -> Vec<Kind> {
        Kind::ALL
            .into_iter()
            .filter(|kind| self.programs[kind.index()].is_some())
            .collect()
    }

    /// Every program `scene` needs, given to the driver to link together,
    /// where it was not yet: what a start does as soon as its context is
    /// current and its first scene built, so that the driver links while
    /// the rest of the first frame is prepared.
    ///
    /// # Errors
    ///
    /// The handle of a texture the scene draws that was not handed over;
    /// the context not made current.
    pub fn prepare(&mut self, scene: &Scene, (width, height): (u32, u32)) -> Result<(), Error> {
        let plan = plan::planned(scene, &self.textures, Bounds::whole(width, height))
            .map_err(|unknown| Error::UnknownTexture(unknown.0))?;
        self.issue(&plan)
    }

    /// Forgets what the last frame drew: the next is drawn whole, as into a
    /// target that holds none of it.
    pub fn forget(&mut self) {
        self.damage.forget();
    }

    /// `scene` drawn into `target`: where the last frame this renderer drew
    /// was drawn into the same target, only what changed since is drawn
    /// again, each damaged rectangle cleared and drawn under its scissor;
    /// into another target, the frame is drawn whole.
    ///
    /// # Errors
    ///
    /// The handle of a texture the scene draws that was not handed over,
    /// and what GL refused: then the next frame is drawn whole.
    pub fn draw(&mut self, scene: &Scene, target: &mut Offscreen) -> Result<Counts, Error> {
        if self.drawn_into.replace(target.identity()) != Some(target.identity()) {
            self.damage.forget();
        }
        let size = target.size();
        let damage = self
            .damage
            .changed(scene, &self.textures, (size.width, size.height));
        let drawn = self.drawn(scene, target, &damage);
        if drawn.is_err() {
            self.damage.forget();
        }
        drawn
    }

    /// The frame's draws within `damage`.
    fn drawn(
        &mut self,
        scene: &Scene,
        target: &mut Offscreen,
        damage: &[Bounds],
    ) -> Result<Counts, Error> {
        let mut counts = Counts::default();
        let mut plans = Vec::with_capacity(damage.len());
        for bounds in damage {
            let plan = plan::planned(scene, &self.textures, *bounds)
                .map_err(|unknown| Error::UnknownTexture(unknown.0))?;
            self.issue(&plan)?;
            counts.damaged_area += bounds.area();
            plans.push((*bounds, plan));
        }
        let mut last = None;
        for (bounds, plan) in &plans {
            self.groups(plan, &mut counts, &mut last)?;
            let Self {
                context,
                instances,
                programs,
                textures,
                targets,
                bytes,
                ..
            } = self;
            let mut pass = context.pass(target)?;
            pass.clear(Colour::TRANSPARENT, bounds.rect());
            let drawing = Drawing {
                instances,
                programs,
                textures,
                groups: targets,
                bytes,
            };
            drawing.pieces(&mut pass, &plan.pieces, &mut counts, &mut last);
            pass.finish()?;
        }
        Ok(counts)
    }

    /// The groups of `plan` drawn apart, each into a texture of its size.
    fn groups(
        &mut self,
        plan: &Plan,
        counts: &mut Counts,
        last: &mut Option<Kind>,
    ) -> Result<(), Error> {
        self.targets.clear();
        for group in &plan.groups {
            let (width, height) = group.size;
            let size = atomos_graphics::Size { width, height };
            let mut texture = self.context.texture_target(size)?;
            let Self {
                context,
                instances,
                programs,
                textures,
                targets,
                bytes,
                ..
            } = self;
            let mut pass = context.pass_into(&mut texture)?;
            pass.clear(Colour::TRANSPARENT, Bounds::whole(width, height).rect());
            let drawing = Drawing {
                instances,
                programs,
                textures,
                groups: targets,
                bytes,
            };
            drawing.pieces(&mut pass, &group.pieces, counts, last);
            pass.finish()?;
            targets.push(texture);
            counts.groups += 1;
        }
        Ok(())
    }

    /// Every program `plan` draws with that is not yet given to the driver,
    /// given to it now, all at once.
    fn issue(&mut self, plan: &Plan) -> Result<(), Error> {
        let needed: BTreeSet<Kind> = plan
            .groups
            .iter()
            .flat_map(|group| &group.pieces)
            .chain(&plan.pieces)
            .map(|piece| piece.kind)
            .collect();
        for kind in needed {
            let slot = &mut self.programs[kind.index()];
            if slot.is_none() {
                *slot = Some(self.context.program(VERTEX, kind.fragment())?);
            }
        }
        Ok(())
    }
}

/// A run of pieces of one program, source and scissor, as two batches: its
/// opaque pieces first, replacing what is there, then the rest blended over
/// them -- where no opaque piece covers a piece before it that is blended,
/// so that drawing it earlier changes no pixel ([`ahead`]). Otherwise the
/// run is one batch, in its order.
fn split(run: &[Piece]) -> (Vec<Piece>, Vec<Piece>) {
    if !run.iter().any(|piece| piece.opaque) {
        return (Vec::new(), run.to_vec());
    }
    if ahead(run.iter().map(|piece| (piece.opaque, piece.bounds()))) {
        run.iter().partition(|piece| piece.opaque)
    } else {
        (Vec::new(), run.to_vec())
    }
}

/// Whether every opaque piece of `pieces` -- whether it is opaque and its
/// bounds, in painter's order -- may be drawn before the blended pieces
/// before it: it meets not the union of their bounds. One pass, each
/// piece's bounds had once: exact for a list, where what came before lies
/// above; in a grid the union of the rows before reaches beside a piece,
/// and the run is drawn in its order.
fn ahead(pieces: impl IntoIterator<Item = (bool, Bounds)>) -> bool {
    let mut blended: Option<Bounds> = None;
    for (opaque, bounds) in pieces {
        if !opaque {
            blended = Some(blended.map_or(bounds, |before| before.union(bounds)));
        } else if blended.is_some_and(|before| before.meets(bounds)) {
            return false;
        }
    }
    true
}

/// What a pass draws pieces with, borrowed apart from the context.
struct Drawing<'a> {
    instances: &'a Instances,
    programs: &'a [Option<Program>; Kind::ALL.len()],
    textures: &'a Textures,
    groups: &'a [TextureTarget],
    bytes: &'a mut Vec<u8>,
}

impl Drawing<'_> {
    /// `pieces` drawn in batches: each run of pieces of one program, source
    /// and scissor at most two draws -- its opaque pieces without blending,
    /// then the rest ([`split`]).
    fn pieces(
        mut self,
        pass: &mut Pass<'_>,
        pieces: &[Piece],
        counts: &mut Counts,
        last: &mut Option<Kind>,
    ) {
        let mut start = 0;
        while let Some(first) = pieces.get(start) {
            let length = pieces[start..]
                .iter()
                .take_while(|piece| {
                    piece.kind == first.kind
                        && piece.source == first.source
                        && piece.scissor == first.scissor
                })
                .count();
            let (opaque, over) = split(&pieces[start..start + length]);
            start += length;
            // Every program a plan names was issued before it is drawn.
            let programs = self.programs;
            programs[first.kind.index()].iter().for_each(|program| {
                for batch in [&opaque, &over] {
                    if !batch.is_empty() {
                        self.batch(pass, program, batch, counts, last);
                    }
                }
            });
        }
    }

    /// One batch of pieces of `program`, one draw.
    fn batch(
        &mut self,
        pass: &mut Pass<'_>,
        program: &Program,
        batch: &[Piece],
        counts: &mut Counts,
        last: &mut Option<Kind>,
    ) {
        let first = batch[0];
        let texture = match first.source {
            Source::None => None,
            Source::Texture(handle) => self.textures.get(&handle),
            Source::Group(index) => self.groups.get(index).map(TextureTarget::texture),
        };
        self.bytes.clear();
        for piece in batch {
            piece.instance.write(self.bytes);
        }
        let blend = if batch.iter().all(|piece| piece.opaque) {
            Blend::Replace
        } else {
            Blend::Over
        };
        pass.draw(Draw {
            program,
            instances: self.instances,
            data: self.bytes.as_slice(),
            texture,
            blend,
            scissor: first.scissor.rect(),
        });
        counts.draws += 1;
        counts.unblended += u32::from(blend == Blend::Replace);
        counts.quads += batch.len() as u64;
        if *last != Some(first.kind) {
            counts.programs_bound += 1;
            *last = Some(first.kind);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::ahead;
    use crate::bounds::Bounds;

    /// A card of a list `index` rows down, each 40 pixels tall: its top
    /// band, its interior and its bottom band, as a rounded rectangle is
    /// drawn.
    fn card(index: i32) -> [(bool, Bounds); 3] {
        let top = index * 40;
        let row = |from: i32, to: i32| Bounds {
            left: 0,
            top: top + from,
            right: 300,
            bottom: top + to,
        };
        [(false, row(0, 8)), (true, row(8, 32)), (false, row(32, 40))]
    }

    /// A list's opaque interiors are drawn first however long the list,
    /// each piece's bounds looked at once; an opaque piece over a blended
    /// one before it keeps the run in its order.
    /// Technique: partition, boundary. Oracle: specification.
    #[test]
    fn opaque_pieces_go_first_where_no_blended_one_before_meets_them() {
        let looked = Cell::new(0_usize);
        let list = (0..1_500)
            .flat_map(card)
            .inspect(|_| looked.set(looked.get() + 1));
        assert!(ahead(list));
        assert_eq!(looked.get(), 4_500, "one pass");
        assert!(ahead([]));
        assert!(ahead([(true, Bounds::whole(8, 8))]));
        let over = [card(0)[0], (true, Bounds::whole(300, 4))];
        assert!(!ahead(over), "an opaque bar over a blended band");
        // A grid of two columns: the second card's interior lies beside the
        // first card's bottom band, within the union of what came before.
        let beside = |[top, middle, bottom]: [(bool, Bounds); 3]| {
            [top, middle, bottom].map(|(opaque, bounds)| (opaque, bounds.moved(300, 0)))
        };
        let grid = card(0).into_iter().chain(beside(card(0)));
        assert!(!ahead(grid));
    }
}
