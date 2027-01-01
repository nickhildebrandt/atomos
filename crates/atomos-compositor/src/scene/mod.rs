// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `mutter`: `clutter/clutter/clutter-damage-history.c`,
//! `clutter/clutter/clutter-stage-view.c`, `clutter/clutter/clutter-stage.c`,
//! `src/compositor/meta-cullable.c`, `src/compositor/meta-window-actor.c`; read in behaviour, on
//! a flat list of elements instead of a scene graph.
//!
//! The scene of one output and its damage: what a frame shows, compared
//! with what the frame before showed, so that a frame draws only what
//! changed -- Clutter's stage views with their damage history and
//! `clutter_stage_view_add_redraw_clip`, and Mutter's culling of what
//! opaque windows hide, cut to a flat list of elements.
//!
//! A frame hands the scene its elements, bottom to top: a texture's part
//! drawn at a place, or a colour filled, each shown only inside its clip.
//! The scene finds what changed since the last frame drawn:
//!
//! - An element is known again by its identity: a texture's, which
//!   `atomos-graphics` never hands out twice, or a fill's colour and
//!   place -- found among the last frame's sorted by it, so that a frame
//!   of n elements is compared in n log n steps, however many surfaces a
//!   client maps. One that is new, gone, moved, cut otherwise or made more or
//!   less transparent changes where it was and where it is.
//! - A texture that stayed changes what its updates since covered
//!   ([`atomos_graphics::Texture::changed_since`]): a client's damage,
//!   carried through the upload, mapped from the texture's pixels to the
//!   output's and widened by a pixel where it is scaled, since a scaled
//!   texture's neighbours blend into each pixel.
//! - Elements that kept their places but not their order -- a window
//!   raised -- are found as those outside the longest run of elements in
//!   the same order as before (a longest increasing subsequence): raising
//!   one window over five changes that window's place alone, not the
//!   five's, as Clutter queues a raised actor's own area.
//!
//! What a frame repaints is that change, and the change of each frame
//! since the one its buffer holds: a buffer `age` frames old
//! (`EGL_EXT_buffer_age`) misses the last `age` frames' changes. The scene
//! keeps [`KEPT_FRAMES`] frames' changes; a buffer older than that, or of
//! unknown age, is drawn whole. A frame that changed nothing is not drawn
//! at all (rules R22.29), and its buffer is not swapped.
//!
//! What is opaque is what Mutter's `MetaShapedTexture` takes for opaque: a
//! colour of full alpha, a texture of a format without alpha whole, and of
//! any other texture its surface's opaque region (`wl_surface.set_opaque_region`,
//! [`Opaque`]), held to the surface and mapped onto the output inwards --
//! each element drawn at full opacity. A texture's own update reaches the
//! output only where nothing opaque above it hides it in this frame, as
//! Mutter's surface actor queues only its unobscured damage: a window
//! covered whole that draws changes no pixel, and so draws no frame
//! (R22.29). That holds for the update alone: an element above that moved,
//! came, went, faded or was raised changes where it is on its own.
//!
//! Within the damage, each element is drawn only where nothing opaque above
//! it hides it, and the background is cleared only where no opaque element
//! lies, so that a window covering the output costs one quad, not one per
//! window beneath. What of each element a person can see -- shown on the
//! output and not hidden by what is above, the part seen and whether any
//! is -- is the same reckoning over the whole output ([`Exposure`]), of
//! each element's place and what it hides alone ([`Outline`]): what the
//! desktop answers frame callbacks and suspends windows by, and what it
//! reads a client's buffer for (`desktop::seen`), reckoned there of the
//! buffers committed before any is read.
//!
//! Its buffers are kept from frame to frame: once warm, finding the damage
//! and what to draw allocates nothing.

pub mod region;

use atomos_graphics::{Colour, Format, Frame, Rect, Size, Texture};

use crate::kms::scanout::Choice;
use region::{Region, area, intersection};

/// How many frames' changes the scene keeps: a buffer up to this many
/// frames old is drawn in part. Four covers every swap chain Mesa's GBM
/// platform makes, which is two buffers on the drivers measured
/// (`tests/gbm.rs` in `atomos-graphics`), and triple buffering.
pub const KEPT_FRAMES: usize = 4;

/// What an element shows.
#[derive(Debug, Clone, Copy)]
pub enum Content<'a> {
    /// `source` of a texture, in its pixels, scaled to the element's place.
    Texture {
        /// The texture.
        texture: &'a Texture,
        /// The part of it shown.
        source: Rect,
    },
    /// A colour, its channels multiplied by its alpha, filling the place.
    Fill(Colour),
}

/// The part of a texture that hides what lies beneath it, whatever its
/// format: its surface's opaque region, in the surface's own logical
/// pixels, and the size of the surface they are of -- what the element's
/// destination shows, scaled to it. A client says it as a hint
/// (`wl_surface.set_opaque_region`), and what it claims opaque is drawn
/// unblended ([`Frame::draw_opaque`]), as Mutter's `MetaShapedTexture`
/// and wlroots draw it: nothing of what it hides shows through a pixel it
/// draws translucent.
#[derive(Debug, Clone, Copy, Default)]
pub struct Opaque<'a> {
    /// The rectangles, none overlapping another.
    pub region: &'a [Rect],
    /// The size of the surface they are of.
    pub size: Size,
}

impl Opaque<'_> {
    /// Nothing opaque beyond what the format says.
    pub const NONE: Opaque<'static> = Opaque {
        region: &[],
        size: Size {
            width: 0,
            height: 0,
        },
    };
}

/// One thing a frame draws: what, where on the output, the part of the
/// output it may show on, its opacity, and what of it is opaque.
#[derive(Debug, Clone, Copy)]
pub struct Element<'a> {
    /// What it shows.
    pub content: Content<'a>,
    /// Where it is drawn, in the output's pixels.
    pub destination: Rect,
    /// The part of the output outside which nothing of it shows.
    pub clip: Rect,
    /// Its opacity, from 0 to 1.
    pub alpha: f32,
    /// What of a texture of a format with alpha hides what lies beneath:
    /// its surface's opaque region. A fill's colour says it of a fill.
    pub opaque: Opaque<'a>,
}

/// What of an element hides what lies beneath it, drawn at full opacity.
#[derive(Debug, Clone, Copy)]
pub enum Hides<'a> {
    /// Nothing: a fill of a colour not of full alpha.
    Nothing,
    /// All of it where it is shown: a fill of full alpha, a texture whose
    /// format has no alpha.
    Whole,
    /// What its surface's opaque region says, mapped inwards onto the
    /// output: a texture of a format with alpha, drawn `scaled` to its
    /// destination or pixel for pixel.
    Said {
        /// The surface's opaque region.
        opaque: Opaque<'a>,
        /// Whether its texture is resampled onto the output.
        scaled: bool,
    },
}

impl<'a> Hides<'a> {
    /// What a fill of `colour` hides: all of it where the colour's alpha
    /// is full, nothing otherwise.
    #[must_use]
    pub fn of_fill(colour: Colour) -> Self {
        if colour.alpha >= 1.0 {
            Self::Whole
        } else {
            Self::Nothing
        }
    }

    /// What a texture hides whose format has no alpha where `opaque`, of
    /// a surface whose opaque region is `said`, its part `source` drawn at
    /// `destination`: all of it, or what the region says, resampled where
    /// the two differ in size.
    #[must_use]
    pub fn of_texture(opaque: bool, said: Opaque<'a>, source: Rect, destination: Rect) -> Self {
        if opaque {
            Self::Whole
        } else {
            Self::Said {
                opaque: said,
                scaled: resampled(source, destination),
            }
        }
    }
}

/// An element's place on the output and what it hides, whatever it shows:
/// what is seen of the elements is reckoned by it alone ([`Exposure`]),
/// for the elements a frame draws, and for the buffers committed before
/// any is read, which no texture holds yet (`desktop::seen`).
#[derive(Debug, Clone, Copy)]
pub struct Outline<'a> {
    /// Where it is drawn, in the output's pixels.
    pub destination: Rect,
    /// The part of the output outside which nothing of it shows.
    pub clip: Rect,
    /// Its opacity, from 0 to 1.
    pub alpha: f32,
    /// What of it hides what lies beneath, drawn at full opacity.
    pub hides: Hides<'a>,
}

impl Outline<'_> {
    /// What of the output it shows on, inside `output`.
    fn shown(&self, output: Rect) -> Option<Rect> {
        intersection(self.destination, self.clip).and_then(|shown| intersection(shown, output))
    }

    /// Adds to `hidden` what of `output` it hides: where it is shown, all
    /// of it that [`Hides`] says; of an element drawn translucent, nothing.
    fn hide(&self, output: Rect, hidden: &mut Region) {
        if self.alpha < 1.0 {
            return;
        }
        let Some(shown) = self.shown(output) else {
            return;
        };
        match self.hides {
            Hides::Nothing => {}
            Hides::Whole => {
                hidden.add_exact(shown);
            }
            Hides::Said { opaque, scaled } => {
                for part in said_opaque(opaque, self.destination, scaled) {
                    if let Some(part) = intersection(part, shown) {
                        hidden.add_exact(part);
                    }
                }
            }
        }
    }
}

/// What a surface's opaque region `opaque` says of its element drawn at
/// `destination`, mapped inwards onto the output: what it hides, and what
/// is drawn as opaque. Scaled as the texture's `source` is, as `mapped`
/// reckons it, where `scaled`: a surface of a scale's buffer on an output
/// of that scale is not, though its logical pixels are.
fn said_opaque(
    opaque: Opaque<'_>,
    destination: Rect,
    scaled: bool,
) -> impl Iterator<Item = Rect> + '_ {
    opaque
        .region
        .iter()
        .filter_map(move |rect| inward(*rect, opaque.size, destination, scaled))
}

/// Whether a texture's part `source` is resampled to be drawn at
/// `destination`: the two differ in size.
fn resampled(source: Rect, destination: Rect) -> bool {
    source.width != destination.width || source.height != destination.height
}

impl<'a> Element<'a> {
    /// Its place on the output and what it hides: all of it where it is a
    /// fill of full alpha or a texture whose format has none, its
    /// surface's opaque region where it is any other texture, nothing where
    /// it is a fill of less than full alpha.
    #[must_use]
    pub fn outline(&self) -> Outline<'a> {
        let hides = match self.content {
            Content::Fill(colour) => Hides::of_fill(colour),
            Content::Texture { texture, source } => Hides::of_texture(
                texture.format().is_some_and(Format::is_opaque),
                self.opaque,
                source,
                self.destination,
            ),
        };
        Outline {
            destination: self.destination,
            clip: self.clip,
            alpha: self.alpha,
            hides,
        }
    }

    /// What of the output it shows on, inside `output`.
    fn shown(&self, output: Rect) -> Option<Rect> {
        self.outline().shown(output)
    }

    /// Adds to `hidden` what of `output` it hides ([`Outline::hide`]).
    fn hide(&self, output: Rect, hidden: &mut Region) {
        self.outline().hide(output, hidden);
    }

    /// Its identity from frame to frame.
    fn identity(&self) -> Identity {
        match self.content {
            Content::Texture { texture, .. } => Identity::Texture(texture.identity()),
            Content::Fill(colour) => Identity::Fill {
                colour: [
                    colour.red.to_bits(),
                    colour.green.to_bits(),
                    colour.blue.to_bits(),
                    colour.alpha.to_bits(),
                ],
                destination: self.destination,
            },
        }
    }
}

/// How an element is known again in the next frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Identity {
    /// A texture's identity.
    Texture(u64),
    /// A fill's colour, by its channels' bits, and its place.
    Fill { colour: [u32; 4], destination: Rect },
}

/// An identity as a key that sorts: one identity, one key.
type Key = [u64; 5];

impl Identity {
    /// Its key: a texture's identity, or a fill's colour and place, each
    /// field in a word of its own, the kind first.
    fn key(self) -> Key {
        match self {
            Self::Texture(identity) => [0, identity, 0, 0, 0],
            Self::Fill {
                colour: [red, green, blue, alpha],
                destination,
            } => [
                1,
                u64::from(red) << 32 | u64::from(green),
                u64::from(blue) << 32 | u64::from(alpha),
                u64::from(destination.x.cast_unsigned()) << 32
                    | u64::from(destination.y.cast_unsigned()),
                u64::from(destination.width) << 32 | u64::from(destination.height),
            ],
        }
    }
}

/// What the scene keeps of an element of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Recorded {
    identity: Identity,
    revision: u64,
    source: Rect,
    destination: Rect,
    clip: Rect,
    alpha: u32,
    shown: Option<Rect>,
}

impl Recorded {
    /// `element`, as the scene keeps it, on `output`.
    fn of(element: &Element<'_>, output: Rect) -> Self {
        let (revision, source) = match element.content {
            Content::Texture { texture, source } => (texture.revision(), source),
            Content::Fill(_) => (0, Rect::default()),
        };
        Self {
            identity: element.identity(),
            revision,
            source,
            destination: element.destination,
            clip: element.clip,
            alpha: element.alpha.to_bits(),
            shown: element.shown(output),
        }
    }

    /// Whether `other` is drawn where and as this one is, its pixels aside.
    fn is_placed_as(&self, other: &Self) -> bool {
        self.source == other.source
            && self.destination == other.destination
            && self.clip == other.clip
            && self.alpha == other.alpha
    }
}

/// What a frame drew, for the frame statistics and the damage bench.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Painted {
    /// The pixels of the output repainted: the damage.
    pub damaged: u64,
    /// The pixels drawn, each layer's counted: what the GPU filled.
    pub drawn: u64,
    /// The elements drawn in part or whole.
    pub elements: usize,
    /// The pixels the frame's update told the display changed
    /// (`FB_DAMAGE_CLIPS`, [`crate::kms::plan::told_changed`]): the
    /// screen's to say, none where its display is told nothing of it.
    pub told_changed: Option<u64>,
    /// Whether the frame was shown from a client's buffer, or why not
    /// ([`crate::kms::scanout`]): the screen's to say, composited by
    /// every screen that scans nothing out.
    pub scanout: Choice,
}

/// The scene of one output: what its last frames showed, and what the
/// next one is to draw.
#[derive(Debug, Default)]
pub struct Scene {
    size: Size,
    whole: bool,
    previous: Vec<Recorded>,
    current: Vec<Recorded>,
    /// For each element of the frame, the index of the same in the last.
    matches: Vec<Option<usize>>,
    taken: Vec<bool>,
    /// The last frame's elements by their keys, each key's in their order,
    /// and how many of the elements of each key, counted at its first, are
    /// taken: so that an element finds its own in the last frame by a
    /// binary search, not by a walk through every one.
    by_key: Vec<(Key, usize)>,
    taken_of_key: Vec<usize>,
    /// The longest run in order: its tails and each one's predecessor.
    tails: Vec<usize>,
    before: Vec<usize>,
    in_order: Vec<bool>,
    changes: Region,
    /// Each texture's update this frame, on the output, by the index of its
    /// element: what is cut by what lies above it before it is a change.
    updates: Vec<(usize, Rect)>,
    history: [Region; KEPT_FRAMES],
    newest: usize,
    kept: usize,
    damage: Region,
    hidden: Region,
    pieces: Vec<Rect>,
    spans: Vec<(usize, usize)>,
    background: Vec<Rect>,
    painted: Painted,
}

impl Scene {
    /// The scene of an output of `size`, whose first frame is drawn whole.
    #[must_use]
    pub fn new(size: Size) -> Self {
        Self {
            size,
            whole: true,
            ..Self::default()
        }
    }

    /// Draws the whole output at the next frame: what its buffers hold is
    /// unknown, as after another session had the screen.
    pub fn invalidate(&mut self) {
        self.whole = true;
    }

    /// What the next frame repaints, once [`Scene::prepare`] found it.
    #[must_use]
    pub const fn damage(&self) -> &Region {
        &self.damage
    }

    /// What the last frame drew.
    #[must_use]
    pub const fn painted(&self) -> Painted {
        self.painted
    }

    /// What the last frame drawn changed since the frame before it, once
    /// [`Scene::prepare`] found it -- the whole output for a frame drawn
    /// whole --: what a display that keeps the frame before is told
    /// changed (`FB_DAMAGE_CLIPS`), where [`Scene::damage`] is what the
    /// buffer drawn into needed repainted, the frames its age missed among
    /// it.
    #[must_use]
    pub const fn changes(&self) -> &Region {
        &self.changes
    }

    /// Compares `elements`, bottom to top, with the last frame's, and finds
    /// what a buffer `age` frames old (0: unknown) needs repainted and what
    /// of each element to draw. Returns whether anything is to be drawn: a
    /// frame that changed nothing is not, and leaves the history as it
    /// was, since no buffer is drawn or swapped.
    pub fn prepare(&mut self, elements: &[Element<'_>], age: u32) -> bool {
        let output = Rect::of(self.size);
        self.current.clear();
        self.current
            .extend(elements.iter().map(|element| Recorded::of(element, output)));
        self.compare(elements);
        self.cut_updates(elements, output);
        self.changes.clip(output);
        std::mem::swap(&mut self.previous, &mut self.current);
        if self.whole {
            self.changes.clear();
            self.changes.add(output);
        }
        if self.changes.is_empty() {
            self.damage.clear();
            self.painted = Painted::default();
            return false;
        }
        self.damage.assign(&self.changes);
        let age = usize::try_from(age).unwrap_or(usize::MAX);
        if age == 0 || age > self.kept + 1 {
            self.damage.clear();
            self.damage.add(output);
        } else {
            for back in 0..age - 1 {
                let index = (self.newest + KEPT_FRAMES - back) % KEPT_FRAMES;
                self.damage.add_region(&self.history[index]);
            }
        }
        self.damage.clip(output);
        self.newest = (self.newest + 1) % KEPT_FRAMES;
        self.history[self.newest].assign(&self.changes);
        self.kept = (self.kept + 1).min(KEPT_FRAMES);
        self.whole = false;
        self.cull(elements);
        true
    }

    /// The frame's changes against the last frame's elements, in
    /// `changes`, and the textures' updates, in `updates`; `self.current`
    /// holds this frame's, `self.previous` the last's.
    fn compare(&mut self, elements: &[Element<'_>]) {
        self.changes.clear();
        self.updates.clear();
        self.matches.clear();
        self.taken.clear();
        self.taken.resize(self.previous.len(), false);
        self.by_key.clear();
        self.by_key.extend(
            self.previous
                .iter()
                .enumerate()
                .map(|(at, then)| (then.identity.key(), at)),
        );
        self.by_key.sort_unstable();
        self.taken_of_key.clear();
        self.taken_of_key.resize(self.by_key.len(), 0);
        for (index, now) in self.current.iter().enumerate() {
            let found = matched(&self.by_key, &mut self.taken_of_key, now.identity.key());
            self.matches.push(found);
            let Some(at) = found else {
                if let Some(shown) = now.shown {
                    self.changes.add(shown);
                }
                continue;
            };
            self.taken[at] = true;
            let then = &self.previous[at];
            if !then.is_placed_as(now) {
                self.changes.add(then.shown.unwrap_or_default());
                self.changes.add(now.shown.unwrap_or_default());
                continue;
            }
            if let (Content::Texture { texture, .. }, Some(shown)) =
                (elements[index].content, now.shown)
            {
                match texture.changed_since(then.revision) {
                    Some(regions) => {
                        for changed in regions {
                            if let Some(on_output) =
                                mapped(changed, texture.size(), now.source, now.destination)
                                    .and_then(|mapped| intersection(mapped, shown))
                            {
                                self.updates.push((index, on_output));
                            }
                        }
                    }
                    None => self.updates.push((index, shown)),
                }
            }
        }
        for (at, then) in self.previous.iter().enumerate() {
            if !self.taken[at] {
                self.changes.add(then.shown.unwrap_or_default());
            }
        }
        self.restacked();
    }

    /// The textures' updates added to the changes where nothing opaque
    /// above their elements hides them in this frame, from the top down.
    fn cut_updates(&mut self, elements: &[Element<'_>], output: Rect) {
        if self.updates.is_empty() {
            return;
        }
        self.hidden.clear();
        let mut updates = self.updates.len();
        for (index, element) in elements.iter().enumerate().rev() {
            while updates > 0 && self.updates[updates - 1].0 == index {
                updates -= 1;
                self.pieces.clear();
                self.hidden
                    .subtracted_from(self.updates[updates].1, &mut self.pieces);
                for piece in &self.pieces {
                    self.changes.add(*piece);
                }
            }
            if updates == 0 {
                return;
            }
            element.hide(output, &mut self.hidden);
        }
    }

    /// The elements that kept their place but not their order add where
    /// they are: those outside the longest run of matched elements whose
    /// order the last frame had too.
    fn restacked(&mut self) {
        // Patience sorting over the matched elements' indices in the last
        // frame, in this frame's order.
        self.tails.clear();
        self.before.clear();
        self.before.resize(self.matches.len(), usize::MAX);
        self.in_order.clear();
        self.in_order.resize(self.matches.len(), false);
        for (index, found) in self.matches.iter().enumerate() {
            let Some(at) = *found else { continue };
            let length = self
                .tails
                .partition_point(|tail| self.matches[*tail].unwrap_or_default() < at);
            if length > 0 {
                self.before[index] = self.tails[length - 1];
            }
            if length == self.tails.len() {
                self.tails.push(index);
            } else {
                self.tails[length] = index;
            }
        }
        let mut walked = self.tails.last().copied();
        while let Some(index) = walked {
            self.in_order[index] = true;
            walked = Some(self.before[index]).filter(|before| *before != usize::MAX);
        }
        for (index, found) in self.matches.iter().enumerate() {
            if found.is_some() && !self.in_order[index] {
                self.changes
                    .add(self.current[index].shown.unwrap_or_default());
            }
        }
    }

    /// What of each element, and of the background, the damage needs drawn:
    /// the damage less what opaque elements above hide, from the top down.
    fn cull(&mut self, elements: &[Element<'_>]) {
        let output = Rect::of(self.size);
        self.hidden.clear();
        self.pieces.clear();
        self.spans.clear();
        self.spans.resize(elements.len(), (0, 0));
        self.background.clear();
        let mut painted = Painted {
            damaged: self.damage.area(),
            ..Painted::default()
        };
        for (index, element) in elements.iter().enumerate().rev() {
            let Some(shown) = element.shown(output) else {
                continue;
            };
            let start = self.pieces.len();
            for damaged in self.damage.rectangles() {
                if let Some(part) = intersection(*damaged, shown) {
                    self.hidden.subtracted_from(part, &mut self.pieces);
                }
            }
            self.spans[index] = (start, self.pieces.len());
            if self.pieces.len() > start {
                painted.elements += 1;
                painted.drawn += self.pieces[start..]
                    .iter()
                    .map(|piece| area(*piece))
                    .sum::<u64>();
            }
            element.hide(output, &mut self.hidden);
        }
        for damaged in self.damage.rectangles() {
            self.hidden.subtracted_from(*damaged, &mut self.background);
        }
        painted.drawn += self
            .background
            .iter()
            .map(|piece| area(*piece))
            .sum::<u64>();
        self.painted = painted;
    }

    /// Draws what [`Scene::prepare`] found on `frame`: the background
    /// cleared to `background` where nothing opaque lies, then each
    /// element, bottom to top, only where it is to be drawn.
    pub fn paint(&self, elements: &[Element<'_>], frame: &mut Frame<'_>, background: Colour) {
        frame.clear(background, &self.background);
        for (element, (start, end)) in elements.iter().zip(&self.spans) {
            let pieces = &self.pieces[*start..*end];
            if pieces.is_empty() {
                continue;
            }
            element.draw(frame, pieces);
        }
    }
}

impl Element<'_> {
    /// Draws the element on `frame` inside `pieces`: of a texture of full
    /// alpha whose format has alpha, what its surface says is opaque drawn
    /// as opaque ([`Frame::draw_opaque`]) -- what it hides was not drawn
    /// beneath it -- and the rest blended.
    fn draw(&self, frame: &mut Frame<'_>, pieces: &[Rect]) {
        match self.content {
            Content::Texture { texture, source }
                if self.alpha >= 1.0
                    && !self.opaque.region.is_empty()
                    && !texture.format().is_some_and(Format::is_opaque) =>
            {
                // The opaque region's rectangles never overlap, nor do
                // they once mapped inwards: each fits the region whole.
                let mut solid = Region::new();
                for part in said_opaque(
                    self.opaque,
                    self.destination,
                    resampled(source, self.destination),
                ) {
                    solid.add_exact(part);
                }
                let mut blended = Vec::new();
                let mut unblended = Vec::new();
                for piece in pieces {
                    solid.subtracted_from(*piece, &mut blended);
                    unblended.extend(
                        solid
                            .rectangles()
                            .iter()
                            .filter_map(|part| intersection(*part, *piece)),
                    );
                }
                frame.draw(texture, source, self.destination, self.alpha, &blended);
                frame.draw_opaque(texture, source, self.destination, &unblended);
            }
            Content::Texture { texture, source } => {
                frame.draw(texture, source, self.destination, self.alpha, pieces);
            }
            Content::Fill(colour) => frame.fill(
                self.destination,
                Colour {
                    red: colour.red * self.alpha,
                    green: colour.green * self.alpha,
                    blue: colour.blue * self.alpha,
                    alpha: colour.alpha * self.alpha,
                },
                pieces,
            ),
        }
    }
}

/// `elements`, bottom to top, drawn whole on `frame` of an output of
/// `size` -- `background` everywhere, then each element everywhere it
/// shows -- with nothing of a scene: no damage, no history, no culling.
/// What a frame drawn by its damage must show, and what the check holds it
/// to.
pub fn draw_whole(elements: &[Element<'_>], frame: &mut Frame<'_>, size: Size, background: Colour) {
    let output = Rect::of(size);
    frame.clear(background, &[output]);
    for element in elements {
        if let Some(shown) = element.shown(output) {
            element.draw(frame, &[shown]);
        }
    }
}

/// What of a frame's elements a person can see: for each element, the
/// part of it shown on the output and not hidden by what is opaque above
/// it -- what Mutter's culling leaves of a surface actor, its unobscured
/// region -- and whether that part is any. Its buffers are kept from frame
/// to frame.
#[derive(Debug, Default)]
pub struct Exposure {
    hidden: Region,
    /// The parts seen, each element's in a span of its own.
    pieces: Vec<Rect>,
    /// Each element's span of `pieces`.
    spans: Vec<(usize, usize)>,
    exposed: Vec<bool>,
}

impl Exposure {
    /// For each of `elements`, bottom to top, on an output of `size`,
    /// whether a person can see any of it: one drawn wholly transparent
    /// shows nothing.
    pub fn of(&mut self, elements: &[Element<'_>], size: Size) -> &[bool] {
        self.reckoned(elements.iter().map(Element::outline), size)
    }

    /// For each element of `outlines`, bottom to top, on an output of
    /// `size`, whether a person can see any of it, as [`Exposure::of`]
    /// says of the elements they are of; the part seen is then
    /// [`Exposure::seen`].
    pub fn outlined(&mut self, outlines: &[Outline<'_>], size: Size) -> &[bool] {
        self.reckoned(outlines.iter().copied(), size)
    }

    /// The reckoning of [`Exposure::outlined`] over `outlines`, bottom to
    /// top, taken from the top down: no list of them is made.
    fn reckoned<'a>(
        &mut self,
        outlines: impl DoubleEndedIterator<Item = Outline<'a>> + ExactSizeIterator,
        size: Size,
    ) -> &[bool] {
        let output = Rect::of(size);
        self.hidden.clear();
        self.pieces.clear();
        self.spans.clear();
        self.spans.resize(outlines.len(), (0, 0));
        self.exposed.clear();
        self.exposed.resize(outlines.len(), false);
        for (index, outline) in outlines.enumerate().rev() {
            let Some(shown) = outline.shown(output) else {
                continue;
            };
            let start = self.pieces.len();
            self.hidden.subtracted_from(shown, &mut self.pieces);
            self.spans[index] = (start, self.pieces.len());
            self.exposed[index] = outline.alpha > 0.0 && self.pieces.len() > start;
            outline.hide(output, &mut self.hidden);
        }
        &self.exposed
    }

    /// The part of the element at `index` of the last reckoning a person
    /// can see, in the output's pixels, as rectangles none of which
    /// overlaps another: none of an element wholly hidden or off the
    /// output. Of one drawn wholly transparent, the part a person would see
    /// of it drawn at all: a fade from nothing, whose first frame draws it
    /// so, shows it at the next.
    #[must_use]
    pub fn seen(&self, index: usize) -> &[Rect] {
        self.spans
            .get(index)
            .and_then(|(start, end)| self.pieces.get(*start..*end))
            .unwrap_or_default()
    }
}

/// `rect`, of a surface of `size` in its logical pixels, on the output
/// where the surface is drawn at `destination`: the output pixels it covers
/// whole, its edges rounded inwards, and where its texture is `scaled` one
/// pixel less on each side, since a scaled texture's filter blends in the
/// texels beyond the rectangle's edge. `None` where that is no pixel.
fn inward(rect: Rect, size: Size, destination: Rect, scaled: bool) -> Option<Rect> {
    let rect = intersection(rect, Rect::of(size))?;
    let margin = i128::from(scaled);
    // In i128, so that no surface's or output's coordinates overflow; a
    // surface of no pixels has no rectangle, so neither length is nought.
    let along = |offset: i32, length: u32, to: i32, from: u32, onto: u32| {
        let (from, onto) = (i128::from(from), i128::from(onto));
        let start = i128::from(offset);
        let end = start + i128::from(length);
        let first = i128::from(to) + (start * onto + from - 1).div_euclid(from) + margin;
        let last = i128::from(to) + (end * onto).div_euclid(from) - margin;
        (narrowed(first), narrowed(last))
    };
    let (left, right) = along(
        rect.x,
        rect.width,
        destination.x,
        size.width,
        destination.width,
    );
    let (top, bottom) = along(
        rect.y,
        rect.height,
        destination.y,
        size.height,
        destination.height,
    );
    let mapped = region::of_edges(left, top, right, bottom);
    (!region::is_empty(mapped)).then_some(mapped)
}

/// The last frame's first element of `key` not taken yet, taken: its
/// index among the last frame's. `by_key` holds them sorted by their keys,
/// each key's in their order; the elements of a key are taken in that
/// order, so those taken are the first of its run, counted in
/// `taken_of_key` at the run's start.
fn matched(by_key: &[(Key, usize)], taken_of_key: &mut [usize], key: Key) -> Option<usize> {
    let first = by_key.partition_point(|(other, _)| *other < key);
    let next = first + taken_of_key.get(first).copied()?;
    let (found, at) = *by_key.get(next)?;
    if found != key {
        return None;
    }
    taken_of_key[first] += 1;
    Some(at)
}

/// `changed`, a region of a texture of `size`, on the output: where the
/// part `source` of the texture is drawn at `destination`, scaled to it.
/// Where it is scaled, the filter blends each output pixel of the texels
/// within one of where it samples, at any scale, up or down: so the change
/// is first widened by a texel on each side, inside the texture -- a texel
/// just outside `source` blends into its edge -- and then mapped, its edges
/// rounded outwards. `None` where none of it is shown.
pub(crate) fn mapped(changed: Rect, size: Size, source: Rect, destination: Rect) -> Option<Rect> {
    let (source_width, source_height) = (i128::from(source.width), i128::from(source.height));
    let (width, height) = (
        i128::from(destination.width),
        i128::from(destination.height),
    );
    if source_width == 0 || source_height == 0 {
        return None;
    }
    let scaled = source_width != width || source_height != height;
    let changed = if scaled {
        let (left, top) = (i64::from(changed.x), i64::from(changed.y));
        region::of_edges(
            left - 1,
            top - 1,
            left + i64::from(changed.width) + 1,
            top + i64::from(changed.height) + 1,
        )
    } else {
        changed
    };
    let changed = intersection(changed, Rect::of(size))?;
    // In i128, so that no texture's or output's coordinates overflow.
    let along = |offset: i32, length: u32, from: i32, to: i32, scale: i128, onto: i128| {
        let start = i128::from(offset) - i128::from(from);
        let end = start + i128::from(length);
        let first = i128::from(to) + (start * onto).div_euclid(scale);
        let last = i128::from(to) + (end * onto + scale - 1).div_euclid(scale);
        (narrowed(first), narrowed(last))
    };
    let (left, right) = along(
        changed.x,
        changed.width,
        source.x,
        destination.x,
        source_width,
        width,
    );
    let (top, bottom) = along(
        changed.y,
        changed.height,
        source.y,
        destination.y,
        source_height,
        height,
    );
    intersection(region::of_edges(left, top, right, bottom), destination)
}

/// An edge held to what an `i64` holds: far past any output either way.
fn narrowed(value: i128) -> i64 {
    i64::try_from(value.clamp(i128::from(i64::MIN), i128::from(i64::MAX))).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use atomos_graphics::{Colour, Display, Format, Offscreen, Rect, Renderer, Size, Texture};
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::region::Region;
    use super::{
        Choice, Content, Element, Exposure, KEPT_FRAMES, Opaque, Painted, Scene, draw_whole,
        inward, mapped,
    };

    const OUTPUT: Size = Size {
        width: 64,
        height: 48,
    };

    const GREY: Colour = Colour {
        red: 0.2,
        green: 0.2,
        blue: 0.2,
        alpha: 1.0,
    };

    fn rect(x: i32, y: i32, width: u32, height: u32) -> Rect {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    fn renderer() -> Renderer {
        Renderer::new(&Display::surfaceless().expect("the surfaceless display"))
            .expect("a renderer")
    }

    /// A texture of `size` of one colour, opaque or not as `format` is.
    fn texture(renderer: &mut Renderer, format: Format, size: Size, byte: u8) -> Texture {
        let length = usize::try_from(size.width * size.height * 4).expect("a small texture");
        renderer
            .upload(
                format,
                size,
                usize::try_from(size.width * 4).expect("a row"),
                &vec![byte; length],
            )
            .expect("the texture")
    }

    fn placed(texture: &Texture, destination: Rect) -> Element<'_> {
        Element {
            content: Content::Texture {
                texture,
                source: Rect::of(texture.size()),
            },
            destination,
            clip: Rect::of(OUTPUT),
            alpha: 1.0,
            opaque: Opaque::NONE,
        }
    }

    fn damage(scene: &Scene) -> Vec<Rect> {
        let mut rectangles = scene.damage().rectangles().to_vec();
        rectangles.sort_by_key(|rect| (rect.y, rect.x));
        rectangles
    }

    #[test]
    fn the_first_frame_is_whole_and_a_frame_that_changed_nothing_is_not_drawn() {
        let mut renderer = renderer();
        let window = texture(
            &mut renderer,
            Format::Xrgb8888,
            Size {
                width: 10,
                height: 10,
            },
            9,
        );
        let elements = [placed(&window, rect(5, 5, 10, 10))];
        let mut scene = Scene::new(OUTPUT);
        assert!(scene.prepare(&elements, 0));
        assert_eq!(damage(&scene), [Rect::of(OUTPUT)]);
        assert_eq!(scene.painted().damaged, 64 * 48);
        // The window hides the background beneath it: each pixel drawn once.
        assert_eq!(scene.painted().drawn, 64 * 48);
        assert_eq!(scene.painted().elements, 1);
        assert!(!scene.prepare(&elements, 1));
        assert!(scene.damage().is_empty());
        assert_eq!(scene.painted(), Painted::default());
        scene.invalidate();
        assert!(scene.prepare(&elements, 1));
        assert_eq!(damage(&scene), [Rect::of(OUTPUT)]);
    }

    #[test]
    fn one_pixel_updated_repaints_that_pixel_and_the_buffers_behind_add_their_frames() {
        let mut renderer = renderer();
        let size = Size {
            width: 20,
            height: 20,
        };
        let window = texture(&mut renderer, Format::Argb8888, size, 200);
        let elements = [placed(&window, rect(10, 10, 20, 20))];
        let mut scene = Scene::new(OUTPUT);
        assert!(scene.prepare(&elements, 0));
        renderer
            .update(&window, rect(3, 4, 1, 1), 80, &[1; 80])
            .expect("one pixel");
        assert!(scene.prepare(&elements, 1));
        assert_eq!(damage(&scene), [rect(13, 14, 1, 1)]);
        // Translucent: the pixel is drawn over the background cleared.
        assert_eq!(scene.painted().drawn, 2);
        renderer
            .update(&window, rect(0, 0, 2, 1), 80, &[1; 80])
            .expect("two pixels");
        // A buffer two frames old misses the frame before too.
        assert!(scene.prepare(&elements, 2));
        assert_eq!(damage(&scene), [rect(10, 10, 2, 1), rect(13, 14, 1, 1)]);
        // The oldest buffer the frames kept cover is drawn in part.
        for _ in 0..KEPT_FRAMES {
            renderer
                .update(&window, rect(0, 0, 1, 1), 80, &[1; 80])
                .expect("a pixel");
            assert!(scene.prepare(&elements, 1));
        }
        renderer
            .update(&window, rect(5, 5, 1, 1), 80, &[1; 80])
            .expect("a pixel");
        let oldest = u32::try_from(KEPT_FRAMES + 1).expect("a small age");
        assert!(scene.prepare(&elements, oldest));
        assert_eq!(damage(&scene), [rect(10, 10, 1, 1), rect(15, 15, 1, 1)]);
        // One older than the frames kept, or of no known age, is whole.
        renderer
            .update(&window, rect(0, 0, 1, 1), 80, &[1; 80])
            .expect("a pixel");
        let too_old = u32::try_from(KEPT_FRAMES + 2).expect("a small age");
        assert!(scene.prepare(&elements, too_old));
        assert_eq!(damage(&scene), [Rect::of(OUTPUT)]);
        renderer
            .update(&window, rect(0, 0, 1, 1), 80, &[1; 80])
            .expect("a pixel");
        assert!(scene.prepare(&elements, 0));
        assert_eq!(damage(&scene), [Rect::of(OUTPUT)]);
    }

    #[test]
    fn a_texture_updated_past_what_it_remembers_is_new_throughout() {
        let mut renderer = renderer();
        let size = Size {
            width: 4,
            height: 4,
        };
        let window = texture(&mut renderer, Format::Argb8888, size, 7);
        let elements = [placed(&window, rect(0, 0, 4, 4))];
        let mut scene = Scene::new(OUTPUT);
        assert!(scene.prepare(&elements, 0));
        for _ in 0..=atomos_graphics::KEPT_REVISIONS {
            renderer
                .update(&window, rect(0, 0, 1, 1), 16, &[1; 16])
                .expect("a pixel");
        }
        assert!(scene.prepare(&elements, 1));
        assert_eq!(damage(&scene), [rect(0, 0, 4, 4)]);
    }

    #[test]
    fn a_moved_window_repaints_where_it_was_and_where_it_is() {
        let mut renderer = renderer();
        let window = texture(
            &mut renderer,
            Format::Xrgb8888,
            Size {
                width: 8,
                height: 8,
            },
            3,
        );
        let mut scene = Scene::new(OUTPUT);
        assert!(scene.prepare(&[placed(&window, rect(0, 0, 8, 8))], 0));
        assert!(scene.prepare(&[placed(&window, rect(20, 0, 8, 8))], 1));
        assert_eq!(damage(&scene), [rect(0, 0, 8, 8), rect(20, 0, 8, 8)]);
        // Gone, it repaints where it was; back, where it is.
        assert!(scene.prepare(&[], 1));
        assert_eq!(damage(&scene), [rect(20, 0, 8, 8)]);
        assert!(scene.prepare(&[placed(&window, rect(30, 30, 8, 8))], 1));
        assert_eq!(damage(&scene), [rect(30, 30, 8, 8)]);
    }

    #[test]
    fn raising_a_window_repaints_that_window_alone() {
        let mut renderer = renderer();
        let size = Size {
            width: 16,
            height: 16,
        };
        let windows: Vec<Texture> = (0..4)
            .map(|index| texture(&mut renderer, Format::Xrgb8888, size, index * 40))
            .collect();
        let places = [
            rect(0, 0, 16, 16),
            rect(8, 8, 16, 16),
            rect(16, 16, 16, 16),
            rect(24, 24, 16, 16),
        ];
        let stack = |order: [usize; 4]| -> Vec<Element<'_>> {
            order
                .iter()
                .map(|index| placed(&windows[*index], places[*index]))
                .collect()
        };
        let mut scene = Scene::new(OUTPUT);
        assert!(scene.prepare(&stack([0, 1, 2, 3]), 0));
        assert!(scene.prepare(&stack([1, 2, 3, 0]), 1));
        assert_eq!(damage(&scene), [places[0]]);
        // Lowered again: the same window, nothing of the others.
        assert!(scene.prepare(&stack([0, 1, 2, 3]), 1));
        assert_eq!(damage(&scene), [places[0]]);
    }

    #[test]
    fn what_an_opaque_window_hides_is_not_drawn_and_what_is_translucent_is() {
        let mut renderer = renderer();
        let below = texture(
            &mut renderer,
            Format::Xrgb8888,
            Size {
                width: 32,
                height: 32,
            },
            1,
        );
        let covering = texture(&mut renderer, Format::Xrgb8888, OUTPUT, 2);
        let pointer = texture(
            &mut renderer,
            Format::Argb8888,
            Size {
                width: 4,
                height: 4,
            },
            128,
        );
        let elements = [
            placed(&below, rect(0, 0, 32, 32)),
            placed(&covering, Rect::of(OUTPUT)),
            placed(&pointer, rect(10, 10, 4, 4)),
        ];
        let mut scene = Scene::new(OUTPUT);
        assert!(scene.prepare(&elements, 0));
        assert_eq!(
            scene.painted(),
            Painted {
                damaged: 64 * 48,
                drawn: 64 * 48 + 16,
                elements: 2,
                told_changed: None,
                scanout: Choice::Composite,
            }
        );
        // Half transparent, the covering window hides nothing.
        let mut faded = elements;
        faded[1].alpha = 0.5;
        assert!(scene.prepare(&faded, 1));
        assert_eq!(scene.painted().elements, 3);
        // The covering window, the one beneath, and the background where
        // that opaque one does not hide it.
        assert_eq!(
            scene.painted().drawn,
            64 * 48 + 32 * 32 + (64 * 48 - 32 * 32) + 16
        );
    }

    /// `texture` at `destination`, saying `region` of it opaque, its surface
    /// as large as its texture.
    fn saying<'a>(texture: &'a Texture, destination: Rect, region: &'a [Rect]) -> Element<'a> {
        Element {
            opaque: Opaque {
                region,
                size: texture.size(),
            },
            ..placed(texture, destination)
        }
    }

    #[test]
    fn what_an_opaque_region_says_hides_as_an_opaque_format_does() {
        let mut renderer = renderer();
        let below = texture(&mut renderer, Format::Xrgb8888, OUTPUT, 1);
        // Of a format with alpha, as GTK's windows are, around a body it
        // says is opaque: its shadow, ten pixels wide.
        let covering = texture(&mut renderer, Format::Argb8888, OUTPUT, 2);
        let body = [rect(10, 10, 44, 28)];
        let elements = [
            placed(&below, Rect::of(OUTPUT)),
            saying(&covering, Rect::of(OUTPUT), &body),
        ];
        let mut scene = Scene::new(OUTPUT);
        assert!(scene.prepare(&elements, 0));
        // The covering window whole, and of the one beneath only what the
        // body leaves: no background, which the window beneath hides.
        assert_eq!(
            scene.painted(),
            Painted {
                damaged: 64 * 48,
                drawn: 64 * 48 + (64 * 48 - 44 * 28),
                elements: 2,
                told_changed: None,
                scanout: Choice::Composite,
            }
        );
        // Faded, it hides nothing, whatever it says.
        let mut faded = elements;
        faded[1].alpha = 0.5;
        assert!(scene.prepare(&faded, 1));
        assert_eq!(scene.painted().drawn, 64 * 48 * 2);
    }

    #[test]
    fn what_a_window_says_is_opaque_is_drawn_as_opaque_though_its_pixels_are_not() {
        // A client's word is taken as Mutter and wlroots take it: what it
        // hides is not drawn, and the body it says is opaque is drawn
        // unblended -- in part, by the scene, as drawn whole.
        let mut renderer = renderer();
        let below = texture(&mut renderer, Format::Xrgb8888, OUTPUT, 200);
        let lying = texture(&mut renderer, Format::Argb8888, OUTPUT, 100);
        let body = [rect(10, 10, 44, 28)];
        let elements = [
            placed(&below, Rect::of(OUTPUT)),
            saying(&lying, Rect::of(OUTPUT), &body),
        ];
        let mut scene = Scene::new(OUTPUT);
        assert!(scene.prepare(&elements, 0));
        let mut target = renderer.offscreen(OUTPUT).expect("an output");
        let mut frame = renderer.frame(&mut target).expect("a frame");
        scene.paint(&elements, &mut frame, GREY);
        frame.finish().expect("the frame");
        let drawn = renderer
            .read(&target, Rect::of(OUTPUT))
            .expect("the pixels");
        assert!(drawn == drawn_whole(&mut renderer, &elements));
        let at = |x: usize, y: usize| {
            let index = (y * 64 + x) * 4;
            drawn[index..index + 4].to_vec()
        };
        // Inside the body its own pixels at full alpha, nothing beneath.
        assert_eq!(at(20, 20), [100, 100, 100, 255]);
        // In its shadow, blended over the window beneath: 100 and 200 times
        // what its alpha leaves, 155 of 255.
        let shadow = at(2, 2);
        assert!(
            (221..=222).contains(&shadow[0]) && shadow[3] == 255,
            "{shadow:?}"
        );
    }

    #[test]
    fn what_lies_off_the_output_or_outside_its_surface_hides_nothing() {
        let mut renderer = renderer();
        let covering = texture(&mut renderer, Format::Argb8888, OUTPUT, 2);
        let output = Rect::of(OUTPUT);
        let mut hidden = Region::default();
        // Opaque throughout, as it says, but beside the output.
        let whole = [output];
        saying(&covering, rect(100, 100, 64, 48), &whole).hide(output, &mut hidden);
        // On the output, saying a rectangle beyond its own pixels opaque.
        let beyond = [rect(70, 50, 10, 10)];
        saying(&covering, output, &beyond).hide(output, &mut hidden);
        // Half on the output, saying a part of it opaque that is off it.
        let off = [rect(40, 0, 20, 20)];
        saying(&covering, rect(40, 0, 64, 48), &off).hide(output, &mut hidden);
        assert!(hidden.is_empty(), "{:?}", hidden.rectangles());
        // Its body said, that is hidden.
        let body = [rect(10, 10, 44, 28)];
        saying(&covering, output, &body).hide(output, &mut hidden);
        assert_eq!(hidden.rectangles(), body);
    }

    /// `beneath` at (10, 10), and over it `covering`, as large as the
    /// output, saying `region` of it opaque.
    fn covered<'a>(
        beneath: &'a Texture,
        covering: &'a Texture,
        region: &'a [Rect],
    ) -> [Element<'a>; 2] {
        [
            placed(beneath, rect(10, 10, 20, 20)),
            saying(covering, Rect::of(OUTPUT), region),
        ]
    }

    #[test]
    fn a_window_covered_whole_that_draws_draws_no_frame() {
        // The damage bench of a covered window: the one beneath updates a
        // pixel, then all of it; a window opaque throughout that says so
        // over it leaves no pixel changed, and the frame is neither drawn
        // nor flipped. Where it is uncovered, its update shows there alone.
        let mut renderer = renderer();
        let size = Size {
            width: 20,
            height: 20,
        };
        let beneath = texture(&mut renderer, Format::Argb8888, size, 200);
        let covering = renderer
            .upload(Format::Argb8888, OUTPUT, 64 * 4, &pixels(64 * 48, 9, true))
            .expect("the texture");
        let whole = [Rect::of(OUTPUT)];
        let mut scene = Scene::new(OUTPUT);
        assert!(scene.prepare(&covered(&beneath, &covering, &whole), 0));
        renderer
            .update(&beneath, rect(3, 4, 1, 1), 80, &[1; 80])
            .expect("one pixel");
        assert!(!scene.prepare(&covered(&beneath, &covering, &whole), 1));
        assert!(scene.damage().is_empty());
        renderer
            .update(&beneath, Rect::of(size), 80, &[1; 1600])
            .expect("every pixel");
        assert!(!scene.prepare(&covered(&beneath, &covering, &whole), 1));
        // A hole in what it says: no pixel changes by that alone, the
        // window being opaque throughout. The update after it shows
        // through the hole alone.
        let holed = [
            rect(0, 0, 64, 15),
            rect(0, 15, 15, 33),
            rect(17, 15, 47, 33),
        ];
        assert!(!scene.prepare(&covered(&beneath, &covering, &holed), 1));
        renderer
            .update(&beneath, Rect::of(size), 80, &[2; 1600])
            .expect("every pixel");
        assert!(scene.prepare(&covered(&beneath, &covering, &holed), 1));
        assert_eq!(damage(&scene), [rect(15, 15, 2, 15)]);
    }

    #[test]
    fn an_opaque_region_is_held_to_its_surface_and_mapped_inwards() {
        let size = Size {
            width: 10,
            height: 10,
        };
        // Unscaled: where it is, held to the surface.
        assert_eq!(
            inward(rect(2, 3, 4, 5), size, rect(100, 100, 10, 10), false),
            Some(rect(102, 103, 4, 5))
        );
        // The same, its texture scaled -- a buffer of another scale than
        // the surface's drawn at the surface's size: a pixel less on each
        // side.
        assert_eq!(
            inward(rect(2, 3, 4, 5), size, rect(100, 100, 10, 10), true),
            Some(rect(103, 104, 2, 3))
        );
        assert_eq!(
            inward(rect(-5, -5, 100, 100), size, rect(0, 0, 10, 10), false),
            Some(rect(0, 0, 10, 10))
        );
        assert_eq!(
            inward(rect(20, 20, 4, 4), size, rect(0, 0, 10, 10), false),
            None
        );
        // Halved, its edges rounded inwards and a pixel less on each side,
        // where the filter blends in what lies beyond it.
        assert_eq!(
            inward(rect(1, 1, 8, 8), size, rect(0, 0, 5, 5), true),
            Some(rect(2, 2, 1, 1))
        );
        // Doubled, and too small to cover a pixel once scaled.
        assert_eq!(
            inward(rect(2, 2, 4, 4), size, rect(0, 0, 20, 20), true),
            Some(rect(5, 5, 6, 6))
        );
        assert_eq!(
            inward(rect(1, 1, 1, 1), size, rect(0, 0, 15, 15), true),
            None
        );
        // A surface of no pixels, or drawn into none, says nothing.
        assert_eq!(
            inward(rect(0, 0, 1, 1), Size::default(), rect(0, 0, 10, 10), false),
            None
        );
        assert_eq!(
            inward(rect(0, 0, 10, 10), size, rect(0, 0, 0, 0), true),
            None
        );
    }

    #[test]
    fn an_element_is_exposed_where_nothing_opaque_above_hides_all_of_it() {
        let mut renderer = renderer();
        let small = Size {
            width: 8,
            height: 8,
        };
        let window = texture(&mut renderer, Format::Argb8888, small, 7);
        let covering = texture(&mut renderer, Format::Xrgb8888, OUTPUT, 3);
        let saying_all = texture(&mut renderer, Format::Argb8888, OUTPUT, 3);
        let all = [Rect::of(OUTPUT)];
        let mut exposure = Exposure::default();
        let on = placed(&window, rect(4, 4, 8, 8));
        // Alone, it shows; off the output, or wholly transparent, it does
        // not.
        assert_eq!(exposure.of(&[on], OUTPUT), [true]);
        let mut transparent = on;
        transparent.alpha = 0.0;
        assert_eq!(exposure.of(&[transparent], OUTPUT), [false]);
        assert_eq!(
            exposure.of(&[placed(&window, rect(64, 0, 8, 8))], OUTPUT),
            [false]
        );
        // Under an opaque format, or a region that says all of it, it is
        // hidden; under a part, or a faded window, it shows.
        assert_eq!(
            exposure.of(&[on, placed(&covering, Rect::of(OUTPUT))], OUTPUT),
            [false, true]
        );
        assert_eq!(
            exposure.of(&[on, saying(&saying_all, Rect::of(OUTPUT), &all)], OUTPUT),
            [false, true]
        );
        let part = [rect(0, 0, 10, 48)];
        assert_eq!(
            exposure.of(&[on, saying(&saying_all, Rect::of(OUTPUT), &part)], OUTPUT),
            [true, true]
        );
        let mut faded = placed(&covering, Rect::of(OUTPUT));
        faded.alpha = 0.5;
        assert_eq!(exposure.of(&[on, faded], OUTPUT), [true, true]);
        // A colour of full alpha hides as an opaque texture does; one
        // translucent does not.
        let fill = |alpha: f32| Element {
            content: Content::Fill(Colour { alpha, ..GREY }),
            destination: Rect::of(OUTPUT),
            clip: Rect::of(OUTPUT),
            alpha: 1.0,
            opaque: Opaque::NONE,
        };
        assert_eq!(exposure.of(&[on, fill(1.0)], OUTPUT), [false, true]);
        assert_eq!(exposure.of(&[on, fill(0.5)], OUTPUT), [true, true]);
    }

    #[test]
    fn a_translucent_fill_is_drawn_over_what_lies_beneath_by_its_alpha() {
        let mut renderer = renderer();
        let mut target = renderer.offscreen(OUTPUT).expect("an output");
        let red = Colour {
            red: 1.0,
            green: 0.0,
            blue: 0.0,
            alpha: 1.0,
        };
        let elements = [Element {
            content: Content::Fill(red),
            destination: rect(0, 0, 4, 4),
            clip: Rect::of(OUTPUT),
            alpha: 0.5,
            opaque: Opaque::NONE,
        }];
        let mut scene = Scene::new(OUTPUT);
        assert!(scene.prepare(&elements, 0));
        let mut frame = renderer.frame(&mut target).expect("a frame");
        scene.paint(&elements, &mut frame, GREY);
        frame.finish().expect("the frame");
        // Half red over the grey of 0.2 (51): red 0.5 + 0.1, green and
        // blue 0.1, opaque.
        let pixel = renderer.read(&target, rect(1, 1, 1, 1)).expect("a pixel");
        let near = |byte: u8, wanted: u8| byte.abs_diff(wanted) <= 2;
        assert!(
            near(pixel[0], 153) && near(pixel[1], 25) && near(pixel[2], 25) && pixel[3] == 255,
            "{pixel:?}"
        );
        // Beside it, the background alone.
        let beside = renderer.read(&target, rect(5, 5, 1, 1)).expect("a pixel");
        assert_eq!(beside, [51, 51, 51, 255]);
    }

    #[test]
    fn a_change_to_a_part_of_a_texture_not_shown_repaints_nothing() {
        let mut renderer = renderer();
        let size = Size {
            width: 4,
            height: 4,
        };
        let window = texture(&mut renderer, Format::Xrgb8888, size, 7);
        // Its left half, unscaled.
        let elements = [Element {
            content: Content::Texture {
                texture: &window,
                source: rect(0, 0, 2, 4),
            },
            destination: rect(10, 10, 2, 4),
            clip: Rect::of(OUTPUT),
            alpha: 1.0,
            opaque: Opaque::NONE,
        }];
        let mut scene = Scene::new(OUTPUT);
        assert!(scene.prepare(&elements, 0));
        renderer
            .update(&window, rect(3, 0, 1, 1), 16, &[1; 16])
            .expect("a pixel");
        assert!(!scene.prepare(&elements, 1));
        assert_eq!(damage(&scene), []);
        // In the half shown, the same change repaints its pixel.
        renderer
            .update(&window, rect(1, 0, 1, 1), 16, &[1; 16])
            .expect("a pixel");
        assert!(scene.prepare(&elements, 1));
        assert_eq!(damage(&scene), [rect(11, 10, 1, 1)]);
    }

    #[test]
    fn a_frame_of_fifty_thousand_surfaces_is_compared_in_n_log_n_steps() {
        // A client's 50,000 subsurfaces of a pixel each, at places of their
        // own -- and then all at one place, known by their order alone.
        // Each found by a walk through the last frame's, the second frame
        // costs 1.25 billion comparisons, seconds even optimised; by a
        // search among the last frame's sorted, a few milliseconds.
        let size = Size {
            width: 250,
            height: 200,
        };
        for spread in [true, false] {
            let elements: Vec<Element<'_>> = (0..50_000)
                .map(|index| Element {
                    content: Content::Fill(GREY),
                    destination: if spread {
                        rect(index % 250, index / 250, 1, 1)
                    } else {
                        rect(0, 0, 1, 1)
                    },
                    clip: Rect::of(size),
                    alpha: 1.0,
                    opaque: Opaque::NONE,
                })
                .collect();
            let mut scene = Scene::new(size);
            assert!(scene.prepare(&elements, 0));
            let started = std::time::Instant::now();
            assert!(!scene.prepare(&elements, 1), "nothing changed");
            let took = started.elapsed();
            assert!(
                took < std::time::Duration::from_secs(2),
                "{took:?} to compare a frame of {} elements",
                elements.len()
            );
        }
    }

    #[test]
    fn drawn_whole_an_element_off_the_output_draws_nothing() {
        let mut renderer = renderer();
        let fill = |destination: Rect| Element {
            content: Content::Fill(Colour {
                red: 1.0,
                green: 0.0,
                blue: 0.0,
                alpha: 1.0,
            }),
            destination,
            clip: Rect::of(OUTPUT),
            alpha: 1.0,
            opaque: Opaque::NONE,
        };
        let shown = fill(rect(4, 4, 8, 8));
        let pixels = drawn_whole(&mut renderer, &[shown, fill(rect(64, 0, 8, 8))]);
        assert_eq!(pixels, drawn_whole(&mut renderer, &[shown]));
        let red = pixels
            .chunks(4)
            .filter(|pixel| pixel[..3] == [255, 0, 0])
            .count();
        assert_eq!(red, 64);
    }

    #[test]
    fn a_fill_is_known_by_its_colour_and_place() {
        let mut scene = Scene::new(OUTPUT);
        let fill = |colour: Colour, destination: Rect| Element {
            content: Content::Fill(colour),
            destination,
            clip: Rect::of(OUTPUT),
            alpha: 1.0,
            opaque: Opaque::NONE,
        };
        assert!(scene.prepare(&[fill(GREY, rect(0, 0, 4, 4))], 0));
        assert!(!scene.prepare(&[fill(GREY, rect(0, 0, 4, 4))], 1));
        let red = Colour { red: 1.0, ..GREY };
        assert!(scene.prepare(&[fill(red, rect(0, 0, 4, 4))], 1));
        assert_eq!(damage(&scene), [rect(0, 0, 4, 4)]);
        // Faded, the same fill repaints its place.
        let mut faded = fill(red, rect(0, 0, 4, 4));
        faded.alpha = 0.5;
        assert!(scene.prepare(&[faded], 1));
        assert_eq!(damage(&scene), [rect(0, 0, 4, 4)]);
        // Outside the output, nothing of it is drawn.
        assert!(scene.prepare(&[fill(red, rect(100, 100, 4, 4))], 1));
        assert_eq!(damage(&scene), [rect(0, 0, 4, 4)]);
        assert_eq!(scene.painted().elements, 0);
    }

    #[test]
    fn a_change_of_a_scaled_texture_takes_a_texel_more_on_each_side() {
        let size = Size {
            width: 10,
            height: 10,
        };
        let source = rect(0, 0, 10, 10);
        assert_eq!(
            mapped(rect(2, 2, 1, 1), size, source, rect(100, 100, 10, 10)),
            Some(rect(102, 102, 1, 1))
        );
        // Twice the size: texels 1 to 3, six output pixels across.
        assert_eq!(
            mapped(rect(2, 2, 1, 1), size, source, rect(0, 0, 20, 20)),
            Some(rect(2, 2, 6, 6))
        );
        // Ten times: still every pixel that samples within a texel of it.
        assert_eq!(
            mapped(rect(5, 5, 1, 1), size, source, rect(0, 0, 100, 100)),
            Some(rect(40, 40, 30, 30))
        );
        // Halved: texels 2 to 4 land on output pixels 1 and 2.
        assert_eq!(
            mapped(rect(3, 3, 1, 1), size, source, rect(0, 0, 5, 5)),
            Some(rect(1, 1, 2, 2))
        );
        // Outside the texture, or a part of no pixels, nothing.
        assert_eq!(
            mapped(rect(20, 20, 1, 1), size, source, rect(0, 0, 10, 10)),
            None
        );
        assert_eq!(
            mapped(rect(20, 20, 1, 1), size, source, rect(0, 0, 20, 20)),
            None
        );
        assert_eq!(
            mapped(rect(0, 0, 1, 1), size, rect(0, 0, 0, 0), rect(0, 0, 10, 10)),
            None
        );
    }

    #[test]
    fn a_change_just_outside_a_scaled_part_shown_repaints_its_edge() {
        let size = Size {
            width: 10,
            height: 10,
        };
        // Unscaled, a part of the texture: a change inside it moves with
        // it, one outside it is not shown.
        let part = rect(4, 4, 4, 4);
        assert_eq!(
            mapped(rect(5, 5, 2, 2), size, part, rect(0, 0, 4, 4)),
            Some(rect(1, 1, 2, 2))
        );
        assert_eq!(mapped(rect(3, 3, 1, 1), size, part, rect(0, 0, 4, 4)), None);
        // Scaled, the texel beside the part blends into its edge.
        assert_eq!(
            mapped(rect(3, 3, 1, 1), size, part, rect(0, 0, 8, 8)),
            Some(rect(0, 0, 2, 2))
        );
    }

    #[test]
    fn coordinates_at_their_ends_are_mapped_without_overflow() {
        let huge = Size {
            width: u32::MAX,
            height: u32::MAX,
        };
        let far = rect(i32::MAX - 1, i32::MAX - 1, u32::MAX, u32::MAX);
        let whole = rect(i32::MIN, i32::MIN, u32::MAX, u32::MAX);
        // The far texels, squeezed onto one pixel, land on it.
        assert_eq!(
            mapped(far, huge, whole, rect(0, 0, 1, 1)),
            Some(rect(0, 0, 1, 1))
        );
        let mapped_whole = mapped(whole, huge, rect(0, 0, 1, 1), whole);
        assert_eq!(mapped_whole.map(|rect| rect.x), Some(i32::MIN));
    }

    /// The elements the property test drives: four windows, the first
    /// and third opaque by their format, the fourth of a format with alpha
    /// but opaque throughout and saying a part of it is by its opaque
    /// region, the second of translucent pixels it says in part are opaque
    /// all the same, and two fills, the first opaque.
    const DRIVEN: usize = 6;

    /// The window of the property test whose opaque region it drives.
    const SAYS_OPAQUE: usize = 3;

    /// The window of the property test that lies: its pixels translucent,
    /// it says [`LIE`] of them is opaque.
    const LIES: usize = 1;

    /// What the lying window says is opaque, in its pixels.
    const LIE: [Rect; 1] = [Rect {
        x: 3,
        y: 5,
        width: 9,
        height: 7,
    }];

    /// One step of a desktop the property test drives.
    #[derive(Debug, Clone)]
    enum Step {
        /// A window's pixels in a rectangle set to a byte.
        Update(usize, Rect, u8),
        /// An element moved by an offset.
        Move(usize, i32, i32),
        /// An element drawn at another size: a window scaled.
        Resize(usize, u32, u32),
        /// A window shown from another part of its texture.
        Crop(usize, Rect),
        /// An element given another opacity.
        Fade(usize, bool),
        /// An element raised to the top.
        Raise(usize),
        /// An element hidden or shown again.
        Toggle(usize),
        /// The opaque region of [`SAYS_OPAQUE`] set anew, in its pixels.
        Opaque(Rect),
    }

    fn steps() -> impl proptest::strategy::Strategy<Value = Vec<Step>> {
        use proptest::prelude::prop_oneof;
        use proptest::strategy::Strategy as _;
        let element = 0_usize..DRIVEN;
        let window = 0_usize..4;
        proptest::collection::vec(
            prop_oneof![
                (
                    window.clone(),
                    0_i32..8,
                    0_i32..8,
                    1_u32..8,
                    1_u32..8,
                    proptest::num::u8::ANY
                )
                    .prop_map(|(index, x, y, width, height, byte)| {
                        Step::Update(index, rect(x, y, width, height), byte)
                    }),
                (element.clone(), -12_i32..12, -12_i32..12)
                    .prop_map(|(index, x, y)| Step::Move(index, x, y)),
                (element.clone(), 4_u32..40, 4_u32..40)
                    .prop_map(|(index, width, height)| Step::Resize(index, width, height)),
                (window, 0_i32..8, 0_i32..8, 4_u32..9, 4_u32..9).prop_map(
                    |(index, x, y, width, height)| Step::Crop(index, rect(x, y, width, height))
                ),
                (element.clone(), proptest::bool::ANY)
                    .prop_map(|(index, faded)| Step::Fade(index, faded)),
                element.clone().prop_map(Step::Raise),
                element.prop_map(Step::Toggle),
                (0_i32..16, 0_i32..16, 0_u32..17, 0_u32..17)
                    .prop_map(|(x, y, width, height)| Step::Opaque(rect(x, y, width, height))),
            ],
            1..12,
        )
    }

    /// What `elements` show drawn whole, without a scene: the oracle a
    /// frame drawn by its damage, after its culling, is held to.
    fn drawn_whole(renderer: &mut Renderer, elements: &[Element<'_>]) -> Vec<u8> {
        let mut target = renderer.offscreen(OUTPUT).expect("an output");
        let mut frame = renderer.frame(&mut target).expect("a frame");
        draw_whole(elements, &mut frame, OUTPUT, GREY);
        frame.finish().expect("the frame");
        renderer
            .read(&target, Rect::of(OUTPUT))
            .expect("the pixels")
    }

    /// The state of one driven element.
    #[derive(Debug, Clone, Copy)]
    struct Driven {
        place: Rect,
        source: Rect,
        alpha: f32,
        hidden: bool,
    }

    /// The desktop the property test drives: four windows' textures, two
    /// fills' colours, each element's state and their order, and the
    /// opaque region of [`SAYS_OPAQUE`].
    struct Desk {
        windows: Vec<Texture>,
        fills: [Colour; 2],
        driven: Vec<Driven>,
        order: Vec<usize>,
        opaque: [Rect; 1],
    }

    /// `pixels` pixels of `byte` in each channel, of full alpha where
    /// `opaque` says: the window of [`SAYS_OPAQUE`] never lies about its
    /// opaque region.
    fn pixels(pixels: usize, byte: u8, opaque: bool) -> Vec<u8> {
        let alpha = if opaque { u8::MAX } else { byte };
        [byte, byte, byte, alpha].repeat(pixels)
    }

    impl Desk {
        fn new(renderer: &mut Renderer) -> Self {
            let size = Size {
                width: 16,
                height: 16,
            };
            let formats = [
                Format::Xrgb8888,
                Format::Argb8888,
                Format::Xrgb8888,
                Format::Argb8888,
            ];
            let windows = formats
                .iter()
                .enumerate()
                .map(|(index, format)| {
                    let byte = u8::try_from(index * 60 + 30).expect("a byte");
                    renderer
                        .upload(
                            *format,
                            size,
                            16 * 4,
                            &pixels(16 * 16, byte, index == SAYS_OPAQUE),
                        )
                        .expect("the texture")
                })
                .collect();
            let fills = [
                Colour {
                    red: 0.0,
                    green: 0.5,
                    blue: 0.0,
                    alpha: 1.0,
                },
                Colour {
                    red: 0.25,
                    green: 0.0,
                    blue: 0.25,
                    alpha: 0.5,
                },
            ];
            let at = [
                rect(4, 4, 16, 16),
                rect(14, 10, 16, 16),
                rect(30, 20, 16, 16),
                rect(20, 16, 16, 16),
                rect(40, 2, 12, 12),
                rect(10, 30, 20, 10),
            ];
            let driven = at
                .iter()
                .map(|place| Driven {
                    place: *place,
                    source: Rect::of(size),
                    alpha: 1.0,
                    hidden: false,
                })
                .collect();
            Self {
                windows,
                fills,
                driven,
                order: (0..DRIVEN).collect(),
                opaque: [rect(2, 2, 12, 12)],
            }
        }

        fn apply(&mut self, renderer: &mut Renderer, step: &Step) {
            match step {
                Step::Update(index, region, byte) => {
                    let stride = 16 * 4;
                    renderer
                        .update(
                            &self.windows[*index],
                            *region,
                            stride,
                            &pixels(16 * 16, *byte, *index == SAYS_OPAQUE),
                        )
                        .expect("the update");
                }
                Step::Move(index, x, y) => {
                    self.driven[*index].place.x += x;
                    self.driven[*index].place.y += y;
                }
                Step::Resize(index, width, height) => {
                    self.driven[*index].place.width = *width;
                    self.driven[*index].place.height = *height;
                }
                Step::Crop(index, source) => self.driven[*index].source = *source,
                Step::Fade(index, faded) => {
                    self.driven[*index].alpha = if *faded { 0.5 } else { 1.0 };
                }
                Step::Raise(index) => {
                    self.order.retain(|kept| kept != index);
                    self.order.push(*index);
                }
                Step::Toggle(index) => {
                    self.driven[*index].hidden = !self.driven[*index].hidden;
                }
                Step::Opaque(region) => self.opaque = [*region],
            }
        }

        fn elements(&self) -> Vec<Element<'_>> {
            self.order
                .iter()
                .filter(|index| !self.driven[**index].hidden)
                .map(|index| {
                    let state = self.driven[*index];
                    let content = match self.windows.get(*index) {
                        Some(texture) => Content::Texture {
                            texture,
                            source: state.source,
                        },
                        None => Content::Fill(self.fills[*index - self.windows.len()]),
                    };
                    Element {
                        content,
                        destination: state.place,
                        clip: Rect::of(OUTPUT),
                        alpha: state.alpha,
                        opaque: match *index {
                            SAYS_OPAQUE => Opaque {
                                region: &self.opaque,
                                size: Size {
                                    width: 16,
                                    height: 16,
                                },
                            },
                            LIES => Opaque {
                                region: &LIE,
                                size: Size {
                                    width: 16,
                                    height: 16,
                                },
                            },
                            _ => Opaque::NONE,
                        },
                    }
                })
                .collect()
        }
    }

    fn drive(steps: &[Step], chain: usize) -> Result<(), proptest::test_runner::TestCaseError> {
        let mut renderer = renderer();
        let mut desk = Desk::new(&mut renderer);
        // A swap chain of `chain` buffers, drawn in turn, as EGL ages them.
        let mut buffers: Vec<Offscreen> = (0..chain)
            .map(|_| renderer.offscreen(OUTPUT).expect("a buffer"))
            .collect();
        let mut scene = Scene::new(OUTPUT);
        let mut drawn = 0;
        for step in steps {
            desk.apply(&mut renderer, step);
            let elements = desk.elements();
            let age = if drawn < chain {
                0
            } else {
                u32::try_from(chain).expect("a small chain")
            };
            if !scene.prepare(&elements, age) {
                // Nothing drawn, nothing swapped: the buffer shown stays,
                // and is what a frame drawn whole shows -- whatever changed
                // beneath an opaque element.
                if let Some(last) = drawn.checked_sub(1) {
                    let shown = renderer
                        .read(&buffers[last % chain], Rect::of(OUTPUT))
                        .expect("the pixels");
                    let whole = drawn_whole(&mut renderer, &elements);
                    prop_assert_eq!(
                        shown == whole,
                        true,
                        "undrawn after frame {} of {:?}",
                        drawn,
                        steps
                    );
                }
                continue;
            }
            let buffer = &mut buffers[drawn % chain];
            drawn += 1;
            let mut frame = renderer.frame(buffer).expect("a frame");
            scene.paint(&elements, &mut frame, GREY);
            frame.finish().expect("the frame");
            let partial = renderer.read(buffer, Rect::of(OUTPUT)).expect("the pixels");
            let whole = drawn_whole(&mut renderer, &elements);
            prop_assert_eq!(partial == whole, true, "frame {} of {:?}", drawn, steps);
        }
        Ok(())
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_frame_drawn_in_part_shows_what_a_frame_drawn_whole_shows(
            steps in steps(),
            chain in 1_usize..=3,
        ) {
            drive(&steps, chain)?;
        }
    }
}
