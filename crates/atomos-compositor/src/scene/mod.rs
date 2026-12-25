// SPDX-License-Identifier: GPL-3.0-or-later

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
//! Within the damage, each element is drawn only where nothing opaque above
//! it hides it -- an opaque texture or colour of full alpha -- and the
//! background is cleared only where no opaque element lies, so that a
//! window covering the output costs one quad, not one per window beneath.
//!
//! Its buffers are kept from frame to frame: once warm, finding the damage
//! and what to draw allocates nothing.

pub mod region;

use atomos_graphics::{Colour, Format, Frame, Rect, Size, Texture};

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

/// One thing a frame draws: what, where on the output, the part of the
/// output it may show on, and its opacity.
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
}

impl Element<'_> {
    /// What of the output it shows on, inside `output`.
    fn shown(&self, output: Rect) -> Option<Rect> {
        intersection(self.destination, self.clip).and_then(|shown| intersection(shown, output))
    }

    /// Whether every pixel it draws hides what is beneath.
    fn is_opaque(&self) -> bool {
        let content = match self.content {
            Content::Texture { texture, .. } => texture.format().is_some_and(Format::is_opaque),
            Content::Fill(colour) => colour.alpha >= 1.0,
        };
        content && self.alpha >= 1.0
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
    /// `changes`; `self.current` holds this frame's, `self.previous` the
    /// last's.
    fn compare(&mut self, elements: &[Element<'_>]) {
        self.changes.clear();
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
                                self.changes.add(on_output);
                            }
                        }
                    }
                    None => self.changes.add(shown),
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
            if element.is_opaque() {
                self.hidden.add_exact(shown);
            }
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
    /// Draws the element on `frame` inside `pieces`.
    fn draw(&self, frame: &mut Frame<'_>, pieces: &[Rect]) {
        match self.content {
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
fn mapped(changed: Rect, size: Size, source: Rect, destination: Rect) -> Option<Rect> {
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

    use super::{Content, Element, KEPT_FRAMES, Painted, Scene, draw_whole, mapped};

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

    /// Boundary of the frame's size, 50,000 elements spread and stacked;
    /// oracle the comparison's complexity, n log n: counted in the
    /// comparing thread's own time (CONTRIBUTING rule 45), which the comparison
    /// fills and a loaded machine's run queue does not, held below the two
    /// seconds a quadratic walk passes.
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
                })
                .collect();
            let mut scene = Scene::new(size);
            assert!(scene.prepare(&elements, 0));
            let (changed, took) =
                atomos_testkit::own_time::own_time(|| scene.prepare(&elements, 1));
            assert!(!changed, "nothing changed");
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

    /// The elements the property test drives: three windows, the first
    /// and last opaque by their format, and two fills, the first opaque.
    const DRIVEN: usize = 5;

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
    }

    fn steps() -> impl proptest::strategy::Strategy<Value = Vec<Step>> {
        use proptest::prelude::prop_oneof;
        use proptest::strategy::Strategy as _;
        let element = 0_usize..DRIVEN;
        let window = 0_usize..3;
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

    /// The desktop the property test drives: three windows' textures, two
    /// fills' colours, each element's state and their order.
    struct Desk {
        windows: Vec<Texture>,
        fills: [Colour; 2],
        driven: Vec<Driven>,
        order: Vec<usize>,
    }

    impl Desk {
        fn new(renderer: &mut Renderer) -> Self {
            let size = Size {
                width: 16,
                height: 16,
            };
            let formats = [Format::Xrgb8888, Format::Argb8888, Format::Xrgb8888];
            let windows = formats
                .iter()
                .enumerate()
                .map(|(index, format)| {
                    let byte = u8::try_from(index * 60 + 30).expect("a byte");
                    texture(renderer, *format, size, byte)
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
                            &vec![*byte; stride * 16],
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
                // and is what a frame drawn whole shows.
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
        #[test]
        fn a_frame_drawn_in_part_shows_what_a_frame_drawn_whole_shows(
            steps in steps(),
            chain in 1_usize..=3,
        ) {
            drive(&steps, chain)?;
        }
    }
}
