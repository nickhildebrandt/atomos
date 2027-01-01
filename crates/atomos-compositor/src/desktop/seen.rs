// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What a person can see of each surface in the frame about to be
//! composed, and what follows from it for the clients' buffers: a buffer
//! is read, and a commit asks for a frame, only where what it changes can
//! be seen (roadmap M22.827; findings speed-r12-2 and speed-r23-1).
//!
//! **The seen area** is one pure function of a layout ([`Seen::of`]): for
//! each head, its size and what is laid on it, bottom to top, each
//! thing's place and what it hides ([`Outline`]) -- to the part of each
//! surface seen on each head, in that head's pixels, with how the
//! surface's pixels lie there. It is the scene's own reckoning of what is
//! seen ([`Exposure`]), so that what it calls seen is what a frame draws
//! of the surface, and a change it calls hidden is one the scene would
//! cut. A surface drawn resampled into a region -- a window in the
//! overview's slot or in a workspace's thumbnail, a caption -- is seen
//! whole wherever it is laid: its pixels are few and blended, and the
//! overview reads all it shows, as before. This block reads the union over
//! the heads; the pacing head of each surface (the brief 05-framepacing)
//! reads the same parts head by head.
//!
//! **Of the buffers committed, not of the last frame.** The layout is that
//! of the frame about to be composed: each surface at the size of the
//! buffer it committed last and hiding by that buffer's format and its
//! opaque region, which a buffer waiting to be read carries already
//! ([`Committed`]), never the textures the last frame drew -- a window
//! that grew, or mapped, would hide nothing yet, and a window it uncovers
//! would show its old pixels a frame. A buffer the turn of reads then
//! leaves waiting ([`Desktop::grant_reads`]) leaves the pixels of the frame
//! before beneath it for as long, as the turn leaves any surface's.
//!
//! **What waits.** A surface of which nothing is seen -- covered whole by
//! what is opaque above it, off every head, or not placed at all
//! (minimised, on a workspace not shown) -- keeps its
//! newest buffer waiting, unread; the buffer it replaces is released at
//! once, as a buffer replaced before a frame read it always was; and its
//! commit asks no head for a frame. So does a surface part of which is
//! seen, where what reading its buffer would change -- its damage since
//! it was read, or all of it where its texture cannot take the buffer in
//! place -- lies wholly outside that part: the damage is kept, and grows
//! with each commit, until it is read. A buffer of a surface seen that
//! damages nothing is read, as before: its read copies no row and gives
//! the buffer back. Once a frame's layout shows any of
//! what waits, its buffer is read before that frame is drawn, ahead of the
//! turn of reads as the focus's are ([`reads`]), so that the frame shows
//! the newest pixels. Three kinds are read whatever is seen, as before: a
//! window withheld, reckoned as drawn for what is seen by its pixels
//! ([`super::occlusion`]); the person's hand -- the pointer's surface and
//! a drag's icon; and what the overview holds ready or reads ahead -- its
//! component held hidden, its windows' icons.
//!
//! **One buffer reused.** A client that draws into one `wl_buffer` waits
//! for its release before it draws again: a buffer held waiting would
//! stop it, and with it every change it would make where it is seen. A
//! surface part of which is seen and whose client commits again the buffer
//! it was last read from is read as before, whatever its damage: a frame
//! reads it, finds nothing seen changed, and draws nothing. Of a surface
//! nothing of which is seen the buffer waits all the same, as a window's
//! minimised always has: nothing it draws could be seen.
//!
//! **DMA-BUF.** A client's DMA-BUF buffer is imported as it is made, and
//! becomes the texture as it is read, sampled where it lies: one waiting is
//! not sampled, and the one it replaces is released at once. Each is a
//! texture of its own, so reading one changes all the surface shows.
//!
//! **Presentation feedback** ([`Desktop::take_feedback`]): a surface of
//! which nothing is seen in the frame composed is told its content was
//! never shown (`discarded`), as a window not placed always was; one part
//! of which is seen is told it was presented with the frame, its seen
//! pixels on the screen, whether or not its buffer was read.
//!
//! Mutter copies a shared-memory buffer's damage as it is committed, seen
//! or not, and releases it at once (`meta_wayland_buffer_process_damage`);
//! gnome-shell spent as much of the processor on a covered client as on
//! one minimised or on another workspace (speed-r12's GNOME 48 table).
//! Here a buffer nobody sees costs no read and no frame.

use std::collections::{BTreeMap, BTreeSet};
use std::mem;

use atomos_graphics::{Format, Rect, Size, Texture};
use atomos_wayland::compositor::parent;
use atomos_wayland::shm;
use atomos_wayland::single_pixel_buffer::SinglePixel;
use atomos_wayland_protocols::presentation_time::server::wp_presentation_feedback::WpPresentationFeedback;
use atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::{ObjectId, Resource as _};

use super::{Changed, Content, Desktop, Drawn, every_surface};
use crate::paint::{self, View};
use crate::scene::region::intersection;
use crate::scene::{Exposure, Hides, Outline, mapped};

/// What a surface is drawn from, as a frame or a reckoning of the frame
/// about to be composed finds it.
pub(super) trait Pixels<'a>: Copy {
    /// What `content` is drawn from, where it has anything to draw.
    fn of(content: &'a Content) -> Option<Self>;

    /// The compositor's own `texture` -- a close button's -- as such.
    fn own(texture: &'a Texture) -> Self;

    /// Its size in pixels.
    fn size(self) -> Size;
}

impl<'a> Pixels<'a> for &'a Texture {
    fn of(content: &'a Content) -> Option<Self> {
        content.texture.as_deref()
    }

    fn own(texture: &'a Texture) -> Self {
        texture
    }

    fn size(self) -> Size {
        Texture::size(self)
    }
}

/// What a surface shows once what it committed is read: the buffer
/// waiting, or the texture where none waits -- its size, and whether it
/// hides all that lies beneath it, as the texture it becomes would
/// ([`super::refresh`]): a shared-memory buffer of a format without alpha,
/// a single pixel of full alpha; never a DMA-BUF buffer, whose import
/// names no format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Committed {
    size: Size,
    opaque: bool,
}

impl Pixels<'_> for Committed {
    fn of(content: &Content) -> Option<Self> {
        let Some(attached) = &content.pending else {
            return content.texture.as_deref().map(Self::own);
        };
        let length = |value: i32| u32::try_from(value).unwrap_or_default();
        Some(Self {
            size: Size {
                width: length(content.size.width),
                height: length(content.size.height),
            },
            opaque: hides_whole(attached.buffer()),
        })
    }

    fn own(texture: &Texture) -> Self {
        Self {
            size: texture.size(),
            opaque: texture.format().is_some_and(Format::is_opaque),
        }
    }

    fn size(self) -> Size {
        self.size
    }
}

/// Whether the texture `buffer` becomes hides all that lies beneath it:
/// a shared-memory buffer of a format without alpha, a single pixel of
/// full alpha ([`super::single_pixel`]).
fn hides_whole(buffer: &WlBuffer) -> bool {
    if let Some(pixel) = buffer.data::<SinglePixel>() {
        return pixel.colour().is_opaque();
    }
    buffer
        .data::<shm::BufferData>()
        .and_then(|data| Format::from_wl_shm(data.layout().format.into()))
        .is_some_and(Format::is_opaque)
}

/// One head's layout: its size in pixels, and what is laid on it, bottom
/// to top, each surface named by a `K`.
#[derive(Debug, Clone)]
struct Laid<'a, K = ObjectId> {
    /// Its size in pixels.
    size: Size,
    /// What is laid on it, bottom to top.
    things: Vec<Thing<'a, K>>,
}

/// One thing laid on a head: its place and what it hides, and, where it
/// is a surface's, which surface and how its pixels lie there.
#[derive(Debug, Clone)]
struct Thing<'a, K> {
    /// Its place on the head and what it hides.
    outline: Outline<'a>,
    /// The surface it draws, where it draws one.
    surface: Option<Surface<K>>,
}

/// A surface as a thing laid on a head draws it.
#[derive(Debug, Clone)]
struct Surface<K> {
    /// The surface.
    id: K,
    /// The size of its pixels.
    size: Size,
    /// The part of its pixels drawn.
    source: Rect,
    /// Whether it is seen whole wherever it is laid: drawn resampled into
    /// a region of the overview's.
    whole: bool,
}

/// What a person can see of each surface in a layout ([`Seen::of`]).
#[derive(Debug)]
pub(super) struct Seen<K = ObjectId> {
    surfaces: BTreeMap<K, Sight>,
}

/// What of one surface is seen.
#[derive(Debug)]
enum Sight {
    /// All of it, wherever it lies.
    Whole,
    /// The parts seen on the heads.
    Parts(Vec<Part>),
}

/// The part of a surface seen on one head, and how its pixels lie there.
#[derive(Debug)]
struct Part {
    /// The size of the surface's pixels.
    size: Size,
    /// The part of its pixels drawn.
    source: Rect,
    /// Where they are drawn, in the head's pixels.
    destination: Rect,
    /// What of them is seen, in the head's pixels: rectangles none of
    /// which overlaps another.
    seen: Vec<Rect>,
}

impl<K: Ord + Clone> Seen<K> {
    /// What a person can see of each surface laid on `heads`: on each
    /// head, the part of it shown and not hidden by what is opaque above
    /// it, as the scene reckons it ([`Exposure`]); all of it where it is
    /// laid to be seen whole; nothing of a surface laid nowhere.
    fn of(heads: &[Laid<'_, K>]) -> Self {
        let mut exposure = Exposure::default();
        let mut surfaces: BTreeMap<K, Sight> = BTreeMap::new();
        for laid in heads {
            let outlines: Vec<Outline<'_>> =
                laid.things.iter().map(|thing| thing.outline).collect();
            exposure.outlined(&outlines, laid.size);
            for (index, thing) in laid.things.iter().enumerate() {
                let Some(surface) = &thing.surface else {
                    continue;
                };
                let seen = exposure.seen(index);
                if surface.whole {
                    surfaces.insert(surface.id.clone(), Sight::Whole);
                } else if !seen.is_empty()
                    && let Sight::Parts(parts) = surfaces
                        .entry(surface.id.clone())
                        .or_insert_with(|| Sight::Parts(Vec::new()))
                {
                    parts.push(Part {
                        size: surface.size,
                        source: surface.source,
                        destination: thing.outline.destination,
                        seen: seen.to_vec(),
                    });
                }
            }
        }
        Self { surfaces }
    }

    /// Whether anything of `surface` is seen.
    fn sees(&self, surface: &K) -> bool {
        self.surfaces.contains_key(surface)
    }

    /// Whether `changed`, a region of `surface`'s pixels, changes anything
    /// a person sees: anything of it where the surface is seen whole, else
    /// where it reaches a head -- mapped as the scene maps a texture's
    /// update, widened where resampled -- within the part seen there.
    fn touches(&self, surface: &K, changed: Rect) -> bool {
        match self.surfaces.get(surface) {
            None => false,
            Some(Sight::Whole) => true,
            Some(Sight::Parts(parts)) => parts.iter().any(|part| {
                mapped(changed, part.size, part.source, part.destination).is_some_and(|on_head| {
                    part.seen
                        .iter()
                        .any(|seen| intersection(*seen, on_head).is_some())
                })
            }),
        }
    }

    /// On how many heads `surface` is seen in part: none where it is seen
    /// whole or not at all.
    #[cfg(test)]
    fn parts_of(&self, surface: &K) -> usize {
        match self.surfaces.get(surface) {
            Some(Sight::Parts(parts)) => parts.len(),
            Some(Sight::Whole) | None => 0,
        }
    }
}

/// The thing `drawn`, of the buffers committed, lays on `view`.
fn thing<'a>(drawn: &Drawn<'a, Committed>, view: &View) -> Thing<'a, ObjectId> {
    let (destination, clip) = paint::place_on(drawn, view);
    match drawn {
        Drawn::Texture {
            surface,
            texture,
            source,
            anchor,
            alpha,
            opaque,
            ..
        } => Thing {
            outline: Outline {
                destination,
                clip,
                alpha: *alpha,
                hides: Hides::of_texture(texture.opaque, *opaque, *source, destination),
            },
            surface: surface.as_ref().map(|id| Surface {
                id: id.clone(),
                size: texture.size,
                source: *source,
                whole: anchor.is_none(),
            }),
        },
        Drawn::Fill { colour, .. } => Thing {
            outline: Outline {
                destination,
                clip,
                alpha: 1.0,
                hides: Hides::of_fill(*colour),
            },
            surface: None,
        },
    }
}

impl<K> Seen<K> {
    /// Every surface anything of which is seen.
    fn surfaces(&self) -> impl Iterator<Item = &K> {
        self.surfaces.keys()
    }
}

impl Desktop {
    /// The layout of the frame about to be composed, head by head: what a
    /// frame shows ([`Self::placed`]) and a drag's icon above it, each
    /// surface at the buffer it committed last ([`Committed`]). The
    /// pointer's image, a capture's flash and the handover frame above all
    /// are left out: leaving out what hides calls seen what may be
    /// hidden, never the reverse.
    fn laid(&self) -> Vec<Laid<'_>> {
        self.outputs
            .iter()
            .map(|shown| {
                let view = View::of(&shown.output.state());
                Laid {
                    size: view.size,
                    things: self
                        .laid_of::<Committed>(self.placed(), view.area(), every_surface)
                        .map(|drawn| thing(&drawn, &view))
                        .collect(),
                }
            })
            .collect()
    }

    /// What is seen in the layout now, taken: as the last frame's reads or
    /// a commit since found it, where nothing changed it since, or found
    /// anew.
    fn seen_taken(&mut self) -> Seen {
        match self.seen.take() {
            // Something moved since it was reckoned -- a window minimised,
            // raised, a workspace shown --: reckoned anew until the frame
            // that draws the move.
            Some(seen) if self.changed != Changed::Places => seen,
            Some(_) | None => Seen::of(&self.laid()),
        }
    }

    /// The roots of the trees a frame reads whatever is seen of them: a
    /// window withheld and the popups over it, reckoned as drawn for what
    /// is seen by their pixels ([`super::occlusion`]); the person's hand,
    /// the pointer's surface and a drag's icon; the overview's component
    /// held ready and its windows' icons, read ahead of what shows them.
    fn read_regardless(&self) -> BTreeSet<ObjectId> {
        let mut roots: BTreeSet<ObjectId> = self.withheld_roots().into_iter().collect();
        roots.extend(self.hand().iter().map(WlSurface::id));
        roots.extend(self.held_ready());
        roots.extend(self.icons_to_read().into_iter().flatten());
        roots
    }

    /// Of `trees`, each a surface with its subsurfaces, those a frame
    /// reads: each read whatever is seen ([`Self::read_regardless`]), each
    /// with no buffer waiting, and each a buffer of which changes what is
    /// seen ([`reads`]). The rest keep their buffers waiting, marked to be
    /// read ahead of the turn once something of what they change is seen.
    pub(super) fn seen_trees(&mut self, trees: Vec<Vec<ObjectId>>) -> Vec<Vec<ObjectId>> {
        let regardless = self.read_regardless();
        let asking: Vec<bool> = trees
            .iter()
            .map(|tree| {
                !tree.iter().any(|id| regardless.contains(id))
                    && tree.iter().any(|id| {
                        self.contents
                            .get(id)
                            .is_some_and(|content| content.pending.is_some())
                    })
            })
            .collect();
        if !asking.contains(&true) {
            return trees;
        }
        let seen = self.seen_taken();
        let mut read = Vec::with_capacity(trees.len());
        for (tree, asks) in trees.into_iter().zip(asking) {
            let shows = !asks
                || tree.iter().any(|id| {
                    self.contents
                        .get(id)
                        .is_some_and(|content| reads(&seen, id, content))
                });
            if shows {
                read.push(tree);
                continue;
            }
            for id in &tree {
                if let Some(content) = self.contents.get_mut(id)
                    && content.pending.is_some()
                {
                    content.unseen = true;
                }
            }
        }
        self.seen = Some(seen);
        read
    }

    /// Whether the commit of `surface`, whose buffer waits, changes what a
    /// person sees, so that a frame is asked for: its tree is read whatever
    /// is seen ([`Self::read_regardless`]), or a frame would read its
    /// buffer ([`reads`]).
    pub(super) fn shows_commit(&mut self, surface: &WlSurface) -> bool {
        if self.read_regardless().contains(&root_of(surface).id()) {
            return true;
        }
        let seen = self.seen_taken();
        let id = surface.id();
        let shows = self
            .contents
            .get(&id)
            .is_some_and(|content| reads(&seen, &id, content));
        self.seen = Some(seen);
        shows
    }

    /// The surfaces whose presentation feedback a frame tells presented:
    /// those anything of which is seen in its layout, and the person's
    /// hand -- the pointer's surface, a drag's icon --, with their
    /// subsurfaces.
    pub(super) fn seen_surfaces(&mut self) -> BTreeSet<ObjectId> {
        let seen = self.seen_taken();
        let mut shown: BTreeSet<ObjectId> = seen.surfaces().cloned().collect();
        self.seen = Some(seen);
        for root in self.hand() {
            shown.extend(super::tree_ids(&root));
        }
        shown
    }

    /// Whether anything of `surface` is seen in the layout of the buffers
    /// committed, or it is of the person's hand: whether its presentation
    /// feedback asks for a frame (`Desktop::wants_frame`).
    pub(super) fn sees(&mut self, surface: &WlSurface) -> bool {
        let seen = self.seen_taken();
        let exposed = seen.sees(&surface.id());
        self.seen = Some(seen);
        exposed || self.hand().contains(&root_of(surface))
    }

    /// The commit of `surface` drew new pixels where they were, nothing
    /// moved since `before`: a frame is asked for where a person can see
    /// what they change ([`Self::shows_commit`]), and anyway where something
    /// moved before. Seen by its own commit, not uncovered, it is read in
    /// turn.
    pub(super) fn pixels_committed(&mut self, surface: &WlSurface, before: Changed) {
        let shows = self.shows_commit(surface);
        if shows && let Some(content) = self.contents.get_mut(&surface.id()) {
            content.unseen = false;
        }
        if shows || before == Changed::Places {
            self.changed = Changed::Pixels;
        }
    }

    /// The presentation feedback committed since the last frame, taken:
    /// that of a surface anything of which the frame shows a person (the
    /// module `seen`), to be told when that frame is presented -- its pixels
    /// seen, whether its buffer was read or waits for what it changed to
    /// be seen --; that of a surface nothing of which is seen, covered, not
    /// placed or gone, is told now that its content was never shown
    /// (`discarded`). A surface whose buffer the turn of the frame's reads
    /// left waiting ([`Desktop::grant_reads`]) shows its old pixels in this
    /// frame: its feedback waits with the buffer, for the frame that reads
    /// it. A frame that read nothing -- dropped, or drawn from what was
    /// read before -- holds back no other. The feedback of the surface
    /// `scanned`, where the frame shows its client's buffer as it is
    /// ([`crate::kms::scanout`]), is apart, after the rest: it is told no
    /// copy was made (`zero_copy`).
    pub fn take_feedback(
        &mut self,
        scanned: Option<&ObjectId>,
    ) -> (Vec<WpPresentationFeedback>, Vec<WpPresentationFeedback>) {
        let shown = self.seen_surfaces();
        let mut presented = Vec::new();
        let mut zero_copy = Vec::new();
        let mut waiting = BTreeMap::new();
        for (id, held) in mem::take(&mut self.feedback) {
            if !held.surface.is_alive() || !shown.contains(&id) {
                atomos_wayland::presentation::discarded(held.feedback);
            } else if self.reads_waiting.contains(&id) {
                waiting.insert(id, held);
            } else if scanned == Some(&id) {
                zero_copy.extend(held.feedback);
            } else {
                presented.extend(held.feedback);
            }
        }
        self.feedback = waiting;
        (presented, zero_copy)
    }

    /// Whether the presentation feedback `surface` committed last, where it
    /// waits, asks for a frame: whether anything of it is seen now
    /// ([`Self::sees`]).
    pub(super) fn feedback_seen(&mut self, surface: &WlSurface) {
        let Some(mut held) = self.feedback.remove(&surface.id()) else {
            return;
        };
        held.seen = self.sees(surface);
        self.feedback.insert(surface.id(), held);
    }

    /// The person's hand: a drag's icon and the pointer's surface, where
    /// they are.
    fn hand(&self) -> Vec<WlSurface> {
        self.drag_icon()
            .map(|(icon, _)| icon)
            .into_iter()
            .chain(self.pointer.cursor_surface())
            .collect()
    }
}

/// A surface's presentation feedback of its latest commit, waiting for
/// the frame that tells it.
#[derive(Debug)]
pub(super) struct FeedbackHeld {
    /// The surface.
    pub(super) surface: WlSurface,
    /// Its feedback.
    pub(super) feedback: Vec<WpPresentationFeedback>,
    /// Whether anything of the surface was seen at its commit: only then
    /// does its feedback ask for a frame ([`Desktop::wants_frame`]).
    pub(super) seen: bool,
}

/// What `content` hides of what lies beneath it, as committed: its size,
/// whether its pixels hide whole, the opaque region it says and the factor
/// its alpha is drawn at. A commit that changes any changes what is seen
/// of the others, and the reckoning the desktop keeps is dropped.
pub(super) fn hiding(content: &Content) -> Option<(Committed, Vec<Rect>, u32)> {
    Committed::of(content).map(|committed| (committed, content.opaque.clone(), content.multiplier))
}

/// Whether a frame reads the buffer waiting in `content`, of `surface`,
/// where `seen` is what is seen: anything of the surface is seen, and
/// what reading it changes ([`changed_by_read`]) touches what is -- or it
/// changes nothing, and its read copies no row and gives the buffer back
/// --, or its client commits again the buffer it was last read from, which
/// it waits for to draw again.
fn reads(seen: &Seen, surface: &ObjectId, content: &Content) -> bool {
    let Some(attached) = &content.pending else {
        return false;
    };
    seen.sees(surface)
        && (content.read_from.as_ref() == Some(&attached.buffer().id())
            || changed_by_read(content).is_none_or(|changed| seen.touches(surface, changed)))
}

/// What reading the buffer waiting in `content` changes of its pixels:
/// where a shared-memory buffer updates its texture in place, its damage
/// since the last read -- none where it damaged nothing --; all of it
/// otherwise: a buffer of another size or format, or whose texture was
/// refused, a DMA-BUF buffer, which is a texture of its own, a single
/// pixel, uploaded anew.
fn changed_by_read(content: &Content) -> Option<Rect> {
    let attached = content.pending.as_ref()?;
    let in_place = attached
        .buffer()
        .data::<shm::BufferData>()
        .is_some_and(|data| super::reads::updated_in_place(content, &data.layout()));
    if !in_place {
        return Committed::of(content).map(|committed| Rect::of(committed.size));
    }
    content.damage.map(|damage| Rect {
        x: damage.location.x,
        y: damage.location.y,
        width: u32::try_from(damage.size.width).unwrap_or_default(),
        height: u32::try_from(damage.size.height).unwrap_or_default(),
    })
}

/// The root of `surface`'s tree: it, or the surface its parents lead to.
fn root_of(surface: &WlSurface) -> WlSurface {
    let mut root = surface.clone();
    while let Some(up) = parent(&root) {
        root = up;
    }
    root
}

#[cfg(test)]
mod tests {
    use atomos_graphics::{Rect, Size};
    use proptest::prelude::{Just, Strategy, prop, prop_assert_eq, prop_oneof, proptest};

    use super::{Laid, Seen, Surface, Thing};
    use crate::scene::{Hides, Opaque, Outline};

    /// A head of 100x100 pixels.
    const HEAD: Size = Size {
        width: 100,
        height: 100,
    };

    /// The rectangle from (`x`, `y`) of `width` x `height`.
    const fn rect(x: i32, y: i32, width: u32, height: u32) -> Rect {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    /// The surface `id`, of pixels the size of `at`, drawn at `at` pixel
    /// for pixel on a head of `HEAD`, hiding as `hides` says, at `alpha`.
    fn surface(id: u32, at: Rect, hides: Hides<'_>, alpha: f32) -> Thing<'_, u32> {
        Thing {
            outline: Outline {
                destination: at,
                clip: Rect::of(HEAD),
                alpha,
                hides,
            },
            surface: Some(Surface {
                id,
                size: Size {
                    width: at.width,
                    height: at.height,
                },
                source: Rect::of(Size {
                    width: at.width,
                    height: at.height,
                }),
                whole: false,
            }),
        }
    }

    /// One head of `HEAD` with `things` laid on it, bottom to top.
    fn one_head(things: Vec<Thing<'_, u32>>) -> Vec<Laid<'_, u32>> {
        vec![Laid { size: HEAD, things }]
    }

    /// The whole head.
    const WHOLE: Rect = rect(0, 0, 100, 100);

    /// Verifies: R22.29, M22.827 (speed-r23-1, rule 5). Technique: partition
    /// of what a damage touches -- wholly under the cover, wholly in the
    /// strip seen, across the cover's edge. Oracle: specification -- the
    /// surface beneath is seen only below the cover.
    #[test]
    fn a_surface_covered_in_part_by_an_opaque_one_is_seen_where_it_is_not() {
        let seen = Seen::of(&one_head(vec![
            surface(1, WHOLE, Hides::Whole, 1.0),
            surface(2, rect(0, 0, 100, 60), Hides::Whole, 1.0),
        ]));
        assert!(seen.sees(&1) && seen.sees(&2));
        assert!(!seen.touches(&1, rect(0, 0, 100, 60)), "under the cover");
        assert!(seen.touches(&1, rect(0, 70, 100, 10)), "in the strip seen");
        assert!(seen.touches(&1, rect(40, 55, 10, 10)), "across its edge");
        assert!(seen.touches(&2, rect(0, 0, 1, 1)));
        assert!(!seen.touches(&1, rect(0, 100, 10, 10)), "past its pixels");
    }

    /// Verifies: R22.29 (rule 5). Technique: partition of what hides --
    /// an opaque region, a cover drawn translucent, a cover of a format
    /// with alpha saying no region. Oracle: specification -- only what is
    /// opaque and drawn at full opacity hides, and of a format with alpha
    /// only what its region says.
    #[test]
    fn a_surface_beneath_a_translucent_one_is_seen_and_beneath_an_opaque_region_is_not() {
        let region = [rect(0, 0, 100, 60)];
        let said = Opaque {
            region: &region,
            size: HEAD,
        };
        let opaque_region = Seen::of(&one_head(vec![
            surface(1, WHOLE, Hides::Whole, 1.0),
            surface(
                2,
                WHOLE,
                Hides::Said {
                    opaque: said,
                    scaled: false,
                },
                1.0,
            ),
        ]));
        assert!(!opaque_region.touches(&1, rect(0, 0, 100, 60)));
        assert!(opaque_region.touches(&1, rect(0, 60, 100, 1)));
        for (hides, alpha) in [
            (Hides::Whole, 0.5),
            (
                Hides::Said {
                    opaque: Opaque::NONE,
                    scaled: false,
                },
                1.0,
            ),
            (Hides::Nothing, 1.0),
        ] {
            let seen = Seen::of(&one_head(vec![
                surface(1, WHOLE, Hides::Whole, 1.0),
                surface(2, WHOLE, hides, alpha),
            ]));
            assert!(seen.touches(&1, rect(0, 0, 1, 1)), "{hides:?} at {alpha}");
        }
    }

    /// Verifies: R22.29 (rule 1). Technique: partition of the ways nothing
    /// of a surface is seen -- covered whole, off the head, laid nowhere --
    /// and the boundary of one drawn wholly transparent. Oracle:
    /// specification -- a surface fading in from nothing is seen: the
    /// frame that starts its fade draws it wholly transparent, and its
    /// buffer read then shows at the next.
    #[test]
    fn a_surface_covered_whole_off_the_head_or_laid_nowhere_is_not_seen_one_transparent_is() {
        let covered = Seen::of(&one_head(vec![
            surface(1, rect(10, 10, 20, 20), Hides::Whole, 1.0),
            surface(2, WHOLE, Hides::Whole, 1.0),
        ]));
        assert!(!covered.sees(&1));
        assert!(!covered.touches(&1, rect(0, 0, 20, 20)));
        let transparent = Seen::of(&one_head(vec![surface(1, WHOLE, Hides::Whole, 0.0)]));
        assert!(transparent.sees(&1));
        assert!(transparent.touches(&1, rect(0, 0, 1, 1)));
        let off = Seen::of(&one_head(vec![surface(
            1,
            rect(100, 0, 50, 50),
            Hides::Whole,
            1.0,
        )]));
        assert!(!off.sees(&1));
        assert!(!off.sees(&7), "laid nowhere");
    }

    /// Verifies: R22.29 (rule 5's seen whole). Technique: boundary -- a
    /// surface laid to be seen whole beneath a cover of the whole head,
    /// and off it. Oracle: specification -- a surface resampled into the
    /// overview's slot or thumbnail is seen whole wherever it is laid,
    /// whatever covers it, as a captured window will be (04-displaypower
    /// item 3: no window is captured yet).
    #[test]
    fn a_surface_laid_to_be_seen_whole_is_seen_whole_whatever_covers_it() {
        let mut whole = surface(1, rect(10, 10, 20, 20), Hides::Whole, 1.0);
        if let Some(of) = &mut whole.surface {
            of.whole = true;
        }
        let mut elsewhere = whole.clone();
        elsewhere.outline.destination = rect(500, 500, 20, 20);
        for laid in [whole, elsewhere] {
            let seen = Seen::of(&one_head(vec![laid, surface(2, WHOLE, Hides::Whole, 1.0)]));
            assert!(seen.sees(&1));
            assert!(seen.touches(&1, rect(0, 0, 1, 1)));
            assert_eq!(seen.parts_of(&1), 0, "seen whole, in no parts");
        }
    }

    /// Verifies: R22.29 (rule 5, union over heads). Technique: partition
    /// -- a surface seen on the second head alone, on both, on none.
    /// Oracle: specification -- what is seen is the union over the heads.
    #[test]
    fn what_is_seen_is_the_union_of_what_each_head_shows() {
        let heads = vec![
            Laid {
                size: HEAD,
                things: vec![
                    surface(1, WHOLE, Hides::Whole, 1.0),
                    surface(3, WHOLE, Hides::Whole, 1.0),
                    surface(2, WHOLE, Hides::Whole, 1.0),
                ],
            },
            Laid {
                size: HEAD,
                things: vec![
                    surface(1, rect(0, 0, 100, 50), Hides::Whole, 1.0),
                    surface(3, rect(100, 0, 50, 50), Hides::Whole, 1.0),
                ],
            },
        ];
        let seen = Seen::of(&heads);
        // Covered on the first head, seen on the second alone; the
        // second's cover on the first alone.
        assert_eq!(seen.parts_of(&1), 1);
        assert_eq!(seen.parts_of(&2), 1);
        assert!(!seen.sees(&3));
        assert!(seen.touches(&1, rect(0, 0, 1, 1)));
        assert!(
            !seen.touches(&1, rect(0, 50, 100, 50)),
            "its part off the second head"
        );
    }

    /// Verifies: R22.29 (rule 5). Technique: boundary -- a surface of
    /// 200x200 pixels drawn into 100x100, its damage at the edge of the
    /// part seen. Oracle: the scene's own mapping of a texture's update,
    /// widened by a texel where resampled (`crate::scene`'s `mapped`).
    #[test]
    fn a_resampled_surface_s_damage_touches_what_its_widened_mapping_reaches() {
        let mut beneath = surface(1, WHOLE, Hides::Whole, 1.0);
        if let Some(of) = &mut beneath.surface {
            of.size = Size {
                width: 200,
                height: 200,
            };
            of.source = rect(0, 0, 200, 200);
        }
        let seen = Seen::of(&one_head(vec![
            beneath,
            surface(2, rect(0, 0, 100, 50), Hides::Whole, 1.0),
        ]));
        // Rows 0..99 of the pixels are drawn at rows 0..50, under the
        // cover; widened by a texel they reach row 49 still.
        assert!(!seen.touches(&1, rect(0, 0, 200, 99)));
        // Row 99, widened by a texel, blends into row 50: seen.
        assert!(seen.touches(&1, rect(0, 99, 200, 1)));
    }

    /// What hides in the property's layouts: nothing, all of it, or the
    /// opaque region `0`, of the surface's own pixels.
    #[derive(Debug, Clone, Copy)]
    enum Hiding {
        Nothing,
        Whole,
        Region(Rect),
    }

    /// A rectangle within a 16x16 head and a little past it.
    fn small() -> impl Strategy<Value = Rect> {
        (-4_i32..16, -4_i32..16, 1_u32..16, 1_u32..16)
            .prop_map(|(x, y, width, height)| rect(x, y, width, height))
    }

    /// A thing of the property's layouts: where, how opaque, what hides.
    fn laid() -> impl Strategy<Value = (Rect, f32, Hiding)> {
        (
            small(),
            prop_oneof![Just(0.0_f32), Just(0.5), Just(1.0)],
            prop_oneof![
                Just(Hiding::Nothing),
                Just(Hiding::Whole),
                (0_i32..8, 0_i32..8, 1_u32..12, 1_u32..12)
                    .prop_map(|(x, y, width, height)| Hiding::Region(rect(x, y, width, height))),
            ],
        )
    }

    /// Whether `point` lies in `rect`.
    fn holds(rect: Rect, (x, y): (i32, i32)) -> bool {
        let right = i64::from(rect.x) + i64::from(rect.width);
        let bottom = i64::from(rect.y) + i64::from(rect.height);
        rect.x <= x && i64::from(x) < right && rect.y <= y && i64::from(y) < bottom
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R22.29, M22.827 (speed-r23-1, rule 5: the seen area as
        /// one pure function). Technique: property over random layouts of
        /// up to five surfaces on a 16x16 head, each drawn pixel for pixel,
        /// translucent or not, hiding nothing, all or an opaque region, and
        /// a random damage of each. Oracle: a brute-force reckoning pixel
        /// by pixel -- a pixel of a surface is seen where it is on the head,
        /// the surface is drawn at all, and nothing above it drawn at full
        /// opacity hides that pixel -- and a damage touches what is seen
        /// where one of its pixels is.
        #[test]
        fn what_a_damage_touches_is_what_a_pixel_by_pixel_reckoning_sees(
            layout in prop::collection::vec(laid(), 1..6),
            damages in prop::collection::vec(small(), 6),
        ) {
            let size = Size { width: 16, height: 16 };
            let regions: Vec<[Rect; 1]> = layout
                .iter()
                .map(|(_, _, hiding)| match hiding {
                    Hiding::Region(region) => [*region],
                    Hiding::Nothing | Hiding::Whole => [rect(0, 0, 0, 0)],
                })
                .collect();
            let things: Vec<Thing<'_, u32>> = layout
                .iter()
                .zip(&regions)
                .zip(0_u32..)
                .map(|(((at, alpha, hiding), region), id)| {
                    let pixels = Size { width: at.width, height: at.height };
                    Thing {
                        outline: Outline {
                            destination: *at,
                            clip: Rect::of(size),
                            alpha: *alpha,
                            hides: match hiding {
                                Hiding::Nothing => Hides::Nothing,
                                Hiding::Whole => Hides::Whole,
                                Hiding::Region(_) => Hides::Said {
                                    opaque: Opaque { region, size: pixels },
                                    scaled: false,
                                },
                            },
                        },
                        surface: Some(Surface {
                            id,
                            size: pixels,
                            source: Rect::of(pixels),
                            whole: false,
                        }),
                    }
                })
                .collect();
            let seen = Seen::of(&[Laid { size, things }]);
            // Pixel by pixel, from the top down.
            let mut seen_pixels: Vec<Vec<(i32, i32)>> = vec![Vec::new(); layout.len()];
            for y in 0..16 {
                for x in 0..16 {
                    for (index, (at, alpha, hiding)) in layout.iter().enumerate().rev() {
                        if !holds(*at, (x, y)) {
                            continue;
                        }
                        seen_pixels[index].push((x, y));
                        let inside = (x - at.x, y - at.y);
                        let hides = *alpha >= 1.0
                            && match hiding {
                                Hiding::Nothing => false,
                                Hiding::Whole => true,
                                Hiding::Region(region) => holds(*region, inside),
                            };
                        if hides {
                            break;
                        }
                    }
                }
            }
            for (index, ((at, _, _), pixels)) in layout.iter().zip(&seen_pixels).enumerate() {
                let id = u32::try_from(index).unwrap_or_default();
                prop_assert_eq!(seen.sees(&id), !pixels.is_empty());
                for damage in &damages {
                    let touched = pixels.iter().any(|(x, y)| holds(*damage, (x - at.x, y - at.y)));
                    prop_assert_eq!(seen.touches(&id, *damage), touched, "{:?} of {:?}", damage, at);
                }
            }
        }
    }
}
