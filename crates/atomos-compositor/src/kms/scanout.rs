// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! Direct scanout of a full-screen client planned without the device
//! (roadmap M22.70): which element of a frame, if any, its head's primary
//! plane can show from the client's own buffer -- no copy into the
//! head's surface, the GPU idle -- and, where none can, why, each reason
//! counted (rules R22.31). The work of Mutter's
//! `meta_compositor_view_native_maybe_assign_scanout` and wlroots'
//! `wlr_scene`'s direct scanout that needs no kernel; [`super::Kms`] asks
//! the kernel the rest -- the buffer imported, a framebuffer made of it,
//! a `TEST_ONLY` commit before its first flip.
//!
//! **The candidate** ([`choose`]) is the topmost element that covers the
//! head whole: a client's DMA-BUF -- never a buffer the compositor copied,
//! one of shared memory or a single-pixel buffer's colour, and never what
//! the compositor draws itself --, drawn at full opacity, untransformed and unscaled -- its whole
//! buffer, of the head's size, onto the whole head -- and opaque: by its
//! format, which has no alpha, or by its surface's opaque region, which
//! covers it whole. A translucent one is a candidate where the element
//! right beneath it is an opaque black single-pixel buffer covering the
//! head (`wp_single_pixel_buffer_v1`, Mutter's second case): a buffer
//! whose colours are premultiplied by their alpha shows over black what
//! its colours are, which the plane shows over the CRTC's black. Above it
//! only the pointer may be, on its own plane: one drawn in the frame
//! covers it. Its format and modifier are held to the plane's `IN_FORMATS`
//! ([`Scanned`]): the implicit modifier counts as taken wherever the
//! format is (Mutter 646555175), and a format with alpha the plane lacks
//! is tried as the same format without (Mutter 25a64b2a5) -- the plane
//! shows no alpha either way.
//!
//! What is not even a candidate -- a desktop of windows, nothing covering
//! the head, what the compositor draws itself over it -- is composited
//! without a reason: nothing was refused.

use atomos_graphics::{Rect, Size};
use atomos_syscall::drm::IMPLICIT_MODIFIER;
use atomos_wayland::linux_dmabuf::Dmabuf;

use crate::scene::region::{area, intersection};
use crate::scene::{Content, Element};

/// What an element of a frame is to direct scanout, beside what it shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A client's buffer of DMA-BUFs.
    Dmabuf(Buffer),
    /// Any other client's buffer, copied into a texture of the
    /// compositor's -- of shared memory, or a single-pixel buffer's colour
    /// --, which the display cannot scan out.
    Copied,
    /// A client's single-pixel buffer of opaque black.
    Black,
    /// The pointer, drawn in the frame.
    Pointer,
    /// What the compositor draws itself: its colours and its shell's
    /// pictures.
    Own,
}

/// A client's buffer of DMA-BUFs, as a plane is asked to scan it out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Buffer {
    /// Its id, one no other client's buffer has
    /// ([`atomos_wayland::linux_dmabuf::Dmabuf::id`]).
    pub id: u64,
    /// Its DRM fourcc format.
    pub fourcc: u32,
    /// Its layout's modifier; [`IMPLICIT_MODIFIER`] for the one its
    /// driver knows by the buffer.
    pub modifier: u64,
    /// Its size in pixels.
    pub size: Size,
    /// Whether its first row is the picture's last (`y_invert`): turned,
    /// which the plane is not.
    pub y_inverted: bool,
}

impl Buffer {
    /// The client's buffer of DMA-BUFs `dmabuf`, as a plane is asked to
    /// scan it out.
    #[must_use]
    pub fn of(dmabuf: &Dmabuf) -> Self {
        let side = |pixels: i32| u32::try_from(pixels).unwrap_or_default();
        Self {
            id: dmabuf.id(),
            fourcc: dmabuf.format().fourcc,
            modifier: dmabuf.format().modifier,
            size: Size {
                width: side(dmabuf.size().width),
                height: side(dmabuf.size().height),
            },
            y_inverted: dmabuf.is_y_inverted(),
        }
    }
}

/// Why a frame was not shown from a client's buffer, a candidate's: what
/// the frame statistics count (rules R22.31).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Refusal {
    /// Something of the frame lies over it.
    Covered,
    /// The pointer lies over it, drawn in the frame.
    Pointer,
    /// It is no buffer of DMA-BUFs: the compositor copied it.
    Copied,
    /// It is turned.
    Transformed,
    /// It is not its whole buffer of the head's size shown on the whole
    /// head.
    Scaled,
    /// It is drawn translucent, or what lies beneath shows through it.
    Translucent,
    /// The plane does not scan its format out.
    Format,
    /// The plane does not scan its format out in its modifier.
    Modifier,
    /// The device could not import it, or make a framebuffer of it.
    Imported,
    /// The device's `TEST_ONLY` commit refused it.
    Tested,
    /// The device refused its flip.
    Flipped,
    /// It was refused before on this head, and is not asked again until
    /// its client attaches another.
    Tainted,
}

impl Refusal {
    /// Every reason, in the order the statistics say them.
    pub const ALL: [Self; 12] = [
        Self::Covered,
        Self::Pointer,
        Self::Copied,
        Self::Transformed,
        Self::Scaled,
        Self::Translucent,
        Self::Format,
        Self::Modifier,
        Self::Imported,
        Self::Tested,
        Self::Flipped,
        Self::Tainted,
    ];

    /// The reason in a word or two, as the journal and the statistics say
    /// it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Covered => "covered",
            Self::Pointer => "pointer in the frame",
            Self::Copied => "copied",
            Self::Transformed => "transformed",
            Self::Scaled => "scaled",
            Self::Translucent => "translucent",
            Self::Format => "format",
            Self::Modifier => "modifier",
            Self::Imported => "not imported",
            Self::Tested => "test refused",
            Self::Flipped => "flip refused",
            Self::Tainted => "refused before",
        }
    }
}

/// What a frame's head is to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Choice {
    /// The frame composited, nothing refused: no client's buffer covers
    /// the head, or what covers it is the compositor's own.
    #[default]
    Composite,
    /// The frame composited, the candidate refused for this reason.
    Refused(Refusal),
    /// The element at this place shown from its client's buffer, its
    /// framebuffer made in this format: its own, or its own without alpha.
    Scanout {
        /// The element's place in the frame, bottom to top.
        element: usize,
        /// The format its framebuffer is made in.
        fourcc: u32,
    },
}

/// The formats a primary plane scans out, each with its modifiers where
/// the plane names them (`IN_FORMATS`); a plane that names none takes
/// each format in the implicit layout alone.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Scanned {
    formats: Vec<(u32, Option<Vec<u64>>)>,
}

impl Scanned {
    /// A plane's formats with their modifiers, `IN_FORMATS` read
    /// ([`atomos_syscall::drm::FormatModifiers`]).
    #[must_use]
    pub fn with_modifiers(formats: &[(u32, Vec<u64>)]) -> Self {
        Self {
            formats: formats
                .iter()
                .map(|(format, modifiers)| (*format, Some(modifiers.clone())))
                .collect(),
        }
    }

    /// A plane's formats alone, where it has no `IN_FORMATS`.
    #[must_use]
    pub fn implicit(formats: &[u32]) -> Self {
        Self {
            formats: formats.iter().map(|format| (*format, None)).collect(),
        }
    }

    /// Whether the plane scans `fourcc` out in the layout of `modifier`:
    /// the implicit one wherever it takes the format, as a buffer of the
    /// implicit layout is one its driver chose for the device; any other
    /// where the plane names it.
    ///
    /// # Errors
    ///
    /// [`Refusal::Format`] for a format it does not take,
    /// [`Refusal::Modifier`] for a modifier it does not name.
    pub fn takes(&self, fourcc: u32, modifier: u64) -> Result<(), Refusal> {
        let (_, modifiers) = self
            .formats
            .iter()
            .find(|(format, _)| *format == fourcc)
            .ok_or(Refusal::Format)?;
        if modifier == IMPLICIT_MODIFIER
            || modifiers
                .as_ref()
                .is_some_and(|named| named.contains(&modifier))
        {
            Ok(())
        } else {
            Err(Refusal::Modifier)
        }
    }
}

/// The one table of the formats whose alpha the scanout knows, each row a
/// format and the format without alpha it is the same as, in the same
/// layout: a format with alpha and its twin, or a format without alpha and
/// itself, where it has no twin with alpha. A format in no row's second
/// place is one with alpha, as the scene draws every client's DMA-BUF
/// blended (`Format::is_opaque` of none): `AYUV`, `Y410`, `AB48` and every
/// format named since are translucent until a row says otherwise.
const OPAQUE: [(&[u8; 4], &[u8; 4]); 33] = [
    (b"AR24", b"XR24"),
    (b"AB24", b"XB24"),
    (b"RA24", b"RX24"),
    (b"BA24", b"BX24"),
    (b"AR30", b"XR30"),
    (b"AB30", b"XB30"),
    (b"RA30", b"RX30"),
    (b"BA30", b"BX30"),
    (b"AR4H", b"XR4H"),
    (b"AB4H", b"XB4H"),
    (b"AR15", b"XR15"),
    (b"AB15", b"XB15"),
    (b"AR12", b"XR12"),
    (b"AB12", b"XB12"),
    (b"AB48", b"XB48"),
    (b"AR48", b"XR48"),
    (b"RG16", b"RG16"),
    (b"BG16", b"BG16"),
    (b"RG24", b"RG24"),
    (b"BG24", b"BG24"),
    (b"NV12", b"NV12"),
    (b"NV21", b"NV21"),
    (b"NV16", b"NV16"),
    (b"P010", b"P010"),
    (b"P012", b"P012"),
    (b"P016", b"P016"),
    (b"YUYV", b"YUYV"),
    (b"YVYU", b"YVYU"),
    (b"UYVY", b"UYVY"),
    (b"VYUY", b"VYUY"),
    (b"YU12", b"YU12"),
    (b"YV12", b"YV12"),
    (b"YU24", b"YU24"),
];

/// The format a buffer of `fourcc` with alpha is the same as without, in
/// the same layout (the table `OPAQUE`): none for a format without alpha,
/// or one of none.
#[must_use]
pub const fn without_alpha(fourcc: u32) -> Option<u32> {
    let mut index = 0;
    while index < OPAQUE.len() {
        let (with, plain) = OPAQUE[index];
        if u32::from_le_bytes(*with) == fourcc && u32::from_le_bytes(*plain) != fourcc {
            return Some(u32::from_le_bytes(*plain));
        }
        index += 1;
    }
    None
}

/// Whether a buffer of `fourcc` may have an alpha channel: every format
/// but those the table `OPAQUE` names without one, so that a format the
/// table does not know is translucent, as the scene draws it.
#[must_use]
pub const fn has_alpha(fourcc: u32) -> bool {
    let mut index = 0;
    while index < OPAQUE.len() {
        if u32::from_le_bytes(*OPAQUE[index].1) == fourcc {
            return false;
        }
        index += 1;
    }
    true
}

/// How many frames running a surface is to be the one candidate for
/// scanout on a head -- or none is -- before its clients' feedback is told
/// so ([`Tranche`]): half a second at 60 Hz, as Mutter waits before it
/// changes a surface's scanout tranche, so that a window passing over a
/// video, or the pointer shown a moment, does not make its client
/// reallocate.
pub const TRANCHE_FRAMES: u32 = 30;

/// Which surface of a head is told its scanout tranche
/// (`DmabufState::tell_scanout`): the one candidate for scanout -- a
/// client's buffer covering the head whole, shown as it is or refused for
/// its format or modifier alone, which the tranche mends -- once it held
/// for [`TRANCHE_FRAMES`] frames, and none once none did as long.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tranche<S> {
    /// The surface told, where one is.
    told: Option<S>,
    /// The candidate of the last frames, and how many frames running.
    seen: Option<S>,
    frames: u32,
}

impl<S> Default for Tranche<S> {
    fn default() -> Self {
        Self {
            told: None,
            seen: None,
            frames: 0,
        }
    }
}

impl<S: Clone + PartialEq> Tranche<S> {
    /// A frame whose candidate is `candidate`: where it changes the surface
    /// told, the surface to be told the default feedback again and the one
    /// to be told its tranche, either none.
    pub fn frame(&mut self, candidate: Option<S>) -> Option<(Option<S>, Option<S>)> {
        if candidate == self.seen {
            self.frames = self.frames.saturating_add(1);
        } else {
            self.seen = candidate;
            self.frames = 1;
        }
        if self.frames < TRANCHE_FRAMES || self.seen == self.told {
            return None;
        }
        let untold = std::mem::replace(&mut self.told, self.seen.clone());
        Some((untold, self.told.clone()))
    }
}

/// The element of `elements`, each of the kind of the same place in
/// `kinds`, a candidate for scanout on a head of `size` that `choice` was
/// made for: the client's buffer that covers the head whole, where
/// `choice` shows it or refused it for its format or modifier alone.
#[must_use]
pub fn candidate(
    elements: &[Element<'_>],
    kinds: &[Kind],
    size: Size,
    choice: Choice,
) -> Option<usize> {
    if !matches!(
        choice,
        Choice::Scanout { .. } | Choice::Refused(Refusal::Format | Refusal::Modifier)
    ) {
        return None;
    }
    let head = Rect::of(size);
    let count = elements.len().min(kinds.len());
    (0..count).rev().find(|&index| {
        let element = &elements[index];
        element.alpha > 0.0
            && intersection(element.destination, element.clip).and_then(|on| intersection(on, head))
                == Some(head)
    })
}

/// What of `elements`, bottom to top, each of the kind of the same place
/// in `kinds`, a head of `size` whose primary plane scans `scanned` shows
/// from a client's buffer, or why it shows none. It allocates nothing: it
/// is asked every frame.
#[must_use]
pub fn choose(elements: &[Element<'_>], kinds: &[Kind], size: Size, scanned: &Scanned) -> Choice {
    let head = Rect::of(size);
    let shown = |index: usize| {
        let element = &elements[index];
        intersection(element.destination, element.clip)
            .and_then(|on| intersection(on, head))
            .filter(|_| element.alpha > 0.0)
    };
    let count = elements.len().min(kinds.len());
    let Some(candidate) = (0..count).rev().find(|&index| shown(index) == Some(head)) else {
        return Choice::Composite;
    };
    let over = over(
        (candidate + 1..count)
            .filter(|&index| shown(index).is_some())
            .map(|index| kinds[index]),
    );
    let buffer = match kinds[candidate] {
        Kind::Dmabuf(buffer) => buffer,
        // Copied, it is no candidate whatever lies over it: what would
        // make it one is its client's, not the frame's.
        Kind::Copied => return Choice::Refused(Refusal::Copied),
        Kind::Black | Kind::Pointer | Kind::Own => return Choice::Composite,
    };
    if let Some(refusal) = over {
        return Choice::Refused(refusal);
    }
    let element = &elements[candidate];
    if buffer.y_inverted {
        return Choice::Refused(Refusal::Transformed);
    }
    let Content::Texture { source, .. } = element.content else {
        return Choice::Composite;
    };
    if element.destination != head || source != Rect::of(buffer.size) || buffer.size != size {
        return Choice::Refused(Refusal::Scaled);
    }
    let on_black = (0..candidate)
        .rev()
        .find(|&index| shown(index).is_some())
        .is_some_and(|below| {
            kinds[below] == Kind::Black
                && shown(below) == Some(head)
                && elements[below].alpha >= 1.0
        });
    let opaque = !has_alpha(buffer.fourcc) || covers_whole(element);
    if element.alpha < 1.0 || !(opaque || on_black) {
        return Choice::Refused(Refusal::Translucent);
    }
    match scanned.takes(buffer.fourcc, buffer.modifier) {
        Ok(()) => Choice::Scanout {
            element: candidate,
            fourcc: buffer.fourcc,
        },
        Err(Refusal::Format) => without_alpha(buffer.fourcc)
            .filter(|plain| scanned.takes(*plain, buffer.modifier).is_ok())
            .map_or(Choice::Refused(Refusal::Format), |fourcc| Choice::Scanout {
                element: candidate,
                fourcc,
            }),
        Err(refusal) => Choice::Refused(refusal),
    }
}

/// What the elements shown over a candidate, of `kinds`, refuse it for:
/// nothing where there are none, the pointer where it is all of them,
/// covered otherwise.
fn over(kinds: impl Iterator<Item = Kind>) -> Option<Refusal> {
    kinds.fold(None, |refusal, kind| match (refusal, kind) {
        (None | Some(Refusal::Pointer), Kind::Pointer) => Some(Refusal::Pointer),
        _ => Some(Refusal::Covered),
    })
}

/// Whether `element`'s surface's opaque region covers the surface whole:
/// its rectangles, none overlapping another, cut to the surface, sum to its
/// area.
fn covers_whole(element: &Element<'_>) -> bool {
    let surface = Rect::of(element.opaque.size);
    let whole = area(surface);
    whole > 0
        && element
            .opaque
            .region
            .iter()
            .filter_map(|rect| intersection(*rect, surface))
            .map(area)
            .sum::<u64>()
            >= whole
}

/// What a head learnt of a client's buffer it scanned out or tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Known<F> {
    /// The framebuffer made of it, which no `TEST_ONLY` commit asked
    /// about yet: its first flip is tested first.
    Made(F),
    /// The framebuffer made of it, which a `TEST_ONLY` commit or a flip
    /// took.
    Taken(F),
    /// Refused for this reason, and not asked again until its client
    /// destroys it: one that failed the device once fails it again.
    Tainted(Refusal),
}

/// What a head learnt of the clients' buffers it scanned out or tried, by
/// their ids, each with `B`, what tells whether its client still has it:
/// a framebuffer is made of a buffer once, and let go when the buffer
/// goes (Mutter's `MetaDrmBuffer` kept on its `wl_buffer`, wlroots' on its
/// `wlr_buffer`).
#[derive(Debug)]
pub struct Buffers<F, B> {
    known: Vec<(u64, B, Known<F>)>,
}

impl<F, B> Default for Buffers<F, B> {
    fn default() -> Self {
        Self { known: Vec::new() }
    }
}

impl<F: Copy + PartialEq, B> Buffers<F, B> {
    /// What it learnt of the buffer `id`, where it learnt anything.
    #[must_use]
    pub fn known(&self, id: u64) -> Option<Known<F>> {
        self.known
            .iter()
            .find(|(each, _, _)| *each == id)
            .map(|&(_, _, known)| known)
    }

    /// Learns `known` of the buffer `id`, which `buffer` tells the life of
    /// where it is new: the framebuffer it held before, where it is
    /// another, is answered, to be let go.
    pub fn learn(&mut self, id: u64, buffer: B, known: Known<F>) -> Option<F> {
        let Some(entry) = self.known.iter_mut().find(|(each, _, _)| *each == id) else {
            self.known.push((id, buffer, known));
            return None;
        };
        let before = std::mem::replace(&mut entry.2, known);
        framebuffer(before).filter(|old| framebuffer(known) != Some(*old))
    }

    /// Forgets every buffer `alive` says its client no longer has: their
    /// framebuffers are answered, to be let go.
    pub fn forget_gone(&mut self, alive: impl Fn(&B) -> bool) -> Vec<F> {
        let mut gone = Vec::new();
        self.known.retain(|(_, buffer, known)| {
            let kept = alive(buffer);
            if !kept {
                gone.extend(framebuffer(*known));
            }
            kept
        });
        gone
    }

    /// Forgets every buffer: their framebuffers are answered, to be let
    /// go -- as the session leaves the front, which takes every
    /// framebuffer it made (decision 0293, rule 3).
    pub fn forget_all(&mut self) -> Vec<F> {
        self.known
            .drain(..)
            .filter_map(|(_, _, known)| framebuffer(known))
            .collect()
    }
}

/// The framebuffer `known` names, where it names one.
const fn framebuffer<F: Copy>(known: Known<F>) -> Option<F> {
    match known {
        Known::Made(framebuffer) | Known::Taken(framebuffer) => Some(framebuffer),
        Known::Tainted(_) => None,
    }
}

/// What the head `name` says as its frames turn to `now` from what it said
/// last, `last`, which is kept up to date: that it scans a client's buffer
/// out, the first frame that does; that it composites again, the first
/// that does not since; and a refusal, the first of its reason since
/// another was said. A frame that refused nothing after one that did is
/// not said: what covers the head is no client's buffer, which is no news.
pub fn said(name: &str, last: &mut Option<Choice>, now: Choice) -> Option<String> {
    let scanning = matches!(*last, Some(Choice::Scanout { .. }));
    let line = match now {
        Choice::Scanout { fourcc, .. } if !scanning => format!(
            "{name} shows a client's buffer itself, in {}, its frames no longer composited",
            fourcc_name(fourcc)
        ),
        Choice::Composite if scanning => {
            format!("{name} composites its frames again: no client's buffer covers it")
        }
        Choice::Refused(reason) if *last != Some(now) => format!(
            "{name} composites the client's buffer that covers it: {}",
            reason.word()
        ),
        _ => return None,
    };
    *last = Some(now);
    Some(line)
}

/// `fourcc`'s four letters, as `drm_fourcc.h` names it: a code of other
/// bytes in hexadecimal.
fn fourcc_name(fourcc: u32) -> String {
    let bytes = fourcc.to_le_bytes();
    if bytes
        .iter()
        .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
    {
        bytes.iter().map(|byte| char::from(*byte)).collect()
    } else {
        format!("{fourcc:#010x}")
    }
}

#[cfg(test)]
mod tests {
    use atomos_graphics::{Colour, Display, Format, Rect, Renderer, Size, Texture};
    use proptest::prelude::{prop_assert, proptest};

    use super::{
        Buffer, Buffers, Choice, Kind, Known, Refusal, Scanned, TRANCHE_FRAMES, Tranche, candidate,
        choose, fourcc_name, has_alpha, said, without_alpha,
    };
    use crate::scene::{Content, Element, Opaque};

    /// The head: QEMU's smallest.
    const HEAD: Size = Size {
        width: 64,
        height: 48,
    };

    const XR24: u32 = u32::from_le_bytes(*b"XR24");
    const AR24: u32 = u32::from_le_bytes(*b"AR24");
    const NV12: u32 = u32::from_le_bytes(*b"NV12");
    /// Intel's `I915_FORMAT_MOD_X_TILED`.
    const X_TILED: u64 = 0x0100_0000_0000_0001;
    /// Intel's `I915_FORMAT_MOD_4_TILED`.
    const TILE_4: u64 = 0x0100_0000_0000_0009;

    fn renderer() -> Renderer {
        Renderer::new(&Display::surfaceless().expect("the surfaceless display"))
            .expect("a renderer")
    }

    /// A texture of the head's size, opaque by its format.
    fn texture(renderer: &mut Renderer) -> Texture {
        renderer
            .upload(Format::Xrgb8888, HEAD, 256, &[0x80; 64 * 48 * 4])
            .expect("the texture")
    }

    /// `texture` drawn whole on the whole head.
    fn whole(texture: &Texture) -> Element<'_> {
        Element {
            content: Content::Texture {
                texture,
                source: Rect::of(texture.size()),
            },
            destination: Rect::of(HEAD),
            clip: Rect::of(HEAD),
            alpha: 1.0,
            opaque: Opaque::NONE,
        }
    }

    /// A client's buffer of `fourcc` in `modifier`, of the head's size.
    const fn dmabuf(fourcc: u32, modifier: u64) -> Kind {
        Kind::Dmabuf(buffer(fourcc, modifier))
    }

    /// A client's buffer of `fourcc` and `modifier` the size of the head.
    const fn buffer(fourcc: u32, modifier: u64) -> Buffer {
        Buffer {
            id: 7,
            fourcc,
            modifier,
            size: HEAD,
            y_inverted: false,
        }
    }

    /// A primary plane that scans XRGB8888 linear and X-tiled, and NV12
    /// linear: Tiger Lake's, cut short.
    fn plane() -> Scanned {
        Scanned::with_modifiers(&[(XR24, vec![0, X_TILED]), (NV12, vec![0])])
    }

    /// Verifies: M22.70 (the scanout tranche). Technique: state-transition,
    /// boundary. Oracle: specification (a change told once a candidate held
    /// for its frames).
    #[test]
    fn a_surface_is_told_its_tranche_once_it_was_the_candidate_for_thirty_frames() {
        let mut tranche = Tranche::<u32>::default();
        for _ in 1..TRANCHE_FRAMES {
            assert_eq!(tranche.frame(Some(1)), None);
        }
        assert_eq!(tranche.frame(Some(1)), Some((None, Some(1))));
        assert_eq!(tranche.frame(Some(1)), None, "told once");
        // A moment of another candidate, or of none, changes nothing.
        assert_eq!(tranche.frame(None), None);
        for _ in 1..TRANCHE_FRAMES {
            assert_eq!(tranche.frame(Some(2)), None);
        }
        assert_eq!(tranche.frame(Some(2)), Some((Some(1), Some(2))));
        for _ in 1..TRANCHE_FRAMES {
            assert_eq!(tranche.frame(None), None);
        }
        assert_eq!(tranche.frame(None), Some((Some(2), None)));
    }

    /// Verifies: M22.70 (the scanout tranche). Technique: decision table.
    /// Oracle: specification (a tranche mends a format or a modifier
    /// alone).
    #[test]
    fn the_candidate_is_the_buffer_shown_or_refused_for_its_format_or_modifier_alone() {
        let mut renderer = renderer();
        let texture = texture(&mut renderer);
        let elements = [whole(&texture)];
        let kinds = [dmabuf(XR24, 0)];
        let scanned = Choice::Scanout {
            element: 0,
            fourcc: XR24,
        };
        for choice in [
            scanned,
            Choice::Refused(Refusal::Format),
            Choice::Refused(Refusal::Modifier),
        ] {
            assert_eq!(candidate(&elements, &kinds, HEAD, choice), Some(0));
        }
        for choice in [
            Choice::Composite,
            Choice::Refused(Refusal::Covered),
            Choice::Refused(Refusal::Translucent),
        ] {
            assert_eq!(candidate(&elements, &kinds, HEAD, choice), None);
        }
        // Nothing covers a head larger than the buffer.
        let larger = Size {
            width: 128,
            height: 96,
        };
        assert_eq!(candidate(&elements, &kinds, larger, scanned), None);
    }

    #[test]
    fn a_client_s_opaque_buffer_of_the_head_s_size_on_the_whole_head_is_scanned_out() {
        let mut renderer = renderer();
        let texture = texture(&mut renderer);
        let elements = [whole(&texture)];
        assert_eq!(
            choose(&elements, &[dmabuf(XR24, X_TILED)], HEAD, &plane()),
            Choice::Scanout {
                element: 0,
                fourcc: XR24
            }
        );
        // The implicit layout is the driver's for the device: taken
        // wherever the format is (Mutter 646555175).
        assert_eq!(
            choose(
                &elements,
                &[dmabuf(XR24, atomos_syscall::drm::IMPLICIT_MODIFIER)],
                HEAD,
                &plane()
            ),
            Choice::Scanout {
                element: 0,
                fourcc: XR24
            }
        );
        // A plane that names no modifiers takes its formats in the
        // implicit layout alone: a linear one is asked of none.
        assert_eq!(
            choose(
                &elements,
                &[dmabuf(XR24, 0)],
                HEAD,
                &Scanned::implicit(&[XR24])
            ),
            Choice::Refused(Refusal::Modifier)
        );
        assert_eq!(
            choose(
                &elements,
                &[dmabuf(XR24, atomos_syscall::drm::IMPLICIT_MODIFIER)],
                HEAD,
                &Scanned::implicit(&[XR24])
            ),
            Choice::Scanout {
                element: 0,
                fourcc: XR24
            }
        );
    }

    #[test]
    fn a_format_or_modifier_the_plane_lacks_is_refused_for_it() {
        let mut renderer = renderer();
        let texture = texture(&mut renderer);
        let elements = [whole(&texture)];
        let refused = |kind| choose(&elements, &[kind], HEAD, &plane());
        assert_eq!(
            refused(dmabuf(XR24, TILE_4)),
            Choice::Refused(Refusal::Modifier)
        );
        let abgr = u32::from_le_bytes(*b"XB24");
        assert_eq!(refused(dmabuf(abgr, 0)), Choice::Refused(Refusal::Format));
        // With alpha, opaque by its region: the plane lacks ARGB8888, and
        // takes it as XRGB8888, which it is but for the alpha it shows
        // nowhere (Mutter 25a64b2a5).
        let region = [Rect::of(HEAD)];
        let opaque = Element {
            opaque: Opaque {
                region: &region,
                size: HEAD,
            },
            ..whole(&texture)
        };
        assert_eq!(
            choose(&[opaque], &[dmabuf(AR24, X_TILED)], HEAD, &plane()),
            Choice::Scanout {
                element: 0,
                fourcc: XR24
            }
        );
        // In a modifier it lacks for the twin too: refused for the format.
        assert_eq!(
            choose(&[opaque], &[dmabuf(AR24, TILE_4)], HEAD, &plane()),
            Choice::Refused(Refusal::Format)
        );
    }

    #[test]
    fn a_candidate_is_refused_for_each_way_it_is_not_its_buffer_as_it_is() {
        let mut renderer = renderer();
        let texture = texture(&mut renderer);
        let element = whole(&texture);
        let refusal =
            |element: Element<'_>, kind: Kind| choose(&[element], &[kind], HEAD, &plane());
        let drawn = buffer(XR24, 0);
        let plain = Kind::Dmabuf(drawn);
        assert_eq!(
            refusal(element, Kind::Copied),
            Choice::Refused(Refusal::Copied)
        );
        let turned = Kind::Dmabuf(Buffer {
            y_inverted: true,
            ..drawn
        });
        assert_eq!(
            refusal(element, turned),
            Choice::Refused(Refusal::Transformed)
        );
        // Its buffer larger than the head, drawn scaled onto it.
        let larger = Kind::Dmabuf(Buffer {
            size: Size {
                width: 128,
                height: 96,
            },
            ..drawn
        });
        assert_eq!(refusal(element, larger), Choice::Refused(Refusal::Scaled));
        // A part of its buffer, cropped by a viewport.
        let cropped = Element {
            content: Content::Texture {
                texture: &texture,
                source: Rect {
                    x: 0,
                    y: 0,
                    width: 32,
                    height: 24,
                },
            },
            ..element
        };
        assert_eq!(refusal(cropped, plain), Choice::Refused(Refusal::Scaled));
        // Larger than the head, its middle on it.
        let beyond = Element {
            destination: Rect {
                x: -1,
                y: 0,
                width: 66,
                height: 48,
            },
            ..element
        };
        assert_eq!(refusal(beyond, plain), Choice::Refused(Refusal::Scaled));
        let faded = Element {
            alpha: 0.5,
            ..element
        };
        assert_eq!(refusal(faded, plain), Choice::Refused(Refusal::Translucent));
        // A format with alpha, its surface saying nothing opaque.
        assert_eq!(
            refusal(element, dmabuf(AR24, 0)),
            Choice::Refused(Refusal::Translucent)
        );
        // And one the table does not know, which the scene blends: never
        // shown over black.
        let unknown = u32::from_le_bytes(*b"Y410");
        assert_eq!(
            refusal(element, dmabuf(unknown, 0)),
            Choice::Refused(Refusal::Translucent)
        );
    }

    #[test]
    fn what_lies_over_the_candidate_refuses_it_but_the_pointer_says_it_is_the_pointer() {
        let mut renderer = renderer();
        let texture = texture(&mut renderer);
        let small = renderer
            .upload(
                Format::Argb8888,
                Size {
                    width: 4,
                    height: 4,
                },
                16,
                &[0xff; 64],
            )
            .expect("the pointer's image");
        let pointer = Element {
            destination: Rect {
                x: 10,
                y: 10,
                width: 4,
                height: 4,
            },
            ..whole(&small)
        };
        let under = whole(&texture);
        let plain = dmabuf(XR24, 0);
        let chosen =
            |elements: &[Element<'_>], kinds: &[Kind]| choose(elements, kinds, HEAD, &plane());
        assert_eq!(
            chosen(&[under, pointer], &[plain, Kind::Pointer]),
            Choice::Refused(Refusal::Pointer)
        );
        assert_eq!(
            chosen(
                &[under, pointer, pointer],
                &[plain, Kind::Pointer, Kind::Own]
            ),
            Choice::Refused(Refusal::Covered)
        );
        assert_eq!(
            chosen(
                &[under, pointer, pointer],
                &[plain, Kind::Own, Kind::Pointer]
            ),
            Choice::Refused(Refusal::Covered)
        );
        // A buffer copied, under the pointer: copied, whatever covers it.
        assert_eq!(
            chosen(&[under, pointer], &[Kind::Copied, Kind::Pointer]),
            Choice::Refused(Refusal::Copied)
        );
        // Off the head, or clipped away, or of no opacity: nothing over it.
        let off = Element {
            destination: Rect {
                x: 70,
                y: 10,
                width: 4,
                height: 4,
            },
            ..pointer
        };
        let clipped = Element {
            clip: Rect::default(),
            ..pointer
        };
        let unseen = Element {
            alpha: 0.0,
            ..pointer
        };
        assert_eq!(
            chosen(
                &[under, off, clipped, unseen],
                &[plain, Kind::Own, Kind::Own, Kind::Own]
            ),
            Choice::Scanout {
                element: 0,
                fourcc: XR24
            }
        );
    }

    #[test]
    fn nothing_is_refused_where_no_client_s_buffer_covers_the_head() {
        let mut renderer = renderer();
        let texture = texture(&mut renderer);
        let small = renderer
            .upload(
                Format::Xrgb8888,
                Size {
                    width: 4,
                    height: 4,
                },
                16,
                &[0xff; 64],
            )
            .expect("a window");
        let window = Element {
            destination: Rect {
                x: 0,
                y: 0,
                width: 4,
                height: 4,
            },
            ..whole(&small)
        };
        assert_eq!(choose(&[], &[], HEAD, &plane()), Choice::Composite);
        assert_eq!(
            choose(&[window], &[dmabuf(XR24, 0)], HEAD, &plane()),
            Choice::Composite
        );
        let covering = whole(&texture);
        for own in [Kind::Own, Kind::Black, Kind::Pointer] {
            assert_eq!(
                choose(&[covering], &[own], HEAD, &plane()),
                Choice::Composite
            );
        }
        // A fill over the whole head is the compositor's own.
        let fill = Element {
            content: Content::Fill(Colour {
                red: 0.0,
                green: 0.0,
                blue: 0.0,
                alpha: 1.0,
            }),
            ..covering
        };
        assert_eq!(
            choose(&[fill], &[dmabuf(XR24, 0)], HEAD, &plane()),
            Choice::Composite
        );
        // Kinds short of the elements: the rest are not looked at.
        assert_eq!(choose(&[covering], &[], HEAD, &plane()), Choice::Composite);
    }

    #[test]
    fn a_translucent_buffer_over_a_single_pixel_s_opaque_black_is_scanned_out() {
        let mut renderer = renderer();
        let texture = texture(&mut renderer);
        let element = whole(&texture);
        let translucent = dmabuf(AR24, 0);
        let plane = Scanned::with_modifiers(&[(AR24, vec![0]), (XR24, vec![0])]);
        assert_eq!(
            choose(
                &[element, element],
                &[Kind::Black, translucent],
                HEAD,
                &plane
            ),
            Choice::Scanout {
                element: 1,
                fourcc: AR24
            }
        );
        // Black that covers a part, or is drawn translucent, or is no
        // single-pixel buffer's: what lies beneath would show.
        let part = Element {
            destination: Rect {
                x: 0,
                y: 0,
                width: 32,
                height: 48,
            },
            ..element
        };
        let faded = Element {
            alpha: 0.5,
            ..element
        };
        for (below, kind) in [
            (part, Kind::Black),
            (faded, Kind::Black),
            (element, Kind::Own),
        ] {
            assert_eq!(
                choose(&[below, element], &[kind, translucent], HEAD, &plane),
                Choice::Refused(Refusal::Translucent)
            );
        }
        // Beneath it all, nothing: the background.
        assert_eq!(
            choose(&[element], &[translucent], HEAD, &plane),
            Choice::Refused(Refusal::Translucent)
        );
        // What is not seen between them is looked past.
        let unseen = Element {
            alpha: 0.0,
            ..element
        };
        assert_eq!(
            choose(
                &[element, unseen, element],
                &[Kind::Black, Kind::Own, translucent],
                HEAD,
                &plane
            ),
            Choice::Scanout {
                element: 2,
                fourcc: AR24
            }
        );
    }

    #[test]
    fn a_format_s_alpha_and_its_twin_without_are_drm_fourcc_s() {
        let code = |name: &[u8; 4]| u32::from_le_bytes(*name);
        for (with, plain) in [
            (b"AR24", b"XR24"),
            (b"AB24", b"XB24"),
            (b"RA24", b"RX24"),
            (b"BA24", b"BX24"),
            (b"AR30", b"XR30"),
            (b"AB30", b"XB30"),
            (b"AR4H", b"XR4H"),
            (b"AB4H", b"XB4H"),
        ] {
            assert_eq!(without_alpha(code(with)), Some(code(plain)));
            assert!(has_alpha(code(with)));
            assert!(!has_alpha(code(plain)));
            assert_eq!(without_alpha(code(plain)), None);
        }
        // Formats with alpha and no twin, and formats no row names -- a
        // translucent AB48's twin aside -- are translucent: the scene blends
        // them, so the scanout never shows them over black.
        for alone in [b"AYUV", b"Y410", b"RA15", b"BA15", b"Q401", b"XYZW"] {
            assert!(has_alpha(code(alone)));
            assert_eq!(without_alpha(code(alone)), None);
        }
        for (with, plain) in [(b"AB48", b"XB48"), (b"RA30", b"RX30"), (b"BA30", b"BX30")] {
            assert!(has_alpha(code(with)));
            assert_eq!(without_alpha(code(with)), Some(code(plain)));
        }
        // A format without alpha and without a twin is its own row.
        for opaque in [b"NV12", b"P010", b"RG16", b"YUYV"] {
            assert!(!has_alpha(code(opaque)));
            assert_eq!(without_alpha(code(opaque)), None);
        }
    }

    #[test]
    fn a_buffer_s_framebuffer_is_made_once_and_let_go_as_it_goes_or_is_tainted() {
        let mut buffers = Buffers::<u32, bool>::default();
        assert_eq!(buffers.known(1), None);
        assert_eq!(buffers.learn(1, true, Known::Made(101)), None);
        assert_eq!(
            buffers.learn(2, false, Known::Tainted(Refusal::Imported)),
            None
        );
        assert_eq!(buffers.learn(3, true, Known::Made(103)), None);
        assert_eq!(buffers.known(1), Some(Known::Made(101)));
        // Tested: the same framebuffer, nothing to let go.
        assert_eq!(buffers.learn(1, true, Known::Taken(101)), None);
        assert_eq!(buffers.known(1), Some(Known::Taken(101)));
        // Its flip refused: tainted, its framebuffer let go.
        assert_eq!(
            buffers.learn(3, true, Known::Tainted(Refusal::Flipped)),
            Some(103)
        );
        assert_eq!(buffers.known(3), Some(Known::Tainted(Refusal::Flipped)));
        assert_eq!(
            buffers.learn(3, true, Known::Tainted(Refusal::Tested)),
            None
        );
        // Gone: buffer 2, which has none, and nothing else.
        assert_eq!(buffers.forget_gone(|alive| *alive), Vec::<u32>::new());
        assert_eq!(buffers.known(2), None);
        assert_eq!(buffers.learn(4, false, Known::Made(104)), None);
        assert_eq!(buffers.forget_gone(|alive| *alive), vec![104]);
        assert_eq!(buffers.forget_all(), vec![101]);
        assert_eq!(buffers.known(1), None);
    }

    #[test]
    fn a_head_says_when_it_scans_out_composites_again_or_is_refused_anew() {
        let mut last = None;
        let scanned = Choice::Scanout {
            element: 0,
            fourcc: XR24,
        };
        let mut say = |now| said("eDP-1", &mut last, now);
        assert_eq!(say(Choice::Composite), None);
        assert_eq!(
            say(scanned).as_deref(),
            Some("eDP-1 shows a client's buffer itself, in XR24, its frames no longer composited")
        );
        assert_eq!(say(scanned), None);
        assert_eq!(
            say(Choice::Composite).as_deref(),
            Some("eDP-1 composites its frames again: no client's buffer covers it")
        );
        assert_eq!(say(Choice::Composite), None);
        assert_eq!(
            say(Choice::Refused(Refusal::Copied)).as_deref(),
            Some("eDP-1 composites the client's buffer that covers it: copied")
        );
        assert_eq!(say(Choice::Refused(Refusal::Copied)), None);
        assert_eq!(say(Choice::Composite), None);
        assert_eq!(say(Choice::Refused(Refusal::Copied)), None);
        assert_eq!(
            say(Choice::Refused(Refusal::Tested)).as_deref(),
            Some("eDP-1 composites the client's buffer that covers it: test refused")
        );
        assert!(say(scanned).is_some());
        assert_eq!(
            say(Choice::Refused(Refusal::Flipped)).as_deref(),
            Some("eDP-1 composites the client's buffer that covers it: flip refused")
        );
        assert_eq!(fourcc_name(0x0102_0304), "0x01020304");
        assert_eq!(fourcc_name(u32::from_le_bytes(*b"C8  ")), "C8  ");
    }

    #[test]
    fn every_reason_has_its_word_and_its_place() {
        let words: Vec<&str> = Refusal::ALL.iter().map(|refusal| refusal.word()).collect();
        assert_eq!(
            words,
            [
                "covered",
                "pointer in the frame",
                "copied",
                "transformed",
                "scaled",
                "translucent",
                "format",
                "modifier",
                "not imported",
                "test refused",
                "flip refused",
                "refused before"
            ]
        );
        let mut sorted = Refusal::ALL;
        sorted.sort();
        assert_eq!(sorted, Refusal::ALL);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Whatever is chosen for scanout covers the head whole, drawn
        /// opaque, nothing but what lies beneath it hidden by it.
        #[test]
        fn what_is_scanned_out_covers_the_head_with_nothing_over_it(
            x in -4_i32..4,
            y in -4_i32..4,
            width in 60_u32..70,
            height in 44_u32..52,
            alpha in proptest::sample::select(vec![0.0_f32, 0.5, 1.0]),
            over in proptest::sample::select(vec![None, Some(Kind::Pointer), Some(Kind::Own)]),
        ) {
            let mut renderer = renderer();
            let texture = texture(&mut renderer);
            let candidate = Element {
                destination: Rect { x, y, width, height },
                alpha,
                ..whole(&texture)
            };
            let mut elements = vec![candidate];
            let mut kinds = vec![dmabuf(XR24, 0)];
            if let Some(kind) = over {
                elements.push(Element {
                    destination: Rect { x: 1, y: 1, width: 2, height: 2 },
                    ..whole(&texture)
                });
                kinds.push(kind);
            }
            let chosen = choose(&elements, &kinds, HEAD, &plane());
            if let Choice::Scanout { element, .. } = chosen {
                prop_assert!(element == 0);
                prop_assert!(candidate.destination == Rect::of(HEAD));
                prop_assert!(candidate.alpha >= 1.0);
                prop_assert!(over.is_none());
            }
        }
    }
}
