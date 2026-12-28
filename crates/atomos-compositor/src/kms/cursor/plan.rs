// SPDX-License-Identifier: GPL-3.0-or-later

//! The pointer on a head's cursor plane, decided without the device: where
//! its image goes, whether it fits the plane, which of the head's two
//! buffers holds it, what an atomic commit sets to show it, and when a
//! commit of the plane alone is made -- the part of Mutter's
//! `MetaKmsCursorManager` and `MetaKmsCrtc` deadline that needs no kernel.
//!
//! **When.** A move of the pointer is committed at the latest point before
//! the vertical blank that latches it, not at once (desktop-quality FL-8;
//! Mutter's KMS deadline timer): the blank's latch is the end of the last
//! blank plus a refresh less the blank itself ([`latch_after`]), and the
//! commit is made [`EVASION_US`] before it ([`deadline`]), so that every
//! move until then is in it -- a mouse that reports at 1 kHz is one commit
//! a refresh, each showing its newest place. Where that point has passed,
//! the commit is made at once: it is latched by the same blank if the
//! kernel takes it in time, by the next otherwise, which waiting would have
//! been too. A frame ready before the latch carries the move -- one
//! commit for both, as a CRTC takes one a blank --, so that the plane's
//! own commit never holds a frame back a refresh.
//!
//! **State.** What a plane shows and is to show between its commits, and
//! what it is to do at each turn of the loop, is [`State`]'s: the place
//! wanted and the first input not yet committed, the last commit's
//! picture, the commit waiting for its flip, the point before the latch,
//! and the move measured from its input to the screen.
//!
//! **Buffers.** Each head has two buffers, so that the one shown is never
//! written: a new image goes into the other ([`buffer_for`]), which shows
//! from the commit that names it.

use atomos_wayland::geometry::{Logical, Rectangle, Size};

use super::super::plan::{Assignment, Object, Value};

/// How long before the latch a commit of the cursor plane alone is made,
/// in microseconds: the worst of what lies between the timer and the
/// kernel's taking of the commit, as traced on the laptop's Raptor Lake and
/// i915 (inputlatency, 2026-12-22), rounded up -- the timer's wake, late by
/// up to 0.36 ms; the commit's making, up to 0.44 ms; and the kernel's own
/// lead, which latched a commit made 0.91 ms before the latch and left one
/// made 0.79 ms before it to the next. At 1 ms, one commit in nearly four hundred woke late
/// enough to miss its blank and showed a refresh late. A larger lead costs
/// a single move nothing: one that comes after the point is committed at
/// once.
pub const EVASION_US: i64 = 2_000;

/// What a head's cursor plane shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shown {
    /// Nothing: the plane is off.
    Off,
    /// The image of buffer `buffer` with its top left corner at `x`, `y` of
    /// the head's pixels, which may lie outside the head.
    On {
        /// The head's buffer, `0` or `1`.
        buffer: usize,
        /// From the head's left edge.
        x: i32,
        /// From the head's top edge.
        y: i32,
    },
}

/// The image a buffer holds: the texture it was drawn from, at the
/// texture's revision, and the size it was drawn at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Image {
    /// The texture's identity.
    pub texture: u64,
    /// Its revision when drawn.
    pub revision: u64,
    /// The size it was drawn at, in pixels.
    pub size: (u32, u32),
    /// Its hotspot, the pixel of it the pointer points with.
    pub hotspot: (i32, i32),
}

/// The corner of the pointer's image `cursor` -- its place in the logical
/// space -- in the pixels of the head showing `area`, at scale 1; none
/// where the image lies wholly outside the head, whose plane is then off.
#[must_use]
pub fn placed(cursor: Rectangle<Logical>, area: Rectangle<Logical>) -> Option<(i32, i32)> {
    let right = |rect: Rectangle<Logical>| rect.location.x.saturating_add(rect.size.width);
    let bottom = |rect: Rectangle<Logical>| rect.location.y.saturating_add(rect.size.height);
    let overlaps = cursor.size.width > 0
        && cursor.size.height > 0
        && cursor.location.x < right(area)
        && area.location.x < right(cursor)
        && cursor.location.y < bottom(area)
        && area.location.y < bottom(cursor);
    overlaps.then(|| {
        (
            cursor.location.x.saturating_sub(area.location.x),
            cursor.location.y.saturating_sub(area.location.y),
        )
    })
}

/// Whether an image of `size` fits a cursor plane of `plane` pixels: the
/// plane shows its whole buffer, the image in its top left corner.
#[must_use]
pub fn fits(size: Size<Logical>, plane: (u32, u32)) -> bool {
    let within = |side: i32, most: u32| u32::try_from(side).is_ok_and(|side| side <= most);
    size.width > 0 && size.height > 0 && within(size.width, plane.0) && within(size.height, plane.1)
}

/// The sizes a cursor plane recommends, in its order of preference, from
/// its `SIZE_HINTS` blob: an array of the kernel's `struct
/// drm_plane_size_hint`, two native-endian `__u16`, the width and then the
/// height (Linux 6.8, `drm_plane.c`). A size with a side of nought is no
/// size, and bytes short of a whole hint at the end are none; a blob that
/// holds no size names none, and the plane's size is then the device's
/// (`DRM_CAP_CURSOR_WIDTH` and `_HEIGHT`), as the property's documentation
/// asks.
#[must_use]
pub fn size_hints(blob: &[u8]) -> Vec<(u32, u32)> {
    blob.as_chunks::<4>()
        .0
        .iter()
        .map(|&[w0, w1, h0, h1]| {
            (
                u32::from(u16::from_ne_bytes([w0, w1])),
                u32::from(u16::from_ne_bytes([h0, h1])),
            )
        })
        .filter(|&(width, height)| width > 0 && height > 0)
        .collect()
}

/// The size of the cursor planes' buffers, of the planes' `sizes` in their
/// order of preference, for the pointer's `images` on the heads: the first
/// size every image fits that fits any of them -- an image that fits none
/// is drawn into its head's frames whatever the size --, the first that
/// fits the first such image where no one size fits them all, and the
/// first of all where none fits any. A plane's buffer is scanned out whole
/// every frame, the rows it covers fetched from memory as they are shown,
/// so the smallest that holds the image asks the least of the memory
/// (roadmap M22.419 measures what that is worth); the kernel lists its
/// sizes so that the first that does is taken (`SIZE_HINTS`). None where
/// there are no sizes.
#[must_use]
pub fn size_for(sizes: &[(u32, u32)], images: &[Size<Logical>]) -> Option<(u32, u32)> {
    let placeable: Vec<Size<Logical>> = images
        .iter()
        .copied()
        .filter(|&image| sizes.iter().any(|&size| fits(image, size)))
        .collect();
    let all = |size: &&(u32, u32)| placeable.iter().all(|&image| fits(image, **size));
    sizes
        .iter()
        .find(all)
        .or_else(|| {
            placeable
                .first()
                .and_then(|&image| sizes.iter().find(|&&size| fits(image, size)))
        })
        .or_else(|| sizes.first())
        .copied()
}

/// How long, in microseconds, the pointer's images have to fit a smaller
/// size than the planes' buffers before the buffers are made that size:
/// a pointer animated by its client or its theme changes its image every
/// 20 to 200 ms, and one that grows and shrinks with each would cost two
/// buffers and a test at every change; a second is no frame of such an
/// animation. Growing never waits: an image larger than the buffers would
/// leave the planes.
pub const SHRINK_AFTER_US: i64 = 1_000_000;

/// A smaller size the pointer's buffers are to take, and since when the
/// images have fitted it, in microseconds ([`resized`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shrink {
    /// The size.
    pub size: (u32, u32),
    /// Since when every image fits it.
    pub since_us: i64,
}

impl Shrink {
    /// When the buffers are made its size, the images still fitting it.
    #[must_use]
    pub const fn due_us(&self) -> i64 {
        self.since_us.saturating_add(SHRINK_AFTER_US)
    }
}

/// The size the pointer's buffers, of `current` size, are to take now for
/// the `images` on the heads, of the planes' `sizes` ([`size_for`]), and
/// the smaller size waited for, `waiting` before: larger buffers at once
/// where an image the planes can show does not fit the buffers -- or the
/// planes no longer take their size --; smaller ones only once the images
/// have fitted them for [`SHRINK_AFTER_US`] by `now_us`, until when the
/// shrink waits; neither where the size is the one needed, or no image
/// is there to need one -- a pointer hidden keeps its size.
#[must_use]
pub fn resized(
    sizes: &[(u32, u32)],
    images: &[Size<Logical>],
    current: (u32, u32),
    waiting: Option<Shrink>,
    now_us: i64,
) -> (Option<(u32, u32)>, Option<Shrink>) {
    // A pointer hidden, or whose image is not there yet, keeps its size.
    let placeable = images
        .iter()
        .any(|&image| sizes.iter().any(|&size| fits(image, size)));
    let Some(needed) = size_for(sizes, images).filter(|_| placeable) else {
        return (None, None);
    };
    if needed == current {
        return (None, None);
    }
    let outgrown = images
        .iter()
        .any(|&image| sizes.iter().any(|&size| fits(image, size)) && !fits(image, current));
    if outgrown || !sizes.contains(&current) {
        return (Some(needed), None);
    }
    let since_us = waiting
        .filter(|shrink| shrink.size == needed)
        .map_or(now_us, |shrink| shrink.since_us);
    let shrink = Shrink {
        size: needed,
        since_us,
    };
    if now_us >= shrink.due_us() {
        (Some(needed), None)
    } else {
        (None, Some(shrink))
    }
}

/// The pixels `pixels` of a buffer of `from` pixels, ARGB8888 rows of four
/// bytes a pixel, as a buffer of `to` holds them: the image in the top
/// left corner kept as far as it reaches, the rest transparent -- what an
/// image that fits both sizes is drawn as in either.
#[must_use]
pub fn reframed(pixels: &[u8], from: (u32, u32), to: (u32, u32)) -> Vec<u8> {
    let length = |side: u32| usize::try_from(side).unwrap_or(0);
    let (from_row, to_row) = (length(from.0) * 4, length(to.0) * 4);
    let mut framed = vec![0; to_row * length(to.1)];
    let kept = from_row.min(to_row);
    for (row, out) in pixels
        .chunks(from_row.max(1))
        .take(length(from.1))
        .zip(framed.chunks_mut(to_row.max(1)))
    {
        for (into, &from) in out.iter_mut().zip(row).take(kept) {
            *into = from;
        }
    }
    framed
}

/// The sizes the cursor planes of the heads all take, in the first's order
/// of preference, from each plane's `hints` ([`size_hints`]): the sizes
/// every plane recommends; the device's size, `device`, alone where a
/// plane recommends none or they recommend none in common.
#[must_use]
pub fn sizes_of<'a>(
    hints: impl IntoIterator<Item = &'a [(u32, u32)]>,
    device: (u32, u32),
) -> Vec<(u32, u32)> {
    let mut planes = hints.into_iter();
    let Some(first) = planes.next() else {
        return vec![device];
    };
    let mut common = first.to_vec();
    for other in planes {
        common.retain(|size| other.contains(size));
    }
    if common.is_empty() {
        vec![device]
    } else {
        common
    }
}

/// The buffer of a head's two that is to hold `image`, and whether it must
/// be written first: the one that holds it already, where one does; else
/// the one the plane does not show, `committed`, so that no buffer is
/// written while it is scanned out.
#[must_use]
pub fn buffer_for(image: Image, holds: [Option<Image>; 2], committed: Shown) -> (usize, bool) {
    if let Some(holding) = holds.iter().position(|held| *held == Some(image)) {
        return (holding, false);
    }
    let shown = match committed {
        Shown::On { buffer, .. } => Some(buffer),
        Shown::Off => None,
    };
    (usize::from(shown == Some(0)), true)
}

/// Whether a head's cursor plane is to be committed: it is to show the
/// pointer's `image` at `wanted` and its last commit, `committed`, did not
/// show it there -- its buffer, of those holding `holds`, holds another --,
/// or it is to show nothing and is on.
#[must_use]
pub fn pending(
    wanted: Option<(i32, i32)>,
    committed: Shown,
    holds: [Option<Image>; 2],
    image: Option<Image>,
) -> bool {
    match (wanted.zip(image), committed) {
        (None, Shown::Off) => false,
        (None, Shown::On { .. }) | (Some(_), Shown::Off) => true,
        (
            Some(((x, y), image)),
            Shown::On {
                buffer,
                x: at_x,
                y: at_y,
            },
        ) => (x, y) != (at_x, at_y) || holds.get(buffer).copied().flatten() != Some(image),
    }
}

/// The properties that take the head's cursor plane `plane`, on the CRTC
/// at `crtc`, from `from` to `to`, its buffers `framebuffers` by their
/// place and each of `size` pixels: nothing where they are the same; the
/// framebuffer and the CRTC nought to turn it off; and to show it, the
/// whole plane where it was off, the framebuffer where the image changed,
/// and the corner where it moved -- a move alone sets nothing but the
/// corner, which no framebuffer changes, so that a trace of the commits
/// tells a move from a frame. With the framebuffer goes the image's
/// `hotspot`, where the plane takes one (a virtual GPU's `HOTSPOT_X` and
/// `HOTSPOT_Y`).
#[must_use]
pub fn assignments(
    plane: usize,
    crtc: usize,
    from: Shown,
    to: Shown,
    framebuffers: [u64; 2],
    size: (u32, u32),
    hotspot: Option<(i32, i32)>,
) -> Vec<Assignment> {
    let object = Object::Plane(plane);
    let set = |property, value| Assignment {
        object,
        property,
        value,
    };
    let corner = |x: i32, y: i32| {
        [
            // Signed, as the kernel reads them: a corner left of or above
            // the head shows the image cut.
            set("CRTC_X", Value::Number(i64::from(x).cast_unsigned())),
            set("CRTC_Y", Value::Number(i64::from(y).cast_unsigned())),
        ]
    };
    // Signed too: the kernel's range is an int's.
    let image = |buffer: usize| {
        let mut set_with = vec![set("FB_ID", Value::Number(framebuffers[buffer]))];
        if let Some((x, y)) = hotspot {
            set_with.push(set(
                "HOTSPOT_X",
                Value::Number(i64::from(x).cast_unsigned()),
            ));
            set_with.push(set(
                "HOTSPOT_Y",
                Value::Number(i64::from(y).cast_unsigned()),
            ));
        }
        set_with
    };
    match (from, to) {
        _ if from == to => Vec::new(),
        (_, Shown::Off) => vec![
            set("FB_ID", Value::Number(0)),
            set("CRTC_ID", Value::Number(0)),
        ],
        (Shown::Off, Shown::On { buffer, x, y }) => {
            let (width, height) = (u64::from(size.0), u64::from(size.1));
            let mut all = image(buffer);
            all.extend([
                set("CRTC_ID", Value::Crtc(crtc)),
                set("SRC_X", Value::Number(0)),
                set("SRC_Y", Value::Number(0)),
                // In 16.16 fixed point.
                set("SRC_W", Value::Number(width << 16)),
                set("SRC_H", Value::Number(height << 16)),
                set("CRTC_W", Value::Number(width)),
                set("CRTC_H", Value::Number(height)),
            ]);
            all.extend(corner(x, y));
            all
        }
        (
            Shown::On {
                buffer: before,
                x: was_x,
                y: was_y,
            },
            Shown::On { buffer, x, y },
        ) => {
            let mut changed = Vec::new();
            if buffer != before {
                changed.extend(image(buffer));
            }
            if (x, y) != (was_x, was_y) {
                changed.extend(corner(x, y));
            }
            changed
        }
    }
}

/// What a head's cursor plane is to do at a turn of the compositor's loop
/// ([`State::step`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// It shows what it is to show: nothing to commit.
    Idle,
    /// A commit of its CRTC -- a frame's, or the plane's alone -- waits for
    /// its flip; the plane is committed after it.
    Busy,
    /// A frame due before the latch carries it: one commit for both, so
    /// that the plane's own commit does not hold the frame back a refresh.
    Carried,
    /// Its point before the latch is ahead, at this time in microseconds.
    Wait(i64),
    /// It is to be committed alone, now.
    Commit,
}

/// A move committed and not yet shown: the commit's number, and the
/// move's input and the commit's time, in microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Carrying {
    number: u64,
    input_us: i64,
    commit_us: i64,
}

/// A head's cursor plane between its commits: where the pointer is to be,
/// what the last commit showed, the image each buffer holds, the commit of
/// the plane alone that waits for its flip, the point its next commit is
/// due, the move to be measured from its input to the screen, and whether
/// the move waiting was left to a frame ([`Step::Carried`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    wanted: Option<(i32, i32)>,
    committed: Shown,
    holds: [Option<Image>; 2],
    flipping: Option<u64>,
    due_us: Option<i64>,
    input_us: Option<i64>,
    carrying: Option<Carrying>,
    left: bool,
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

impl State {
    /// A plane that is off and is to stay off, its buffers holding nothing.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            wanted: None,
            committed: Shown::Off,
            holds: [None, None],
            flipping: None,
            due_us: None,
            input_us: None,
            carrying: None,
            left: false,
        }
    }

    /// The pointer's corner on the head is to be `wanted` -- none where it
    /// is not on it --, moved there by an input at `input_us` where one
    /// moved it: the first input not yet committed is the one measured.
    pub fn place(&mut self, wanted: Option<(i32, i32)>, input_us: Option<i64>) {
        if wanted != self.wanted {
            self.wanted = wanted;
            if let Some(at) = input_us {
                self.input_us.get_or_insert(at);
            }
        }
    }

    /// What the last commit made of the plane showed, or shows once
    /// latched.
    #[must_use]
    pub const fn committed(&self) -> Shown {
        self.committed
    }

    /// The number of a commit of the plane alone that waits for its flip.
    #[must_use]
    pub const fn flipping(&self) -> Option<u64> {
        self.flipping
    }

    /// When the plane is to be committed alone: none while a commit of it
    /// waits for its flip.
    #[must_use]
    pub const fn due(&self) -> Option<i64> {
        match self.flipping {
            Some(_) => None,
            None => self.due_us,
        }
    }

    /// Whether it is to be committed: the pointer's `image` -- none where
    /// there is none, or the plane's buffers are not made -- is to be shown
    /// where the last commit did not show it ([`pending`]).
    #[must_use]
    pub fn is_pending(&self, image: Option<Image>) -> bool {
        pending(self.wanted, self.committed, self.holds, image)
    }

    /// What it is to show next with `image` ([`State::is_pending`]), and
    /// the buffer to be written with it first, where neither holds it
    /// ([`buffer_for`]): off where the pointer is not on it.
    #[must_use]
    pub fn target(&self, image: Option<Image>) -> (Shown, Option<usize>) {
        let (Some((x, y)), Some(image)) = (self.wanted, image) else {
            return (Shown::Off, None);
        };
        let (buffer, write) = buffer_for(image, self.holds, self.committed);
        (Shown::On { buffer, x, y }, write.then_some(buffer))
    }

    /// The buffer `buffer` was written with `image`.
    pub fn hold(&mut self, buffer: usize, image: Image) {
        if let Some(held) = self.holds.get_mut(buffer) {
            *held = Some(image);
        }
    }

    /// It was committed as `shown` by the commit numbered `number` at
    /// `now_us`, which carries the move waiting, if one is.
    pub fn commit(&mut self, shown: Shown, number: u64, now_us: i64) {
        self.committed = shown;
        self.due_us = None;
        self.left = false;
        if let Some(input_us) = self.input_us.take() {
            self.carrying = Some(Carrying {
                number,
                input_us,
                commit_us: now_us,
            });
        }
    }

    /// The commit numbered `number` was of the plane alone, and waits for
    /// its flip.
    pub const fn flip(&mut self, number: u64) {
        self.flipping = Some(number);
    }

    /// The commit numbered `number` of its CRTC was shown at `time_us` --
    /// the first pixel after its blank --, and it is `now_us`: a commit of
    /// the plane alone no longer waited for, a move that came meanwhile
    /// given its point before the next latch of a head refreshing every
    /// `interval_us` with blanks of `vblank_us` ([`deadline`]), at once
    /// where that has passed. The move the commit carried, from its input
    /// to its commit and to the screen, in microseconds.
    pub fn latched(
        &mut self,
        number: u64,
        time_us: i64,
        now_us: i64,
        image: Option<Image>,
        refresh: (i64, i64),
    ) -> Option<(i64, i64)> {
        if self.flipping == Some(number) {
            self.flipping = None;
        }
        let shown = self.carrying.filter(|carrying| carrying.number == number);
        if shown.is_some() {
            self.carrying = None;
        }
        if self.is_pending(image) {
            let (interval_us, vblank_us) = refresh;
            self.due_us = Some(deadline(now_us, time_us, interval_us, vblank_us).unwrap_or(now_us));
        }
        shown.map(|carrying| {
            (
                carrying.commit_us - carrying.input_us,
                time_us - carrying.input_us,
            )
        })
    }

    /// What the plane is to do at `now_us` with the pointer's `image`
    /// ([`Step`]): wait while its CRTC is `busy` with a frame or with its
    /// own last commit; nothing where nothing is pending, which forgets a
    /// move undone before its commit; leave the move to a frame that is
    /// to be ready at `frame_us`, by its dispatch and the estimate of its
    /// drawing, before the latch -- the one its point is before, or, that
    /// point passed or unknown, [`EVASION_US`] from now --; else commit at its point before the
    /// latch -- `point` asked for it once, from the CRTC's last blank,
    /// where none is known -- or at once where that is past or unknown.
    pub fn step(
        &mut self,
        now_us: i64,
        image: Option<Image>,
        busy: bool,
        frame_us: Option<i64>,
        point: impl FnOnce() -> Option<i64>,
    ) -> Step {
        if busy || self.flipping.is_some() {
            return Step::Busy;
        }
        if !self.is_pending(image) {
            self.due_us = None;
            self.input_us = None;
            self.left = false;
            return Step::Idle;
        }
        let due = self.due_us.or_else(point);
        // A point passed says nothing of the latch ahead, which the move
        // committed now is taken at: that is reckoned from now.
        let latch = due
            .filter(|due| *due >= now_us)
            .unwrap_or(now_us)
            .saturating_add(EVASION_US);
        if frame_us.is_some_and(|frame| frame <= latch) {
            self.due_us = None;
            self.left = true;
            return Step::Carried;
        }
        match due {
            Some(due) if due > now_us => {
                self.due_us = Some(due);
                Step::Wait(due)
            }
            _ => Step::Commit,
        }
    }

    /// Whether the move waiting was left to a frame ([`Step::Carried`])
    /// that has not committed it: a commit of the plane alone now is one
    /// after a carry, whose lead to its latch is counted (decision 0289,
    /// amended 2026-12-28). A commit, or nothing left pending, ends it.
    #[must_use]
    pub const fn is_left_to_a_frame(&self) -> bool {
        self.left
    }

    /// The plane given up: the pointer is no longer to be on it, nothing
    /// waits for a point, and no move is measured.
    pub const fn give_up(&mut self) {
        self.wanted = None;
        self.due_us = None;
        self.input_us = None;
        self.left = false;
    }

    /// A mode set turned the plane off: nothing of it waits for a flip.
    pub const fn set_off(&mut self) {
        self.committed = Shown::Off;
        self.flipping = None;
        self.due_us = None;
        self.carrying = None;
        self.left = false;
    }

    /// The plane given buffers of another size while it still shows one of
    /// the old ones: neither new buffer holds an image, and what it shows
    /// stays until a commit shows the new one, so that the pointer never
    /// leaves the screen between the two.
    pub const fn forget_images(&mut self) {
        self.holds = [None, None];
    }

    /// The plane's buffers let go of, its framebuffer on the screen removed,
    /// which turned it off: it is off, as after a mode set, and neither
    /// buffer holds an image; where the pointer is wanted is kept, so that
    /// the next commit writes the image into a new buffer and shows it
    /// there.
    pub const fn let_go(&mut self) {
        self.set_off();
        self.holds = [None, None];
    }
}

/// What came of a frame's commit that carried its head's cursor plane
/// ([`commit_carrying`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Carried<E> {
    /// The frame was taken, with the plane where it carried one.
    Taken,
    /// The frame was refused with the plane, with `E`, and taken without
    /// it: the plane, not the frame, was refused.
    WithoutPlane(E),
}

/// Commits a frame, `frame`'s properties, by `commit`, carrying the cursor
/// plane's, `plane`: where the two are refused together -- other than by
/// `is_away`'s refusal, which leaves the front --, the frame alone is
/// committed again, and only if that is taken was it the plane the device
/// refused. A frame refused alone is refused as it is, the plane kept.
///
/// # Errors
///
/// The refusal of the frame: with the plane where it carried none or the
/// session is away, without it otherwise.
pub fn commit_carrying<E>(
    mut commit: impl FnMut(&[Assignment]) -> Result<(), E>,
    plane: &[Assignment],
    frame: &[Assignment],
    is_away: impl Fn(&E) -> bool,
) -> Result<Carried<E>, E> {
    if plane.is_empty() {
        return commit(frame).map(|()| Carried::Taken);
    }
    let both: Vec<Assignment> = plane.iter().chain(frame).copied().collect();
    match commit(&both) {
        Ok(()) => Ok(Carried::Taken),
        Err(error) if is_away(&error) => Err(error),
        Err(error) => commit(frame).map(|()| Carried::WithoutPlane(error)),
    }
}

/// The first latch after `now_us` of a head whose last blank's first pixel
/// went out at `blank_us`, which refreshes every `interval_us` with blanks
/// of `vblank_us`: the start of a later blank, when its update is taken.
/// Microseconds of `CLOCK_MONOTONIC`.
#[must_use]
pub fn latch_after(now_us: i64, blank_us: i64, interval_us: i64, vblank_us: i64) -> i64 {
    let interval_us = interval_us.max(1);
    let first = blank_us
        .saturating_add(interval_us)
        .saturating_sub(vblank_us);
    if first > now_us {
        return first;
    }
    let behind = now_us.saturating_sub(first);
    first.saturating_add((behind / interval_us + 1).saturating_mul(interval_us))
}

/// When the head's next frame is to be ready, as the plane's
/// [`State::step`] is told it at `now_us` on a head refreshing every
/// `interval_us`: a frame held for its blank whose latch, `held`'s
/// `(latch, point)` first, is the next goes before it, drawn already, so
/// now ([`crate::kms::plan::goes_next`]); one held for a later blank goes
/// at its point, after the next latch; with none held, the session's
/// `hint`, the dispatch of the frame its clock asks next and the estimate
/// of its drawing's duration.
#[must_use]
pub const fn frame_time(
    held: Option<(i64, i64)>,
    now_us: i64,
    interval_us: i64,
    hint: Option<i64>,
) -> Option<i64> {
    match held {
        Some((latch_us, _)) if crate::kms::plan::goes_next(latch_us, now_us, interval_us) => {
            Some(now_us)
        }
        Some((_, point_us)) => Some(point_us),
        None => hint,
    }
}

/// When a commit of the cursor plane alone is made for the latch after
/// `now_us` ([`latch_after`]): [`EVASION_US`] before it; none where that
/// point has passed, and the commit is made at once.
#[must_use]
pub fn deadline(now_us: i64, blank_us: i64, interval_us: i64, vblank_us: i64) -> Option<i64> {
    let at = latch_after(now_us, blank_us, interval_us, vblank_us).saturating_sub(EVASION_US);
    (at > now_us).then_some(at)
}

/// RGBA pixels -- red first in memory, as GL reads them -- made the
/// ARGB8888 a cursor plane scans out: blue first in memory.
#[must_use]
pub fn argb_of_rgba(mut pixels: Vec<u8>) -> Vec<u8> {
    for pixel in pixels.as_chunks_mut::<4>().0 {
        pixel.swap(0, 2);
    }
    pixels
}

#[cfg(test)]
mod tests {
    use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{
        Carried, EVASION_US, Image, SHRINK_AFTER_US, Shown, Shrink, State, Step, argb_of_rgba,
        assignments, buffer_for, commit_carrying, deadline, fits, frame_time, latch_after, pending,
        placed, reframed, resized, size_for, size_hints, sizes_of,
    };
    use crate::kms::plan::{Assignment, Object, Value};

    fn rect(x: i32, y: i32, w: i32, h: i32) -> Rectangle<Logical> {
        Rectangle::new(Point::new(x, y), Size::new(w, h))
    }

    #[test]
    fn the_image_is_placed_on_every_head_it_overlaps_from_that_head_s_corner() {
        let primary = rect(0, 0, 1920, 1080);
        let second = rect(1920, 0, 2560, 1440);
        assert_eq!(placed(rect(100, 200, 24, 24), primary), Some((100, 200)));
        assert_eq!(placed(rect(100, 200, 24, 24), second), None);
        // Across the seam: on both, cut on each.
        let seam = rect(1910, 50, 24, 24);
        assert_eq!(placed(seam, primary), Some((1910, 50)));
        assert_eq!(placed(seam, second), Some((-10, 50)));
        // Its hotspot at the top left corner: above and left of the head.
        assert_eq!(placed(rect(-5, -7, 24, 24), primary), Some((-5, -7)));
        // Touching an edge is not overlapping it.
        assert_eq!(placed(rect(1920, 0, 24, 24), primary), None);
        assert_eq!(placed(rect(0, 1080, 24, 24), primary), None);
        assert_eq!(placed(rect(-24, 0, 24, 24), primary), None);
        assert_eq!(placed(rect(10, 10, 0, 24), primary), None, "no pixel");
    }

    #[test]
    fn an_image_fits_a_plane_no_larger_than_it() {
        let plane = (64, 64);
        assert!(fits(Size::new(24, 24), plane));
        assert!(fits(Size::new(64, 64), plane));
        assert!(!fits(Size::new(65, 24), plane));
        assert!(!fits(Size::new(24, 96), plane));
        assert!(!fits(Size::new(0, 24), plane));
        assert!(!fits(Size::new(24, -1), plane));
        assert!(fits(Size::new(256, 48), (256, 256)));
    }

    const ARROW: Image = Image {
        texture: 7,
        revision: 1,
        size: (24, 24),
        hotspot: (3, 2),
    };
    const BEAM: Image = Image {
        texture: 9,
        revision: 4,
        size: (24, 24),
        hotspot: (12, 11),
    };

    #[test]
    fn a_plane_is_committed_where_it_shows_other_than_it_is_to() {
        let at = |buffer, x, y| Shown::On { buffer, x, y };
        let holds = [Some(ARROW), Some(BEAM)];
        // Shown where it is to be, the image in its buffer: nothing to do.
        assert!(!pending(Some((5, 6)), at(0, 5, 6), holds, Some(ARROW)));
        assert!(!pending(None, Shown::Off, holds, Some(ARROW)));
        assert!(!pending(None, Shown::Off, holds, None));
        // Moved.
        assert!(pending(Some((5, 7)), at(0, 5, 6), holds, Some(ARROW)));
        // Another image, in place.
        assert!(pending(Some((5, 6)), at(0, 5, 6), holds, Some(BEAM)));
        assert!(!pending(Some((5, 6)), at(1, 5, 6), holds, Some(BEAM)));
        // To be turned on, or off.
        assert!(pending(Some((5, 6)), Shown::Off, holds, Some(ARROW)));
        assert!(pending(None, at(0, 5, 6), holds, Some(ARROW)));
        // A place with no image is no image to show.
        assert!(pending(Some((5, 6)), at(0, 5, 6), holds, None));
        assert!(!pending(Some((5, 6)), Shown::Off, holds, None));
        // A buffer that holds nothing shows no image.
        assert!(pending(
            Some((5, 6)),
            at(0, 5, 6),
            [None, None],
            Some(ARROW)
        ));
    }

    #[test]
    fn a_new_image_goes_into_the_buffer_not_shown() {
        let on = |buffer| Shown::On { buffer, x: 0, y: 0 };
        assert_eq!(buffer_for(ARROW, [None, None], Shown::Off), (0, true));
        assert_eq!(buffer_for(BEAM, [Some(ARROW), None], on(0)), (1, true));
        assert_eq!(
            buffer_for(ARROW, [Some(ARROW), Some(BEAM)], on(1)),
            (0, false)
        );
        assert_eq!(
            buffer_for(BEAM, [Some(ARROW), Some(BEAM)], on(0)),
            (1, false)
        );
        // The image held where it is shown: no write.
        assert_eq!(
            buffer_for(BEAM, [Some(ARROW), Some(BEAM)], on(1)),
            (1, false)
        );
        // A third image goes where the shown one is not.
        let third = Image {
            revision: 5,
            ..BEAM
        };
        assert_eq!(
            buffer_for(third, [Some(ARROW), Some(BEAM)], on(1)),
            (0, true)
        );
        assert_eq!(
            buffer_for(third, [Some(ARROW), Some(BEAM)], on(0)),
            (1, true)
        );
        // A new revision or size of the same texture is a new image.
        let resized = Image {
            size: (48, 48),
            ..ARROW
        };
        assert_eq!(buffer_for(resized, [Some(ARROW), None], on(0)), (1, true));
    }

    fn set(plane: usize, property: &'static str, value: Value) -> Assignment {
        Assignment {
            object: Object::Plane(plane),
            property,
            value,
        }
    }

    #[test]
    fn a_plane_turned_on_is_set_whole_at_its_size() {
        let set = |property, value| set(4, property, value);
        assert_eq!(
            assignments(
                4,
                1,
                Shown::Off,
                Shown::On {
                    buffer: 1,
                    x: -3,
                    y: 20
                },
                [70, 71],
                (64, 64),
                None
            ),
            vec![
                set("FB_ID", Value::Number(71)),
                set("CRTC_ID", Value::Crtc(1)),
                set("SRC_X", Value::Number(0)),
                set("SRC_Y", Value::Number(0)),
                set("SRC_W", Value::Number(64 << 16)),
                set("SRC_H", Value::Number(64 << 16)),
                set("CRTC_W", Value::Number(64)),
                set("CRTC_H", Value::Number(64)),
                set("CRTC_X", Value::Number(0xFFFF_FFFF_FFFF_FFFD)),
                set("CRTC_Y", Value::Number(20)),
            ]
        );
    }

    #[test]
    fn a_move_sets_only_the_corner_and_a_new_image_its_framebuffer() {
        let at = |buffer, x, y| Shown::On { buffer, x, y };
        let set = |property, value| set(2, property, value);
        let moved = assignments(2, 0, at(0, 10, 10), at(0, 12, 9), [5, 6], (64, 64), None);
        assert_eq!(
            moved,
            vec![
                set("CRTC_X", Value::Number(12)),
                set("CRTC_Y", Value::Number(9)),
            ]
        );
        assert!(moved.iter().all(|each| each.property != "FB_ID"));
        assert_eq!(
            assignments(2, 0, at(0, 10, 10), at(1, 10, 10), [5, 6], (64, 64), None),
            vec![set("FB_ID", Value::Number(6))]
        );
        assert_eq!(
            assignments(2, 0, at(1, 10, 10), at(0, 0, 1), [5, 6], (64, 64), None),
            vec![
                set("FB_ID", Value::Number(5)),
                set("CRTC_X", Value::Number(0)),
                set("CRTC_Y", Value::Number(1)),
            ]
        );
        assert_eq!(
            assignments(2, 0, at(1, 3, 4), at(1, 3, 4), [5, 6], (64, 64), None),
            vec![],
            "nothing changed"
        );
        assert_eq!(
            assignments(2, 0, Shown::Off, Shown::Off, [5, 6], (64, 64), None),
            vec![]
        );
    }

    #[test]
    fn a_plane_that_takes_a_hotspot_is_given_it_with_every_new_image_and_with_no_move() {
        // A virtual GPU's plane: the hotspot goes with the framebuffer --
        // turned on, a new image --, signed as the kernel reads it, and a
        // move sets the corner alone.
        let at = |buffer, x, y| Shown::On { buffer, x, y };
        let set = |property, value| set(2, property, value);
        let on = assignments(
            2,
            0,
            Shown::Off,
            at(0, 5, 5),
            [5, 6],
            (64, 64),
            Some((-1, 7)),
        );
        assert_eq!(
            on[..3],
            [
                set("FB_ID", Value::Number(5)),
                set("HOTSPOT_X", Value::Number(u64::MAX)),
                set("HOTSPOT_Y", Value::Number(7)),
            ]
        );
        assert_eq!(on.len(), 3 + 9, "and the whole plane");
        assert_eq!(
            assignments(
                2,
                0,
                at(0, 5, 5),
                at(1, 5, 5),
                [5, 6],
                (64, 64),
                Some((4, 4))
            ),
            vec![
                set("FB_ID", Value::Number(6)),
                set("HOTSPOT_X", Value::Number(4)),
                set("HOTSPOT_Y", Value::Number(4)),
            ]
        );
        assert_eq!(
            assignments(
                2,
                0,
                at(1, 5, 5),
                at(1, 6, 5),
                [5, 6],
                (64, 64),
                Some((4, 4))
            ),
            vec![
                set("CRTC_X", Value::Number(6)),
                set("CRTC_Y", Value::Number(5)),
            ]
        );
    }

    #[test]
    fn a_plane_turned_off_shows_no_framebuffer_on_no_crtc() {
        let set = |property, value| set(2, property, value);
        assert_eq!(
            assignments(
                2,
                0,
                Shown::On {
                    buffer: 0,
                    x: 1,
                    y: 1
                },
                Shown::Off,
                [5, 6],
                (64, 64),
                None
            ),
            vec![
                set("FB_ID", Value::Number(0)),
                set("CRTC_ID", Value::Number(0)),
            ]
        );
    }

    /// The laptop's panel: 60.038 Hz, a blank of 0.5 ms.
    const INTERVAL: i64 = 16_656;
    const BLANK: i64 = 500;

    #[test]
    fn the_latch_is_the_next_blank_s_start_after_now() {
        // The last blank's first pixel at 1,000,000 us.
        let last = 1_000_000;
        let next = last + INTERVAL - BLANK;
        assert_eq!(latch_after(last + 1, last, INTERVAL, BLANK), next);
        assert_eq!(latch_after(next - 1, last, INTERVAL, BLANK), next);
        // At or after a latch, the next one.
        assert_eq!(latch_after(next, last, INTERVAL, BLANK), next + INTERVAL);
        assert_eq!(
            latch_after(next + 3 * INTERVAL + 5, last, INTERVAL, BLANK),
            next + 4 * INTERVAL
        );
        // A blank asked for long ago is counted on.
        assert_eq!(
            latch_after(last + 600 * INTERVAL, last, INTERVAL, BLANK),
            next + 600 * INTERVAL
        );
        // A refresh of nought is never a division by it.
        assert_eq!(latch_after(10, 0, 0, 0), 11);
    }

    #[test]
    fn a_move_is_committed_at_its_latch_less_the_evasion_or_at_once_past_it() {
        let last = 1_000_000;
        let latch = last + INTERVAL - BLANK;
        assert_eq!(
            deadline(last + 100, last, INTERVAL, BLANK),
            Some(latch - EVASION_US)
        );
        assert_eq!(
            deadline(latch - EVASION_US - 1, last, INTERVAL, BLANK),
            Some(latch - EVASION_US)
        );
        // Within the evasion: at once, latched by this blank or the next.
        assert_eq!(deadline(latch - EVASION_US, last, INTERVAL, BLANK), None);
        assert_eq!(deadline(latch - 1, last, INTERVAL, BLANK), None);
        // Past the latch: the next one's point.
        assert_eq!(
            deadline(latch + 1, last, INTERVAL, BLANK),
            Some(latch + INTERVAL - EVASION_US)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_deadline_lies_after_now_and_within_a_refresh_of_its_latch(
            now in 0_i64..10_000_000_000,
            back in 0_i64..1_000_000_000,
            interval in 4_000_i64..50_000,
            blank in 0_i64..3_000,
        ) {
            let blank_us = now - back;
            let latch = latch_after(now, blank_us, interval, blank);
            prop_assert!(latch > now);
            prop_assert!(latch - now <= interval);
            // On the blanks' grid.
            prop_assert_eq!((latch + blank - blank_us).rem_euclid(interval), 0);
            match deadline(now, blank_us, interval, blank) {
                Some(at) => {
                    prop_assert!(at > now);
                    prop_assert_eq!(at, latch - EVASION_US);
                }
                None => prop_assert!(latch - EVASION_US <= now),
            }
        }
    }

    /// The hints as the kernel writes them: `struct drm_plane_size_hint`,
    /// two native-endian `__u16` each.
    fn blob(hints: &[(u16, u16)]) -> Vec<u8> {
        hints
            .iter()
            .flat_map(|&(width, height)| [width.to_ne_bytes(), height.to_ne_bytes()].concat())
            .collect()
    }

    /// Requirement: the `SIZE_HINTS` property's layout (Linux 6.8,
    /// `drm_plane.c`). Technique: equivalence partitions -- i915's three
    /// sizes, an empty blob, a side of nought, bytes short of a hint.
    /// Oracle: the sizes in the kernel's order, with no size of nought.
    #[test]
    fn a_plane_s_size_hints_are_read_in_its_order_without_empty_sizes() {
        assert_eq!(
            size_hints(&blob(&[(64, 64), (128, 128), (256, 256)])),
            [(64, 64), (128, 128), (256, 256)]
        );
        assert_eq!(size_hints(&[]), []);
        assert_eq!(size_hints(&blob(&[(0, 64), (64, 0), (96, 48)])), [(96, 48)]);
        let mut short = blob(&[(64, 64)]);
        short.extend([1, 2, 3]);
        assert_eq!(size_hints(&short), [(64, 64)], "three bytes are no hint");
        assert_eq!(size_hints(&blob(&[(u16::MAX, 1)])), [(65_535, 1)]);
    }

    /// Requirement: the first size the image fits (`SIZE_HINTS`), and
    /// roadmap M22.419. Technique: boundary values of the image against
    /// i915's sizes, and partitions of the heads' images. Oracle: the
    /// smallest size every placeable image fits; an image too large for
    /// every size left to the frames; none where there are no sizes.
    #[test]
    fn the_buffers_are_the_first_size_every_placeable_image_fits() {
        let i915 = [(64, 64), (128, 128), (256, 256)];
        let side = |pixels| Size::new(pixels, pixels);
        assert_eq!(size_for(&i915, &[]), Some((64, 64)), "none placed yet");
        assert_eq!(size_for(&i915, &[side(24)]), Some((64, 64)));
        assert_eq!(size_for(&i915, &[side(64)]), Some((64, 64)), "the bound");
        assert_eq!(size_for(&i915, &[side(65)]), Some((128, 128)));
        assert_eq!(size_for(&i915, &[side(24), side(96)]), Some((128, 128)));
        assert_eq!(
            size_for(&i915, &[side(24), side(300)]),
            Some((64, 64)),
            "300 is drawn into its frames"
        );
        assert_eq!(size_for(&i915, &[Size::new(200, 40)]), Some((256, 256)));
        // Sizes no one of which holds both: the first image's.
        let apart = [(128, 32), (32, 128)];
        assert_eq!(
            size_for(&apart, &[Size::new(100, 20), Size::new(20, 100)]),
            Some((128, 32))
        );
        assert_eq!(size_for(&[], &[side(24)]), None);
    }

    /// Requirement: the property's documentation -- a plane that lists no
    /// sizes is sized by `DRM_CAP_CURSOR_WIDTH` and `_HEIGHT`. Technique:
    /// partitions of the planes' lists. Oracle: the sizes all recommend in
    /// the first's order; the device's alone where one recommends none, or
    /// none in common, or there is no plane.
    #[test]
    fn the_planes_take_the_sizes_all_recommend_or_the_device_s() {
        let device = (256, 256);
        let i915: &[(u32, u32)] = &[(64, 64), (128, 128), (256, 256)];
        assert_eq!(sizes_of([i915, i915], device), i915);
        assert_eq!(
            sizes_of([i915, &[(256, 256), (128, 128)][..]], device),
            [(128, 128), (256, 256)]
        );
        assert_eq!(
            sizes_of([i915, &[][..]], device),
            [device],
            "one lists none"
        );
        assert_eq!(
            sizes_of([&[(64, 64)][..], &[(128, 128)][..]], device),
            [device]
        );
        assert_eq!(sizes_of(std::iter::empty(), device), [device]);
    }

    /// Requirement: the coordinator's condition of 2026-12-25 -- grow at
    /// once, shrink only once the smaller size held. Technique: a state
    /// transition over time by the images' sizes. Oracle: an image larger
    /// than the buffers grows them now; a smaller fit waits from its first
    /// sight for [`SHRINK_AFTER_US`], a larger image between ending the
    /// wait and a later fit starting it anew; buffers of a size the planes
    /// no longer take change at once; nothing where the size is needed.
    #[test]
    fn buffers_grow_at_once_and_shrink_once_the_smaller_size_held() {
        let i915 = [(64, 64), (128, 128), (256, 256)];
        let side = |pixels| Size::new(pixels, pixels);
        assert_eq!(
            resized(&i915, &[side(200)], (64, 64), None, 0),
            (Some((256, 256)), None)
        );
        assert_eq!(
            resized(&i915, &[side(200)], (256, 256), None, 0),
            (None, None)
        );
        let waiting = Shrink {
            size: (64, 64),
            since_us: 10,
        };
        assert_eq!(
            resized(&i915, &[side(48)], (256, 256), None, 10),
            (None, Some(waiting))
        );
        assert_eq!(
            resized(
                &i915,
                &[side(48)],
                (256, 256),
                Some(waiting),
                9 + SHRINK_AFTER_US
            ),
            (None, Some(waiting)),
            "a microsecond short"
        );
        assert_eq!(
            resized(
                &i915,
                &[side(48)],
                (256, 256),
                Some(waiting),
                10 + SHRINK_AFTER_US
            ),
            (Some((64, 64)), None)
        );
        assert_eq!(waiting.due_us(), 10 + SHRINK_AFTER_US);
        // Another smaller size starts its own wait.
        assert_eq!(
            resized(&i915, &[side(100)], (256, 256), Some(waiting), 20),
            (
                None,
                Some(Shrink {
                    size: (128, 128),
                    since_us: 20
                })
            )
        );
        // Too large for any: drawn into the frames, the buffers kept.
        assert_eq!(
            resized(&i915, &[side(300)], (64, 64), None, 0),
            (None, None)
        );
        // A size the planes no longer take.
        assert_eq!(
            resized(&i915, &[side(48)], (96, 96), None, 0),
            (Some((64, 64)), None)
        );
        assert_eq!(resized(&[], &[side(48)], (64, 64), None, 0), (None, None));
        // Hidden, or its image not there yet: the size kept, nothing waits.
        assert_eq!(
            resized(&i915, &[], (256, 256), Some(waiting), 0),
            (None, None)
        );
    }

    /// Technique: boundary values of the two sizes. Oracle: the image in
    /// the top left corner kept as far as the new size reaches, the rest
    /// transparent, of the new size's bytes.
    #[test]
    fn a_picture_reframed_keeps_its_top_left_corner() {
        // Two by two pixels, each pixel's four bytes its own number.
        let two: Vec<u8> = (1..=4_u8).flat_map(|pixel| [pixel; 4]).collect();
        let three = reframed(&two, (2, 2), (3, 3));
        assert_eq!(three.len(), 3 * 3 * 4);
        assert_eq!(three[..12], [1, 1, 1, 1, 2, 2, 2, 2, 0, 0, 0, 0]);
        assert_eq!(three[12..24], [3, 3, 3, 3, 4, 4, 4, 4, 0, 0, 0, 0]);
        assert_eq!(three[24..], [0; 12]);
        assert_eq!(reframed(&three, (3, 3), (2, 2)), two, "and back");
        assert_eq!(reframed(&two, (2, 2), (1, 1)), [1, 1, 1, 1]);
        assert_eq!(reframed(&two, (2, 2), (0, 0)), Vec::<u8>::new());
        assert_eq!(reframed(&[], (0, 0), (1, 1)), [0, 0, 0, 0]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Technique: property-based testing over any bytes. Oracle: every
        /// size read has two sides above nought; no more are read than the
        /// whole hints the bytes hold; and hints written are read back.
        #[test]
        fn any_blob_reads_as_whole_hints_of_sizes_above_nought(
            bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
            hints in proptest::collection::vec((1_u16.., 1_u16..), 0..8),
        ) {
            let read = size_hints(&bytes);
            prop_assert!(read.len() <= bytes.len() / 4);
            prop_assert!(read.iter().all(|&(width, height)| width > 0 && height > 0));
            let back: Vec<(u32, u32)> = hints
                .iter()
                .map(|&(width, height)| (u32::from(width), u32::from(height)))
                .collect();
            prop_assert_eq!(size_hints(&blob(&hints)), back);
        }
    }

    #[test]
    fn rgba_read_back_becomes_argb_in_memory() {
        assert_eq!(
            argb_of_rgba(vec![1, 2, 3, 4, 10, 20, 30, 40]),
            vec![3, 2, 1, 4, 30, 20, 10, 40]
        );
        assert_eq!(argb_of_rgba(Vec::new()), Vec::<u8>::new());
    }

    /// A head's refresh and blank, as `State::latched` takes them.
    const REFRESH: (i64, i64) = (INTERVAL, BLANK);

    /// A point no step may ask for: the one before is known.
    fn asked_once() -> Option<i64> {
        panic!("the CRTC's blank asked again")
    }

    #[test]
    fn a_plane_s_move_is_measured_from_the_first_input_its_commit_carries() {
        let mut state = State::default();
        assert_eq!(state, State::new());
        state.place(Some((1, 2)), Some(100));
        state.place(Some((3, 4)), Some(200));
        // The same place again is no move, and no input of one.
        state.place(Some((3, 4)), Some(300));
        let shown = Shown::On {
            buffer: 0,
            x: 3,
            y: 4,
        };
        state.commit(shown, 5, 150);
        assert_eq!(state.committed(), shown);
        assert_eq!(
            state.latched(5, 16_100, 16_200, Some(ARROW), REFRESH),
            Some((50, 16_000)),
            "from the first input to the commit and to the screen"
        );
        assert_eq!(
            state.latched(5, 16_100, 16_200, Some(ARROW), REFRESH),
            None,
            "measured once"
        );
        // A commit that carries no move measures none.
        state.commit(shown, 6, 20_000);
        assert_eq!(state.latched(6, 32_000, 32_100, Some(ARROW), REFRESH), None);
        // Another commit's flip is not this move's.
        state.place(Some((9, 9)), Some(40_000));
        state.commit(shown, 7, 40_100);
        assert_eq!(state.latched(8, 48_000, 48_100, Some(ARROW), REFRESH), None);
        assert_eq!(
            state.latched(7, 49_000, 49_100, Some(ARROW), REFRESH),
            Some((100, 9_000))
        );
    }

    #[test]
    fn a_new_image_is_written_into_the_buffer_not_shown_and_held_there() {
        let mut state = State::new();
        assert_eq!(state.target(Some(ARROW)), (Shown::Off, None), "not placed");
        state.place(Some((5, 6)), None);
        assert_eq!(state.target(None), (Shown::Off, None), "no image");
        let first = Shown::On {
            buffer: 0,
            x: 5,
            y: 6,
        };
        assert_eq!(state.target(Some(ARROW)), (first, Some(0)));
        state.hold(0, ARROW);
        assert_eq!(state.target(Some(ARROW)), (first, None), "held");
        state.commit(first, 1, 0);
        assert_eq!(
            state.target(Some(BEAM)),
            (
                Shown::On {
                    buffer: 1,
                    x: 5,
                    y: 6
                },
                Some(1)
            ),
            "the other buffer"
        );
        // A buffer a head does not have holds nothing.
        state.hold(2, BEAM);
        assert_eq!(state.target(Some(BEAM)).1, Some(1));
    }

    #[test]
    fn a_plane_waits_while_its_crtc_is_busy_and_does_nothing_where_nothing_changed() {
        let mut state = State::new();
        assert_eq!(
            state.step(0, Some(ARROW), false, None, asked_once),
            Step::Idle
        );
        state.place(Some((1, 1)), Some(10));
        assert_eq!(
            state.step(20, Some(ARROW), true, None, asked_once),
            Step::Busy
        );
        state.hold(0, ARROW);
        state.commit(
            Shown::On {
                buffer: 0,
                x: 1,
                y: 1,
            },
            3,
            30,
        );
        state.flip(3);
        assert_eq!(state.flipping(), Some(3));
        assert_eq!(
            state.step(40, Some(ARROW), false, None, asked_once),
            Step::Busy
        );
        assert_eq!(
            state.latched(3, 50, 60, Some(ARROW), REFRESH),
            Some((20, 40))
        );
        assert_eq!(state.flipping(), None);
        // A move undone before its commit is forgotten, its input with it.
        state.place(Some((2, 2)), Some(70));
        state.place(Some((1, 1)), Some(80));
        assert_eq!(
            state.step(90, Some(ARROW), false, None, asked_once),
            Step::Idle
        );
        state.place(Some((4, 4)), Some(1_000));
        state.commit(
            Shown::On {
                buffer: 0,
                x: 4,
                y: 4,
            },
            4,
            1_100,
        );
        assert_eq!(
            state.latched(4, 2_000, 2_100, Some(ARROW), REFRESH),
            Some((100, 1_000)),
            "measured from its own input"
        );
    }

    #[test]
    fn a_move_is_committed_at_its_point_before_the_latch_or_left_to_a_frame_due_before_it() {
        let mut state = State::new();
        state.place(Some((1, 1)), Some(0));
        // Its point asked once, then waited for.
        assert_eq!(
            state.step(100, Some(ARROW), false, None, || Some(5_000)),
            Step::Wait(5_000)
        );
        assert_eq!(state.due(), Some(5_000));
        assert_eq!(
            state.step(4_999, Some(ARROW), false, None, asked_once),
            Step::Wait(5_000)
        );
        assert_eq!(
            state.step(5_000, Some(ARROW), false, None, asked_once),
            Step::Commit
        );
        // A frame ready before the latch carries it; one after does not.
        let latch = 5_000 + EVASION_US;
        assert_eq!(
            state.step(4_000, Some(ARROW), false, Some(latch + 1), asked_once),
            Step::Wait(5_000)
        );
        assert_eq!(
            state.step(4_000, Some(ARROW), false, Some(latch), asked_once),
            Step::Carried
        );
        assert_eq!(state.due(), None, "the frame's time wakes the loop");
        // Its point passed, or the blank unknown: at once.
        assert_eq!(
            state.step(9_000, Some(ARROW), false, None, || None),
            Step::Commit
        );
        assert_eq!(
            state.step(9_000, Some(ARROW), false, Some(9_000 + EVASION_US), || None),
            Step::Carried
        );
    }

    /// Verifies: M22.721. Technique: state transition -- a move left to
    /// a frame, then committed alone, by a frame, or undone. Oracle:
    /// decision 0289's amendment of 2026-12-28: a move committed alone
    /// after it was left to a frame is told apart, so that its lead is
    /// counted; one the frame took, or one never left, is not.
    #[test]
    fn a_move_left_to_a_frame_is_told_apart_until_a_commit_takes_it() {
        let shown = Shown::On {
            buffer: 0,
            x: 1,
            y: 1,
        };
        let mut state = State::new();
        state.hold(0, ARROW);
        state.place(Some((1, 1)), Some(0));
        assert!(!state.is_left_to_a_frame());
        assert_eq!(
            state.step(4_000, Some(ARROW), false, Some(5_000), || Some(5_000)),
            Step::Carried
        );
        assert!(state.is_left_to_a_frame(), "left to the frame");
        // The frame drew nothing: the move goes alone, its point passed.
        assert_eq!(
            state.step(6_000, Some(ARROW), false, None, || None),
            Step::Commit
        );
        assert!(state.is_left_to_a_frame(), "committed alone after a carry");
        state.commit(shown, 1, 6_000);
        assert!(!state.is_left_to_a_frame(), "a commit ends it");
        // Committed at its own point, never left: not after a carry.
        state.place(Some((2, 2)), Some(7_000));
        assert_eq!(
            state.step(7_100, Some(ARROW), false, None, || Some(9_000)),
            Step::Wait(9_000)
        );
        assert!(!state.is_left_to_a_frame());
        // Left, then undone before any commit: nothing is pending, and
        // nothing is left.
        assert_eq!(
            state.step(8_000, Some(ARROW), false, Some(9_000), asked_once),
            Step::Carried
        );
        state.place(Some((1, 1)), Some(8_100));
        assert_eq!(
            state.step(8_200, Some(ARROW), false, None, asked_once),
            Step::Idle
        );
        assert!(!state.is_left_to_a_frame());
        state.place(Some((3, 3)), Some(8_300));
        assert_eq!(
            state.step(8_400, Some(ARROW), false, Some(9_000), || Some(9_000)),
            Step::Carried
        );
        state.give_up();
        assert!(!state.is_left_to_a_frame(), "a plane given up");
    }

    /// Verifies: M22.721. Technique: decision-table -- no frame held, one
    /// held for the next latch, one held for a later one. Oracle: the KMS
    /// screen's rule: a frame held for the next latch goes now, one for a
    /// later latch at its point, and with none held the session's hint.
    #[test]
    fn a_frame_s_time_is_now_its_point_or_the_session_s_hint() {
        let interval = 16_667;
        assert_eq!(frame_time(None, 1_000, interval, Some(9_000)), Some(9_000));
        assert_eq!(frame_time(None, 1_000, interval, None), None);
        // Held for the latch at 10,000: from the latch before it on, it
        // goes next.
        assert_eq!(
            frame_time(Some((10_000, 1_667)), 1_000, interval, Some(9_000)),
            Some(1_000)
        );
        // Held for the latch after that: at its point.
        assert_eq!(
            frame_time(Some((30_000, 21_667)), 1_000, interval, Some(9_000)),
            Some(21_667)
        );
    }

    #[test]
    fn a_move_whose_point_passed_is_left_to_a_frame_ready_by_the_latch_ahead() {
        // Requirement (M22.358): a loop woken past a move's point and its
        // latch reckons the latch the move is taken at from now, not from
        // the point passed. Technique: state transition; oracle: a frame
        // ready by then carries the move, one after it does not.
        let late = 5_000 + EVASION_US + 1_000;
        for (frame, step) in [
            (late, Step::Carried),
            (late + EVASION_US, Step::Carried),
            (late + EVASION_US + 1, Step::Commit),
        ] {
            let mut state = State::new();
            state.place(Some((1, 1)), Some(0));
            assert_eq!(
                state.step(100, Some(ARROW), false, None, || Some(5_000)),
                Step::Wait(5_000)
            );
            assert_eq!(
                state.step(late, Some(ARROW), false, Some(frame), asked_once),
                step,
                "{frame}"
            );
        }
    }

    #[test]
    fn a_latch_gives_a_move_that_came_meanwhile_its_point_before_the_next() {
        let mut state = State::new();
        state.place(Some((1, 1)), Some(0));
        let shown = Shown::On {
            buffer: 0,
            x: 1,
            y: 1,
        };
        state.hold(0, ARROW);
        state.commit(shown, 1, 10);
        state.flip(1);
        state.place(Some((2, 1)), Some(20));
        assert_eq!(state.due(), None, "nothing while the commit waits");
        let shown_us = 1_000_000;
        let now = shown_us + 300;
        let _measured = state.latched(1, shown_us, now, Some(ARROW), REFRESH);
        assert_eq!(state.due(), deadline(now, shown_us, INTERVAL, BLANK));
        // Too late for the next latch's point: at once.
        let late = shown_us + INTERVAL - BLANK - EVASION_US;
        state.flip(2);
        let _measured = state.latched(2, shown_us, late, Some(ARROW), REFRESH);
        assert_eq!(state.due(), Some(late));
        // Nothing pending: no point.
        state.commit(
            Shown::On {
                buffer: 0,
                x: 2,
                y: 1,
            },
            3,
            late,
        );
        let _measured = state.latched(3, shown_us + INTERVAL, now, Some(ARROW), REFRESH);
        assert_eq!(state.due(), None);
    }

    #[test]
    fn a_plane_given_up_is_turned_off_and_a_mode_set_leaves_it_off() {
        let mut state = State::new();
        state.place(Some((1, 1)), Some(0));
        let shown = Shown::On {
            buffer: 0,
            x: 1,
            y: 1,
        };
        state.hold(0, ARROW);
        state.commit(shown, 1, 10);
        state.flip(1);
        state.place(Some((2, 2)), Some(20));
        let _point = state.step(30, Some(ARROW), true, None, || Some(40));
        state.give_up();
        assert_eq!(state.target(Some(ARROW)), (Shown::Off, None));
        assert!(state.is_pending(Some(ARROW)), "on, to be turned off");
        state.set_off();
        assert_eq!(state.committed(), Shown::Off);
        assert_eq!(state.flipping(), None);
        assert_eq!(state.due(), None);
        assert!(!state.is_pending(Some(ARROW)));
        assert_eq!(state.latched(1, 50, 60, Some(ARROW), REFRESH), None);
    }

    /// Technique: state transition, the transition of a plane whose
    /// buffers are let go of while it shows the pointer (decision 0293,
    /// rules 3 and 4). Oracle: it is off and nothing waits; the place the
    /// pointer is wanted at is kept, so it is pending, and the image is
    /// written anew into a buffer -- the first, as neither holds one --
    /// before the commit that shows it there.
    #[test]
    fn a_plane_that_let_go_of_its_buffers_shows_the_pointer_again_in_new_ones() {
        let mut state = State::new();
        state.place(Some((5, 6)), Some(0));
        state.hold(1, ARROW);
        state.commit(
            Shown::On {
                buffer: 1,
                x: 5,
                y: 6,
            },
            1,
            10,
        );
        state.flip(1);
        state.let_go();
        assert_eq!(state.committed(), Shown::Off);
        assert_eq!((state.flipping(), state.due()), (None, None));
        assert!(state.is_pending(Some(ARROW)), "still wanted at (5, 6)");
        assert_eq!(
            state.target(Some(ARROW)),
            (
                Shown::On {
                    buffer: 0,
                    x: 5,
                    y: 6
                },
                Some(0)
            ),
            "written anew, as no buffer holds the image"
        );
        // A plane whose buffers are not made yet shows nothing, and turns
        // nothing off: it is off already.
        assert!(!state.is_pending(None));
    }

    /// The commits a device was asked, by how many properties each set.
    type Asked = std::rc::Rc<std::cell::RefCell<Vec<usize>>>;

    /// A device that refuses every commit naming the cursor plane `plane`
    /// with `with_plane`, and every other with `alone` where it is given:
    /// the commits asked, in order, by how many properties each set.
    fn device(
        plane: usize,
        with_plane: Option<&'static str>,
        alone: Option<&'static str>,
    ) -> (Asked, impl FnMut(&[Assignment]) -> Result<(), &'static str>) {
        let asked = Asked::default();
        let seen = asked.clone();
        let commit = move |set: &[Assignment]| {
            seen.borrow_mut().push(set.len());
            let names_plane = set.iter().any(|each| each.object == Object::Plane(plane));
            match (names_plane, with_plane, alone) {
                (true, Some(refused), _) | (_, _, Some(refused)) => Err(refused),
                _ => Ok(()),
            }
        };
        (asked, commit)
    }

    fn moved() -> Vec<Assignment> {
        assignments(
            4,
            0,
            Shown::On {
                buffer: 0,
                x: 1,
                y: 1,
            },
            Shown::On {
                buffer: 0,
                x: 2,
                y: 3,
            },
            [70, 71],
            (64, 64),
            None,
        )
    }

    fn flipped() -> Vec<Assignment> {
        vec![Assignment {
            object: Object::Plane(0),
            property: "FB_ID",
            value: Value::Framebuffer(0),
        }]
    }

    fn away(error: &&'static str) -> bool {
        *error == "away"
    }

    #[test]
    fn a_frame_carrying_the_plane_is_one_commit_where_the_device_takes_both() {
        let (asked, commit) = device(4, None, None);
        assert_eq!(
            commit_carrying(commit, &moved(), &flipped(), away),
            Ok(Carried::Taken)
        );
        assert_eq!(*asked.borrow(), vec![3], "the corner and the frame, once");
        // Nothing to carry: the frame alone, once.
        let (asked, commit) = device(4, None, None);
        assert_eq!(
            commit_carrying(commit, &[], &flipped(), away),
            Ok(Carried::Taken)
        );
        assert_eq!(*asked.borrow(), vec![1]);
    }

    #[test]
    fn a_plane_refused_with_its_frame_is_known_by_the_frame_taken_without_it() {
        let (asked, commit) = device(4, Some("no cursor"), None);
        assert_eq!(
            commit_carrying(commit, &moved(), &flipped(), away),
            Ok(Carried::WithoutPlane("no cursor"))
        );
        assert_eq!(*asked.borrow(), vec![3, 1], "both, then the frame alone");
    }

    #[test]
    fn a_frame_refused_alone_too_is_the_frame_s_refusal_and_keeps_the_plane() {
        // A transient refusal of everything is no refusal of the plane.
        let (asked, commit) = device(4, None, Some("out of memory"));
        assert_eq!(
            commit_carrying(commit, &moved(), &flipped(), away),
            Err("out of memory")
        );
        assert_eq!(*asked.borrow(), vec![3, 1]);
        let (_, commit) = device(4, None, Some("out of memory"));
        assert_eq!(
            commit_carrying(commit, &[], &flipped(), away),
            Err("out of memory"),
            "carrying nothing, the frame's own"
        );
    }

    #[test]
    fn a_session_away_is_said_at_once_and_nothing_is_committed_again() {
        let (asked, commit) = device(4, Some("away"), None);
        assert_eq!(
            commit_carrying(commit, &moved(), &flipped(), away),
            Err("away")
        );
        assert_eq!(*asked.borrow(), vec![3], "not asked again");
    }
}
