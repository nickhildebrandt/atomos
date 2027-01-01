// SPDX-License-Identifier: GPL-3.0-or-later

//! Where the monitors stand beside one another, written without a scale
//! (decision 0341).
//!
//! A monitor's logical size is its mode over its scale, and a set's
//! arrangement outlives the scales it was made at: a scale changed by hand,
//! a mode no longer offered and chosen anew at another scale. So the
//! arrangement is not kept as positions in logical pixels, which would hold
//! for one set of scales alone and leave a gap or an overlap at another,
//! but as what stays true at every scale: each monitor after the first is
//! [`Attachment::Beside`] one before it, on a [`Side`] of it, aligned along
//! that side at its start, its centre, its end, or at a fraction of the
//! side's length ([`Alignment`]).
//!
//! [`Arrangement::lay_out`] places the monitors for the logical sizes a
//! person's scales give: the first at the origin, each other beside its
//! anchor as attached, pushed further out along its side past any monitor
//! it would cover, the whole moved so that it starts at nought. No two
//! monitors overlap, and every monitor touches the one it was pushed past or
//! its anchor: the desktop stays one piece. [`arrange`] is the inverse:
//! from the areas a person laid out on the Displays page, which must be one
//! piece without overlaps (Mutter refuses the others alike), it finds each
//! monitor's anchor, side and alignment; laid out again at the same sizes,
//! they are the same areas.

/// The most monitors an arrangement holds: more than any device has CRTCs
/// to show.
pub const MOST_MONITORS: usize = 16;

/// An area of the logical space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Rectangle {
    /// Its left edge.
    pub x: i32,
    /// Its top edge.
    pub y: i32,
    /// Its width.
    pub width: u32,
    /// Its height.
    pub height: u32,
}

impl Rectangle {
    /// Its edges, left, top, right and bottom, widened so that no sum
    /// overflows.
    fn edges(self) -> (i64, i64, i64, i64) {
        let (left, top) = (i64::from(self.x), i64::from(self.y));
        (
            left,
            top,
            left + i64::from(self.width),
            top + i64::from(self.height),
        )
    }

    /// Whether it and `other` share an area larger than nought.
    #[must_use]
    pub fn overlaps(self, other: Self) -> bool {
        let (left, top, right, bottom) = self.edges();
        let (other_left, other_top, other_right, other_bottom) = other.edges();
        left.max(other_left) < right.min(other_right)
            && top.max(other_top) < bottom.min(other_bottom)
    }

    /// The side of it `other` stands on, where the two share a stretch of
    /// an edge longer than nought: a corner alone is no touch.
    #[must_use]
    pub fn touched_on(self, other: Self) -> Option<Side> {
        let (left, top, right, bottom) = self.edges();
        let (other_left, other_top, other_right, other_bottom) = other.edges();
        let across = left.max(other_left) < right.min(other_right);
        let down = top.max(other_top) < bottom.min(other_bottom);
        if down && other_left == right {
            Some(Side::Right)
        } else if down && other_right == left {
            Some(Side::Left)
        } else if across && other_top == bottom {
            Some(Side::Below)
        } else if across && other_bottom == top {
            Some(Side::Above)
        } else {
            None
        }
    }
}

/// A side of a monitor another stands on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Side {
    /// To its left.
    Left,
    /// To its right.
    Right,
    /// Above it.
    Above,
    /// Below it.
    Below,
}

impl Side {
    /// Every side.
    pub const ALL: [Self; 4] = [Self::Left, Self::Right, Self::Above, Self::Below];

    /// The word it is written with in the layouts' file.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Right => "right",
            Self::Above => "above",
            Self::Below => "below",
        }
    }
}

/// How a monitor is aligned along the side of its anchor it stands on: its
/// top with the anchor's top for a monitor to the right, its left edge with
/// the anchor's for one below.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alignment {
    /// Its start with the anchor's start: tops level, or left edges.
    Start,
    /// Its centre with the anchor's centre.
    Centre,
    /// Its end with the anchor's end: bottoms level, or right edges.
    End,
    /// Its start `along` the anchor's side, as a fraction of `of`, the
    /// side's length when it was arranged: the same share of the side at
    /// every scale.
    Offset {
        /// How far along, at the length of `of`; less than nought before
        /// the anchor's start.
        along: i32,
        /// The side's length `along` is measured against, more than nought.
        of: u32,
    },
}

impl Alignment {
    /// The word it is written with in the layouts' file; an offset's
    /// two numbers follow it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Centre => "centre",
            Self::End => "end",
            Self::Offset { .. } => "offset",
        }
    }

    /// How far along a side of `length` a monitor of `own` length starts:
    /// never so far that the two share less than a pixel of the side, so
    /// that a monitor always touches its anchor.
    fn start(self, length: u32, own: u32) -> i64 {
        // In 128 bits, where a share of any side cannot overflow.
        let (length, own) = (i128::from(length), i128::from(own));
        let start = match self {
            Self::Start => 0,
            Self::Centre => (length - own).div_euclid(2),
            Self::End => length - own,
            // Rounded to the nearest, half up.
            Self::Offset { along, of } => {
                let of = i128::from(of.max(1));
                (i128::from(along) * length * 2 + of).div_euclid(2 * of)
            }
        };
        // Between two lengths of 32 bits, so within 64.
        i64::try_from(start.clamp(1 - own, length - 1)).unwrap_or_default()
    }

    /// The alignment of a monitor of `own` length that starts `along` a
    /// side of `length`: the simplest that says it.
    fn of(along: i64, length: u32, own: u32) -> Self {
        let (whole, own_length) = (i64::from(length), i64::from(own));
        if along == 0 {
            Self::Start
        } else if along + own_length == whole {
            Self::End
        } else if along * 2 == whole - own_length {
            Self::Centre
        } else {
            Self::Offset {
                along: i32::try_from(along).unwrap_or(if along < 0 { i32::MIN } else { i32::MAX }),
                of: length,
            }
        }
    }
}

/// Where a monitor stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Attachment {
    /// At the origin: the first monitor.
    Origin,
    /// Beside the monitor at `anchor`, one before it.
    Beside {
        /// The monitor it stands beside, by its place.
        anchor: usize,
        /// The side of the anchor it stands on.
        side: Side,
        /// How it is aligned along that side.
        alignment: Alignment,
    },
}

/// Where the monitors stand: the first at the origin, every other beside
/// one before it -- one piece by construction.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Arrangement(Vec<Attachment>);

atomos_error::error! {
    /// Why an arrangement could not be made.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unarranged {
        /// No monitor, or more than [`MOST_MONITORS`].
        #[error("an arrangement holds from one to {MOST_MONITORS} monitors, not {0}")]
        Count(usize),
        /// A monitor of no area.
        #[error("monitor {0} has no area")]
        Empty(usize),
        /// Two monitors overlap.
        #[error("monitors {0} and {1} overlap")]
        Overlapping(usize, usize),
        /// A monitor touches none of the others: a gap would part the desktop.
        #[error("monitor {0} touches none of the others")]
        Apart(usize),
        /// The first is not at the origin, or one stands beside none before it.
        #[error("monitor {0} stands beside no monitor before it")]
        Unanchored(usize),
    }
}

impl Arrangement {
    /// The arrangement `attachments` say, where the first is
    /// [`Attachment::Origin`] and every other beside one before it.
    ///
    /// # Errors
    ///
    /// [`Unarranged::Count`] for none or more than [`MOST_MONITORS`],
    /// [`Unarranged::Unanchored`] for an attachment out of that order.
    pub fn of(attachments: Vec<Attachment>) -> Result<Self, Unarranged> {
        if attachments.is_empty() || attachments.len() > MOST_MONITORS {
            return Err(Unarranged::Count(attachments.len()));
        }
        for (place, attachment) in attachments.iter().enumerate() {
            let fits = match attachment {
                Attachment::Origin => place == 0,
                Attachment::Beside {
                    anchor, alignment, ..
                } => *anchor < place && !matches!(alignment, Alignment::Offset { of: 0, .. }),
            };
            if !fits {
                return Err(Unarranged::Unanchored(place));
            }
        }
        Ok(Self(attachments))
    }

    /// Monitors side by side, left to right, their tops level: where a set
    /// no one has arranged stands.
    #[must_use]
    pub fn in_a_row(count: usize) -> Self {
        let count = count.clamp(1, MOST_MONITORS);
        Self(
            (0..count)
                .map(|place| match place {
                    0 => Attachment::Origin,
                    _ => Attachment::Beside {
                        anchor: place - 1,
                        side: Side::Right,
                        alignment: Alignment::Start,
                    },
                })
                .collect(),
        )
    }

    /// Its attachments, the first monitor's first.
    #[must_use]
    pub fn attachments(&self) -> &[Attachment] {
        &self.0
    }

    /// How many monitors it places.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it places none, which no arrangement does.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The areas of monitors of `sizes`, in logical pixels and in its
    /// order: the first at the origin, each other beside its anchor as
    /// attached and pushed out along its side past any it would cover, the
    /// whole moved to start at nought. None where `sizes` are not one for
    /// each monitor, or one is of no area.
    #[must_use]
    pub fn lay_out(&self, sizes: &[(u32, u32)]) -> Option<Vec<Rectangle>> {
        if sizes.len() != self.0.len()
            || sizes
                .iter()
                .any(|&(width, height)| width == 0 || height == 0)
        {
            return None;
        }
        // Edges as i64: no sum of sixteen monitors' sides overflows.
        let mut placed: Vec<(i64, i64, u32, u32)> = Vec::with_capacity(sizes.len());
        for (attachment, &(width, height)) in self.0.iter().zip(sizes) {
            let (mut x, mut y) = (0, 0);
            if let Attachment::Beside {
                anchor,
                side,
                alignment,
            } = *attachment
            {
                let (left, top, anchor_width, anchor_height) = placed[anchor];
                match side {
                    Side::Right | Side::Left => {
                        y = top + alignment.start(anchor_height, height);
                        x = match side {
                            Side::Right => left + i64::from(anchor_width),
                            _ => left - i64::from(width),
                        };
                    }
                    Side::Below | Side::Above => {
                        x = left + alignment.start(anchor_width, width);
                        y = match side {
                            Side::Below => top + i64::from(anchor_height),
                            _ => top - i64::from(height),
                        };
                    }
                }
                // Out along its side past whatever it covers: each push puts
                // it beyond one monitor for good, so there are at most as
                // many pushes as monitors placed.
                while let Some(&(other_left, other_top, other_width, other_height)) = placed
                    .iter()
                    .find(|&&(other_left, other_top, other_width, other_height)| {
                        x.max(other_left)
                            < (x + i64::from(width)).min(other_left + i64::from(other_width))
                            && y.max(other_top)
                                < (y + i64::from(height)).min(other_top + i64::from(other_height))
                    })
                {
                    match side {
                        Side::Right => x = other_left + i64::from(other_width),
                        Side::Left => x = other_left - i64::from(width),
                        Side::Below => y = other_top + i64::from(other_height),
                        Side::Above => y = other_top - i64::from(height),
                    }
                }
            }
            placed.push((x, y, width, height));
        }
        let left = placed.iter().map(|area| area.0).min().unwrap_or_default();
        let top = placed.iter().map(|area| area.1).min().unwrap_or_default();
        placed
            .into_iter()
            .map(|(x, y, width, height)| {
                Some(Rectangle {
                    x: i32::try_from(x - left).ok()?,
                    y: i32::try_from(y - top).ok()?,
                    width,
                    height,
                })
            })
            .collect()
    }
}

/// The arrangement of `areas`, beginning at the one at `first`: the order
/// it places them in, each by its place in `areas`, and how each stands
/// beside one before it -- found breadth first from `first`, the earliest of
/// `areas` first among those an area touches.
///
/// # Errors
///
/// [`Unarranged`]: none or too many areas, or `first` none of them; an area
/// of nought; two that overlap; one that no chain of touching areas joins
/// to `first`.
pub fn arrange(areas: &[Rectangle], first: usize) -> Result<(Vec<usize>, Arrangement), Unarranged> {
    if areas.is_empty() || areas.len() > MOST_MONITORS || first >= areas.len() {
        return Err(Unarranged::Count(areas.len()));
    }
    if let Some(empty) = areas
        .iter()
        .position(|area| area.width == 0 || area.height == 0)
    {
        return Err(Unarranged::Empty(empty));
    }
    for (one, area) in areas.iter().enumerate() {
        if let Some(other) = (one + 1..areas.len()).find(|&other| area.overlaps(areas[other])) {
            return Err(Unarranged::Overlapping(one, other));
        }
    }
    let mut order = vec![first];
    let mut attachments = vec![Attachment::Origin];
    let mut next = 0;
    while let Some(&anchor) = order.get(next) {
        let anchored = areas[anchor];
        for (place, &area) in areas.iter().enumerate() {
            if order.contains(&place) {
                continue;
            }
            let Some(side) = anchored.touched_on(area) else {
                continue;
            };
            let (along, length, own) = match side {
                Side::Left | Side::Right => (
                    i64::from(area.y) - i64::from(anchored.y),
                    anchored.height,
                    area.height,
                ),
                Side::Above | Side::Below => (
                    i64::from(area.x) - i64::from(anchored.x),
                    anchored.width,
                    area.width,
                ),
            };
            attachments.push(Attachment::Beside {
                anchor: next,
                side,
                alignment: Alignment::of(along, length, own),
            });
            order.push(place);
        }
        next += 1;
    }
    if let Some(apart) = (0..areas.len()).find(|place| !order.contains(place)) {
        return Err(Unarranged::Apart(apart));
    }
    Ok((order, Arrangement(attachments)))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop, proptest};

    use super::{
        Alignment, Arrangement, Attachment, MOST_MONITORS, Rectangle, Side, Unarranged, arrange,
    };

    fn area(x: i32, y: i32, width: u32, height: u32) -> Rectangle {
        Rectangle {
            x,
            y,
            width,
            height,
        }
    }

    fn beside(anchor: usize, side: Side, alignment: Alignment) -> Attachment {
        Attachment::Beside {
            anchor,
            side,
            alignment,
        }
    }

    /// Verifies: REQ-DISPLAY-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_laptop_below_a_monitor_stays_centred_under_it_at_every_scale() {
        // A 27-inch monitor at the desk, the laptop's panel centred below.
        let arrangement = Arrangement::of(vec![
            Attachment::Origin,
            beside(0, Side::Below, Alignment::Centre),
        ])
        .expect("an arrangement");
        let at_one = arrangement
            .lay_out(&[(2560, 1440), (1920, 1080)])
            .expect("laid out");
        assert_eq!(
            at_one,
            [area(0, 0, 2560, 1440), area(320, 1440, 1920, 1080)]
        );
        // The person's scales: the 4K monitor at 1.5, the panel at 1.25.
        let scaled = arrangement
            .lay_out(&[(2560, 1440), (1536, 864)])
            .expect("laid out");
        assert_eq!(scaled, [area(0, 0, 2560, 1440), area(512, 1440, 1536, 864)]);
        // A panel wider than the monitor: the whole moved to start at
        // nought.
        let wide = arrangement
            .lay_out(&[(1280, 720), (1920, 1080)])
            .expect("laid out");
        assert_eq!(wide, [area(320, 0, 1280, 720), area(0, 720, 1920, 1080)]);
    }

    /// Verifies: REQ-DISPLAY-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn each_alignment_holds_its_edge_and_an_offset_its_share_of_the_side() {
        let laid = |alignment| {
            Arrangement::of(vec![Attachment::Origin, beside(0, Side::Right, alignment)])
                .expect("an arrangement")
                .lay_out(&[(1000, 1000), (500, 400)])
                .expect("laid out")[1]
        };
        assert_eq!(laid(Alignment::Start), area(1000, 0, 500, 400));
        assert_eq!(laid(Alignment::End), area(1000, 600, 500, 400));
        assert_eq!(laid(Alignment::Centre), area(1000, 300, 500, 400));
        // 100 along a side of 400 is a quarter of it: 250 of 1000.
        assert_eq!(
            laid(Alignment::Offset {
                along: 100,
                of: 400
            }),
            area(1000, 250, 500, 400)
        );
        // An offset past the side's end still leaves a pixel of it shared.
        assert_eq!(
            laid(Alignment::Offset {
                along: 5000,
                of: 100
            }),
            area(1000, 999, 500, 400)
        );
        // Before the anchor's start, and left of it, above and below.
        let left = Arrangement::of(vec![
            Attachment::Origin,
            beside(
                0,
                Side::Left,
                Alignment::Offset {
                    along: -30,
                    of: 100,
                },
            ),
            beside(0, Side::Above, Alignment::Start),
        ])
        .expect("an arrangement")
        .lay_out(&[(1000, 1000), (500, 400), (300, 200)])
        .expect("laid out");
        assert_eq!(
            left,
            [
                area(500, 300, 1000, 1000),
                area(0, 0, 500, 400),
                area(500, 100, 300, 200)
            ]
        );
    }

    /// Verifies: REQ-DISPLAY-4, REQ-DISPLAY-10. Technique: partition. Oracle: relation.
    #[test]
    fn a_monitor_centred_above_another_is_found_so_and_each_alignment_has_its_word() {
        let areas = [area(0, 500, 1000, 500), area(250, 0, 500, 500)];
        let (order, arrangement) = arrange(&areas, 0).expect("arranged");
        assert_eq!(order, [0, 1]);
        assert_eq!(
            arrangement.attachments()[1],
            beside(0, Side::Above, Alignment::Centre)
        );
        assert_eq!(
            [
                Alignment::Start,
                Alignment::Centre,
                Alignment::End,
                Alignment::Offset { along: 1, of: 2 }
            ]
            .map(Alignment::word),
            ["start", "centre", "end", "offset"]
        );
    }

    /// Verifies: REQ-DISPLAY-4. Technique: boundary. Oracle: specification.
    #[test]
    fn an_offset_at_the_ends_of_its_numbers_still_starts_where_the_sides_meet() {
        let far = Alignment::Offset {
            along: i32::MAX,
            of: 1,
        };
        assert_eq!(far.start(u32::MAX, 1), i64::from(u32::MAX) - 1);
        let near = Alignment::Offset {
            along: i32::MIN,
            of: 1,
        };
        assert_eq!(near.start(u32::MAX, u32::MAX), 1 - i64::from(u32::MAX));
    }

    /// Verifies: REQ-DISPLAY-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_monitor_that_would_cover_another_is_pushed_out_along_its_side() {
        // Two monitors to the right of the first, both level with its top:
        // the second is pushed right of the first one placed there.
        let arrangement = Arrangement::of(vec![
            Attachment::Origin,
            beside(0, Side::Right, Alignment::Start),
            beside(0, Side::Right, Alignment::Start),
        ])
        .expect("an arrangement");
        let laid = arrangement
            .lay_out(&[(100, 100), (100, 100), (50, 50)])
            .expect("laid out");
        assert_eq!(laid[2], area(200, 0, 50, 50));
        for (side, expected) in [
            (Side::Left, area(0, 0, 50, 50)),
            (Side::Above, area(0, 0, 50, 50)),
            (Side::Below, area(0, 200, 50, 50)),
        ] {
            let laid = Arrangement::of(vec![
                Attachment::Origin,
                beside(0, side, Alignment::Start),
                beside(0, side, Alignment::Start),
            ])
            .expect("an arrangement")
            .lay_out(&[(100, 100), (100, 100), (50, 50)])
            .expect("laid out");
            assert_eq!(laid[2], expected, "{side:?}");
        }
    }

    /// Verifies: REQ-DISPLAY-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn sizes_that_are_not_one_for_each_monitor_lay_out_nothing() {
        let arrangement = Arrangement::in_a_row(2);
        assert_eq!(arrangement.lay_out(&[(100, 100)]), None);
        assert_eq!(arrangement.lay_out(&[(100, 100), (0, 100)]), None);
        assert_eq!(
            arrangement.lay_out(&[(100, 100), (80, 60)]),
            Some(vec![area(0, 0, 100, 100), area(100, 0, 80, 60)])
        );
        assert_eq!((arrangement.len(), arrangement.is_empty()), (2, false));
        assert_eq!(Arrangement::in_a_row(0).len(), 1);
    }

    /// Verifies: REQ-DISPLAY-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn an_arrangement_out_of_order_is_refused() {
        assert_eq!(Arrangement::of(Vec::new()), Err(Unarranged::Count(0)));
        assert_eq!(
            Arrangement::of(vec![Attachment::Origin; MOST_MONITORS + 1]),
            Err(Unarranged::Count(MOST_MONITORS + 1))
        );
        assert_eq!(
            Arrangement::of(vec![Attachment::Origin, Attachment::Origin]),
            Err(Unarranged::Unanchored(1))
        );
        assert_eq!(
            Arrangement::of(vec![beside(0, Side::Left, Alignment::Start)]),
            Err(Unarranged::Unanchored(0))
        );
        assert_eq!(
            Arrangement::of(vec![
                Attachment::Origin,
                beside(1, Side::Left, Alignment::Start)
            ]),
            Err(Unarranged::Unanchored(1))
        );
        assert_eq!(
            Arrangement::of(vec![
                Attachment::Origin,
                beside(0, Side::Left, Alignment::Offset { along: 1, of: 0 })
            ]),
            Err(Unarranged::Unanchored(1))
        );
        assert_eq!(
            Unarranged::Apart(2).to_string(),
            "monitor 2 touches none of the others"
        );
    }

    /// Verifies: REQ-DISPLAY-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn areas_with_a_gap_an_overlap_or_no_area_are_not_arranged() {
        let row = [area(0, 0, 100, 100), area(100, 0, 100, 100)];
        assert!(arrange(&row, 0).is_ok());
        assert_eq!(arrange(&row, 2), Err(Unarranged::Count(2)));
        assert_eq!(arrange(&[], 0), Err(Unarranged::Count(0)));
        assert_eq!(
            arrange(&[area(0, 0, 100, 100), area(101, 0, 100, 100)], 0),
            Err(Unarranged::Apart(1))
        );
        // Corners alone do not join.
        assert_eq!(
            arrange(&[area(0, 0, 100, 100), area(100, 100, 100, 100)], 0),
            Err(Unarranged::Apart(1))
        );
        assert_eq!(
            arrange(&[area(0, 0, 100, 100), area(99, 0, 100, 100)], 0),
            Err(Unarranged::Overlapping(0, 1))
        );
        assert_eq!(
            arrange(&[area(0, 0, 100, 0), area(100, 0, 100, 100)], 0),
            Err(Unarranged::Empty(0))
        );
    }

    /// Verifies: REQ-DISPLAY-4. Technique: partition. Oracle: specification, relation.
    #[test]
    fn the_areas_a_person_laid_out_are_found_again_from_the_first_monitor() {
        let areas = [
            area(1920, 0, 2560, 1440),
            area(0, 360, 1920, 1080),
            area(4480, 100, 1080, 1920),
            area(2000, 1440, 800, 600),
        ];
        let (order, arrangement) = arrange(&areas, 0).expect("arranged");
        assert_eq!(order, [0, 1, 2, 3]);
        assert_eq!(
            arrangement.attachments(),
            [
                Attachment::Origin,
                beside(0, Side::Left, Alignment::End),
                beside(
                    0,
                    Side::Right,
                    Alignment::Offset {
                        along: 100,
                        of: 1440
                    }
                ),
                beside(
                    0,
                    Side::Below,
                    Alignment::Offset {
                        along: 80,
                        of: 2560
                    }
                ),
            ]
        );
        let sizes: Vec<(u32, u32)> = order
            .iter()
            .map(|&place| (areas[place].width, areas[place].height))
            .collect();
        let laid = arrangement.lay_out(&sizes).expect("laid out");
        let expected: Vec<Rectangle> = order.iter().map(|&place| areas[place]).collect();
        assert_eq!(laid, expected);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-DISPLAY-4. Technique: property. Oracle: invariant, relation.
        #[test]
        fn any_arrangement_at_any_sizes_is_one_piece_without_overlaps(
            attachments in prop::collection::vec(
                (0_usize..16, 0_u8..4, 0_u8..4, -2000_i32..2000, 1_u32..3000),
                0..8,
            ),
            sizes in prop::collection::vec((1_u32..4000, 1_u32..4000), 9),
        ) {
            let sides = [Side::Left, Side::Right, Side::Above, Side::Below];
            let mut written = vec![Attachment::Origin];
            for (place, &(anchor, side, alignment, along, of)) in attachments.iter().enumerate() {
                let alignment = match alignment {
                    0 => Alignment::Start,
                    1 => Alignment::Centre,
                    2 => Alignment::End,
                    _ => Alignment::Offset { along, of },
                };
                written.push(beside(anchor % (place + 1), sides[usize::from(side)], alignment));
            }
            let arrangement = Arrangement::of(written).expect("in order");
            let sizes = &sizes[..arrangement.len()];
            let laid = arrangement.lay_out(sizes).expect("laid out");
            for (one, area) in laid.iter().enumerate() {
                assert_eq!((area.width, area.height), sizes[one]);
                for other in &laid[one + 1..] {
                    assert!(!area.overlaps(*other), "{area:?} {other:?}");
                }
            }
            assert_eq!(laid.iter().map(|area| area.x).min(), Some(0));
            assert_eq!(laid.iter().map(|area| area.y).min(), Some(0));
            // One piece: arranged again from the first, and laid out the same.
            let (order, again) = arrange(&laid, 0).expect("one piece");
            let resized: Vec<(u32, u32)> =
                order.iter().map(|&place| sizes[place]).collect();
            let relaid = again.lay_out(&resized).expect("laid out");
            let expected: Vec<Rectangle> = order.iter().map(|&place| laid[place]).collect();
            assert_eq!(relaid, expected);
        }
    }
}
