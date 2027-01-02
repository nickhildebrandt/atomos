// SPDX-License-Identifier: Apache-2.0

//! The whole figure: the sites' clusters in rows, the Internet above them,
//! and what runs between them -- each provider's line up to the Internet,
//! and the networks between sites with their routers' stubs.
//!
//! Between the Internet and the first row of sites lies a channel, and
//! below each row another; every line that runs along a channel has a
//! track of its own there, 12 pixels from the next, so no two run together.
//! A line that runs past rows does so in a riser outside every cluster:
//! the lines up to the Internet from sites below the first row at the
//! right, the networks between sites that reach further than the next row
//! at the left.
//!
//! The tracks are ordered so that a line meets no line it need not: under
//! the Internet, the lines that come from further out take the tracks
//! nearer to it, so that none passes another's way up; in a channel below a
//! row, the networks between sites first, then the stubs that run to a
//! riser, then the lines up from the row below -- the one that leaves its
//! bus further right nearer to that row and in the riser further out, the
//! lines from rows further down further out still. Of the risers at the
//! left, the network whose channel lies deeper, or lower in one channel,
//! takes the inner one, so that no network's way to its riser passes
//! another's.
//!
//! A network between sites' label lies above its track at the first stretch
//! of it that no line across the label's height passes, from its leftmost
//! stub on. Only the bars' stubs and the risers at the right cross a channel
//! where its labels lie, so where the rows leave some label no such stretch
//! within the bound, the figure is laid out again with every site and every
//! row short by the widest label's room and its clearance on either side,
//! kept past the widest row: there no line of any channel passes, and every
//! label that has no stretch between the stubs has one. Only a site wider
//! than that, as its widest box or label makes it, can leave a label no
//! place within the bound even then; the label then lies past every line
//! across it, and the figure is wider than its bound, as the check says.

use std::collections::BTreeSet;

use super::plan::{Plan, Reach};
use super::site::{self, Attachment, Label, Laid, Uplink};
use super::{Options, Undrawable, element};
use crate::drawing::{Block, Drawing, ElementId, End, Head, Kind, Line, MARGIN, Meaning, Node};
use crate::geometry::{Length, Point, Rectangle};

/// The space between two sites side by side: 24 pixels.
const SITE_GAP: Length = Length::whole(24);

/// The space between two tracks of a channel, or two risers: 12 pixels.
const TRACK: Length = Length::whole(12);

/// The space a channel leaves above its first track and below its last,
/// and between the sites and the risers: 16 pixels.
const CHANNEL_MARGIN: Length = Length::whole(16);

/// How far apart the lines up enter the Internet: 16 pixels.
const ENTRY: Length = Length::whole(16);

/// How far above its bus a network between sites' label ends: 5 pixels.
const LABEL_RISE: Length = Length::whole(5);

/// How far a label stays from a stub that passes it across: 6 pixels.
const CLEARANCE: Length = Length::whole(6);

/// How far a stub stays from a stub it runs beside: 4 pixels, one more
/// than the check's distance of lines that run together
/// ([`crate::check::RUN_DISTANCE`]).
const STUB_CLEARANCE: Length = Length::whole(4);

/// How far a network between sites runs past its label: 24 pixels.
const BARE: Length = Length::whole(24);

/// A line along a channel, which sets the order of the tracks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Track {
    /// A network between sites, by its index among them.
    Between(usize),
    /// A stub to a riser, by its attachment.
    Riser(usize),
    /// A line up, by where it leaves its bus across, and its index.
    Up(Length, usize),
}

/// The site of a bar's attachment, and the attachment in the figure's
/// frame across.
type Placed = (usize, Attachment);

/// The stubs placed in a channel, each by where it runs across and from
/// where to where down.
type Verticals = Vec<Vec<(Length, Length, Length)>>;

/// Of each network between sites, where its stubs meet its track across,
/// and how deep the deepest of its risers' stubs lies.
type Spans = Vec<(Vec<Length>, Option<Length>)>;

/// Where the figure's parts lie: the rows of sites, each site's place
/// across, the channels below the rows with their tracks, and the risers
/// at either side.
struct Frame {
    /// The networks between sites, by their indices in the plan.
    between: Vec<usize>,
    /// The sites of each row, left to right.
    rows: Vec<Vec<usize>>,
    /// Each site's left edge.
    origins: Vec<Length>,
    /// The room the risers at the left take, where the sites begin.
    left: Length,
    /// The right edge of the widest row, and of the room kept past the rows
    /// for the labels of the networks between sites.
    right_edge: Length,
    /// Each network between sites' channel: the one below the topmost row
    /// of its routers.
    channel_of: Vec<Option<usize>>,
    /// The networks between sites that reach further than the next row,
    /// the one of the innermost riser first.
    inner_first: Vec<usize>,
    /// The lines up from rows below the first, by their indices, the one
    /// of the innermost riser first.
    further: Vec<usize>,
    /// Each row's top.
    row_tops: Vec<Length>,
    /// The tracks of each channel and their heights.
    track_y: Vec<Vec<(Track, Length)>>,
}

impl Frame {
    /// The row of `site`.
    fn row_of(&self, site: usize) -> usize {
        self.rows
            .iter()
            .position(|row| row.contains(&site))
            .unwrap_or_default()
    }

    /// The top of `site`'s row.
    fn site_top(&self, site: usize) -> Length {
        self.row_tops[self.row_of(site)]
    }

    /// The riser at the left of the network between sites `tunnel`, by its
    /// index among them, where it has one.
    fn riser_of(&self, tunnel: usize) -> Option<Length> {
        self.inner_first
            .iter()
            .position(|one| *one == tunnel)
            .map(|place| self.left - CHANNEL_MARGIN.half() - times(TRACK, place))
    }

    /// The riser at the right of the line up of `index`, where it has one.
    fn riser_right(&self, index: usize) -> Option<Length> {
        self.further
            .iter()
            .position(|one| *one == index)
            .map(|place| self.right_edge + CHANNEL_MARGIN + times(TRACK, place))
    }

    /// The height of `wanted`'s track in `channel`.
    fn channel_y(&self, channel: usize, wanted: Track) -> Length {
        self.track_y[channel]
            .iter()
            .find(|(track, _)| *track == wanted)
            .map_or(Length::ZERO, |(_, y)| *y)
    }

    /// Each network between sites' channel, below the topmost row of its
    /// routers; its riser at the left where it reaches further than the
    /// next row, the deeper the inner; the lines up from rows below the
    /// first up a riser at the right, the higher and further left the
    /// inner.
    fn channels_and_risers(&mut self, attachments: &[Placed], uplinks: &[(usize, Uplink)]) {
        self.channel_of = self
            .between
            .iter()
            .map(|network| {
                attachments
                    .iter()
                    .filter(|(_, attachment)| attachment.network == *network)
                    .map(|(site, _)| self.row_of(*site))
                    .min()
            })
            .collect();
        let reaches = |tunnel: usize| {
            self.channel_of[tunnel].is_some_and(|channel| {
                attachments.iter().any(|(site, attachment)| {
                    attachment.network == self.between[tunnel] && self.row_of(*site) > channel + 1
                })
            })
        };
        let mut inner_first: Vec<usize> = (0..self.between.len())
            .filter(|tunnel| reaches(*tunnel))
            .collect();
        inner_first.sort_by_key(|tunnel| std::cmp::Reverse((self.channel_of[*tunnel], *tunnel)));
        self.inner_first = inner_first;
        let mut further: Vec<usize> = (0..uplinks.len())
            .filter(|index| self.row_of(uplinks[*index].0) > 0)
            .collect();
        further.sort_by_key(|index| (self.row_of(uplinks[*index].0), uplinks[*index].1.from.x));
        self.further = further;
    }

    /// Whether the stub of `placed` runs to a riser: its network's channel
    /// lies above the row above its site's.
    fn to_riser(&self, (site, attachment): &Placed) -> bool {
        self.between.iter().enumerate().any(|(tunnel, network)| {
            *network == attachment.network
                && self.channel_of[tunnel].is_some_and(|channel| self.row_of(*site) > channel + 1)
        })
    }
}

/// The Internet's node, and where each line up enters it and runs below it.
struct Internet {
    /// Its box, where any line goes up.
    rectangle: Option<Rectangle>,
    /// Across, where each line up enters it.
    entries: Vec<Length>,
    /// Each line up's track under it, counted down from it.
    tracks: Vec<usize>,
    /// How many tracks run under it.
    depth: usize,
}

impl Internet {
    /// Its bottom, where the lines up end.
    fn bottom(&self) -> Length {
        self.rectangle
            .map_or(Length::ZERO, |rectangle| rectangle.bottom())
    }
}

/// `plan` laid out into `drawing` by `options`: each site by
/// [`site::lay`], then the rows of sites, the Internet, the channels and
/// risers and the lines between them, for [`super::layout`].
///
/// # Errors
///
/// [`Undrawable`] where a text cannot be measured, a machine that is no
/// bar of its site is on a network between sites, or an element cannot be
/// named or is named twice.
pub(super) fn layout(
    plan: &Plan,
    mut drawing: Drawing,
    options: Options,
) -> Result<Drawing, Undrawable> {
    let between: Vec<usize> = (0..plan.networks().len())
        .filter(|network| plan.networks()[*network].reach == Reach::Between)
        .collect();
    let sites = plan.sites().len();
    let first_site = plan.sites().first().map(|site| site.name.as_str());
    let providers_further = plan
        .networks()
        .iter()
        .filter(|network| matches!(&network.reach, Reach::Provider(site) if Some(site.as_str()) != first_site))
        .count();
    let reserve = |count: usize, needed: bool| {
        if needed && count > 0 {
            times(TRACK, count) + CHANNEL_MARGIN
        } else {
            Length::ZERO
        }
    };
    // The risers' room, kept whether the rows need it or not.
    let left = reserve(between.len(), sites > 2);
    let right = reserve(providers_further, sites > 1);
    let width = Width {
        left,
        available: options.bound - MARGIN.times(2) - left - right,
        most: options.bound - MARGIN.times(2),
    };
    let labels = between
        .iter()
        .map(|network| site::label(&plan.networks()[*network]))
        .collect::<Result<Vec<_>, Undrawable>>()?;
    let block = Block::new(("Internet", crate::text::Setting::Prose), &[])?;
    let lay = |room: Length| {
        arrange(
            plan,
            (&between, &labels, &block),
            width,
            room,
            options.aggregate,
        )
    };
    // Where the rows leave a label no stretch of its track within the
    // bound, every site and row ends short by the widest label's room, past
    // which every label of every channel has one.
    let mut arrangement = lay(Length::ZERO)?;
    if arrangement
        .places
        .iter()
        .any(|place| matches!(place, Place::Past(_)))
    {
        let room = labels
            .iter()
            .map(|label| label.width + CLEARANCE.times(2))
            .fold(Length::ZERO, Length::max);
        arrangement = lay(room)?;
    }
    let Arrangement {
        laid,
        frame,
        uplinks,
        internet,
        stubs,
        spans,
        places,
    } = arrangement;
    // The elements.
    let internet_id = element("internet")?;
    if let Some(rectangle) = internet.rectangle {
        let mut node = Node::new(internet_id.clone(), &block, rectangle);
        node.meanings.insert(Meaning::External);
        drawing.add_node(node)?;
    }
    let mut lines = Vec::new();
    for (index, site) in laid.into_iter().enumerate() {
        let site = site.moved(frame.origins[index], frame.site_top(index));
        drawing.add_cluster(site.cluster)?;
        for node in site.nodes {
            drawing.add_node(node)?;
        }
        lines.extend(site.lines);
    }
    for (index, (site, uplink)) in uplinks.iter().enumerate() {
        lines.push(line_up(
            plan,
            &frame,
            &internet,
            index,
            (*site, uplink),
            &internet_id,
        )?);
    }
    lines.extend(stubs);
    for (tunnel, label) in labels.iter().enumerate() {
        let (Place::Within(place) | Place::Past(place)) = places[tunnel];
        lines.push(tunnel_line(
            plan,
            &frame,
            (tunnel, label, place),
            &spans[tunnel],
            width.most,
        )?);
    }
    for line in lines {
        drawing.add_line(line)?;
    }
    Ok(drawing)
}

/// The width the figure's parts may take across.
#[derive(Debug, Clone, Copy)]
struct Width {
    /// The room the risers at the left take, where the sites begin.
    left: Length,
    /// The width the rows of sites may take.
    available: Length,
    /// The right edge of the bound.
    most: Length,
}

/// The figure laid out, its elements yet to be made: the sites in their
/// rows, the Internet, the stubs to the networks between sites and the
/// place of each one's label.
struct Arrangement {
    /// Each site laid out in its own frame.
    laid: Vec<Laid>,
    /// Where the sites, channels and risers lie.
    frame: Frame,
    /// The sites' lines up, each with its site.
    uplinks: Vec<(usize, Uplink)>,
    /// The Internet's node and its lines' entries.
    internet: Internet,
    /// The stubs to the networks between sites.
    stubs: Vec<Line>,
    /// Where each network between sites' stubs meet its track.
    spans: Spans,
    /// Each network between sites' label's place across.
    places: Vec<Place>,
}

/// Where a label goes across along its track.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// At the first stretch within the bound that no line across it passes.
    Within(Length),
    /// Where the track holds no such stretch within the bound: past every
    /// line across it, and past the bound.
    Past(Length),
}

/// `plan` laid out with its networks between sites (by their indices in the
/// plan), their labels and the Internet's block, within `width`, every site
/// and row short by `room`: each site by [`site::lay`] no wider than the
/// rows may be, then the rows of sites, the Internet, the channels and the
/// risers, the stubs to the networks between sites, and each one's label
/// placed along its track.
///
/// # Errors
///
/// [`Undrawable`] where a text cannot be measured, a machine that is no bar
/// of its site is on a network between sites, or an element cannot be
/// named.
fn arrange(
    plan: &Plan,
    (between, labels, block): (&[usize], &[Label], &Block),
    width: Width,
    room: Length,
    aggregate: bool,
) -> Result<Arrangement, Undrawable> {
    let laid = (0..plan.sites().len())
        .map(|index| site::lay(plan, index, aggregate, width.available - room))
        .collect::<Result<Vec<Laid>, Undrawable>>()?;
    let mut frame = arranged(between.to_vec(), &laid, width, room);
    let (attachments, uplinks) = shifted(&laid, &frame.origins);
    frame.channels_and_risers(&attachments, &uplinks);
    let internet = internet(&frame, &uplinks, block);
    let channels = channels(&frame, labels, &attachments, &uplinks);
    stack(&mut frame, &channels, &internet, &laid);
    let mut stubs = Vec::new();
    let (verticals, spans) = tunnel_stubs(plan, &frame, &attachments, &mut stubs)?;
    // The risers of the lines up, which pass every channel above their row.
    let risers: Vec<(usize, Length)> = (0..uplinks.len())
        .filter_map(|index| {
            frame
                .riser_right(index)
                .map(|x| (frame.row_of(uplinks[index].0), x))
        })
        .collect();
    let places = labels
        .iter()
        .enumerate()
        .map(|(tunnel, label)| {
            // The stubs of its channel across the label's height: from the
            // row above to its track or one below it, from the row below
            // to one above it.
            let channel = frame.channel_of[tunnel].unwrap_or_default();
            let bottom = frame.channel_y(channel, Track::Between(tunnel)) - LABEL_RISE;
            let top = bottom - label.height;
            let passing: Vec<Length> = verticals[channel]
                .iter()
                .filter(|(_, from, to)| *from < bottom && *to > top)
                .map(|(x, _, _)| *x)
                .chain(
                    risers
                        .iter()
                        .filter(|(row, _)| *row > channel)
                        .map(|(_, x)| *x),
                )
                .collect();
            let start = spans[tunnel].0.iter().copied().min().unwrap_or(frame.left);
            free_place(&passing, start, label.width, (frame.left, width.most))
        })
        .collect();
    Ok(Arrangement {
        laid,
        frame,
        uplinks,
        internet,
        stubs,
        spans,
        places,
    })
}

/// The sites in rows, side by side while they fit the rows' width `across`
/// short of `room`, right of the risers at the left; `room` kept past the
/// widest row; the frame's channels and risers yet to be worked out.
fn arranged(between: Vec<usize>, laid: &[Laid], across: Width, room: Length) -> Frame {
    let Width {
        left, available, ..
    } = across;
    let mut rows: Vec<Vec<usize>> = Vec::new();
    let mut used = Length::ZERO;
    for (index, site) in laid.iter().enumerate() {
        let width = site.cluster.rectangle.width();
        match rows.last_mut() {
            Some(row) if used + SITE_GAP + width <= available - room => {
                row.push(index);
                used = used + SITE_GAP + width;
            }
            _ => {
                rows.push(vec![index]);
                used = width;
            }
        }
    }
    let mut origins = vec![Length::ZERO; laid.len()];
    for row in &rows {
        let mut x = left;
        for site in row {
            origins[*site] = x;
            x = x + laid[*site].cluster.rectangle.width() + SITE_GAP;
        }
    }
    let right_edge = laid
        .iter()
        .zip(&origins)
        .map(|(site, x)| *x + site.cluster.rectangle.width())
        .fold(left, Length::max)
        + room;
    Frame {
        between,
        rows,
        origins,
        left,
        right_edge,
        channel_of: Vec::new(),
        inner_first: Vec::new(),
        further: Vec::new(),
        row_tops: Vec::new(),
        track_y: Vec::new(),
    }
}

/// The sites' attachments and lines up, each with its site, moved across
/// to the sites' `origins`.
fn shifted(laid: &[Laid], origins: &[Length]) -> (Vec<Placed>, Vec<(usize, Uplink)>) {
    let attachments = laid
        .iter()
        .enumerate()
        .flat_map(|(index, site)| {
            let dx = origins[index];
            site.attachments.iter().map(move |attachment| {
                let mut attachment = attachment.clone();
                attachment.x = attachment.x + dx;
                attachment.bar = attachment.bar.moved(dx, Length::ZERO);
                (index, attachment)
            })
        })
        .collect();
    let uplinks = laid
        .iter()
        .enumerate()
        .flat_map(|(index, site)| {
            let dx = origins[index];
            site.uplinks.iter().map(move |uplink| {
                let mut uplink = uplink.clone();
                uplink.from = uplink.from.moved(dx, Length::ZERO);
                (index, uplink)
            })
        })
        .collect();
    (attachments, uplinks)
}

/// The tracks of the channel below each row, in their order, each with the
/// height it takes: the networks between sites with their labels, the
/// stubs to a riser, the lines up from the row below.
fn channels(
    frame: &Frame,
    labels: &[Label],
    attachments: &[Placed],
    uplinks: &[(usize, Uplink)],
) -> Vec<Vec<(Track, Length)>> {
    let mut channels: Vec<Vec<(Track, Length)>> = vec![Vec::new(); frame.rows.len().max(1)];
    for (tunnel, label) in labels.iter().enumerate() {
        let channel = frame.channel_of[tunnel].unwrap_or_default();
        channels[channel].push((Track::Between(tunnel), label.height + LABEL_RISE + TRACK));
    }
    for (index, placed) in attachments.iter().enumerate() {
        if frame.to_riser(placed) {
            channels[frame.row_of(placed.0) - 1].push((Track::Riser(index), TRACK));
        }
    }
    for (index, (site, uplink)) in uplinks.iter().enumerate() {
        if let Some(above) = frame.row_of(*site).checked_sub(1) {
            channels[above].push((Track::Up(uplink.from.x, index), TRACK));
        }
    }
    for channel in &mut channels {
        channel.sort_by_key(|(track, _)| *track);
    }
    channels
}

/// The Internet's node, above the mean of where the lines up arrive under
/// it, no further right than the figure; the lines up enter it in the
/// order they arrive, and under it the lines from further out take the
/// tracks nearer to it.
fn internet(frame: &Frame, uplinks: &[(usize, Uplink)], block: &Block) -> Internet {
    let arrivals: Vec<Length> = (0..uplinks.len())
        .map(|index| frame.riser_right(index).unwrap_or(uplinks[index].1.from.x))
        .collect();
    let mut by_arrival: Vec<usize> = (0..uplinks.len()).collect();
    by_arrival.sort_by_key(|index| (arrivals[*index], *index));
    let rectangle = (!uplinks.is_empty()).then(|| {
        let count = uplinks.len();
        let width = block.size().0.max(times(ENTRY, count + 1));
        let sum = arrivals
            .iter()
            .fold(0_i64, |sum, x| sum + i64::from(x.in_steps()));
        let count_steps = i64::try_from(count).unwrap_or(i64::MAX);
        let mean = Length::steps(i32::try_from(sum / count_steps).unwrap_or(i32::MAX));
        let rightmost = arrivals.iter().copied().fold(frame.right_edge, Length::max);
        let x = (mean - width.half())
            .min(rightmost - width)
            .max(Length::ZERO);
        Rectangle::new(Point::new(x, Length::ZERO), width, block.size().1)
    });
    let mut entries = vec![Length::ZERO; uplinks.len()];
    if let Some(rectangle) = &rectangle {
        let start = rectangle.left()
            + (rectangle.width() - times(ENTRY, uplinks.len().saturating_sub(1))).half();
        for (place, index) in by_arrival.iter().enumerate() {
            entries[*index] = start + times(ENTRY, place);
        }
    }
    let rightward: Vec<usize> = by_arrival
        .iter()
        .copied()
        .filter(|index| arrivals[*index] <= entries[*index])
        .collect();
    let leftward: Vec<usize> = by_arrival
        .iter()
        .rev()
        .copied()
        .filter(|index| arrivals[*index] > entries[*index])
        .collect();
    let mut tracks = vec![0; uplinks.len()];
    for list in [&rightward, &leftward] {
        for (track, index) in list.iter().enumerate() {
            tracks[*index] = track;
        }
    }
    Internet {
        rectangle,
        entries,
        tracks,
        depth: rightward.len().max(leftward.len()),
    }
}

/// The rows' tops and the channels' tracks' heights, down from the
/// Internet: its channel, each row and the channel below it.
fn stack(frame: &mut Frame, channels: &[Vec<(Track, Length)>], internet: &Internet, laid: &[Laid]) {
    let mut y = if internet.rectangle.is_some() {
        internet.bottom() + CHANNEL_MARGIN + times(TRACK, internet.depth) + CHANNEL_MARGIN
    } else {
        Length::ZERO
    };
    for (row, channel) in channels.iter().enumerate() {
        frame.row_tops.push(y);
        let height = frame
            .rows
            .get(row)
            .into_iter()
            .flatten()
            .map(|site| laid[*site].cluster.rectangle.height())
            .fold(Length::ZERO, Length::max);
        y = y + height + CHANNEL_MARGIN;
        let mut placed = Vec::new();
        for (track, space) in channel {
            y = y + *space;
            placed.push((*track, y));
        }
        y = y + CHANNEL_MARGIN;
        frame.track_y.push(placed);
    }
}

/// The line up of `index`, from `site`'s provider bus to the Internet: up
/// its riser at the right where it comes from below the first row.
fn line_up(
    plan: &Plan,
    frame: &Frame,
    internet: &Internet,
    index: usize,
    (site, uplink): (usize, &Uplink),
    internet_id: &ElementId,
) -> Result<Line, Undrawable> {
    let network = &plan.networks()[uplink.network];
    let from = uplink.from.moved(Length::ZERO, frame.site_top(site));
    let track = internet.bottom() + CHANNEL_MARGIN + times(TRACK, internet.tracks[index]);
    let mut corners = vec![from];
    if let Some(riser) = frame.riser_right(index) {
        let below = frame.channel_y(frame.row_of(site) - 1, Track::Up(uplink.from.x, index));
        corners.extend([
            Point::new(from.x, below),
            Point::new(riser, below),
            Point::new(riser, track),
        ]);
    } else {
        corners.push(Point::new(from.x, track));
    }
    corners.extend([
        Point::new(internet.entries[index], track),
        Point::new(internet.entries[index], internet.bottom()),
    ]);
    corners.dedup();
    Ok(Line {
        id: element(&format!("uplink-{}", network.name))?,
        kind: Kind::Edge,
        meanings: network.meanings.clone(),
        corners,
        radius: Length::ZERO,
        from: End::at(element(&format!("network-{}", network.name))?, Head::Plain),
        to: End::at(internet_id.clone(), Head::Plain),
        labels: Vec::new(),
        jumps: true,
        link: None,
    })
}

/// The stubs to the networks between sites, each placed across where it
/// keeps its clearance from the stubs already placed in its channel; with
/// the stubs of each channel and where each network's stubs meet it.
fn tunnel_stubs(
    plan: &Plan,
    frame: &Frame,
    attachments: &[Placed],
    lines: &mut Vec<Line>,
) -> Result<(Verticals, Spans), Undrawable> {
    let mut verticals: Verticals = vec![Vec::new(); frame.rows.len().max(1)];
    let mut spans: Spans = vec![(Vec::new(), None); frame.between.len()];
    let stubs = attachments
        .iter()
        .enumerate()
        .filter_map(|(number, (site, attachment))| {
            frame
                .between
                .iter()
                .position(|network| *network == attachment.network)
                .map(|tunnel| (number, *site, attachment, tunnel))
        });
    for (number, site, attachment, tunnel) in stubs {
        let channel = frame.channel_of[tunnel].unwrap_or_default();
        let y = frame.channel_y(channel, Track::Between(tunnel));
        let bar = attachment.bar.moved(Length::ZERO, frame.site_top(site));
        let row = frame.row_of(site);
        let corners = if row <= channel + 1 {
            let (from, to, end) = if row == channel {
                (bar.bottom(), y, bar.bottom())
            } else {
                (y, bar.top(), bar.top())
            };
            let x = clear_of(&verticals[channel], &bar, attachment.x, from, to);
            verticals[channel].push((x, from, to));
            spans[tunnel].0.push(x);
            vec![Point::new(x, end), Point::new(x, y)]
        } else {
            let track = frame.channel_y(row - 1, Track::Riser(number));
            let deepest = &mut spans[tunnel].1;
            *deepest = Some(deepest.map_or(track, |deep| deep.max(track)));
            let riser = frame.riser_of(tunnel).unwrap_or(frame.left);
            let x = clear_of(&verticals[row - 1], &bar, attachment.x, track, bar.top());
            verticals[row - 1].push((x, track, bar.top()));
            vec![
                Point::new(x, bar.top()),
                Point::new(x, track),
                Point::new(riser, track),
            ]
        };
        let machine = &plan.machines()[attachment.machine];
        lines.push(Line {
            id: element(&format!("stub-{}-{}", machine.name, attachment.place))?,
            kind: Kind::Edge,
            meanings: BTreeSet::new(),
            corners,
            radius: Length::ZERO,
            from: End::at(element(&format!("machine-{}", machine.name))?, Head::Plain),
            to: End::at(
                element(&format!(
                    "network-{}",
                    plan.networks()[attachment.network].name
                ))?,
                Head::Plain,
            ),
            labels: Vec::new(),
            jumps: true,
            link: None,
        });
    }
    Ok((verticals, spans))
}

/// The network between sites `tunnel`, dashed along its track from the
/// stubs at `xs` and its label at `label_x` on, running past the label
/// within `most`; down its riser at the left to its `deepest` stub where it
/// has one.
fn tunnel_line(
    plan: &Plan,
    frame: &Frame,
    (tunnel, label, label_x): (usize, &Label, Length),
    (xs, deepest): &(Vec<Length>, Option<Length>),
    most: Length,
) -> Result<Line, Undrawable> {
    let network = &plan.networks()[frame.between[tunnel]];
    let channel = frame.channel_of[tunnel].unwrap_or_default();
    let y = frame.channel_y(channel, Track::Between(tunnel));
    let low = xs.iter().copied().fold(label_x, Length::min);
    let end = label_x + label.width;
    let high = xs
        .iter()
        .copied()
        .fold(end + BARE.min(most - end).max(Length::ZERO), Length::max);
    let corners = match (frame.riser_of(tunnel), deepest) {
        (Some(riser), Some(deepest)) => vec![
            Point::new(high, y),
            Point::new(riser, y),
            Point::new(riser, *deepest),
        ],
        _ => vec![Point::new(high, y), Point::new(low, y)],
    };
    Ok(Line {
        id: element(&format!("network-{}", network.name))?,
        kind: Kind::Tunnel,
        meanings: network.meanings.clone(),
        corners,
        radius: Length::ZERO,
        from: End::open(),
        to: End::open(),
        labels: label
            .texts
            .iter()
            .map(|text| text.moved(label_x, y - LABEL_RISE - label.height))
            .collect(),
        jumps: false,
        link: network.link.clone(),
    })
}

/// `length` `count` times over.
fn times(length: Length, count: usize) -> Length {
    length.times(i32::try_from(count).unwrap_or(i32::MAX))
}

/// The place across within `bar`, on a whole pixel, nearest to `preferred`
/// -- the right of two as near -- where a stub from `from` to `to` down
/// keeps [`STUB_CLEARANCE`] from every one of `placed` it runs beside;
/// `preferred` where there is none.
fn clear_of(
    placed: &[(Length, Length, Length)],
    bar: &Rectangle,
    preferred: Length,
    from: Length,
    to: Length,
) -> Length {
    let free = |x: Length| {
        x > bar.left()
            && x < bar.right()
            && placed.iter().all(|(other, top, bottom)| {
                *bottom < from || *top > to || (x - *other).max(*other - x) >= STUB_CLEARANCE
            })
    };
    let pixel = Length::whole(1);
    (0..=bar.width().in_steps() / pixel.in_steps())
        .flat_map(|step| [preferred + pixel.times(step), preferred - pixel.times(step)])
        .find(|x| free(*x))
        .unwrap_or(preferred)
}

/// Where a text `width` wide goes along a track that the stubs at
/// `passing` cross, within `bounds` across: at the first place at or right
/// of [`CLEARANCE`] past `start` that keeps [`CLEARANCE`] from every stub,
/// or -- where none is left before the bound -- at the nearest such place
/// to the left of `start`; where none lies within `bounds`, [`CLEARANCE`]
/// past `start` and every stub, where no stub passes the text either.
fn free_place(
    passing: &[Length],
    start: Length,
    width: Length,
    (least, most): (Length, Length),
) -> Place {
    let mut sorted = passing.to_vec();
    sorted.sort_unstable();
    // The stretches no stub passes within the bound, each keeping its
    // clearance.
    let mut stretches = Vec::new();
    let mut from = least;
    for pass in sorted {
        stretches.push((from, (pass - CLEARANCE).min(most)));
        from = from.max(pass + CLEARANCE);
    }
    stretches.push((from, most));
    let wanted = start + CLEARANCE;
    let rightward = stretches.iter().find_map(|(low, high)| {
        let x = (*low).max(wanted);
        (x + width <= *high).then_some(x)
    });
    let leftward = || {
        stretches
            .iter()
            .rev()
            .find(|(low, high)| *low <= wanted && *high - *low >= width)
            .map(|(_, high)| (*high).min(wanted + width) - width)
    };
    rightward.or_else(leftward).map_or_else(
        || Place::Past(passing.iter().copied().fold(start, Length::max) + CLEARANCE),
        Place::Within,
    )
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, proptest};

    use super::{CLEARANCE, Place, clear_of, free_place};
    use crate::geometry::{Length, Point, Rectangle};

    /// Verifies: REQ-DIAGRAM-40. Technique: boundary. Oracle: specification.
    #[test]
    fn a_label_goes_to_the_first_place_no_stub_passes() {
        let px = Length::whole;
        let bounds = (px(0), px(1000));
        // Nothing passes: it starts its clearance right of its start.
        assert_eq!(
            free_place(&[], px(100), px(50), bounds),
            Place::Within(px(106))
        );
        // A stub through it moves it past the stub.
        assert_eq!(
            free_place(&[px(130)], px(100), px(50), bounds),
            Place::Within(px(136))
        );
        // A stub just past its clearance leaves it.
        assert_eq!(
            free_place(&[px(162)], px(100), px(50), bounds),
            Place::Within(px(106))
        );
        // Stubs one after the other push it on; one past its end does not.
        assert_eq!(
            free_place(&[px(150), px(110)], px(100), px(50), bounds),
            Place::Within(px(156))
        );
        assert_eq!(
            free_place(&[px(180), px(110)], px(100), px(50), bounds),
            Place::Within(px(116))
        );
        // No room before the bound: the nearest room to the left.
        assert_eq!(
            free_place(&[px(960)], px(950), px(50), bounds),
            Place::Within(px(904))
        );
        assert_eq!(
            free_place(&[px(700), px(960)], px(950), px(50), bounds),
            Place::Within(px(904))
        );
        assert_eq!(
            free_place(&[px(930), px(960)], px(950), px(50), bounds),
            Place::Within(px(874))
        );
        // No room within the bound: its clearance past its start and past
        // every stub, the stubs before its start and after it alike.
        assert_eq!(
            free_place(&[], px(10), px(50), (px(0), px(40))),
            Place::Past(px(16))
        );
        assert_eq!(
            free_place(&[px(30)], px(10), px(50), (px(0), px(60))),
            Place::Past(px(36))
        );
        assert_eq!(
            free_place(&[px(4)], px(10), px(50), (px(0), px(40))),
            Place::Past(px(16))
        );
        // Stubs every 40 pixels over the whole bound, closer than the text
        // and its clearances: past the last of them.
        let dense: Vec<Length> = (1..25).map(|number| px(number * 40)).collect();
        assert_eq!(
            free_place(&dense, px(40), px(50), bounds),
            Place::Past(px(966))
        );
        // A stub past the bound bounds no stretch past it.
        assert_eq!(
            free_place(&[px(2000)], px(960), px(50), bounds),
            Place::Within(px(950))
        );
    }

    /// Verifies: REQ-DIAGRAM-40. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_stub_moves_aside_from_a_stub_it_would_run_along() {
        let px = Length::whole;
        let bar = Rectangle::new(Point::new(px(100), px(0)), px(40), px(80));
        // Free: where it is preferred.
        assert_eq!(clear_of(&[], &bar, px(120), px(80), px(120)), px(120));
        // A stub at the same place over the same way: four pixels right.
        let placed = [(px(120), px(100), px(140))];
        assert_eq!(clear_of(&placed, &bar, px(120), px(80), px(120)), px(124));
        // Over another way, above or below it: where it is preferred.
        assert_eq!(clear_of(&placed, &bar, px(120), px(141), px(160)), px(120));
        assert_eq!(clear_of(&placed, &bar, px(120), px(60), px(99)), px(120));
        // Near the bar's right edge: to the left.
        let placed = [(px(138), px(80), px(120))];
        assert_eq!(clear_of(&placed, &bar, px(138), px(80), px(120)), px(134));
        // Between two, the free place between them.
        let placed = [(px(116), px(80), px(120)), (px(124), px(80), px(120))];
        assert_eq!(clear_of(&placed, &bar, px(119), px(80), px(120)), px(120));
        // No room in the bar at all: where it is preferred.
        let narrow = Rectangle::new(Point::new(px(100), px(0)), px(4), px(80));
        let placed = [(px(102), px(80), px(120))];
        assert_eq!(
            clear_of(&placed, &narrow, px(102), px(80), px(120)),
            px(102)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DIAGRAM-40. Technique: property. Oracle: invariant.
        #[test]
        fn a_label_keeps_its_clearance_from_every_stub_wherever_they_pass(
            passing in proptest::collection::vec(-100..1300_i32, 0..40),
            start in -100..1300_i32,
            width in 1..400_i32,
            most in 0..1200_i32,
        ) {
            let px = Length::whole;
            let passing: Vec<Length> = passing.into_iter().map(px).collect();
            let (width, most) = (px(width), px(most));
            let place = free_place(&passing, px(start), width, (Length::ZERO, most));
            let (Place::Within(x) | Place::Past(x)) = place;
            for pass in &passing {
                prop_assert!(*pass <= x - CLEARANCE || *pass >= x + width + CLEARANCE);
            }
            match place {
                Place::Within(x) => prop_assert!(x >= Length::ZERO && x + width <= most),
                Place::Past(x) => prop_assert!(
                    x >= px(start) + CLEARANCE && passing.iter().all(|pass| x >= *pass + CLEARANCE)
                ),
            }
        }
    }
}
