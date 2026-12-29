// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! One site's cluster, laid out in its own frame: its routers as bars
//! left and right, its networks as buses between them top to bottom in the
//! order [`super::order`] chooses, and its machines in boxes on stubs.
//!
//! Across, a site is its left bar, the buses' labels and the rows of
//! machines, the lanes, and its right bar. The lanes are the right-hand
//! strip of the space between the bars, kept clear of rows: the columns of
//! the lines up from the providers' buses to the Internet, rightmost, and
//! left of them the lanes of the lines down from hanging boxes, each lane
//! taken in the bands it passes alone, so that lanes of bands far apart
//! share their place across.
//!
//! Down, a site is its bands: band `k` lies above bus `k`, and holds the
//! rows below bus `k - 1` and -- at its foot, beside the label of bus `k`
//! -- the machines standing on bus `k`. A machine on one network stands on
//! it: in the row below its bus first, then in the row above it, right of
//! its label; machines that fit in neither go on in rows below, each row on
//! a wrap of the bus -- a line that leaves the bus at its left and runs
//! beneath the row before -- so that every stub is straight and every row
//! is read left to right. A machine on more networks hangs from the topmost
//! of them in the rows after those, which wrap the same way, and sends a
//! line down to each other: to the next bus by its rise, a line up from it
//! at the right of the rows that every such line of the band ends on, and
//! to a bus further by a lane of its own, jumping the buses between. The
//! lanes a band needs are bounded by its lines down to buses further, not
//! by its boxes, so a site of many machines on two neighbouring networks
//! -- a Management Plane of five -- wraps like any other.

use std::collections::BTreeSet;

use super::order::{Demand, order};
use super::plan::{Item, Network, Plan, Reach, items};
use super::{Undrawable, element};
use crate::drawing::{Block, Cluster, ElementId, End, Head, Kind, Line, Node};
use crate::geometry::{Length, Point, Rectangle};
use crate::text::{Anchor, Role, Setting, Style, Text};

/// The space between a cluster's edge and what it holds: 14 pixels.
pub(super) const PADDING: Length = Length::whole(14);

/// How long a stub is, at least: 18 pixels.
const STUB: Length = Length::whole(18);

/// The space between two boxes of a row, between two columns of lines up,
/// and between the rows and the lanes: 10 pixels.
const GAP: Length = Length::whole(10);

/// The space between a row and the wrap of its bus below it: 12 pixels.
const WRAP_GAP: Length = Length::whole(12);

/// How far right of the left bar the buses' labels begin: 24 pixels.
const LABEL_INSET: Length = Length::whole(24);

/// How far short of a bar a bus it does not join ends, and how far right
/// of the left bar the wraps leave their bus: 12 pixels.
const FREE: Length = Length::whole(12);

/// How far the buses run past the lanes to the right bar: 16 pixels.
const END: Length = Length::whole(16);

/// The space between a bus's label and the boxes beside it: 16 pixels.
const LABEL_SPACE: Length = Length::whole(16);

/// How far above its bus a bus's label ends: 5 pixels.
const LABEL_RISE: Length = Length::whole(5);

/// The space between two words of a bus's label: 8 pixels.
const WORD_SPACE: Length = Length::whole(8);

/// The space between the rows of a band and the label below them: 8 pixels.
const BAND_GAP: Length = Length::whole(8);

/// The width of a column of a line up to the Internet: 16 pixels.
const UPLINK_PITCH: Length = Length::whole(16);

/// The space between two lines down from one box: 8 pixels.
const DROP_PITCH: Length = Length::whole(8);

/// The space between two tracks below a row of hanging boxes, each a line
/// down's way to the right: 6 pixels.
const TRACK_PITCH: Length = Length::whole(6);

/// The space between two lanes at the right of the rows, each a line
/// down's way past the bands to its bus, or the rise of a bus: 6 pixels.
const LANE: Length = Length::whole(6);

/// The space above a bar's text before its first bus, and below its last
/// bus: 12 pixels.
const BAR_MARGIN: Length = Length::whole(12);

/// The space between the cluster's heading and its edge, and below the
/// heading: 8 pixels.
const HEADING_GAP: Length = Length::whole(8);

/// How far right of the left bar the cluster's heading begins: 12 pixels.
const HEADING_INSET: Length = Length::whole(12);

/// A line up from a provider's bus to the Internet, where it leaves the
/// site's bus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Uplink {
    /// The provider's network, by its index in the plan.
    pub network: usize,
    /// Where it leaves its bus.
    pub from: Point,
}

/// A bar's end of its stub to a network between sites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Attachment {
    /// The bar's machine, by its index in the plan.
    pub machine: usize,
    /// The network between sites, by its index in the plan.
    pub network: usize,
    /// The network's place in the machine's list, which names the stub.
    pub place: usize,
    /// Across, where the stub leaves the bar.
    pub x: Length,
    /// The bar's box.
    pub bar: Rectangle,
}

/// A site laid out in its own frame, its cluster's top left corner at the
/// origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Laid {
    /// Its cluster.
    pub cluster: Cluster,
    /// Its bars and boxes.
    pub nodes: Vec<Node>,
    /// Its buses, wraps and stubs.
    pub lines: Vec<Line>,
    /// Its provider buses' lines up, top bus first.
    pub uplinks: Vec<Uplink>,
    /// Its bars' stubs to networks between sites.
    pub attachments: Vec<Attachment>,
}

impl Laid {
    /// It moved `dx` across and `dy` down.
    pub(super) fn moved(mut self, dx: Length, dy: Length) -> Self {
        self.cluster.rectangle = self.cluster.rectangle.moved(dx, dy);
        self.cluster.heading = self.cluster.heading.moved(dx, dy);
        for node in &mut self.nodes {
            node.rectangle = node.rectangle.moved(dx, dy);
            for text in &mut node.texts {
                *text = text.moved(dx, dy);
            }
        }
        for line in &mut self.lines {
            for corner in &mut line.corners {
                *corner = corner.moved(dx, dy);
            }
            for label in &mut line.labels {
                *label = label.moved(dx, dy);
            }
        }
        for uplink in &mut self.uplinks {
            uplink.from = uplink.from.moved(dx, dy);
        }
        for attachment in &mut self.attachments {
            attachment.x = attachment.x + dx;
            attachment.bar = attachment.bar.moved(dx, dy);
        }
        self
    }
}

/// The `number`th of `parts` equal parts of `length`, rounded down to the
/// grid.
fn share(length: Length, number: usize, parts: usize) -> Length {
    let whole = i64::from(length.in_steps()) * i64::try_from(number).unwrap_or(i64::MAX);
    let parts = i64::try_from(parts).unwrap_or(i64::MAX).max(1);
    Length::steps(i32::try_from(whole / parts).unwrap_or(i32::MAX))
}

/// A router drawn as a bar: its machine, its block, and the positions of
/// the buses it joins.
struct Bar {
    machine: usize,
    block: Block,
    /// Its width: its block's, or wider where it has more stubs to
    /// networks between sites than that keeps apart.
    width: Length,
    joins: BTreeSet<usize>,
}

/// A box of machines with what the layout knows of it.
struct Placed {
    item: Item,
    block: Block,
    /// Its networks' positions among the buses, each with its place in its
    /// first member's list, top bus first.
    at: Vec<(usize, usize)>,
}

/// A bus's label measured, its texts about the origin as the top left
/// corner of its first line's box.
pub(super) struct Label {
    /// Its texts.
    pub texts: Vec<Text>,
    /// The width of its widest line.
    pub width: Length,
    /// The height of its lines.
    pub height: Length,
}

/// `network`'s label: its name, its VLAN and its title on the first line,
/// its prefixes and its detail on the second.
pub(super) fn label(network: &Network) -> Result<Label, Undrawable> {
    let code = |role| Style::new(role, Setting::Code);
    let prose = Style::new(Role::Label, Setting::Prose);
    let mut first = vec![(network.name.clone(), code(Role::Title))];
    first.extend(
        network
            .vlan
            .map(|vlan| (format!("VLAN {vlan}"), code(Role::Label))),
    );
    first.extend(network.title.clone().map(|title| (title, prose)));
    let prefixes: Vec<String> = network.prefixes.iter().map(ToString::to_string).collect();
    let mut second = Vec::new();
    if !prefixes.is_empty() {
        second.push((prefixes.join(" \u{b7} "), code(Role::Label)));
    }
    second.extend(network.detail.clone().map(|detail| (detail, prose)));
    let mut texts = Vec::new();
    let (mut width, mut height) = (Length::ZERO, Length::ZERO);
    for line in [first, second].into_iter().filter(|line| !line.is_empty()) {
        let ascent = line
            .iter()
            .map(|(_, style)| style.ascent())
            .fold(Length::ZERO, Length::max);
        let descent = line
            .iter()
            .map(|(_, style)| style.descent())
            .fold(Length::ZERO, Length::max);
        let mut x = Length::ZERO;
        for (content, style) in &line {
            if x > Length::ZERO {
                x = x + WORD_SPACE;
            }
            let text = Text::new(
                content,
                *style,
                Anchor::Start,
                Point::new(x, height + ascent),
            )?;
            x = x + text.width();
            texts.push(text);
        }
        width = width.max(x);
        height = height + ascent + descent;
    }
    Ok(Label {
        texts,
        width,
        height,
    })
}

/// The width of `row` of boxes side by side, each as wide as `widths`
/// says.
fn row_width(row: &[usize], widths: &[Length]) -> Length {
    row.iter()
        .enumerate()
        .fold(Length::ZERO, |sum, (index, item)| {
            let gap = if index == 0 { Length::ZERO } else { GAP };
            sum + gap + widths[*item]
        })
}

/// The boxes of `remaining` that fit in a row `capacity` wide, taken from
/// its front in order -- and, `one` at least, the first of them where none
/// fits, so that rows taken until none is left come to an end.
fn take_row(
    remaining: &mut Vec<usize>,
    capacity: Length,
    widths: &[Length],
    one: bool,
) -> Vec<usize> {
    let mut count = 0;
    while count < remaining.len()
        && (row_width(&remaining[..=count], widths) <= capacity || (one && count == 0))
    {
        count += 1;
    }
    remaining.drain(..count).collect()
}

/// The rows of one bus's boxes.
struct Rows {
    /// The rows below it, top to bottom, the first on the bus and each
    /// further one on a wrap of it: the rows of the boxes on it alone, then
    /// those of the boxes hanging from it.
    below: Vec<Vec<usize>>,
    /// How many of `below` are rows of boxes on the bus alone.
    singles: usize,
    /// The row above it, beside its label.
    above: Vec<usize>,
}

/// A row of hanging boxes as laid: the height of its foot, and its lines
/// down, each by where it leaves its box across, its box, the bus it
/// reaches and the network's place in its box's first member's list.
type HangingRow = (Length, Vec<(Length, usize, usize, usize)>);

/// `width` reserved as a column across `bands`, right of what is reserved
/// in them already: its offset from the right edge of the rows.
fn column(
    reserved: &mut [Length],
    bands: std::ops::RangeInclusive<usize>,
    width: Length,
) -> Length {
    let offset = reserved[bands.clone()]
        .iter()
        .copied()
        .fold(Length::ZERO, Length::max);
    for band in bands {
        reserved[band] = offset + width;
    }
    offset
}

/// `length` `count` times over.
fn times(length: Length, count: usize) -> Length {
    length.times(i32::try_from(count).unwrap_or(i32::MAX))
}

/// The bar of `router`, which joins the buses at `joins`: as wide as its
/// box, and as its stubs to sites further, spread, need.
fn bar(plan: &Plan, router: usize, joins: BTreeSet<usize>) -> Result<Bar, Undrawable> {
    let machine = &plan.machines()[router];
    let block = Block::new(
        (&machine.name, Setting::Code),
        &[(&machine.role, Setting::Prose)],
    )?;
    let stubs = plan
        .joined(router)
        .iter()
        .filter(|network| plan.networks()[**network].reach == Reach::Between)
        .count();
    Ok(Bar {
        machine: router,
        width: block
            .size()
            .0
            .max(DROP_PITCH.times(i32::try_from(stubs + 1).unwrap_or(i32::MAX))),
        block,
        joins,
    })
}

/// The box of `item` measured, with the buses it is on by `position`, each
/// with the network's place in its first member's list, top to bottom.
fn placed(
    plan: &Plan,
    item: Item,
    position: impl Fn(usize) -> usize,
) -> Result<Placed, Undrawable> {
    let first = &plan.machines()[item.members[0]];
    let mut at: Vec<(usize, usize)> = plan
        .joined(item.members[0])
        .iter()
        .enumerate()
        .map(|(place, network)| (position(*network), place))
        .collect();
    at.sort_unstable();
    let block = Block::new(
        (&item.title, Setting::Code),
        &[(&first.role, Setting::Prose)],
    )?;
    Ok(Placed { item, block, at })
}

/// Everything about a site the layout works out before it places anything.
struct Site<'p> {
    plan: &'p Plan,
    index: usize,
    bars: Vec<Bar>,
    placed: Vec<Placed>,
    buses: Vec<usize>,
    labels: Vec<Label>,
    providers: usize,
}

/// The site of `index` in `plan` laid out, its cluster no wider than
/// `limit` where it can be -- the widest box, label, heading and the
/// lanes make it wider where they need.
///
/// # Errors
///
/// [`Undrawable`] where a text cannot be measured, or a machine that is no
/// bar of its site is on a network between sites.
pub(super) fn lay(
    plan: &Plan,
    index: usize,
    aggregate: bool,
    limit: Length,
) -> Result<Laid, Undrawable> {
    Site::read(plan, index, aggregate)?.laid(limit)
}

impl<'p> Site<'p> {
    fn read(plan: &'p Plan, index: usize, aggregate: bool) -> Result<Self, Undrawable> {
        let name = &plan.sites()[index].name;
        let here = |reach: &Reach| matches!(reach, Reach::Site(site) | Reach::Provider(site) if site == name);
        let providers: Vec<usize> = (0..plan.networks().len())
            .filter(|network| plan.networks()[*network].reach == Reach::Provider(name.clone()))
            .collect();
        let mut own: Vec<usize> = (0..plan.networks().len())
            .filter(|network| plan.networks()[*network].reach == Reach::Site(name.clone()))
            .collect();
        own.sort_by_key(|network| {
            let network = &plan.networks()[*network];
            (
                network.vlan.map_or(u32::MAX, u32::from),
                network.name.clone(),
            )
        });
        let joined = |machine: usize| -> Vec<usize> {
            plan.joined(machine)
                .iter()
                .copied()
                .filter(|network| here(&plan.networks()[*network].reach))
                .collect()
        };
        let between = |machine: usize| {
            plan.joined(machine)
                .iter()
                .any(|network| plan.networks()[*network].reach == Reach::Between)
        };
        let mut routers: Vec<usize> = (0..plan.machines().len())
            .filter(|machine| {
                let machine = &plan.machines()[*machine];
                machine.router && machine.site == *name
            })
            .collect();
        routers.sort_by_key(|router| {
            (
                !between(*router),
                std::cmp::Reverse(joined(*router).len()),
                plan.machines()[*router].name.clone(),
            )
        });
        routers.truncate(2);
        let boxes = items(plan, name, &routers, aggregate);
        let mut demands: Vec<Demand> = routers
            .iter()
            .map(|router| Demand::Bar(joined(*router)))
            .collect();
        for item in &boxes {
            let first = item.members[0];
            if let Some(network) = plan
                .joined(first)
                .iter()
                .find(|network| plan.networks()[**network].reach == Reach::Between)
            {
                return Err(Undrawable::Unreached {
                    machine: plan.machines()[first].name.clone(),
                    network: plan.networks()[*network].name.clone(),
                    site: name.clone(),
                });
            }
            if plan.joined(first).len() > 1 {
                demands.push(Demand::Lines(joined(first)));
            }
        }
        let buses = order(&providers, &own, &demands);
        let position = |network: usize| {
            buses
                .iter()
                .position(|bus| *bus == network)
                .unwrap_or_default()
        };
        let bars = routers
            .iter()
            .map(|router| {
                bar(
                    plan,
                    *router,
                    joined(*router).into_iter().map(position).collect(),
                )
            })
            .collect::<Result<Vec<_>, Undrawable>>()?;
        let placed = boxes
            .into_iter()
            .map(|item| placed(plan, item, position))
            .collect::<Result<Vec<_>, Undrawable>>()?;
        let labels = buses
            .iter()
            .map(|bus| label(&plan.networks()[*bus]))
            .collect::<Result<Vec<_>, Undrawable>>()?;
        Ok(Self {
            plan,
            index,
            bars,
            placed,
            buses,
            labels,
            providers: providers.len(),
        })
    }

    /// The id of the box `placed`, and the word its stubs are named by.
    fn names(&self, placed: &Placed) -> (String, String) {
        let first = &self.plan.machines()[placed.item.members[0]].name;
        if placed.item.members.len() > 1 {
            (format!("group-{first}"), first.clone())
        } else {
            (format!("machine-{first}"), first.clone())
        }
    }

    /// The box of `placed` in `rectangle`: a machine's links where its
    /// section is, a group's nowhere.
    fn node(&self, placed: &Placed, rectangle: Rectangle) -> Result<Node, Undrawable> {
        let first = &self.plan.machines()[placed.item.members[0]];
        Ok(Node {
            id: element(&self.names(placed).0)?,
            meanings: first.meanings.clone(),
            texts: placed.block.set_in(&rectangle),
            rectangle,
            link: if placed.item.members.len() > 1 {
                None
            } else {
                first.link.clone()
            },
        })
    }

    /// The stub of the box `placed` along `corners`, from a point of its
    /// box to a point of `line` -- a bus, a wrap or a rise --, named by the
    /// network's place in its first member's list; `jumps` where it crosses
    /// buses on its way.
    fn stub(
        &self,
        lines: &mut Vec<Line>,
        placed: &Placed,
        (corners, line, place): (Vec<Point>, &ElementId, usize),
        jumps: bool,
    ) -> Result<(), Undrawable> {
        let (id, word) = self.names(placed);
        lines.push(Line {
            id: element(&format!("stub-{word}-{place}"))?,
            kind: Kind::Edge,
            meanings: BTreeSet::new(),
            corners,
            radius: Length::ZERO,
            from: End::at(element(&id)?, Head::Plain),
            to: End::at(line.clone(), Head::Plain),
            labels: Vec::new(),
            jumps,
            link: None,
        });
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one pass from the measured site to its elements, each step using the ones before"
    )]
    fn laid(self, limit: Length) -> Result<Laid, Undrawable> {
        let plan = self.plan;
        let site = &plan.sites()[self.index];
        let count = self.buses.len();
        // What the cluster takes beside its rows and lanes.
        let frame = self
            .bars
            .iter()
            .map(|bar| bar.width)
            .fold(PADDING.times(2) + LABEL_INSET + END, |sum, width| {
                sum + width
            });
        let limit = limit - frame;
        let height = self
            .placed
            .first()
            .map_or(Length::ZERO, |placed| placed.block.size().1);
        // Each box's width: a hanging box's as its lines down, spread, need.
        let widths: Vec<Length> = self
            .placed
            .iter()
            .map(|placed| {
                let block = placed.block.size().0;
                if placed.at.len() > 1 {
                    block.max(times(DROP_PITCH, placed.at.len() + 1))
                } else {
                    block
                }
            })
            .collect();
        // The boxes on one network, by their bus; the others, hanging from
        // their topmost bus.
        let mut singles: Vec<Vec<usize>> = vec![Vec::new(); count];
        let mut hanging: Vec<Vec<usize>> = vec![Vec::new(); count];
        for (index, placed) in self.placed.iter().enumerate() {
            let top = placed.at[0].0;
            if placed.at.len() == 1 {
                singles[top].push(index);
            } else {
                hanging[top].push(index);
            }
        }
        // The columns of the lines up to the Internet, from the right of
        // the rows: each reserved, as an offset from their right edge, in
        // every band it passes.
        let mut reserved = vec![Length::ZERO; count + 1];
        let uplinks: Vec<Length> = (0..self.providers)
            .map(|bus| column(&mut reserved, 0..=bus, UPLINK_PITCH + GAP) + UPLINK_PITCH.half())
            .collect();
        // Left of them, the lanes of the lines down: of each band below a
        // bus with hanging boxes, one lane for the rise of the next bus and
        // one for each line down further, reserved down to the bus it
        // reaches. How they are taken depends on the rows; how many each
        // band holds at most does not, and the rows are laid within that.
        let mut bound = reserved.clone();
        for (bus, boxes) in hanging.iter().enumerate() {
            let reached: Vec<usize> = boxes
                .iter()
                .flat_map(|item| self.placed[*item].at[1..].iter().map(|(to, _)| *to))
                .collect();
            let lanes = reached.iter().filter(|to| **to > bus + 1).count()
                + usize::from(reached.contains(&(bus + 1)));
            if let Some(deepest) = reached.iter().max() {
                let held = bound[bus + 1] + times(LANE, lanes) + GAP;
                for band in &mut bound[bus + 1..=*deepest] {
                    *band = (*band).max(held);
                }
            }
        }
        // The width of the rows: what puts every box on one row below its
        // bus where that fits `limit`, else as narrow as the widest box and
        // every label allow.
        let heading = Text::at_corner(
            &site.heading,
            Style::new(Role::Heading, Setting::Prose),
            Point::new(Length::ZERO, HEADING_GAP),
        )?;
        let uplink_extent = uplinks.last().copied().unwrap_or(Length::ZERO);
        let floor = heading.width() + uplink_extent;
        let (mut natural, mut least) = (floor, floor);
        for (band, offset) in bound.iter().enumerate() {
            let mut wide = Length::ZERO;
            let mut narrow = Length::ZERO;
            if let Some(bus) = band.checked_sub(1) {
                wide =
                    row_width(&singles[bus], &widths).max(row_width(&hanging[bus], &widths) + FREE);
                narrow = singles[bus]
                    .iter()
                    .map(|item| widths[*item] + FREE)
                    .chain(hanging[bus].iter().map(|item| widths[*item] + FREE + FREE))
                    .fold(Length::ZERO, Length::max);
            }
            if let Some(label) = self.labels.get(band) {
                wide = wide.max(label.width + LABEL_SPACE);
                narrow = narrow.max(label.width + LABEL_SPACE);
            }
            natural = natural.max(*offset + wide);
            least = least.max(*offset + narrow);
        }
        let width = if natural <= limit {
            natural
        } else {
            least.max(limit)
        };
        // The rows of each bus.
        let rows: Vec<Rows> = (0..count)
            .map(|bus| {
                let wrapped = width - bound[bus + 1] - FREE;
                let mut remaining = singles[bus].clone();
                let first = take_row(&mut remaining, width - bound[bus + 1], &widths, true);
                let above = take_row(
                    &mut remaining,
                    width - bound[bus] - self.labels[bus].width - LABEL_SPACE,
                    &widths,
                    false,
                );
                let mut below = vec![first];
                below.retain(|row| !row.is_empty());
                while !remaining.is_empty() {
                    below.push(take_row(&mut remaining, wrapped, &widths, true));
                }
                let singles = below.len();
                let mut remaining = hanging[bus].clone();
                while !remaining.is_empty() {
                    below.push(take_row(&mut remaining, wrapped, &widths, true));
                }
                Rows {
                    below,
                    singles,
                    above,
                }
            })
            .collect();
        // Down: the buses' and wraps' heights, a row of hanging boxes with
        // its tracks beneath it.
        let content_top = HEADING_GAP + heading.style().line_height() + HEADING_GAP;
        let row_height = STUB + height;
        let row_end = |line: Length, rows: &Rows, number: usize| {
            let tracks = if number < rows.singles {
                Length::ZERO
            } else {
                let drops = rows.below[number]
                    .iter()
                    .map(|item| self.placed[*item].at.len() - 1)
                    .sum::<usize>();
                times(TRACK_PITCH, drops + 1)
            };
            line + row_height + tracks
        };
        let mut runs: Vec<Vec<Length>> = Vec::with_capacity(count);
        let mut previous_end = content_top;
        for (bus, row) in rows.iter().enumerate() {
            let above = if row.above.is_empty() {
                Length::ZERO
            } else {
                row_height
            };
            let beneath = (self.labels[bus].height + LABEL_RISE + BAND_GAP.half()).max(above);
            let mut at = previous_end + if bus == 0 { Length::ZERO } else { BAND_GAP } + beneath;
            for bar in &self.bars {
                if bar.joins.first() == Some(&bus) {
                    at = at.max(content_top + bar.block.size().1 + BAR_MARGIN);
                }
            }
            let mut lines_at = vec![at];
            let mut end = at;
            for number in 0..row.below.len() {
                let line = if number == 0 { at } else { end + WRAP_GAP };
                if number > 0 {
                    lines_at.push(line);
                }
                end = row_end(line, row, number);
            }
            previous_end = end;
            runs.push(lines_at);
        }
        let bus_y = |bus: usize| runs[bus][0];
        // Across.
        let bar_width = |side: usize| self.bars.get(side).map(|bar| bar.width);
        let x_left = PADDING + bar_width(0).unwrap_or(Length::ZERO);
        let x_rows = x_left + LABEL_INSET;
        let x_lanes = x_rows + width;
        let x_right = x_lanes + END;
        let cluster_right = x_right + bar_width(1).unwrap_or(Length::ZERO) + PADDING;
        let heading = heading.moved(x_left + HEADING_INSET, Length::ZERO);
        let mut nodes = Vec::new();
        let mut lines = Vec::new();
        let mut attachments = Vec::new();
        // The bars.
        let mut bar_ids = Vec::new();
        for (side, bar) in self.bars.iter().enumerate() {
            let machine = &plan.machines()[bar.machine];
            let (block_width, block_height) = (bar.width, bar.block.size().1);
            let first = bar
                .joins
                .first()
                .map(|bus| bus_y(*bus) - block_height - BAR_MARGIN);
            let top = first.map_or(content_top, |first| first.max(content_top));
            let bottom = bar
                .joins
                .last()
                .map_or(top, |bus| bus_y(*bus) + BAR_MARGIN)
                .max(top + block_height);
            let left = if side == 0 { PADDING } else { x_right };
            let rectangle = Rectangle::new(Point::new(left, top), block_width, bottom - top);
            let id = element(&format!("machine-{}", machine.name))?;
            let between: Vec<(usize, usize)> = plan
                .joined(bar.machine)
                .iter()
                .copied()
                .enumerate()
                .filter(|(_, network)| plan.networks()[*network].reach == Reach::Between)
                .collect();
            let parts = between.len() + 1;
            for (number, (place, network)) in between.into_iter().enumerate() {
                let x = left + share(block_width, number + 1, parts);
                attachments.push(Attachment {
                    machine: bar.machine,
                    network,
                    place,
                    x,
                    bar: rectangle,
                });
            }
            nodes.push(Node {
                id: id.clone(),
                meanings: machine.meanings.clone(),
                texts: bar.block.set_in(&Rectangle::new(
                    Point::new(left, top),
                    block_width,
                    block_height,
                )),
                rectangle,
                link: machine.link.clone(),
            });
            bar_ids.push(id);
        }
        // The buses, their wraps and their labels.
        let mut bus_ids = Vec::new();
        let mut wrap_ids: Vec<Vec<ElementId>> = Vec::new();
        for (bus, network) in self.buses.iter().enumerate() {
            let network = &plan.networks()[*network];
            let id = element(&format!("network-{}", network.name))?;
            let ends = |side: usize, joined: Length, short: Length, free: Length| match (
                self.bars.get(side),
                bar_ids.get(side),
            ) {
                (Some(bar), Some(id)) if bar.joins.contains(&bus) => {
                    (End::at(id.clone(), Head::Plain), joined)
                }
                (Some(_), _) => (End::open(), short),
                _ => (End::open(), free),
            };
            let (from, start) = ends(0, x_left, x_left + FREE, x_left);
            let (to, finish) = ends(1, x_right, x_right - FREE, x_right);
            let y = bus_y(bus);
            let label = &self.labels[bus];
            lines.push(Line {
                id: id.clone(),
                kind: Kind::Bus,
                meanings: network.meanings.clone(),
                corners: vec![Point::new(start, y), Point::new(finish, y)],
                radius: Length::ZERO,
                from,
                to,
                labels: label
                    .texts
                    .iter()
                    .map(|text| text.moved(x_rows, y - LABEL_RISE - label.height))
                    .collect(),
                jumps: false,
                link: network.link.clone(),
            });
            let mut wraps = vec![id.clone()];
            let spine = x_left + FREE;
            for (wrap, pair) in runs[bus].windows(2).enumerate() {
                // Past its row's last box, as far as its last stub needs.
                let reach = x_rows + row_width(&rows[bus].below[wrap + 1], &widths) + FREE;
                let wrap_id = element(&format!("wrap-{}-{}", network.name, wrap + 1))?;
                lines.push(Line {
                    id: wrap_id.clone(),
                    kind: Kind::Bus,
                    meanings: network.meanings.clone(),
                    corners: vec![
                        Point::new(spine, pair[0]),
                        Point::new(spine, pair[1]),
                        Point::new(reach, pair[1]),
                    ],
                    radius: Length::ZERO,
                    from: End::at(wraps[wrap].clone(), Head::Plain),
                    to: End::open(),
                    labels: Vec::new(),
                    jumps: false,
                    link: network.link.clone(),
                });
                wraps.push(wrap_id);
            }
            bus_ids.push(id);
            wrap_ids.push(wraps);
        }
        // The boxes in rows, each on its stub; of each row of hanging boxes,
        // its foot and its lines down, each where it leaves its box.
        let mut hung: Vec<Vec<HangingRow>> = vec![Vec::new(); count];
        for (bus, row) in rows.iter().enumerate() {
            let y = bus_y(bus);
            let mut rows_on = vec![(
                row.above.as_slice(),
                x_rows + self.labels[bus].width + LABEL_SPACE,
                y - row_height,
                &bus_ids[bus],
                y,
                false,
            )];
            for (number, boxes) in row.below.iter().enumerate() {
                let on = runs[bus][number];
                rows_on.push((
                    boxes.as_slice(),
                    x_rows,
                    on + STUB,
                    &wrap_ids[bus][number],
                    on,
                    number >= row.singles,
                ));
            }
            for (boxes, left, top, line, on, hangs) in rows_on {
                let mut x = left;
                let mut drops = Vec::new();
                for item in boxes {
                    let placed = &self.placed[*item];
                    let rectangle = Rectangle::new(Point::new(x, top), widths[*item], height);
                    let middle = x + widths[*item].half();
                    let edge = if top < on { top + height } else { top };
                    nodes.push(self.node(placed, rectangle)?);
                    let up = vec![Point::new(middle, edge), Point::new(middle, on)];
                    self.stub(&mut lines, placed, (up, line, placed.at[0].1), false)?;
                    if hangs {
                        // Spread along its foot, the line to the nearest bus
                        // rightmost, so that its track lies highest and
                        // crosses none of the box's others.
                        let parts = placed.at.len();
                        for (number, (to, place)) in placed.at.iter().enumerate().skip(1) {
                            let dx = x + share(widths[*item], parts - number, parts);
                            drops.push((dx, *item, *to, *place));
                        }
                    }
                    x = x + widths[*item] + GAP;
                }
                if hangs {
                    hung[bus].push((top + height, drops));
                }
            }
        }
        // The lines down: each from its box's foot down to a track of its
        // own below the row, the rightmost the highest, and along it to the
        // right -- to the rise of the next bus, a line up from it at the
        // right of the rows, or to a lane of its own, down which it reaches
        // a bus further, jumping the buses between. The rise lies right of
        // the lanes of its band, and each lane taken right of those taken
        // after it, so that no track runs into a lane taken before it.
        for (bus, zone) in hung.iter().enumerate() {
            let near = zone
                .iter()
                .flat_map(|(_, drops)| drops)
                .any(|(_, _, to, _)| *to == bus + 1);
            let rise = if near {
                let network = &plan.networks()[self.buses[bus + 1]];
                let id = element(&format!("rise-{}", network.name))?;
                let x = x_lanes - column(&mut reserved, bus + 1..=bus + 1, LANE) - LANE.half();
                Some((id, x, network))
            } else {
                None
            };
            let mut rise_top: Option<Length> = None;
            for (foot, drops) in zone {
                let mut ordered = drops.clone();
                ordered.sort_by_key(|(dx, ..)| std::cmp::Reverse(*dx));
                for (track, (dx, item, to, place)) in ordered.into_iter().enumerate() {
                    let y = *foot + times(TRACK_PITCH, track + 1);
                    let mut corners = vec![Point::new(dx, *foot), Point::new(dx, y)];
                    let line = match &rise {
                        Some((id, x, _)) if to == bus + 1 => {
                            rise_top = Some(rise_top.map_or(y, |top| top.min(y)));
                            corners.push(Point::new(*x, y));
                            id
                        }
                        _ => {
                            let x =
                                x_lanes - column(&mut reserved, bus + 1..=to, LANE) - LANE.half();
                            corners.extend([Point::new(x, y), Point::new(x, bus_y(to))]);
                            &bus_ids[to]
                        }
                    };
                    self.stub(&mut lines, &self.placed[item], (corners, line, place), true)?;
                }
            }
            if let (Some((id, x, network)), Some(top)) = (rise, rise_top) {
                lines.push(Line {
                    id,
                    kind: Kind::Bus,
                    meanings: network.meanings.clone(),
                    corners: vec![Point::new(x, bus_y(bus + 1)), Point::new(x, top)],
                    radius: Length::ZERO,
                    from: End::at(bus_ids[bus + 1].clone(), Head::Plain),
                    to: End::open(),
                    labels: Vec::new(),
                    jumps: false,
                    link: network.link.clone(),
                });
            }
        }
        let uplinks = uplinks
            .iter()
            .enumerate()
            .map(|(bus, offset)| Uplink {
                network: self.buses[bus],
                from: Point::new(x_lanes - *offset, bus_y(bus)),
            })
            .collect();
        let bottom = nodes
            .iter()
            .map(|node| node.rectangle.bottom())
            .chain(runs.iter().flatten().copied())
            .fold(content_top, Length::max)
            + PADDING;
        let cluster = Cluster {
            id: element(&format!("site-{}", site.name))?,
            meanings: site.meanings.clone(),
            rectangle: Rectangle::new(
                Point::new(Length::ZERO, Length::ZERO),
                cluster_right,
                bottom,
            ),
            heading,
            members: nodes.iter().map(|node| node.id.clone()).collect(),
            link: site.link.clone(),
        };
        Ok(Laid {
            cluster,
            nodes,
            lines,
            uplinks,
            attachments,
        })
    }
}
