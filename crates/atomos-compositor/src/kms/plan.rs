// SPDX-License-Identifier: GPL-3.0-or-later

//! The monitors of a DRM device planned without the device: which
//! connected connector is shown by which CRTC through which planes, in
//! which mode and at which scale, and the properties an atomic commit sets
//! to show it -- the work of Mutter's `MetaMonitorConfigManager` and
//! `MetaKmsUpdate` that needs no kernel.
//!
//! The device is read into an [`Inventory`] of plain values -- its CRTCs,
//! connectors and planes by their place in the device's lists -- and
//! [`plan`] answers the [`Head`]s to show: every connected monitor a CRTC
//! that can drive it and a primary plane on that CRTC that scans the
//! renderer's format can be found for, the built-in panel first. CRTCs are
//! matched to monitors by augmenting paths (Kuhn's algorithm), so that a
//! monitor that can only be on one CRTC is never left dark because another
//! took it first; a monitor's current CRTC is tried before the others, so
//! that the console's picture is taken over where it is.
//!
//! A mode set is the whole state of the device ([`modeset`]): every
//! connector, CRTC and plane is named, those of no head turned off, so
//! that nothing another program left -- the console's cursor, a CRTC of a
//! monitor unplugged -- stays on the screen. Variable refresh is off on
//! every CRTC that has it: it is used on demand, for a full-screen client,
//! never by default (desktop-quality FL-9). A flip sets one property, the
//! primary plane's framebuffer ([`flip`]), and where the plane has
//! `FB_DAMAGE_CLIPS` what of it changed ([`damage_clips`], [`damage`]).

use atomos_display_scale::Scale;
use atomos_graphics::Size;
use atomos_hardware::edid::Edid;
use atomos_journal::Said;
use atomos_monitor::{Candidate, Identity};
use atomos_syscall::drm::DamageClip;

use super::colour::{self, Step};
use crate::scene::region::Region;

/// A plane's kind, as its `type` property says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaneKind {
    /// Under everything a CRTC shows.
    Primary,
    /// On top: the pointer's.
    Cursor,
    /// Between the two.
    Overlay,
}

/// A CRTC as the plan needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crtc {
    /// Whether it has the `VRR_ENABLED` property, which every atomic CRTC
    /// has; whether a monitor can refresh at a variable rate is its
    /// connector's `vrr_capable`, not read yet. A modeset sets it off.
    pub variable_refresh: bool,
    /// Its colour pipeline, where it has the whole of it: a modeset sets
    /// it to its head's step, or off ([`colour`]).
    pub colour: Option<colour::Pipeline>,
    /// Which of the pipeline's properties it has: a modeset sets each one
    /// off where its head is not mapped on it, also where it has not all.
    pub colour_properties: colour::Present,
}

/// A connector as the plan needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connector {
    /// Its name, `eDP-1`.
    pub name: String,
    /// Whether it is the machine's own panel.
    pub built_in: bool,
    /// Whether a display is on it.
    pub connected: bool,
    /// The display's size in millimetres, as the kernel says it.
    pub size_millimetres: (u32, u32),
    /// Its EDID, where it has one that reads.
    pub edid: Option<Edid>,
    /// Its modes, in the kernel's order.
    pub modes: Vec<Candidate>,
    /// The CRTCs its encoders can drive: bit `n` for the `n`th CRTC.
    pub crtcs: u32,
    /// The CRTC that drives it now, by its place.
    pub current: Option<usize>,
    /// Whether its link failed (`link-status` BAD), where it has the
    /// property: a `DisplayPort` link the kernel could not train, which only
    /// a new mode set mends.
    pub link_status: Option<bool>,
}

/// A plane as the plan needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plane {
    /// Its kind.
    pub kind: PlaneKind,
    /// The CRTCs it can be on: bit `n` for the `n`th CRTC.
    pub crtcs: u32,
    /// Whether it scans out the renderer's format, `XRGB8888`.
    pub scans_renderer_format: bool,
    /// The CRTC it is on now, by its place.
    pub current: Option<usize>,
    /// Whether it has `FB_DAMAGE_CLIPS`: what of its framebuffer changed
    /// since its last update can be told it ([`damage`]).
    pub damage_clips: bool,
}

/// A device's CRTCs, connectors and planes, each by its place in the
/// device's lists.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Inventory {
    /// The CRTCs.
    pub crtcs: Vec<Crtc>,
    /// The connectors.
    pub connectors: Vec<Connector>,
    /// The planes.
    pub planes: Vec<Plane>,
}

/// A monitor to show, and how.
#[derive(Debug, Clone, PartialEq)]
pub struct Head {
    /// Its connector, by its place.
    pub connector: usize,
    /// The CRTC that drives it.
    pub crtc: usize,
    /// The plane the desktop is drawn on.
    pub primary: usize,
    /// The cursor plane of its CRTC, where it has one: the pointer's, where
    /// it scans ARGB8888 ([`super::cursor`]).
    pub cursor: Option<usize>,
    /// Its mode, by its place in the connector's list.
    pub mode: usize,
    /// The scale chosen for it.
    pub scale: Scale,
    /// Who it is.
    pub identity: Identity,
    /// What is done to its colours ([`colour::step`]).
    pub colour: Step,
}

/// What [`plan`] could not show, and why: said, never silent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unshown {
    /// A connected monitor with no mode.
    NoMode(String),
    /// A connected monitor no free CRTC can drive.
    NoCrtc(String),
    /// A monitor whose CRTC has no free primary plane that scans the
    /// renderer's format.
    NoPlane(String),
}

impl std::fmt::Display for Unshown {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoMode(name) => write!(formatter, "{name} is connected but lists no mode"),
            Self::NoCrtc(name) => {
                write!(formatter, "{name} is connected but no free CRTC drives it")
            }
            Self::NoPlane(name) => write!(
                formatter,
                "{name} has no free primary plane that scans XRGB8888"
            ),
        }
    }
}

/// The size of `connector`'s monitor in millimetres: the kernel's, which
/// its table of quirks has corrected for monitors known to say centimetres
/// or an aspect ratio there; the EDID's where the kernel says none; nought
/// where neither does.
#[must_use]
pub fn size_millimetres(connector: &Connector) -> (u32, u32) {
    let (across, down) = connector.size_millimetres;
    if across > 0 && down > 0 {
        return (across, down);
    }
    connector
        .edid
        .as_ref()
        .and_then(Edid::size_millimetres)
        .unwrap_or_default()
}

/// The heads to show of `inventory`, the primary first -- the built-in
/// panel, or the first monitor connected -- then the others in the
/// device's order; and the connected monitors that cannot be shown, each
/// with why.
#[must_use]
pub fn plan(inventory: &Inventory) -> (Vec<Head>, Vec<Unshown>) {
    let mut unshown = Vec::new();
    let mut order: Vec<usize> = Vec::new();
    for (index, connector) in inventory.connectors.iter().enumerate() {
        if !connector.connected {
            continue;
        }
        if connector.modes.is_empty() {
            unshown.push(Unshown::NoMode(connector.name.clone()));
            continue;
        }
        order.push(index);
    }
    let built_in: Vec<bool> = order
        .iter()
        .map(|&index| inventory.connectors[index].built_in)
        .collect();
    if let Some(first) = atomos_monitor::primary(&built_in) {
        let primary = order.remove(first);
        order.insert(0, primary);
    }
    let crtcs = match_crtcs(inventory, &order);
    let mut taken = vec![false; inventory.planes.len()];
    let mut heads = Vec::new();
    for (&connector, crtc) in order.iter().zip(crtcs) {
        let found = &inventory.connectors[connector];
        let Some(crtc) = crtc else {
            unshown.push(Unshown::NoCrtc(found.name.clone()));
            continue;
        };
        let Some(primary) = plane_for(inventory, &taken, crtc, PlaneKind::Primary) else {
            unshown.push(Unshown::NoPlane(found.name.clone()));
            continue;
        };
        taken[primary] = true;
        let cursor = plane_for(inventory, &taken, crtc, PlaneKind::Cursor);
        if let Some(cursor) = cursor {
            taken[cursor] = true;
        }
        // Every connector here has a mode: those without were set aside.
        let preferred = found.edid.as_ref().and_then(Edid::preferred);
        let mode =
            atomos_monitor::choose_mode(&found.modes, preferred.as_ref()).unwrap_or_default();
        let (across, down) = size_millimetres(found);
        let size_millimetres = (across > 0 && down > 0).then_some((across, down));
        heads.push(Head {
            connector,
            crtc,
            primary,
            cursor,
            mode,
            scale: atomos_monitor::choose_scale(
                found.modes[mode].size,
                size_millimetres,
                found.built_in,
            ),
            identity: Identity::of(&found.name, found.edid.as_ref()),
            colour: colour::step(found.edid.as_ref(), inventory.crtcs[crtc].colour),
        });
    }
    (heads, unshown)
}

/// A CRTC for each connector of `order`, by its place, where one can be
/// found: a maximum matching of connectors to the CRTCs their encoders can
/// drive, earlier connectors served first, each trying its current CRTC
/// before the others.
fn match_crtcs(inventory: &Inventory, order: &[usize]) -> Vec<Option<usize>> {
    let mut owner: Vec<Option<usize>> = vec![None; inventory.crtcs.len()];
    for slot in 0..order.len() {
        let mut seen = vec![false; inventory.crtcs.len()];
        augment(inventory, order, slot, &mut owner, &mut seen);
    }
    let mut matched = vec![None; order.len()];
    for (crtc, slot) in owner.iter().enumerate() {
        if let Some(slot) = slot {
            matched[*slot] = Some(crtc);
        }
    }
    matched
}

/// Finds the connector at `slot` of `order` a CRTC: a free one it can be
/// on if there is one, its current one first; else one taken from a
/// connector that can move to another -- Kuhn's augmenting path, which
/// leaves every connector that had a CRTC with one.
fn augment(
    inventory: &Inventory,
    order: &[usize],
    slot: usize,
    owner: &mut [Option<usize>],
    seen: &mut [bool],
) -> bool {
    let connector = &inventory.connectors[order[slot]];
    let candidates: Vec<usize> = connector
        .current
        .into_iter()
        .chain(0..owner.len())
        .filter(|&crtc| crtc < owner.len() && can(connector.crtcs, crtc))
        .collect();
    if let Some(&free) = candidates.iter().find(|&&crtc| owner[crtc].is_none()) {
        owner[free] = Some(slot);
        return true;
    }
    for crtc in candidates {
        if seen[crtc] {
            continue;
        }
        seen[crtc] = true;
        let moved = owner[crtc].is_some_and(|other| augment(inventory, order, other, owner, seen));
        if moved {
            owner[crtc] = Some(slot);
            return true;
        }
    }
    false
}

/// Whether `mask` names the CRTC at `crtc`: bit `n` for the `n`th, and
/// none past the 32nd.
fn can(mask: u32, crtc: usize) -> bool {
    u32::try_from(crtc)
        .ok()
        .and_then(|bit| 1_u32.checked_shl(bit))
        .is_some_and(|bit| mask & bit != 0)
}

/// A plane of `kind` not `taken` that can be on `crtc` -- one that scans
/// the renderer's format, for a primary plane -- the one on it now first.
fn plane_for(inventory: &Inventory, taken: &[bool], crtc: usize, kind: PlaneKind) -> Option<usize> {
    let fits = |(index, plane): &(usize, &Plane)| {
        !taken[*index]
            && plane.kind == kind
            && can(plane.crtcs, crtc)
            && (kind != PlaneKind::Primary || plane.scans_renderer_format)
    };
    let planes = || inventory.planes.iter().enumerate().filter(fits);
    planes()
        .find(|(_, plane)| plane.current == Some(crtc))
        .or_else(|| planes().next())
        .map(|(index, _)| index)
}

/// An object a commit sets a property of, by its place in the device's
/// lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Object {
    /// A connector.
    Connector(usize),
    /// A CRTC.
    Crtc(usize),
    /// A plane.
    Plane(usize),
}

/// A value a commit sets a property to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    /// A number as it is.
    Number(u64),
    /// The CRTC at this place.
    Crtc(usize),
    /// The blob of the mode of the head at this place.
    Mode(usize),
    /// The blob of a table of the colour step of the head at this place.
    Colour(usize, Table),
    /// The framebuffer the head at this place shows.
    Framebuffer(usize),
}

/// A table of a CRTC's colour pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    /// `DEGAMMA_LUT`: the transfer taken off.
    Degamma,
    /// `CTM`: the matrix.
    Matrix,
    /// `GAMMA_LUT`: the transfer put back.
    Gamma,
}

/// The blobs a head's mode set names, by their IDs: its mode's, and its
/// colour step's tables, nought where it has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Blobs {
    /// Its mode's.
    pub mode: u64,
    /// Its `DEGAMMA_LUT`'s.
    pub degamma: u64,
    /// Its `CTM`'s.
    pub matrix: u64,
    /// Its `GAMMA_LUT`'s.
    pub gamma: u64,
}

/// One property set by a commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assignment {
    /// Whose.
    pub object: Object,
    /// Its name, as the kernel names it.
    pub property: &'static str,
    /// What it is set to.
    pub value: Value,
}

/// Whether the link of a monitor of `heads` failed, and the heads must be
/// set anew though the plan is the same.
#[must_use]
pub fn link_failed(inventory: &Inventory, heads: &[Head]) -> bool {
    heads
        .iter()
        .any(|head| inventory.connectors[head.connector].link_status == Some(true))
}

/// The properties of a mode set that shows `heads` of `inventory`, each
/// head's mode of `sizes` (by the head's place), and turns everything else
/// off.
#[must_use]
pub fn modeset(inventory: &Inventory, heads: &[Head], sizes: &[(u16, u16)]) -> Vec<Assignment> {
    let mut set = Vec::new();
    let mut put = |object, property, value| {
        set.push(Assignment {
            object,
            property,
            value,
        });
    };
    let head_of = |find: &dyn Fn(&Head) -> bool| heads.iter().position(find);
    for (connector, found) in inventory.connectors.iter().enumerate() {
        let head = head_of(&|head| head.connector == connector);
        let value = head.map_or(Value::Number(0), |head| Value::Crtc(heads[head].crtc));
        put(Object::Connector(connector), "CRTC_ID", value);
        if head.is_some() && found.link_status.is_some() {
            // DRM_MODE_LINK_STATUS_GOOD: the link trained anew.
            put(
                Object::Connector(connector),
                "link-status",
                Value::Number(0),
            );
        }
    }
    for (crtc, found) in inventory.crtcs.iter().enumerate() {
        let object = Object::Crtc(crtc);
        let (mode, active) = head_of(&|head| head.crtc == crtc)
            .map_or((Value::Number(0), 0), |head| (Value::Mode(head), 1));
        put(object, "MODE_ID", mode);
        put(object, "ACTIVE", Value::Number(active));
        if found.variable_refresh {
            put(object, "VRR_ENABLED", Value::Number(0));
        }
        // Mapped by its head's step, or off: what another program set is
        // never left, a gamma table of a CRTC without the whole pipeline
        // as much as a whole one.
        let mapped =
            head_of(&|head| head.crtc == crtc).filter(|&head| heads[head].colour.on_the_crtc());
        for ((property, table), has) in colour::PROPERTIES
            .into_iter()
            .zip([Table::Degamma, Table::Matrix, Table::Gamma])
            .zip(found.colour_properties)
        {
            if has {
                let value = mapped.map_or(Value::Number(0), |head| Value::Colour(head, table));
                put(object, property, value);
            }
        }
    }
    for (plane, found) in inventory.planes.iter().enumerate() {
        let object = Object::Plane(plane);
        // A value another master left would tell the first frame's
        // update of a part alone (KWin d04cc48dd1): none is told, the
        // whole is taken.
        if found.damage_clips {
            put(object, "FB_DAMAGE_CLIPS", Value::Number(0));
        }
        let Some(head) = head_of(&|head| head.primary == plane) else {
            put(object, "FB_ID", Value::Number(0));
            put(object, "CRTC_ID", Value::Number(0));
            continue;
        };
        let (width, height) = sizes.get(head).copied().unwrap_or_default();
        let (width, height) = (u64::from(width), u64::from(height));
        put(object, "FB_ID", Value::Framebuffer(head));
        put(object, "CRTC_ID", Value::Crtc(heads[head].crtc));
        for (property, value) in [
            ("SRC_X", 0),
            ("SRC_Y", 0),
            // In 16.16 fixed point.
            ("SRC_W", width << 16),
            ("SRC_H", height << 16),
            ("CRTC_X", 0),
            ("CRTC_Y", 0),
            ("CRTC_W", width),
            ("CRTC_H", height),
        ] {
            put(object, property, Value::Number(value));
        }
    }
    set
}

/// Whether a device takes a configuration only without its CRTCs' colour
/// steps: its test commit with them, `test(true)`, taken is `false`; where
/// it maps some head's colours (`mapping`) and that is refused, the same
/// without them, `test(false)`, taken is `true`. A monitor is never given
/// up for its colours.
///
/// # Errors
///
/// The refusal with the steps, where it maps none or the configuration is
/// refused either way: then refused for something else, its steps kept.
pub fn colours_refused<E>(
    mapping: bool,
    mut test: impl FnMut(bool) -> Result<(), E>,
) -> Result<bool, E> {
    match test(true) {
        Ok(()) => Ok(false),
        Err(error) if mapping => test(false).map(|()| true).map_err(|_| error),
        Err(error) => Err(error),
    }
}

/// The properties of a flip of the head at `head`, whose primary plane is
/// `primary`, to its newest framebuffer.
#[must_use]
pub fn flip(head: usize, primary: usize) -> Vec<Assignment> {
    vec![Assignment {
        object: Object::Plane(primary),
        property: "FB_ID",
        value: Value::Framebuffer(head),
    }]
}

/// What a `TEST_ONLY` commit asks before a client's buffer is first
/// flipped on the primary plane at `primary`: its framebuffer,
/// `framebuffer`, on the plane, the rest of the device as it is (wlroots
/// 99da6ccc, Mutter's `meta_onscreen_native_direct_scanout` testing the
/// same). The device that refuses it is asked no flip of it.
#[must_use]
pub fn tested(primary: usize, framebuffer: FramebufferNumber) -> Vec<Assignment> {
    vec![Assignment {
        object: Object::Plane(primary),
        property: "FB_ID",
        value: Value::Number(framebuffer),
    }]
}

/// The damage clips of a frame whose `changed` region -- in its
/// framebuffer's pixels, no transform between them -- is what changed
/// since the frame before it, on a framebuffer of `size`: each rectangle
/// cut to the framebuffer, which the kernel refuses a clip past
/// (`drm_atomic_plane_check`; wlroots 4339c37f), those cut to nothing left
/// out. None where nothing is left, and none where they cover the
/// framebuffer whole: no clip tells the whole, which is the property's
/// default, and a blob of none the kernel refuses (wlroots 83090de0). A
/// region's rectangles never overlap and are at most
/// [`MOST_RECTANGLES`](crate::scene::region::MOST_RECTANGLES), and so are
/// the clips. When output transforms come, the rectangles are mapped to the
/// framebuffer after they are cut (Mutter 73c65007d, Smithay 298ebc9a).
#[must_use]
pub fn damage_clips(changed: &Region, size: Size) -> Vec<DamageClip> {
    let (width, height) = (i64::from(size.width), i64::from(size.height));
    let narrowed = |edge: i64| i32::try_from(edge).unwrap_or(i32::MAX);
    let mut clips: Vec<DamageClip> = changed
        .rectangles()
        .iter()
        .filter_map(|rect| {
            let (left, top) = (i64::from(rect.x).max(0), i64::from(rect.y).max(0));
            let right = (i64::from(rect.x) + i64::from(rect.width)).min(width);
            let bottom = (i64::from(rect.y) + i64::from(rect.height)).min(height);
            (left < right && top < bottom).then(|| DamageClip {
                left: narrowed(left),
                top: narrowed(top),
                right: narrowed(right),
                bottom: narrowed(bottom),
            })
        })
        .collect();
    let covered: i64 = clips.iter().map(|clip| clip_area(*clip)).sum();
    if covered >= width * height {
        clips.clear();
    }
    clips
}

/// The pixels `clip` holds.
fn clip_area(clip: DamageClip) -> i64 {
    (i64::from(clip.right) - i64::from(clip.left)) * (i64::from(clip.bottom) - i64::from(clip.top))
}

/// The pixels a frame's update tells a display changed, on a framebuffer
/// of `size`: its `clips`' where it has any, the whole framebuffer where it
/// has none ([`damage_clips`]).
#[must_use]
pub fn told_changed(clips: &[DamageClip], size: Size) -> u64 {
    if clips.is_empty() {
        return u64::from(size.width) * u64::from(size.height);
    }
    clips
        .iter()
        .map(|clip| u64::try_from(clip_area(*clip)).unwrap_or_default())
        .sum()
}

/// The property of a frame's flip that tells the plane `primary` what of
/// its framebuffer changed: the blob `clips` of the frame's damage clips,
/// or nought for none -- the whole changed. Set on every flip of a plane
/// that has it ([`Plane::damage_clips`]), so that no frame's update is
/// read with another's clips.
#[must_use]
pub const fn damage(primary: usize, clips: Option<u64>) -> Assignment {
    Assignment {
        object: Object::Plane(primary),
        property: "FB_DAMAGE_CLIPS",
        value: Value::Number(match clips {
            Some(blob) => blob,
            None => 0,
        }),
    }
}

/// When a frame drawn for the vertical blank whose first pixel goes out at
/// `presentation_us` is committed, on a head refreshing every
/// `interval_us` with blanks of `vblank_us`, in microseconds of
/// `CLOCK_MONOTONIC`, where it is held: half a refresh before that blank's
/// latch, its start. The device takes a commit at the next latch; one
/// made after the latch before is taken at the frame's own, so that it is
/// never shown a refresh or more before the time it was drawn for, and
/// half a refresh on either side holds a wake-up of the session's loop
/// late or early by less (roadmap M22.358).
#[must_use]
pub const fn commit_point(presentation_us: i64, interval_us: i64, vblank_us: i64) -> i64 {
    presentation_us
        .saturating_sub(vblank_us)
        .saturating_sub(interval_us / 2)
}

/// Where a frame drawn by `now_us` for the blank at `presentation_us`, on a
/// head refreshing every `interval_us` with blanks of `vblank_us`, is held
/// until: its [`commit_point`] where the latch before that blank's is
/// still to come -- committed now, it would be taken there, a refresh or
/// more early --; none where it has come ([`goes_next`]), and the frame is
/// committed at once, taken at its own blank's latch or, drawn too late for that, at
/// the next. Mutter's KMS thread defers an update likewise only where its
/// target is after the blank its deadline expects
/// (`meta_kms_crtc_target_is_after_expected`).
#[must_use]
pub const fn hold_point(
    presentation_us: i64,
    now_us: i64,
    interval_us: i64,
    vblank_us: i64,
) -> Option<i64> {
    if goes_next(
        presentation_us.saturating_sub(vblank_us),
        now_us,
        interval_us,
    ) {
        None
    } else {
        Some(commit_point(presentation_us, interval_us, vblank_us))
    }
}

/// Whether a commit made at `now_us` on a head refreshing every
/// `interval_us` is taken at the latch at `latch_us`: once the latch
/// before it has come, it is the next -- one made at that latch's very
/// time is late for it. A frame held for the blank of
/// that latch goes there then, and a move of its head's cursor plane goes
/// with it rather than alone, the CRTC taking one commit a blank.
#[must_use]
pub const fn goes_next(latch_us: i64, now_us: i64, interval_us: i64) -> bool {
    now_us >= latch_us.saturating_sub(interval_us)
}

/// The vertical blank nearest `presentation_us` of a head whose last
/// blank's first pixel went out at `blank_us`, refreshing every
/// `interval_us`: the blank a frame drawn for `presentation_us` is shown
/// at. Its frame clock foretells that time from the last flip, which may
/// lie minutes back after an idle while, the display's crystal drifting
/// from the system's clock meanwhile; the CRTC's own last blank
/// (`DRM_IOCTL_CRTC_GET_SEQUENCE`) puts it back on the display's grid, as
/// Mutter reads the last blank again where its own is older than a
/// refresh (`meta_kms_crtc_determine_deadline`) and finds the nearest
/// boundary to a target (`meta_kms_crtc_target_is_after_expected`).
#[must_use]
pub const fn blank_nearest(presentation_us: i64, blank_us: i64, interval_us: i64) -> i64 {
    let interval_us = if interval_us > 0 { interval_us } else { 1 };
    let refreshes = presentation_us
        .saturating_sub(blank_us)
        .saturating_add(interval_us / 2)
        .div_euclid(interval_us);
    blank_us.saturating_add(refreshes.saturating_mul(interval_us))
}

/// The head's own last vertical blank, its last flip's time `last_us`,
/// where that is at most a refresh of `interval_us` before `now_us`: a
/// grid fresh enough to put a frame's blank on without asking the kernel.
/// None where it is older, or no frame was shown.
#[must_use]
pub const fn recent_blank(last_us: Option<i64>, now_us: i64, interval_us: i64) -> Option<i64> {
    match last_us {
        Some(last_us) if now_us.saturating_sub(last_us) <= interval_us => Some(last_us),
        _ => None,
    }
}

/// Whether a frame held for its blank, to be committed at `at_us`, is
/// committed at `now_us`: once its point has come, and not while its
/// head's cursor plane waits for its own commit's flip -- the CRTC takes
/// one commit at a blank --, after which it is.
#[must_use]
pub const fn held_due(at_us: i64, now_us: i64, plane_flipping: bool) -> bool {
    at_us <= now_us && !plane_flipping
}

/// The number a framebuffer is known by in the commits: its ID.
pub type FramebufferNumber = u64;

/// The value `value` is set to, as the kernel takes it: a number as it
/// is; the ID of the CRTC at its place among `crtcs`; the blob of the mode
/// or of a colour table of the head at its place among `blobs`, nought for
/// a head without one; and for a head's framebuffer, of `framebuffers` --
/// each head's flipping one and the one it shows --, the flipping one,
/// which shows next, else the one shown, else nought.
#[must_use]
pub fn resolve(
    value: Value,
    crtcs: &[u64],
    blobs: &[Blobs],
    framebuffers: &[(Option<FramebufferNumber>, Option<FramebufferNumber>)],
) -> u64 {
    let blob = |head: usize, of: fn(&Blobs) -> u64| blobs.get(head).map_or_default(of);
    match value {
        Value::Number(number) => number,
        Value::Crtc(crtc) => crtcs.get(crtc).copied().unwrap_or_default(),
        Value::Mode(head) => blob(head, |blobs| blobs.mode),
        Value::Colour(head, Table::Degamma) => blob(head, |blobs| blobs.degamma),
        Value::Colour(head, Table::Matrix) => blob(head, |blobs| blobs.matrix),
        Value::Colour(head, Table::Gamma) => blob(head, |blobs| blobs.gamma),
        Value::Framebuffer(head) => framebuffers
            .get(head)
            .and_then(|&(flipping, shown)| flipping.or(shown))
            .unwrap_or_default(),
    }
}

/// What becomes of a head the plan shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carried {
    /// It goes on being the head shown at this place: the same monitor on
    /// the same connector and CRTC, in the same mode, its surface, its
    /// picture and its serial kept.
    Kept(usize),
    /// It is new, under this serial.
    New(u64),
}

/// Each head of `planned` -- a head and its mode -- carried over from
/// `shown`: kept where one shown is it, each shown one kept at most once;
/// new otherwise, numbered on from `last`. And the last serial given.
#[must_use]
pub fn carry<M: PartialEq>(
    shown: &[(&Head, &M)],
    planned: &[(&Head, &M)],
    last: u64,
) -> (Vec<Carried>, u64) {
    let mut taken = vec![false; shown.len()];
    let mut serial = last;
    let mut carried = Vec::new();
    for &(head, mode) in planned {
        let same = shown.iter().enumerate().position(|(index, &(was, its))| {
            !taken[index]
                && was.connector == head.connector
                && was.crtc == head.crtc
                && its == mode
                && was.identity == head.identity
        });
        carried.push(if let Some(index) = same {
            taken[index] = true;
            Carried::Kept(index)
        } else {
            serial += 1;
            Carried::New(serial)
        });
    }
    (carried, serial)
}

/// Whether `planned` -- each head and its mode -- is what is shown, head
/// for head in the same order: nothing to set anew.
#[must_use]
pub fn unchanged<M: PartialEq>(shown: &[(&Head, &M)], planned: &[(&Head, &M)]) -> bool {
    shown.len() == planned.len()
        && shown
            .iter()
            .zip(planned)
            .all(|((was, its), (head, mode))| was == head && its == mode)
}

/// How many of the first `count` heads a device takes, and those given up,
/// each by its place with its refusal: `test` is asked for the first `n`,
/// `n` from `count` down -- the last head given up at each refusal, the
/// primary never --, until it takes them. A refusal `ends` says is no
/// answer to the configuration -- the session is away -- and ends the
/// asking, as does a refusal of the primary alone.
///
/// # Errors
///
/// The refusal that ended the asking.
pub fn fit<E>(
    count: usize,
    mut test: impl FnMut(usize) -> Result<(), E>,
    ends: impl Fn(&E) -> bool,
) -> Result<(usize, Vec<(usize, E)>), E> {
    let mut shown = count;
    let mut given_up = Vec::new();
    loop {
        match test(shown) {
            Ok(()) => return Ok((shown, given_up)),
            Err(error) if shown > 1 && !ends(&error) => {
                shown -= 1;
                given_up.push((shown, error));
            }
            Err(error) => return Err(error),
        }
    }
}

/// The head whose flip is the commit numbered `number`, of the heads'
/// commits waiting for theirs, each by its place; none where it is no
/// head's -- one given up, or set anew since.
#[must_use]
pub fn flipped(waiting: &[Option<u64>], number: u64) -> Option<usize> {
    waiting.iter().position(|&each| each == Some(number))
}

/// What the session learns of `connector`'s monitor shown as `planned` in
/// a mode of `size` timed as `timing`, the head numbered `serial`: its
/// name, what it is for a person -- `Built-in display` for a panel, its
/// EDID's name otherwise --, its maker and model by the EDID -- the
/// product's number where it names none, the connector's name and
/// `Unknown` without one --, its size, mode and scale; the device that
/// draws it the screen's to say.
#[must_use]
pub fn describe(
    connector: &Connector,
    planned: &Head,
    size: (u16, u16),
    timing: &crate::timing::Timing,
    serial: u64,
) -> crate::session::Head {
    let edid = connector.edid.as_ref();
    let model = edid
        .and_then(Edid::product_name)
        .or_else(|| edid.map(|edid| format!("0x{:04x}", edid.product())))
        .unwrap_or_else(|| connector.name.clone());
    let description = if connector.built_in {
        String::from("Built-in display")
    } else {
        model.clone()
    };
    crate::session::Head {
        name: connector.name.clone(),
        description,
        make: edid.map_or_else(|| String::from("Unknown"), Edid::manufacturer),
        model,
        size_millimetres: size_millimetres(connector),
        size: atomos_graphics::Size {
            width: u32::from(size.0),
            height: u32::from(size.1),
        },
        refresh_millihertz: timing.refresh_millihertz(),
        vblank_duration_us: timing.vblank_duration_us(),
        scale: planned.scale,
        serial,
        crtc: u32::try_from(planned.crtc).unwrap_or(u32::MAX),
        device: None,
    }
}

/// The head `was`, kept on `connector`, described anew by `described` from
/// its number: another monitor plugged into the same connector may have
/// brought another mode or another scale. Its line ([`introduction`]) is
/// said again into `said` where what it says changed, so that what a
/// person's monitor is shown at is said whenever it changes.
pub fn kept(
    said: &mut Vec<Said>,
    was: &crate::session::Head,
    connector: &Connector,
    described: impl FnOnce(u64) -> crate::session::Head,
) -> crate::session::Head {
    let now = described(was.serial);
    let line = introduction(&now, connector.built_in);
    if line != introduction(was, connector.built_in) {
        said.push(crate::journal::monitor_shown(line));
    }
    now
}

/// The line said of a monitor that comes to be shown, `head`, a built-in
/// panel where `built_in` says so: its name, maker and model, mode and
/// scale.
#[must_use]
pub fn introduction(head: &crate::session::Head, built_in: bool) -> String {
    format!(
        "{}: {}{} {}, {}x{} at {}.{:03} Hz, scale {}",
        head.name,
        if built_in { "built-in display, " } else { "" },
        head.make,
        head.model,
        head.size.width,
        head.size.height,
        head.refresh_millihertz / 1000,
        head.refresh_millihertz % 1000,
        head.scale
    )
}

#[cfg(test)]
mod tests {
    use atomos_display_scale::Scale;
    use atomos_graphics::{Rect, Size};
    use atomos_hardware::edid::{Edid, HEADER, read};
    use atomos_journal::Priority;
    use atomos_monitor::Candidate;
    use atomos_syscall::drm::DamageClip;
    use proptest::prelude::{any, prop, prop_assert, prop_assert_eq, proptest};

    use super::{
        Assignment, Blobs, Carried, Connector, Crtc, Inventory, Object, Plane, PlaneKind, Table,
        Unshown, Value, blank_nearest, can, carry, colours_refused, commit_point, damage,
        damage_clips, describe, fit, flip, flipped, goes_next, held_due, hold_point, introduction,
        kept, link_failed, match_crtcs, modeset, plan, recent_blank, resolve, size_millimetres,
        tested, told_changed, unchanged,
    };
    use crate::frame_clock::interval_of;
    use crate::kms::colour::{self, Step};
    use crate::kms::cursor::plan::latch_after;
    use crate::scene::region::{MOST_RECTANGLES, Region};

    /// A monitor's EDID, read: made by `manufacturer` (three capitals), its
    /// product `product` and serial number `serial`, its screen
    /// `centimetres` across and down, and in its first descriptors a
    /// display descriptor of each tag and text of `texts` -- `0xfc` its
    /// name, `0xff` its serial number as text, twelve characters at most.
    fn edid(
        manufacturer: [u8; 3],
        product: u16,
        serial: u32,
        centimetres: (u8, u8),
        texts: &[(u8, &str)],
    ) -> Edid {
        let mut block = [0_u8; 128];
        block[..8].copy_from_slice(&HEADER);
        // The letters' five bits each: `A` is 1.
        let [first, second, third] = manufacturer.map(|letter| u16::from(letter - b'A' + 1));
        block[8..10].copy_from_slice(&((first << 10) | (second << 5) | third).to_be_bytes());
        block[10..12].copy_from_slice(&product.to_le_bytes());
        block[12..16].copy_from_slice(&serial.to_le_bytes());
        // Structure 1.4.
        block[18..20].copy_from_slice(&[1, 4]);
        (block[21], block[22]) = centimetres;
        for (at, &(tag, text)) in texts.iter().enumerate() {
            let descriptor = &mut block[54 + 18 * at..72 + 18 * at];
            descriptor[3] = tag;
            descriptor[5..].fill(b' ');
            descriptor[5..5 + text.len()].copy_from_slice(text.as_bytes());
            descriptor[5 + text.len()] = b'\n';
        }
        let total = block[..127]
            .iter()
            .fold(0_u8, |total, &byte| total.wrapping_add(byte));
        block[127] = 0_u8.wrapping_sub(total);
        read(&block).expect("an EDID")
    }

    #[test]
    fn a_frame_is_committed_half_a_refresh_before_its_blank_s_latch() {
        // The test laptop's panel: 60.038 Hz, a blank of 0.67 ms.
        let interval = interval_of(60_038);
        assert_eq!(
            commit_point(1_000_000, interval, 670),
            1_000_000 - 670 - 8328
        );
        // A head that says no blank: half a refresh before the blank.
        assert_eq!(commit_point(1_000_000, 16_667, 0), 1_000_000 - 8333);
    }

    #[test]
    fn a_frame_s_blank_is_the_display_s_blank_nearest_the_time_it_was_drawn_for() {
        // Technique: boundary values around half a refresh either side,
        // a grid foretold after or before the display's, and a blank long
        // back; oracle: the boundary of the display's grid nearest.
        let interval = 16_667;
        let blank = 1_000_000;
        for (presentation, nearest) in [
            (blank + 10 * interval, blank + 10 * interval),
            (blank + 10 * interval + 3000, blank + 10 * interval),
            (blank + 10 * interval - 3000, blank + 10 * interval),
            (
                blank + 10 * interval + interval / 2 - 1,
                blank + 10 * interval,
            ),
            (
                blank + 10 * interval + interval / 2 + 1,
                blank + 11 * interval,
            ),
            (blank + 10 * interval - interval / 2, blank + 10 * interval),
            (
                blank + 10 * interval - interval / 2 - 1,
                blank + 9 * interval,
            ),
            (blank - 2 * interval + 5, blank - 2 * interval),
            (blank + 3_600 * interval + 4000, blank + 3_600 * interval),
        ] {
            assert_eq!(
                blank_nearest(presentation, blank, interval),
                nearest,
                "{presentation}"
            );
        }
        // A rate of nought is no division by it.
        assert_eq!(blank_nearest(7, 3, 0), 7);
    }

    #[test]
    fn a_frame_held_waits_for_its_point_and_for_the_plane_s_flip() {
        // Technique: decision table over the point and the cursor plane's
        // commit.
        for (now, plane_flipping, due) in [
            (999, false, false),
            (1000, false, true),
            (1500, false, true),
            (1500, true, false),
            (999, true, false),
        ] {
            assert_eq!(
                held_due(1000, now, plane_flipping),
                due,
                "at {now}, plane flipping {plane_flipping}"
            );
        }
    }

    #[test]
    fn a_head_s_own_blank_is_taken_where_it_is_a_refresh_old_at_most() {
        // Technique: boundary values of the last flip's age, at 60 Hz.
        let (interval, now) = (16_667, 1_000_000);
        for (last, taken) in [
            (None, None),
            (Some(now), Some(now)),
            (Some(now - interval), Some(now - interval)),
            (Some(now - interval - 1), None),
            (Some(now - 60 * interval), None),
        ] {
            assert_eq!(recent_blank(last, now, interval), taken, "{last:?}");
        }
    }

    #[test]
    fn a_frame_is_held_only_where_the_latch_before_its_blank_s_is_to_come() {
        // Technique: boundary values around the latch before the frame's
        // blank's, at 60 Hz with a blank of 500 us.
        let (interval, vblank, presentation) = (16_667, 500, 1_000_000);
        let latch_before = presentation - vblank - interval;
        let point = commit_point(presentation, interval, vblank);
        for (now, held) in [
            (latch_before - 2 * interval, Some(point)),
            (latch_before - 1, Some(point)),
            (latch_before, None),
            (latch_before + 1, None),
            (point, None),
            (presentation - vblank, None),
            (presentation + interval, None),
        ] {
            assert_eq!(
                hold_point(presentation, now, interval, vblank),
                held,
                "{now}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// A frame drawn at any time before or after its blank, committed
        /// at once or at the point it is held until, is taken at its own
        /// blank's latch or a later one -- never before it -- and, drawn
        /// before its own blank's latch, at that one.
        #[test]
        fn a_frame_held_or_committed_at_once_is_never_taken_before_its_blank(
            rate in prop::sample::select(vec![50_000_u32, 60_000, 60_038, 120_000, 144_000, 240_000]),
            blank in 0_i64..1_000_000_000_000,
            ahead in 1_i64..6,
            vblank_share in 0_i64..400,
            drawn_share in 0_i64..7000,
        ) {
            let interval = interval_of(rate);
            let vblank = interval * vblank_share / 1000;
            let presentation = blank + ahead * interval;
            let now = blank + interval * drawn_share / 1000;
            let committed = hold_point(presentation, now, interval, vblank).unwrap_or(now);
            let taken = latch_after(committed, blank, interval, vblank);
            prop_assert!(taken >= presentation - vblank);
            if now < presentation - vblank {
                prop_assert_eq!(taken, presentation - vblank);
            }
        }

        /// A commit made before a latch is taken there exactly where the
        /// latch before it has passed ([`goes_next`]), as the cursor
        /// plane reckons the latch ([`latch_after`]): a frame held for
        /// that latch's blank and a move of its plane go at the same one.
        #[test]
        fn a_commit_goes_at_a_latch_once_the_one_before_has_passed(
            rate in prop::sample::select(vec![50_000_u32, 60_000, 60_038, 75_000, 120_000, 144_000, 165_000, 240_000]),
            blank in 0_i64..1_000_000_000_000,
            ahead in 1_i64..6,
            vblank_share in 0_i64..400,
            now_share in 0_i64..6000,
        ) {
            let interval = interval_of(rate);
            let vblank = interval * vblank_share / 1000;
            let latch = blank + ahead * interval - vblank;
            let now = (blank + interval * now_share / 1000).min(latch - 1);
            prop_assert_eq!(
                goes_next(latch, now, interval),
                latch_after(now, blank, interval, vblank) == latch,
                "{} {} {}", latch, now, interval
            );
        }

        /// A frame committed at its point -- or a wake-up of the loop up
        /// to half a refresh early or late -- is taken at the latch of the
        /// blank it was drawn for, however many refreshes ahead that is:
        /// never at one before, never at one after (roadmap M22.358). The
        /// latch is the cursor plane's own reckoning of it
        /// ([`latch_after`]): one rule for both commits.
        #[test]
        fn a_frame_committed_near_its_point_is_latched_at_its_blank(
            rate in prop::sample::select(vec![50_000_u32, 60_000, 60_038, 75_000, 120_000, 144_000, 165_000, 240_000]),
            blank in 0_i64..1_000_000_000_000,
            ahead in 1_i64..6,
            vblank_share in 0_i64..400,
            off_share in -999_i64..1000,
        ) {
            let interval = interval_of(rate);
            let vblank = interval * vblank_share / 1000;
            let presentation = blank + ahead * interval;
            let point = commit_point(presentation, interval, vblank);
            let off = (interval / 2 - 1) * off_share / 1000;
            prop_assert_eq!(
                latch_after(point + off, blank, interval, vblank),
                presentation - vblank
            );
        }
    }

    fn mode(width: u16, height: u16, preferred: bool) -> Candidate {
        Candidate {
            size: (width, height),
            refresh_millihertz: 60_000,
            preferred,
            interlaced: false,
        }
    }

    fn connector(name: &str, built_in: bool, crtcs: u32) -> Connector {
        Connector {
            name: name.to_owned(),
            built_in,
            connected: true,
            size_millimetres: (0, 0),
            edid: None,
            modes: vec![mode(1280, 720, false), mode(1920, 1080, true)],
            crtcs,
            current: None,
            link_status: None,
        }
    }

    fn plane(kind: PlaneKind, crtcs: u32) -> Plane {
        Plane {
            kind,
            crtcs,
            scans_renderer_format: true,
            current: None,
            damage_clips: false,
        }
    }

    /// A laptop's device: three CRTCs, each with its primary and cursor
    /// plane, an eDP panel and two external connectors, the panel listed
    /// last.
    fn laptop() -> Inventory {
        let crtc = Crtc {
            variable_refresh: true,
            colour: None,
            colour_properties: [false; 3],
        };
        let mut planes = Vec::new();
        for index in 0..3 {
            planes.push(plane(PlaneKind::Primary, 1 << index));
            planes.push(plane(PlaneKind::Overlay, 1 << index));
            planes.push(plane(PlaneKind::Cursor, 1 << index));
        }
        let mut hdmi = connector("HDMI-A-1", false, 0b111);
        hdmi.connected = false;
        Inventory {
            crtcs: vec![crtc; 3],
            connectors: vec![
                hdmi,
                connector("DP-1", false, 0b111),
                connector("eDP-1", true, 0b111),
            ],
            planes,
        }
    }

    #[test]
    fn the_built_in_panel_is_the_first_head_and_the_external_monitor_the_second() {
        let (heads, unshown) = plan(&laptop());
        assert_eq!(unshown, []);
        let shown: Vec<(&str, usize, usize, Option<usize>, usize)> = heads
            .iter()
            .map(|head| {
                (
                    head.identity.connector.as_str(),
                    head.crtc,
                    head.primary,
                    head.cursor,
                    head.mode,
                )
            })
            .collect();
        // Each on the first free CRTC, with that CRTC's primary and cursor
        // planes, in its preferred mode.
        assert_eq!(
            shown,
            [("eDP-1", 0, 0, Some(2), 1), ("DP-1", 1, 3, Some(5), 1)]
        );
    }

    #[test]
    fn a_monitor_keeps_the_crtc_and_plane_it_is_shown_by() {
        let mut inventory = laptop();
        inventory.connectors[2].current = Some(2);
        inventory.planes[6].current = Some(2);
        let (heads, _) = plan(&inventory);
        assert_eq!((heads[0].crtc, heads[0].primary), (2, 6));
        assert_eq!(heads[1].crtc, 0);
    }

    #[test]
    fn a_monitor_that_can_only_be_on_one_crtc_gets_it_from_one_that_can_move() {
        // The panel is first and could take CRTC 0, which is all the
        // external one can be on: the matching moves the panel to CRTC 1.
        let mut inventory = laptop();
        inventory.connectors[1].crtcs = 0b001;
        inventory.connectors[2].crtcs = 0b011;
        let (heads, unshown) = plan(&inventory);
        assert_eq!(unshown, []);
        let crtcs: Vec<(String, usize)> = heads
            .iter()
            .map(|head| (head.identity.connector.clone(), head.crtc))
            .collect();
        assert_eq!(
            crtcs,
            [(String::from("eDP-1"), 1), (String::from("DP-1"), 0)]
        );
    }

    #[test]
    fn what_cannot_be_shown_is_said_with_why() {
        let mut inventory = laptop();
        // One CRTC for three monitors; one monitor of no modes.
        inventory.crtcs.truncate(1);
        inventory.connectors[0].connected = true;
        inventory.connectors[0].modes.clear();
        let (heads, unshown) = plan(&inventory);
        assert_eq!(heads.len(), 1);
        assert_eq!(
            unshown,
            [
                Unshown::NoMode(String::from("HDMI-A-1")),
                Unshown::NoCrtc(String::from("DP-1")),
            ]
        );
        // A CRTC whose primary plane cannot scan the renderer's format.
        let mut inventory = laptop();
        inventory.planes[0].scans_renderer_format = false;
        let (heads, unshown) = plan(&inventory);
        assert_eq!(heads.len(), 1);
        assert_eq!(unshown, [Unshown::NoPlane(String::from("eDP-1"))]);
        let said: Vec<String> = [
            Unshown::NoMode(String::from("A")),
            Unshown::NoCrtc(String::from("B")),
            Unshown::NoPlane(String::from("C")),
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "A is connected but lists no mode",
                "B is connected but no free CRTC drives it",
                "C has no free primary plane that scans XRGB8888",
            ]
        );
    }

    #[test]
    fn without_a_panel_the_first_monitor_is_the_primary_and_a_cursor_plane_may_lack() {
        let mut inventory = laptop();
        inventory.connectors.truncate(2);
        inventory.connectors[0].connected = true;
        inventory
            .planes
            .retain(|plane| plane.kind != PlaneKind::Cursor);
        let (heads, _) = plan(&inventory);
        let names: Vec<&str> = heads
            .iter()
            .map(|head| head.identity.connector.as_str())
            .collect();
        assert_eq!(names, ["HDMI-A-1", "DP-1"]);
        assert!(heads.iter().all(|head| head.cursor.is_none()));
        assert_eq!(plan(&Inventory::default()), (Vec::new(), Vec::new()));
    }

    #[test]
    fn the_scale_is_chosen_from_the_kernel_s_size_or_else_the_edid_s() {
        let mut inventory = laptop();
        let panel = &mut inventory.connectors[2];
        panel.size_millimetres = (309, 174);
        let (heads, _) = plan(&inventory);
        assert_eq!(heads[0].scale.to_string(), "1.2");
        // The kernel's size, quirks applied, comes before the EDID's.
        inventory.connectors[2].edid = Some(edid(*b"BOE", 1, 2, (34, 19), &[]));
        let (heads, _) = plan(&inventory);
        assert_eq!(heads[0].scale.to_string(), "1.2");
        assert_eq!(heads[0].identity.manufacturer.as_deref(), Some("BOE"));
        assert_eq!(size_millimetres(&inventory.connectors[2]), (309, 174));
        // The EDID's where the kernel says none.
        inventory.connectors[2].size_millimetres = (0, 174);
        let (heads, _) = plan(&inventory);
        assert_eq!(heads[0].scale, Scale::ONE);
        assert_eq!(size_millimetres(&inventory.connectors[2]), (340, 190));
        inventory.connectors[2].edid = None;
        assert_eq!(size_millimetres(&inventory.connectors[2]), (0, 0));
    }

    #[test]
    fn a_mode_set_names_every_object_and_turns_off_what_no_head_shows() {
        let inventory = laptop();
        let (heads, _) = plan(&inventory);
        let set = modeset(&inventory, &heads, &[(1920, 1080), (1920, 1080)]);
        let of = |object| -> Vec<(&str, Value)> {
            set.iter()
                .filter(|assignment| assignment.object == object)
                .map(|assignment| (assignment.property, assignment.value))
                .collect()
        };
        assert_eq!(of(Object::Connector(0)), [("CRTC_ID", Value::Number(0))]);
        assert_eq!(of(Object::Connector(1)), [("CRTC_ID", Value::Crtc(1))]);
        assert_eq!(of(Object::Connector(2)), [("CRTC_ID", Value::Crtc(0))]);
        assert_eq!(
            of(Object::Crtc(0)),
            [
                ("MODE_ID", Value::Mode(0)),
                ("ACTIVE", Value::Number(1)),
                ("VRR_ENABLED", Value::Number(0)),
            ]
        );
        assert_eq!(
            of(Object::Crtc(2)),
            [
                ("MODE_ID", Value::Number(0)),
                ("ACTIVE", Value::Number(0)),
                ("VRR_ENABLED", Value::Number(0)),
            ]
        );
        assert_eq!(
            of(Object::Plane(3)),
            [
                ("FB_ID", Value::Framebuffer(1)),
                ("CRTC_ID", Value::Crtc(1)),
                ("SRC_X", Value::Number(0)),
                ("SRC_Y", Value::Number(0)),
                ("SRC_W", Value::Number(1920 << 16)),
                ("SRC_H", Value::Number(1080 << 16)),
                ("CRTC_X", Value::Number(0)),
                ("CRTC_Y", Value::Number(0)),
                ("CRTC_W", Value::Number(1920)),
                ("CRTC_H", Value::Number(1080)),
            ]
        );
        // The cursor and overlay planes, and the third CRTC's, are off.
        for plane in [1, 2, 5, 6, 7, 8] {
            assert_eq!(
                of(Object::Plane(plane)),
                [("FB_ID", Value::Number(0)), ("CRTC_ID", Value::Number(0))],
                "{plane}"
            );
        }
        // A CRTC without variable refresh is not told of it.
        let mut fixed = inventory.clone();
        fixed.crtcs[0].variable_refresh = false;
        let set = modeset(&fixed, &heads, &[(1920, 1080), (1920, 1080)]);
        assert!(!set.iter().any(|assignment| {
            assignment.object == Object::Crtc(0) && assignment.property == "VRR_ENABLED"
        }));
    }

    /// Verifies: REQ-DISPLAY-13. Technique: partition. Oracle: specification.
    /// The CRTC's colour pipeline set to its head's step, or off. (the kernel's
    /// colour management properties: a blob, or nought for none).
    #[test]
    fn a_mode_set_maps_a_panel_s_colours_on_its_crtc_and_turns_off_every_other_pipeline() {
        let mut inventory = laptop();
        let pipeline = colour::Pipeline {
            degamma: 33,
            gamma: 1024,
        };
        for crtc in &mut inventory.crtcs {
            crtc.colour = Some(pipeline);
            crtc.colour_properties = [true; 3];
        }
        let path = format!(
            "{}/../../fuzz/corpus/read_edid/hp-elitebook-650-g10-panel.edid",
            env!("CARGO_MANIFEST_DIR")
        );
        let bytes = std::fs::read(path).expect("the laptop's EDID");
        inventory.connectors[2].edid = read(&bytes).ok();
        let (heads, _) = plan(&inventory);
        assert!(matches!(
            heads[0].colour,
            Step::Mapped { by: colour::By::Crtc(set), .. } if set == pipeline
        ));
        assert_eq!(heads[1].colour, Step::Unmapped(colour::Unmapped::NoEdid));
        let set = modeset(&inventory, &heads, &[(1920, 1080), (1920, 1080)]);
        let colours = |crtc| -> Vec<(&str, Value)> {
            set.iter()
                .filter(|assignment| {
                    assignment.object == Object::Crtc(crtc)
                        && ["DEGAMMA_LUT", "CTM", "GAMMA_LUT"].contains(&assignment.property)
                })
                .map(|assignment| (assignment.property, assignment.value))
                .collect()
        };
        assert_eq!(
            colours(0),
            [
                ("DEGAMMA_LUT", Value::Colour(0, Table::Degamma)),
                ("CTM", Value::Colour(0, Table::Matrix)),
                ("GAMMA_LUT", Value::Colour(0, Table::Gamma)),
            ]
        );
        for crtc in [1, 2] {
            assert_eq!(
                colours(crtc),
                [
                    ("DEGAMMA_LUT", Value::Number(0)),
                    ("CTM", Value::Number(0)),
                    ("GAMMA_LUT", Value::Number(0)),
                ],
                "{crtc}"
            );
        }
        // A CRTC with a part of the pipeline has that part set off; one
        // with none is told of none.
        inventory.crtcs[1].colour = None;
        inventory.crtcs[1].colour_properties = [false, true, true];
        inventory.crtcs[2].colour = None;
        inventory.crtcs[2].colour_properties = [false; 3];
        let set = modeset(&inventory, &heads, &[(1920, 1080), (1920, 1080)]);
        let colours = |crtc| -> Vec<(&str, Value)> {
            set.iter()
                .filter(|assignment| {
                    assignment.object == Object::Crtc(crtc)
                        && colour::PROPERTIES.contains(&assignment.property)
                })
                .map(|assignment| (assignment.property, assignment.value))
                .collect()
        };
        assert_eq!(
            colours(1),
            [("CTM", Value::Number(0)), ("GAMMA_LUT", Value::Number(0))]
        );
        assert_eq!(colours(2), []);
    }

    /// Verifies: REQ-DISPLAY-13. Technique: decision-table. Oracle: specification.
    /// A monitor is never given up for its colours.
    #[test]
    fn colours_are_refused_only_where_the_configuration_is_taken_without_them() {
        let asked = &std::cell::RefCell::new(Vec::new());
        let answer = |with_ok: bool, without_ok: bool| {
            move |with: bool| {
                asked.borrow_mut().push(with);
                if (with && with_ok) || (!with && without_ok) {
                    Ok(())
                } else {
                    Err(())
                }
            }
        };
        // Nothing mapped: asked once, its refusal the configuration's.
        assert_eq!(colours_refused(false, answer(true, true)), Ok(false));
        assert_eq!(colours_refused(false, answer(false, true)), Err(()));
        assert_eq!(*asked.borrow(), [true, true]);
        asked.borrow_mut().clear();
        assert_eq!(colours_refused(true, answer(true, true)), Ok(false));
        assert_eq!(colours_refused(true, answer(false, true)), Ok(true));
        assert_eq!(colours_refused(true, answer(false, false)), Err(()));
        assert_eq!(*asked.borrow(), [true, true, false, true, false]);
    }

    #[test]
    fn a_failed_link_is_trained_anew_by_a_mode_set() {
        let mut inventory = laptop();
        let (heads, _) = plan(&inventory);
        assert!(!link_failed(&inventory, &heads));
        inventory.connectors[1].link_status = Some(true);
        inventory.connectors[2].link_status = Some(false);
        assert!(link_failed(&inventory, &heads));
        let set = modeset(&inventory, &heads, &[(1920, 1080), (1920, 1080)]);
        let links: Vec<(Object, Value)> = set
            .iter()
            .filter(|assignment| assignment.property == "link-status")
            .map(|assignment| (assignment.object, assignment.value))
            .collect();
        assert_eq!(
            links,
            [
                (Object::Connector(1), Value::Number(0)),
                (Object::Connector(2), Value::Number(0)),
            ]
        );
        // A connector no head shows is not trained.
        inventory.connectors[0].link_status = Some(true);
        let set = modeset(&inventory, &heads, &[(1920, 1080), (1920, 1080)]);
        assert!(!set.iter().any(|assignment| {
            assignment.object == Object::Connector(0) && assignment.property == "link-status"
        }));
    }

    #[test]
    fn a_mode_set_tells_every_plane_with_damage_clips_none() {
        let mut inventory = laptop();
        let (heads, _) = plan(&inventory);
        // The first CRTC's primary and the second's cursor plane have it.
        inventory.planes[0].damage_clips = true;
        inventory.planes[4].damage_clips = true;
        let set = modeset(&inventory, &heads, &[(1920, 1080), (1920, 1080)]);
        let told: Vec<(Object, Value)> = set
            .iter()
            .filter(|assignment| assignment.property == "FB_DAMAGE_CLIPS")
            .map(|assignment| (assignment.object, assignment.value))
            .collect();
        assert_eq!(
            told,
            [
                (Object::Plane(0), Value::Number(0)),
                (Object::Plane(4), Value::Number(0)),
            ]
        );
    }

    /// A region of `rects`, as the scene keeps a frame's changes.
    fn region_of(rects: &[Rect]) -> Region {
        let mut region = Region::new();
        for rect in rects {
            region.add(*rect);
        }
        region
    }

    /// A clip of the edges `left`, `top`, `right` and `bottom`.
    const fn clip(left: i32, top: i32, right: i32, bottom: i32) -> DamageClip {
        DamageClip {
            left,
            top,
            right,
            bottom,
        }
    }

    #[test]
    fn a_frame_s_changes_are_its_damage_clips_cut_to_its_framebuffer() {
        // Technique: equivalence partitions of a change against the
        // framebuffer -- none, inside, across each edge, outside, past
        // i32's end, the whole -- and the boundary of the whole.
        let size = Size {
            width: 1920,
            height: 1080,
        };
        let rect = |x, y, width, height| Rect {
            x,
            y,
            width,
            height,
        };
        assert_eq!(damage_clips(&Region::new(), size), []);
        assert_eq!(
            damage_clips(&region_of(&[rect(10, 20, 30, 40)]), size),
            [clip(10, 20, 40, 60)]
        );
        // Across the left and top edges, and the right and bottom ones.
        assert_eq!(
            damage_clips(&region_of(&[rect(-5, -6, 10, 10)]), size),
            [clip(0, 0, 5, 4)]
        );
        assert_eq!(
            damage_clips(&region_of(&[rect(1910, 1075, 20, 20)]), size),
            [clip(1910, 1075, 1920, 1080)]
        );
        // Wholly outside: nothing is left, so no clip.
        assert_eq!(
            damage_clips(&region_of(&[rect(1920, 0, 5, 5), rect(-9, 0, 9, 9)]), size),
            []
        );
        // Past i32's end, held to the framebuffer.
        assert_eq!(
            damage_clips(&region_of(&[rect(1900, 0, u32::MAX, 1)]), size),
            [clip(1900, 0, 1920, 1)]
        );
        // The whole -- in one rectangle or in two -- is told by none.
        assert_eq!(
            damage_clips(&region_of(&[rect(0, 0, 1920, 1080)]), size),
            []
        );
        assert_eq!(
            damage_clips(
                &region_of(&[rect(0, 0, 1920, 540), rect(0, 540, 1920, 540)]),
                size
            ),
            []
        );
        // A pixel short of the whole is told.
        assert_eq!(
            damage_clips(&region_of(&[rect(0, 0, 1920, 1079)]), size),
            [clip(0, 0, 1920, 1079)]
        );
    }

    #[test]
    fn a_client_s_buffer_is_tested_on_its_head_s_primary_plane_alone() {
        assert_eq!(
            tested(4, 701),
            [Assignment {
                object: Object::Plane(4),
                property: "FB_ID",
                value: Value::Number(701),
            }]
        );
    }

    #[test]
    fn a_flip_tells_the_clips_blob_or_none() {
        assert_eq!(
            damage(3, Some(77)),
            Assignment {
                object: Object::Plane(3),
                property: "FB_DAMAGE_CLIPS",
                value: Value::Number(77),
            }
        );
        assert_eq!(damage(3, None).value, Value::Number(0));
    }

    #[test]
    fn what_an_update_tells_changed_is_its_clips_or_the_whole() {
        let size = Size {
            width: 100,
            height: 50,
        };
        assert_eq!(told_changed(&[], size), 5000);
        assert_eq!(
            told_changed(&[clip(0, 0, 10, 10), clip(20, 20, 30, 25)], size),
            150
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Whatever a frame changed, its clips lie inside its framebuffer,
        /// never overlap, and cover every changed pixel of it -- or there
        /// are none, and the change covers it whole or not at all.
        ///
        /// Technique: property; oracle: the region's own rectangles.
        #[test]
        fn the_clips_cover_the_change_inside_the_framebuffer_and_nothing_twice(
            rects in prop::collection::vec(
                (-200_i32..2200, -200_i32..1300, 0_u32..3000, 0_u32..1500),
                0..40,
            ),
            width in 1_u32..2000,
            height in 1_u32..1200,
        ) {
            let rects: Vec<Rect> = rects
                .into_iter()
                .map(|(x, y, width, height)| Rect { x, y, width, height })
                .collect();
            let changed = region_of(&rects);
            let size = Size { width, height };
            let clips = damage_clips(&changed, size);
            let mut inside = region_of(changed.rectangles());
            inside.clip(Rect::of(size));
            prop_assert!(clips.len() <= MOST_RECTANGLES);
            if clips.is_empty() {
                let area = inside.area();
                prop_assert!(area == 0 || area == u64::from(width) * u64::from(height));
            } else {
                for (index, one) in clips.iter().enumerate() {
                    prop_assert!(one.left >= 0 && one.top >= 0);
                    prop_assert!(one.left < one.right && one.top < one.bottom);
                    prop_assert!(i64::from(one.right) <= i64::from(width));
                    prop_assert!(i64::from(one.bottom) <= i64::from(height));
                    for other in &clips[index + 1..] {
                        prop_assert!(
                            one.right <= other.left
                                || other.right <= one.left
                                || one.bottom <= other.top
                                || other.bottom <= one.top
                        );
                    }
                }
                prop_assert_eq!(told_changed(&clips, size), inside.area());
            }
        }
    }

    #[test]
    fn a_flip_sets_the_primary_plane_s_framebuffer_alone() {
        assert_eq!(
            flip(1, 3),
            [Assignment {
                object: Object::Plane(3),
                property: "FB_ID",
                value: Value::Framebuffer(1),
            }]
        );
    }

    #[test]
    fn a_mask_names_no_crtc_past_its_32nd() {
        assert!(can(1 << 31, 31));
        assert!(!can(u32::MAX, 32));
        assert!(!can(u32::MAX, usize::MAX));
        // A current CRTC past the device's list is passed over.
        let mut inventory = laptop();
        inventory.connectors[2].current = Some(40);
        let (heads, _) = plan(&inventory);
        assert_eq!(heads[0].crtc, 0);
    }

    #[test]
    fn an_unshown_head_is_none_of_the_matching() {
        let inventory = Inventory {
            crtcs: vec![
                Crtc {
                    variable_refresh: false,
                    colour: None,
                    colour_properties: [false; 3],
                };
                1
            ],
            connectors: vec![connector("DP-1", false, 0b10)],
            planes: Vec::new(),
        };
        assert_eq!(match_crtcs(&inventory, &[0]), [None]);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_crtc_and_plane_shows_one_head_at_most_and_each_head_can_be_on_its_crtc(
            masks in prop::collection::vec((any::<bool>(), 0_u32..16, any::<bool>()), 0..6),
            crtcs in 0_usize..5,
            planes in prop::collection::vec((0_u8..3, 0_u32..16, any::<bool>()), 0..10),
        ) {
            let inventory = Inventory {
                crtcs: vec![
                    Crtc {
                        variable_refresh: false,
                        colour: None,
                        colour_properties: [false; 3],
                    };
                    crtcs
                ],
                connectors: masks
                    .iter()
                    .enumerate()
                    .map(|(index, &(built_in, mask, connected))| Connector {
                        connected,
                        ..connector(&format!("DP-{index}"), built_in, mask)
                    })
                    .collect(),
                planes: planes
                    .iter()
                    .map(|&(kind, mask, scans)| Plane {
                        kind: [PlaneKind::Primary, PlaneKind::Cursor, PlaneKind::Overlay]
                            [usize::from(kind)],
                        crtcs: mask,
                        scans_renderer_format: scans,
                        current: None,
                        damage_clips: false,
                    })
                    .collect(),
            };
            let (heads, unshown) = plan(&inventory);
            let connected = masks.iter().filter(|(_, _, connected)| *connected).count();
            assert_eq!(heads.len() + unshown.len(), connected);
            for (index, head) in heads.iter().enumerate() {
                assert!(head.crtc < crtcs);
                assert_ne!(inventory.connectors[head.connector].crtcs & (1 << head.crtc), 0);
                assert_ne!(inventory.planes[head.primary].crtcs & (1 << head.crtc), 0);
                for other in &heads[index + 1..] {
                    assert_ne!(head.crtc, other.crtc);
                    assert_ne!(head.primary, other.primary);
                    assert!(head.cursor.is_none() || head.cursor != other.cursor);
                }
            }
            // The first connected panel, where it is shown, is the first
            // head.
            let panel = masks.iter().position(|&(built_in, _, connected)| built_in && connected);
            if let Some(panel) = panel.filter(|&panel| heads.iter().any(|head| head.connector == panel)) {
                assert_eq!(heads[0].connector, panel);
            }
        }
    }

    #[test]
    fn a_value_is_resolved_and_a_head_s_flipping_framebuffer_shows_before_its_shown_one() {
        let crtcs = [61, 62];
        let blobs = [Blobs {
            mode: 301,
            degamma: 302,
            matrix: 303,
            gamma: 304,
        }];
        let framebuffers = [(Some(91), Some(90)), (None, Some(80)), (None, None)];
        let value = |value| resolve(value, &crtcs, &blobs, &framebuffers);
        assert_eq!(value(Value::Number(7)), 7);
        assert_eq!(value(Value::Crtc(1)), 62);
        assert_eq!(value(Value::Mode(0)), 301);
        assert_eq!(
            [Table::Degamma, Table::Matrix, Table::Gamma]
                .map(|table| value(Value::Colour(0, table))),
            [302, 303, 304]
        );
        // A head without a blob, a CRTC or a head the lists do not have.
        assert_eq!(value(Value::Mode(1)), 0);
        assert_eq!(value(Value::Colour(1, Table::Matrix)), 0);
        assert_eq!(value(Value::Crtc(5)), 0);
        assert_eq!(value(Value::Framebuffer(0)), 91, "the flipping one first");
        assert_eq!(value(Value::Framebuffer(1)), 80, "else the one shown");
        assert_eq!(value(Value::Framebuffer(2)), 0);
        assert_eq!(value(Value::Framebuffer(9)), 0);
    }

    #[test]
    fn a_head_shown_is_kept_once_where_monitor_connector_crtc_and_mode_stay() {
        let (heads, _) = plan(&laptop());
        let (panel, external) = (&heads[0], &heads[1]);
        let shown = [(panel, &1_u32), (external, &2_u32)];
        // The same: both kept, nothing numbered.
        let (carried, last) = carry(&shown, &shown, 10);
        assert_eq!(carried, [Carried::Kept(0), Carried::Kept(1)]);
        assert_eq!(last, 10);
        assert!(unchanged(&shown, &shown));
        // The external in another mode, and the order turned: the panel kept
        // where it is, the external new under the next serial.
        let planned = [(external, &3_u32), (panel, &1_u32)];
        let (carried, last) = carry(&shown, &planned, 10);
        assert_eq!(carried, [Carried::New(11), Carried::Kept(0)]);
        assert_eq!(last, 11);
        assert!(!unchanged(&shown, &planned));
        assert!(!unchanged(&shown, &[(external, &2_u32), (panel, &1_u32)]));
        assert!(!unchanged(&shown, &shown[..1]));
        // Another CRTC, or another monitor on the connector: new.
        let mut moved = panel.clone();
        moved.crtc = 1;
        let mut other = panel.clone();
        other.identity.serial = Some(String::from("another"));
        let (carried, last) = carry(&shown, &[(&moved, &1), (&other, &1)], 0);
        assert_eq!(carried, [Carried::New(1), Carried::New(2)]);
        assert_eq!(last, 2);
        // A head shown is kept once, though two planned are it.
        let (carried, _) = carry(&shown, &[(panel, &1), (panel, &1)], 0);
        assert_eq!(carried, [Carried::Kept(0), Carried::New(1)]);
    }

    #[test]
    fn heads_are_given_up_from_the_last_until_the_device_takes_the_rest() {
        // The device takes two of four.
        let mut asked = Vec::new();
        let fitted = fit(
            4,
            |count| {
                asked.push(count);
                if count <= 2 { Ok(()) } else { Err(count) }
            },
            |_| false,
        );
        assert_eq!(fitted, Ok((2, vec![(3, 4), (2, 3)])));
        assert_eq!(asked, [4, 3, 2]);
        // All taken at once: none given up.
        assert_eq!(
            fit(2, |_| Ok::<(), ()>(()), |()| false),
            Ok((2, Vec::new()))
        );
        // The primary is never given up: its refusal ends the asking.
        assert_eq!(fit(3, Err, |_| false), Err(1));
        // A refusal that is no answer to the configuration -- the session
        // away -- ends it at once, the heads all kept.
        let mut tried = 0;
        assert_eq!(
            fit(
                3,
                |count| {
                    tried += 1;
                    Err(count)
                },
                |&refusal| refusal == 3
            ),
            Err(3)
        );
        assert_eq!(tried, 1);
    }

    #[test]
    fn a_flip_is_its_own_commit_s_and_of_no_head_that_took_its_crtc_since() {
        let waiting = [None, Some(17), Some(18)];
        assert_eq!(flipped(&waiting, 17), Some(1));
        assert_eq!(flipped(&waiting, 18), Some(2));
        // A head given up, or a commit before a mode set: no head's.
        assert_eq!(flipped(&waiting, 16), None);
        assert_eq!(flipped(&[], 1), None);
    }

    #[test]
    fn a_monitor_is_described_by_its_edid_or_else_by_its_connector() {
        let inventory = laptop();
        let (heads, _) = plan(&inventory);
        let timing = crate::timing::Timing {
            clock_khz: 148_500,
            htotal: 2200,
            vdisplay: 1080,
            vtotal: 1125,
            double_scan: false,
            interlace: false,
            vscan: 0,
        };
        let mut panel = inventory.connectors[heads[0].connector].clone();
        panel.size_millimetres = (309, 174);
        let described = describe(&panel, &heads[0], (1920, 1080), &timing, 5);
        assert_eq!(described.name, "eDP-1");
        assert_eq!(described.description, "Built-in display");
        assert_eq!(
            (described.make.as_str(), described.model.as_str()),
            ("Unknown", "eDP-1")
        );
        assert_eq!(described.size_millimetres, (309, 174));
        assert_eq!((described.size.width, described.size.height), (1920, 1080));
        assert_eq!(described.refresh_millihertz, 60_000);
        assert_eq!(described.serial, 5);
        assert_eq!(described.device, None);
        assert_eq!(
            introduction(&described, true),
            "eDP-1: built-in display, Unknown eDP-1, 1920x1080 at 60.000 Hz, scale 1"
        );
        // A desk monitor by its EDID: its name, or its product's number.
        let mut monitor = inventory.connectors[heads[1].connector].clone();
        monitor.edid = Some(edid(*b"DEL", 0xa0b1, 0, (0, 0), &[(0xfc, "DELL U2720Q")]));
        let described = describe(&monitor, &heads[1], (3840, 2160), &timing, 6);
        assert_eq!(described.description, "DELL U2720Q");
        assert_eq!(
            (described.make.as_str(), described.model.as_str()),
            ("DEL", "DELL U2720Q")
        );
        assert_eq!(
            introduction(&described, false),
            format!(
                "{}: DEL DELL U2720Q, 3840x2160 at 60.000 Hz, scale {}",
                monitor.name, described.scale
            )
        );
        monitor.edid = Some(edid(*b"DEL", 0xa0b1, 0, (0, 0), &[]));
        let described = describe(&monitor, &heads[1], (3840, 2160), &timing, 6);
        assert_eq!(described.model, "0xa0b1");
        assert_eq!(described.description, "0xa0b1");
    }

    #[test]
    fn a_kept_head_whose_monitor_changed_is_said_again_and_one_alike_is_not() {
        // Requirement: a head kept across a hot plug whose line changed --
        // another scale, another mode -- is said again, and one whose line
        // is the same is not. Technique: state transition (kept alike,
        // kept at another scale). Oracle: the introduction's own text.
        let inventory = laptop();
        let (heads, _) = plan(&inventory);
        let timing = crate::timing::Timing {
            clock_khz: 148_500,
            htotal: 2200,
            vdisplay: 1080,
            vtotal: 1125,
            double_scan: false,
            interlace: false,
            vscan: 0,
        };
        let monitor = &inventory.connectors[heads[1].connector];
        // Shown at 1.5 before the hot plug, at 1 after it.
        let mut dense = heads[1].clone();
        dense.scale = Scale::from_120ths(180).expect("a scale");
        let was = describe(monitor, &dense, (3840, 2160), &timing, 6);
        let mut said = Vec::new();
        let alike = kept(&mut said, &was, monitor, |serial| {
            describe(monitor, &dense, (3840, 2160), &timing, serial)
        });
        assert_eq!((alike, said.len()), (was.clone(), 0));
        let mut rescaled = heads[1].clone();
        rescaled.scale = Scale::ONE;
        let now = kept(&mut said, &was, monitor, |serial| {
            describe(monitor, &rescaled, (3840, 2160), &timing, serial)
        });
        assert_eq!(now.serial, was.serial);
        assert_eq!(
            said,
            [(
                Priority::Info,
                &atomos_journal::message::compositor::COMPOSITOR_MONITOR_SHOWN,
                introduction(&now, false)
            )]
        );
        assert!(said[0].2.ends_with(", scale 1"), "{}", said[0].2);
    }
}
