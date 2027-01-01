// SPDX-License-Identifier: Apache-2.0

//! A scene turned into what is drawn within a damaged rectangle: pieces in
//! painter's order, each one instance of one program with the source it
//! samples and the scissor it is cut by, and the groups drawn apart into
//! textures of their own before them.
//!
//! The walk passes over a fragment whose bounds on the target miss what is
//! drawn, children and all, and cuts a piece -- or a child's fragment --
//! that reaches past its fragment's bounds there, as damage cuts it. A
//! rectangle clip whose edges land on whole pixels is the scissor; any
//! other clip -- rounded, or turned with its space -- is the one shape
//! every piece inside it is cut by in its fragment program, and only in its
//! bands: where the clip's edges land on whole pixels, the rows between its
//! top and bottom corners are its interior, which a scissor cuts exactly,
//! so that a piece there is drawn as if unclipped, unblended where it is
//! opaque. A shape clip inside another, and a group at an opacity below the
//! whole, are drawn apart into a texture the size of their bounds and laid
//! over the target as a picture, so that what they hold is cut, or faded,
//! once and as a whole.

use std::collections::BTreeMap;

use atomos_graphics::Texture;
use atomos_scene::{
    Affine, Border, ClipShape, Colour, Item, Node, Radii, Rectangle, Reference, RoundedRectangle,
    Scene, Shadow, TextureHandle,
};

use crate::bounds::{Bounds, rectangle};
use crate::instance::{Instance, Placement};
use crate::program::Kind;

/// What a piece samples.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Source {
    /// Nothing.
    None,
    /// A texture the runtime handed over.
    Texture(TextureHandle),
    /// The texture a group of the plan was drawn into.
    Group(usize),
}

/// One instance to draw.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Piece {
    /// Its program.
    pub(crate) kind: Kind,
    /// What it samples.
    pub(crate) source: Source,
    /// The only pixels it may change.
    pub(crate) scissor: Bounds,
    /// Whether it covers every pixel of its quad with an opaque colour, so
    /// that it may replace what is there rather than blend over it.
    pub(crate) opaque: bool,
    /// Its instance.
    pub(crate) instance: Instance,
}

impl Piece {
    /// The pixels its quad touches.
    pub(crate) fn bounds(&self) -> Bounds {
        Bounds::of(self.instance.placement, self.instance.quad, 0.0)
    }
}

/// What a group drawn apart holds: a texture of `size` and the pieces
/// drawn into it, its top left the target's pixel it is laid at.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Group {
    /// Its texture's width and height.
    pub(crate) size: (u32, u32),
    /// What is drawn into it.
    pub(crate) pieces: Vec<Piece>,
}

/// What is drawn: the groups first, each into its texture, in the order
/// they stand -- a group's own groups before it -- then the pieces.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Plan {
    /// The groups drawn apart.
    pub(crate) groups: Vec<Group>,
    /// The pieces drawn into the target.
    pub(crate) pieces: Vec<Piece>,
}

/// What the runtime handed over beside the scene: the textures by handle.
pub(crate) type Textures = BTreeMap<TextureHandle, Texture>;

/// A texture handle the scene names that the runtime did not hand over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Unknown(pub(crate) TextureHandle);

/// A shape every piece inside it is cut by.
#[derive(Debug, Clone, Copy, PartialEq)]
struct ShapeClip {
    /// Its rectangle, in its own space.
    shape: [f32; 4],
    /// Its radii.
    radii: [f32; 4],
    /// Where its space lies on the target.
    placement: Placement,
    /// The target in its space.
    inverse: Placement,
    /// The pixels of what is drawn into that it holds wholly and whose
    /// rows no corner reaches, where its edges land on whole pixels: there
    /// it cuts what a scissor cuts, and nothing more.
    interior: Option<Bounds>,
}

/// Where the walk is.
#[derive(Debug, Clone, Copy, PartialEq)]
struct State {
    /// Where the items' space lies on what is drawn into.
    placement: Placement,
    /// The pixels a piece may change: the damage and every rectangle clip.
    scissor: Bounds,
    /// The bounds of the fragment the items are in, cut by the scissor:
    /// what a group drawn apart may cover, and where a piece that reaches
    /// past them is cut.
    bounds: Bounds,
    /// The shape every piece is cut by, where one is.
    clip: Option<ShapeClip>,
}

/// The plan of `scene` within `damage` of a target `width` by `height`.
///
/// # Errors
///
/// The handle of a texture the scene draws that `textures` lacks.
pub(crate) fn planned(scene: &Scene, textures: &Textures, damage: Bounds) -> Result<Plan, Unknown> {
    let mut walk = Walk {
        scene,
        textures,
        plan: Plan::default(),
    };
    let state = State {
        placement: Placement::IDENTITY,
        scissor: damage,
        bounds: damage,
        clip: None,
    };
    let mut pieces = Vec::new();
    walk.fragment(scene.root(), state, &mut pieces)?;
    walk.plan.pieces = pieces;
    Ok(walk.plan)
}

/// The walk over a scene, and the groups it planned so far.
struct Walk<'a> {
    scene: &'a Scene,
    textures: &'a Textures,
    plan: Plan,
}

impl Walk<'_> {
    /// `node`'s fragment, where its bounds meet what is drawn and the
    /// bounds of the fragment that draws it: a fragment draws nothing past
    /// its bounds, its children's fragments included.
    fn fragment(&mut self, node: Node, state: State, out: &mut Vec<Piece>) -> Result<(), Unknown> {
        let Some(fragment) = self.scene.fragment(node) else {
            return Ok(());
        };
        let bounds = Bounds::of(state.placement, rectangle(fragment.bounds()), 0.0)
            .intersection(state.scissor)
            .intersection(state.bounds);
        if bounds.is_empty() {
            return Ok(());
        }
        self.items(fragment.items(), State { bounds, ..state }, out)
    }

    /// `items`, in painter's order.
    fn items(&mut self, items: &[Item], state: State, out: &mut Vec<Piece>) -> Result<(), Unknown> {
        for item in items {
            self.item(item, state, out)?;
        }
        Ok(())
    }

    /// One item.
    fn item(&mut self, item: &Item, state: State, out: &mut Vec<Piece>) -> Result<(), Unknown> {
        match item {
            Item::Rectangle(Rectangle { area, colour }) => {
                fill(state, rectangle(*area), [0.0; 4], *colour, out);
            }
            Item::RoundedRectangle(RoundedRectangle { outline, colour }) => {
                fill(
                    state,
                    rectangle(outline.area()),
                    radii(outline.radii()),
                    *colour,
                    out,
                );
            }
            Item::Border(border) => framed(state, *border, out),
            Item::Shadow(shadow) => cast(state, shadow, out),
            Item::Texture(texture) => {
                let drawn = self
                    .textures
                    .get(&texture.handle)
                    .ok_or(Unknown(texture.handle))?;
                picture(
                    state,
                    Source::Texture(texture.handle),
                    drawn,
                    rectangle(texture.area),
                    255,
                    out,
                );
            }
            // The masks of glyphs, icons and paths are drawn from the atlas
            // uirenderer2 brings (roadmap M22.475).
            Item::Masks(_) => {}
            Item::Clip(clip) => self.clipped(clip.shape, &clip.items, state, out)?,
            Item::Layer(layer) => {
                self.clipped(ClipShape::Rectangle(layer.area), &layer.items, state, out)?;
            }
            Item::Transform(transform) => {
                let placement = state.placement.then(placement(transform.affine));
                self.items(&transform.items, State { placement, ..state }, out)?;
            }
            Item::Opacity(opacity) => match opacity.alpha {
                0 => {}
                255 => self.items(&opacity.items, state, out)?,
                alpha => self.apart(&opacity.items, None, alpha, state, out)?,
            },
            Item::Node(reference) => {
                let placement = state.placement.then(self::reference(*reference));
                self.fragment(reference.node, State { placement, ..state }, out)?;
            }
        }
        Ok(())
    }

    /// `items` drawn inside `shape`.
    fn clipped(
        &mut self,
        shape: ClipShape,
        items: &[Item],
        state: State,
        out: &mut Vec<Piece>,
    ) -> Result<(), Unknown> {
        let (area, radii) = match shape {
            ClipShape::Rectangle(area) => (rectangle(area), [0.0; 4]),
            ClipShape::RoundedRectangle(outline) => {
                (rectangle(outline.area()), self::radii(outline.radii()))
            }
        };
        let reach = Bounds::of(state.placement, area, 0.0);
        let scissor = state.scissor.intersection(reach);
        if scissor.is_empty() {
            return Ok(());
        }
        let bounds = state.bounds.intersection(reach);
        let inner = State {
            scissor,
            bounds,
            ..state
        };
        if radii.iter().all(|radius| *radius == 0.0) && lands_on_pixels(state.placement, area) {
            return self.items(items, inner, out);
        }
        let Some(inverse) = state.placement.inverse() else {
            return Ok(());
        };
        let interior = lands_on_pixels(state.placement, area)
            .then(|| interior(state.placement, area, radii))
            .filter(|interior| !interior.is_empty());
        let clip = ShapeClip {
            shape: area,
            radii,
            placement: state.placement,
            inverse,
            interior,
        };
        if state.clip.is_some() {
            // Two shapes cut nothing a single one can say: what the inner
            // holds is drawn apart, cut by it, and laid over cut by the
            // outer.
            return self.apart(items, Some(clip), 255, inner, out);
        }
        self.items(
            items,
            State {
                clip: Some(clip),
                ..inner
            },
            out,
        )
    }

    /// `items` drawn apart, inside `clip` where there is one, into a
    /// texture over the bounds the state allows, and laid over the target
    /// at `alpha`.
    fn apart(
        &mut self,
        items: &[Item],
        clip: Option<ShapeClip>,
        alpha: u8,
        state: State,
        out: &mut Vec<Piece>,
    ) -> Result<(), Unknown> {
        let reach = state.bounds;
        if reach.is_empty() {
            return Ok(());
        }
        let (width, height) = reach.size();
        let shift = Placement {
            linear: Placement::IDENTITY.linear,
            offset: [-real(reach.left), -real(reach.top)],
        };
        let whole = Bounds::whole(width, height);
        let inner = State {
            placement: shift.then(state.placement),
            scissor: whole,
            bounds: whole,
            clip: clip.map(|clip| {
                let placement = shift.then(clip.placement);
                ShapeClip {
                    placement,
                    inverse: clip.inverse.then(Placement {
                        linear: Placement::IDENTITY.linear,
                        offset: [real(reach.left), real(reach.top)],
                    }),
                    interior: clip
                        .interior
                        .map(|interior| interior.moved(-reach.left, -reach.top)),
                    ..clip
                }
            }),
        };
        let mut pieces = Vec::new();
        self.items(items, inner, &mut pieces)?;
        if pieces.is_empty() {
            return Ok(());
        }
        let index = self.plan.groups.len();
        self.plan.groups.push(Group {
            size: (width, height),
            pieces,
        });
        let device = State {
            placement: Placement::IDENTITY,
            ..state
        };
        let area = [
            real(reach.left),
            real(reach.top),
            real_width(width),
            real_width(height),
        ];
        let instance = Instance {
            inner: [0.0, 0.0, 1.0, 1.0],
            colour: [0, 0, 0, alpha],
            ..instance(device, area, area)
        };
        push(
            device,
            Kind::Picture,
            Source::Group(index),
            false,
            instance,
            out,
        );
        Ok(())
    }
}

/// A scene's affine transform as a placement: its coefficients' 65,536ths
/// and its translation's sixty-fourths as floats.
pub(crate) fn placement(affine: Affine) -> Placement {
    Placement {
        linear: [
            fixed(affine.xx),
            fixed(affine.yx),
            fixed(affine.xy),
            fixed(affine.yy),
        ],
        offset: [sixty_fourths(affine.x), sixty_fourths(affine.y)],
    }
}

/// `area` with `corners` filled with `colour`: a rectangle as a plain fill,
/// a rounded one as its corner bands around a plain interior where the
/// space moves by whole pixels, else as one edge band.
fn fill(state: State, area: [f32; 4], corners: [f32; 4], colour: Colour, out: &mut Vec<Piece>) {
    let colour = bytes(colour);
    let opaque = colour[3] == 255;
    let [x, y, width, height] = area;
    if corners.iter().all(|radius| *radius == 0.0) && state.placement.is_whole_move() {
        let plain = Instance {
            colour,
            ..instance(state, area, area)
        };
        push(state, Kind::Quad, Source::None, opaque, plain, out);
        return;
    }
    let band = |quad: [f32; 4]| Instance {
        radii: corners,
        colour,
        parameters: [1.0, 0.0, clip_switch(state), 0.0],
        ..instance(state, quad, area)
    };
    let top = corners[0].max(corners[1]).ceil();
    let bottom = corners[2].max(corners[3]).ceil();
    if !state.placement.is_whole_move() || top + bottom >= height {
        let margin = margin(state);
        let quad = [
            x - margin,
            y - margin,
            width + 2.0 * margin,
            height + 2.0 * margin,
        ];
        push(state, Kind::Quad, Source::None, false, band(quad), out);
        return;
    }
    push(
        state,
        Kind::Quad,
        Source::None,
        false,
        band([x, y, width, top]),
        out,
    );
    let interior = Instance {
        colour,
        ..instance(state, [x, y + top, width, height - top - bottom], area)
    };
    push(state, Kind::Quad, Source::None, opaque, interior, out);
    push(
        state,
        Kind::Quad,
        Source::None,
        false,
        band([x, y + height - bottom, width, bottom]),
        out,
    );
}

/// A border: its corner bands, with its sides between them as plain fills
/// where the space moves by whole pixels, else one edge band.
fn framed(state: State, border: Border, out: &mut Vec<Piece>) {
    let outline = border.outline();
    let widths = border.widths();
    let area = rectangle(outline.area());
    let corners = radii(outline.radii());
    let [x, y, width, height] = area;
    let [top_width, right_width, bottom_width, left_width] =
        [widths.top, widths.right, widths.bottom, widths.left].map(real_width);
    let inner_width = width - left_width - right_width;
    let inner_height = height - top_width - bottom_width;
    if inner_width <= 0.0 || inner_height <= 0.0 {
        // Its sides meet: the whole outline is the border's.
        fill(state, area, corners, border.colour(), out);
        return;
    }
    let inner = [x + left_width, y + top_width, inner_width, inner_height];
    let inner_radii = [
        (corners[0] - top_width.max(left_width)).max(0.0),
        (corners[1] - top_width.max(right_width)).max(0.0),
        (corners[2] - bottom_width.max(right_width)).max(0.0),
        (corners[3] - bottom_width.max(left_width)).max(0.0),
    ];
    let colour = bytes(border.colour());
    let band = |quad: [f32; 4]| Instance {
        radii: corners,
        inner,
        inner_radii,
        parameters: [1.0, 1.0, clip_switch(state), 0.0],
        second_colour: colour,
        ..instance(state, quad, area)
    };
    let top = top_width.max(corners[0].max(corners[1]).ceil());
    let bottom = bottom_width.max(corners[2].max(corners[3]).ceil());
    if !state.placement.is_whole_move() || top + bottom >= height {
        let margin = margin(state);
        let quad = [
            x - margin,
            y - margin,
            width + 2.0 * margin,
            height + 2.0 * margin,
        ];
        push(state, Kind::Quad, Source::None, false, band(quad), out);
        return;
    }
    let opaque = colour[3] == 255;
    push(
        state,
        Kind::Quad,
        Source::None,
        false,
        band([x, y, width, top]),
        out,
    );
    let middle = height - top - bottom;
    for (left, side) in [(x, left_width), (x + width - right_width, right_width)] {
        if side > 0.0 {
            let strip = Instance {
                colour,
                ..instance(state, [left, y + top, side, middle], area)
            };
            push(state, Kind::Quad, Source::None, opaque, strip, out);
        }
    }
    push(
        state,
        Kind::Quad,
        Source::None,
        false,
        band([x, y + height - bottom, width, bottom]),
        out,
    );
}

/// A box's shadow, as CSS's `box-shadow` casts it: the outline moved by the
/// offset and grown by the spread -- its radii with it, a square corner
/// staying square -- blurred by a Gaussian of half the blur radius.
fn cast(state: State, shadow: &Shadow, out: &mut Vec<Piece>) {
    let outline = rectangle(shadow.outline.area());
    let corners = radii(shadow.outline.radii());
    let spread = real(if shadow.inset {
        -shadow.spread
    } else {
        shadow.spread
    });
    let [x, y, width, height] = outline;
    let shape = [
        x + real(shadow.x) - spread,
        y + real(shadow.y) - spread,
        width + 2.0 * spread,
        height + 2.0 * spread,
    ];
    let grown = corners.map(|radius| {
        if radius > 0.0 {
            (radius + spread).max(0.0)
        } else {
            0.0
        }
    });
    let sigma = sixty_fourths_unsigned(shadow.blur) / 2.0;
    let empty = shape[2] <= 0.0 || shape[3] <= 0.0;
    if empty && !shadow.inset {
        return;
    }
    if empty {
        // Nothing of the box is left inside the outline: all of it is shade.
        fill(state, outline, corners, shadow.colour, out);
        return;
    }
    let quad = if shadow.inset {
        outline
    } else {
        let reach = (3.0 * sigma).ceil() + 1.0;
        [
            shape[0] - reach,
            shape[1] - reach,
            shape[2] + 2.0 * reach,
            shape[3] + 2.0 * reach,
        ]
    };
    let instance = Instance {
        radii: grown,
        inner: outline,
        inner_radii: corners,
        parameters: [
            sigma,
            if shadow.inset { 1.0 } else { 0.0 },
            clip_switch(state),
            0.0,
        ],
        colour: bytes(shadow.colour),
        ..instance(state, quad, shape)
    };
    push(state, Kind::Shadow, Source::None, false, instance, out);
}

/// A texture, `drawn`, over `area`, at `alpha`.
fn picture(
    state: State,
    source: Source,
    drawn: &Texture,
    area: [f32; 4],
    alpha: u8,
    out: &mut Vec<Piece>,
) {
    let (kind, blue_first, opaque_format) = sampling(drawn.is_external(), drawn.format());
    let (top, bottom) = rows(drawn.is_y_inverted());
    let instance = Instance {
        inner: [0.0, top, 1.0, bottom],
        parameters: [
            switch(blue_first),
            switch(opaque_format),
            clip_switch(state),
            0.0,
        ],
        colour: [0, 0, 0, alpha],
        ..instance(state, area, area)
    };
    let opaque = opaque_format && alpha == 255 && state.placement.is_whole_move();
    push(state, kind, source, opaque, instance, out);
}

/// An instance drawing `quad` of `shape`, placed and clipped as the state
/// says, everything else nought.
fn instance(state: State, quad: [f32; 4], shape: [f32; 4]) -> Instance {
    let (clip_placement, clip_shape, clip_radii) = match state.clip {
        Some(clip) => (clip.inverse.then(state.placement), clip.shape, clip.radii),
        None => (Placement::IDENTITY, [0.0; 4], [0.0; 4]),
    };
    Instance {
        quad,
        shape,
        radii: [0.0; 4],
        inner: [0.0; 4],
        inner_radii: [0.0; 4],
        parameters: [0.0, 0.0, clip_switch(state), 0.0],
        placement: state.placement,
        clip_placement,
        clip_shape,
        clip_radii,
        colour: [0; 4],
        second_colour: [0; 4],
    }
}

/// `instance` pushed where its quad meets the scissor -- cut by its
/// fragment's bounds where it reaches past them --, opaque where it is and
/// no shape cuts it. Inside a shape clip with an interior it is pushed as
/// up to three pieces: the rows above the interior and below it cut by
/// the shape, the interior's by the scissor alone.
fn push(
    state: State,
    kind: Kind,
    source: Source,
    opaque: bool,
    instance: Instance,
    out: &mut Vec<Piece>,
) {
    let reach = Bounds::of(instance.placement, instance.quad, 0.0);
    let scissor = if reach.intersection(state.bounds) == reach {
        state.scissor
    } else {
        state.bounds
    };
    let piece = |scissor: Bounds, cut: bool| Piece {
        kind,
        source,
        scissor,
        opaque: opaque && !cut,
        instance: if cut { instance } else { unclipped(instance) },
    };
    let Some(clip) = state.clip else {
        if reach.meets(scissor) {
            out.push(piece(scissor, false));
        }
        return;
    };
    let interior = clip
        .interior
        .map(|interior| interior.intersection(scissor))
        .filter(|interior| !interior.is_empty());
    let Some(interior) = interior else {
        if reach.meets(scissor) {
            out.push(piece(scissor, true));
        }
        return;
    };
    // The interior spans the clip's width, and so the scissor's, which
    // lies inside the clip: the rows above and below it are the rest.
    let above = Bounds {
        bottom: interior.top,
        ..scissor
    };
    let below = Bounds {
        top: interior.bottom,
        ..scissor
    };
    for (part, cut) in [(above, true), (interior, false), (below, true)] {
        if reach.meets(part) {
            out.push(piece(part, cut));
        }
    }
}

/// `instance` with its shape clip's switch off: drawn where a scissor
/// alone cuts it.
fn unclipped(instance: Instance) -> Instance {
    let [first, second, _, fourth] = instance.parameters;
    Instance {
        parameters: [first, second, 0.0, fourth],
        ..instance
    }
}

/// The interior of a clip of `area` with `radii`, placed by `placement`,
/// which lays its edges on whole pixels: the pixels wholly inside it whose
/// rows lie below its top corners and above its bottom ones.
fn interior(placement: Placement, area: [f32; 4], radii: [f32; 4]) -> Bounds {
    let [x, y, width, height] = area;
    let top = radii[0].max(radii[1]);
    let bottom = radii[2].max(radii[3]);
    Bounds::inside(placement, [x, y + top, width, height - top - bottom])
}

/// Whether `placement` lays `area`'s edges on whole device pixels: no turn,
/// no shear, and each placed edge whole, so that a scissor cuts exactly
/// where the area does.
fn lands_on_pixels(placement: Placement, area: [f32; 4]) -> bool {
    let [x, y, width, height] = area;
    let [left, top] = placement.apply([x, y]);
    let [right, bottom] = placement.apply([x + width, y + height]);
    placement.is_axis_aligned()
        && [left, top, right, bottom]
            .iter()
            .all(|edge| edge.fract() == 0.0)
}

/// The shaders' switch of a shape clip: one where a shape clips the piece.
fn clip_switch(state: State) -> f32 {
    switch(state.clip.is_some())
}

/// How far an edge band reaches past its shape in its own space: a device
/// pixel, so that the smoothing outside a turned or scaled edge is drawn.
fn margin(state: State) -> f32 {
    state.placement.pixel()
}

/// A scene's radii in device pixels, from the top left clockwise.
fn radii(radii: Radii) -> [f32; 4] {
    [
        radii.top_left,
        radii.top_right,
        radii.bottom_right,
        radii.bottom_left,
    ]
    .map(sixty_fourths_unsigned)
}

/// A colour's bytes, premultiplied as the scene holds it.
fn bytes(colour: Colour) -> [u8; 4] {
    [colour.red(), colour.green(), colour.blue(), colour.alpha()]
}

/// A fixed-point number of 16 fractional bits as a float.
#[expect(
    clippy::cast_precision_loss,
    reason = "a transform's coefficient; its rounding in f32 is the shader's own"
)]
fn fixed(value: i32) -> f32 {
    value as f32 / 65_536.0
}

/// Sixty-fourths of a device pixel as pixels.
#[expect(
    clippy::cast_precision_loss,
    reason = "a translation's sixty-fourths; exact below 2^24"
)]
fn sixty_fourths(value: i32) -> f32 {
    value as f32 / 64.0
}

/// Unsigned sixty-fourths of a device pixel as pixels.
#[expect(
    clippy::cast_precision_loss,
    reason = "a radius's or a blur's sixty-fourths; exact below 2^24"
)]
fn sixty_fourths_unsigned(value: u32) -> f32 {
    value as f32 / 64.0
}

/// Where a reference places its node's origin: a move by whole device
/// pixels, exact in a float to 2^24 pixels each way, 270,000 rows of 60
/// pixels.
pub(crate) fn reference(reference: Reference) -> Placement {
    Placement {
        linear: Placement::IDENTITY.linear,
        offset: [real(reference.x), real(reference.y)],
    }
}

/// A whole number of device pixels as a float.
#[expect(
    clippy::cast_precision_loss,
    reason = "a place on a target is far below 2^24, where f32 is exact"
)]
fn real(value: i32) -> f32 {
    value as f32
}

/// A border's width in device pixels as a float.
#[expect(
    clippy::cast_precision_loss,
    reason = "a border's width is far below 2^24, where f32 is exact"
)]
fn real_width(value: u32) -> f32 {
    value as f32
}

/// A shader's switch: 1 on, 0 off.
fn switch(on: bool) -> f32 {
    if on { 1.0 } else { 0.0 }
}

/// The program that samples a texture, `external` or of `format`, and
/// whether its format holds blue first and whether it is opaque: an
/// external image is sampled as the driver converts it, RGBA, its alpha
/// its own.
fn sampling(external: bool, format: Option<atomos_graphics::Format>) -> (Kind, bool, bool) {
    if external {
        return (Kind::ExternalPicture, false, false);
    }
    (
        Kind::Picture,
        format.is_some_and(atomos_graphics::Format::is_blue_first),
        format.is_some_and(atomos_graphics::Format::is_opaque),
    )
}

/// Where a texture's top and bottom rows are sampled: a y-inverted
/// buffer's last row is its top.
fn rows(y_inverted: bool) -> (f32, f32) {
    if y_inverted { (1.0, 0.0) } else { (0.0, 1.0) }
}

#[cfg(test)]
mod tests {
    use atomos_graphics::Format;

    use super::{rows, sampling};
    use crate::Kind;

    /// A client's buffer imported is sampled by the external program,
    /// whatever its format; an upload by the picture's, its format's order
    /// and alpha said. No context of an application imports buffers yet, so
    /// this choice is held here.
    /// Technique: decision-table. Oracle: specification.
    #[test]
    fn a_texture_is_sampled_by_the_program_its_kind_needs() {
        assert_eq!(sampling(true, None), (Kind::ExternalPicture, false, false));
        assert_eq!(
            sampling(true, Some(Format::Xrgb8888)),
            (Kind::ExternalPicture, false, false)
        );
        assert_eq!(
            sampling(false, Some(Format::Xrgb8888)),
            (Kind::Picture, true, true)
        );
        assert_eq!(
            sampling(false, Some(Format::Argb8888)),
            (Kind::Picture, true, false)
        );
        assert_eq!(
            sampling(false, Some(Format::Abgr8888)),
            (Kind::Picture, false, false)
        );
        assert_eq!(sampling(false, None), (Kind::Picture, false, false));
    }

    /// Technique: partition. Oracle: specification (`zwp_linux_buffer_params_v1`'s `y_invert`).
    #[test]
    fn a_y_inverted_texture_is_sampled_from_its_last_row() {
        assert_eq!(rows(false), (0.0, 1.0));
        assert_eq!(rows(true), (1.0, 0.0));
    }
}
