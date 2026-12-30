// SPDX-License-Identifier: Apache-2.0

//! A symbolic icon's SVG as its outlines, read as GTK 4.18 draws a
//! symbolic icon (`gtk_make_symbolic_pixbuf_from_data`), by atomos's one
//! XML reader (`atomos-xml`), the one reader of SVG's path data
//! (`atomos-svg`) and the one plane geometry (`atomos-geometry`, decision
//! 0423 point 5), whose shapes and transforms these are.
//!
//! GTK lays a style sheet over the file: every `rect`, `circle` and `path`
//! is filled, whatever its own fill says, and a shape of the class
//! `success`, `warning` or `error` is filled in that role's colour -- the
//! class's rule wins by its specificity. So such a shape is a layer in its
//! role, and any other shape -- an `ellipse`, whose own fill GTK leaves --
//! a layer in the foreground's role where it is filled at all, as GTK's
//! planes count what is drawn in no role's colour. A shape's
//! `fill-opacity` and the `opacity` of it and its groups are the layer's
//! alpha, its `fill-rule` the layer's; `display` and `visibility` leave it
//! out where they hide it.
//!
//! What is read is exactly what the symbolic icons of the theme and of
//! atomos hold (block uiiconpack's count of 2026-12-27): the elements
//! [`SHAPES`] and `g`; definitions -- `defs` and [`DEFINITIONS`] -- drawn
//! only where something refers to them; [`SILENT`] elements and the
//! editors' own; the presentation attributes and style properties
//! [`READ`], those of [`AT_REST`] at the values that draw nothing alone,
//! and those of [`NO_EFFECT`], which change nothing of a filled shape.
//! Anything else is refused by its file, its element and the element's
//! place, never passed over: an element, an attribute, a property or a
//! value outside those lists; a reference to a clip path, a mask, a filter
//! or a gradient from what lies within the design; a style sheet; a
//! stroke, but one of no width given beside it, which draws nothing (SVG
//! 2's `stroke-width`: at nought no stroke is painted).
//!
//! A group whose shapes and pictures all lie outside the design draws nothing of the
//! icon, whatever clips, masks or filters it, and is left out with its
//! references: GNOME's older exports keep such groups, each masked by a
//! picture or an opacity, far off the canvas. Each group left out so is
//! said by its place ([`Outlines::left_out`]). A shape wholly outside the
//! design is left out too.
//!
//! An opacity of a group over shapes that overlap is refused: GTK draws
//! the group once at that opacity, and a layer each at it would draw their
//! overlap darker.
//!
//! A design of a side that is no whole pixel -- a few of Adwaita's legacy
//! icons are 16.007 pixels high -- is drawn into the nearest whole side,
//! as GTK draws an icon into the size it is asked for. An arc of path data
//! is made cubic curves by `atomos-svg`, within a tenth of a unit of the
//! file's own coordinates.

use std::path::Path;

use atomos_geometry::{Affine, BezPath, Circle, Ellipse, PathEl, Rect, RoundedRect, Shape as _};
use atomos_icon_pack::{FillRule, Layer, Point, Role, Segment, Symbolic, UNITS_PER_PIXEL};
use atomos_xml::{Bounds, Element, Spaces};

use super::Error;

/// The namespaces a symbolic icon's elements and attributes are told apart
/// by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Space {
    /// SVG's own.
    Svg,
    /// No namespace: an attribute without a prefix.
    Unqualified,
    /// Any other: an editor's own elements and attributes, and `XLink`'s,
    /// none of which a filled shape draws by.
    Editor,
}

impl Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        match namespace {
            None => Self::Unqualified,
            Some(b"http://www.w3.org/2000/svg") => Self::Svg,
            Some(_) => Self::Editor,
        }
    }
}

/// What an icon's file may make its reader hold: the largest symbolic
/// icon of the theme is 47 kB, nearly all of it pictures off the canvas;
/// an editor's file declares eight namespaces, and none has a document
/// type.
const BOUNDS: Bounds = Bounds {
    bytes: 1 << 20,
    depth: 64,
    elements: 1 << 14,
    attributes: 64,
    declarations: 16,
    text: 1 << 16,
    namespaces: 16,
    definitions: 0,
};

/// The shapes drawn, each a layer.
const SHAPES: &[&str] = &["path", "rect", "circle", "ellipse"];

/// The shapes GTK's style sheet fills, whatever their own fill.
const FILLED: &[&str] = &["path", "rect", "circle"];

/// The definitions: drawn only where something refers to them.
const DEFINITIONS: &[&str] = &[
    "defs",
    "clipPath",
    "mask",
    "filter",
    "linearGradient",
    "radialGradient",
];

/// The elements that draw nothing and hold nothing drawn.
const SILENT: &[&str] = &["title", "desc", "metadata"];

/// The presentation attributes and properties read.
const READ: &[&str] = &[
    "fill",
    "fill-opacity",
    "fill-rule",
    "opacity",
    "display",
    "visibility",
];

/// The properties read at the values that draw nothing alone: each with
/// those values.
const AT_REST: &[(&str, &[&str])] = &[
    ("stroke", &["none"]),
    ("clip-path", &["none"]),
    ("mask", &["none"]),
    ("filter", &["none"]),
    ("marker", &["none"]),
    ("marker-start", &["none"]),
    ("marker-mid", &["none"]),
    ("marker-end", &["none"]),
    ("mix-blend-mode", &["normal"]),
];

/// The properties that change nothing of a filled shape whatever their
/// value: a stroke's, which is never drawn; text's and fonts', since no
/// icon holds text; hints to a renderer; a definition's own; and the
/// editors' left on a shape.
const NO_EFFECT: &[&str] = &[
    "-inkscape-font-specification",
    "-inkscape-stroke",
    "baseline-shift",
    "block-progression",
    "clip-rule",
    "color",
    "color-interpolation",
    "color-interpolation-filters",
    "color-rendering",
    "direction",
    "dominant-baseline",
    "enable-background",
    "font-family",
    "font-feature-settings",
    "font-size",
    "font-stretch",
    "font-style",
    "font-variant",
    "font-variant-alternates",
    "font-variant-caps",
    "font-variant-ligatures",
    "font-variant-numeric",
    "font-variant-position",
    "font-variation-settings",
    "font-weight",
    "image-rendering",
    "isolation",
    "letter-spacing",
    "line-height",
    "overflow",
    "paint-order",
    "shape-padding",
    "shape-rendering",
    "solid-color",
    "solid-opacity",
    "stop-color",
    "stop-opacity",
    "stroke-dasharray",
    "stroke-dashoffset",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-miterlimit",
    "stroke-opacity",
    "stroke-width",
    "text-align",
    "text-anchor",
    "text-decoration",
    "text-decoration-color",
    "text-decoration-line",
    "text-decoration-style",
    "text-indent",
    "text-orientation",
    "text-rendering",
    "text-transform",
    "vector-effect",
    "white-space",
    "word-spacing",
    "writing-mode",
];

/// The attributes an element holds besides its presentation: its name,
/// its classes, its style, its transform, and its geometry.
const OWN: &[&str] = &[
    "id",
    "class",
    "style",
    "transform",
    "version",
    "viewBox",
    "d",
    "x",
    "y",
    "width",
    "height",
    "rx",
    "ry",
    "cx",
    "cy",
    "r",
];

/// The role classes GTK's style sheet fills a shape of in a role.
const ROLES: [(&str, Role); 3] = [
    ("success", Role::Success),
    ("warning", Role::Warning),
    ("error", Role::Error),
];

/// How closely a circle's, an ellipse's or a rounded corner's outline is
/// made curves, in the file's own coordinates.
const TOLERANCE: f64 = 1e-3;

/// A symbolic icon's outlines, and the groups left out of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Outlines {
    /// The icon.
    pub(super) icon: Symbolic,
    /// Each group left out for lying wholly outside the design, by the
    /// place of its start tag.
    pub(super) left_out: Vec<String>,
}

/// The outlines of the symbolic icon `svg`, read from `path`.
///
/// # Errors
///
/// [`Error::Undrawable`], naming the element and its place, where the file
/// is no XML the reader takes or holds what this reader does not read.
pub(super) fn outlines(svg: &[u8], path: &Path) -> Result<Outlines, Error> {
    let refused = |why: String| Error::Undrawable {
        path: path.to_owned(),
        kind: "a symbolic",
        why,
    };
    let root = atomos_xml::read::<Space>(svg, &BOUNDS)
        .map_err(|error| refused(atomos_error::said(&error)))?;
    if !root.is(Space::Svg, "svg") {
        return Err(refused(format!(
            "its root element is `{}`, not SVG's `svg`",
            root.name
        )));
    }
    let (size, view) = canvas(&root).map_err(|why| refused(placed(&root, &why)))?;
    let width =
        side(size.0).ok_or_else(|| refused("its width is past the pack's bound".to_owned()))?;
    let height =
        side(size.1).ok_or_else(|| refused("its height is past the pack's bound".to_owned()))?;
    let (across, down) = (f64::from(width), f64::from(height));
    let mut walk = Walk {
        design: Rect::new(0.0, 0.0, across, down),
        layers: Vec::new(),
        bounds: Vec::new(),
        left_out: Vec::new(),
    };
    let fitted = Affine::scale_non_uniform(across / size.0, down / size.1) * view;
    let above = Above {
        transform: fitted,
        inherited: Inherited::default(),
        opacity: 1.0,
    };
    walk.group(&root, &above, true).map_err(refused)?;
    Ok(Outlines {
        icon: Symbolic {
            width,
            height,
            layers: walk.layers,
        },
        left_out: walk.left_out,
    })
}

/// `why`, said of `element` at its place.
fn placed(element: &Element<Space>, why: &str) -> String {
    format!("`{}` at {}: {why}", element.name, element.at)
}

/// The root's size in design pixels, and the transform from its view box
/// into it: by its width and height, its view box's where it gives none.
fn canvas(root: &Element<Space>) -> Result<((f64, f64), Affine), String> {
    let view = root
        .attribute("viewBox")
        .map(|value| match numbers(value)?.as_slice() {
            [x, y, width, height] if *width > 0.0 && *height > 0.0 => {
                Ok(Rect::new(*x, *y, x + width, y + height))
            }
            _ => Err(format!("its viewBox `{value}` is no box")),
        })
        .transpose()?;
    let size = match (geometry(root, "width")?, geometry(root, "height")?, view) {
        (Some(width), Some(height), _) if width > 0.0 && height > 0.0 => (width, height),
        (None, None, Some(view)) => (view.width(), view.height()),
        _ => return Err("it gives no size".to_owned()),
    };
    let Some(view) = view else {
        return Ok((size, Affine::IDENTITY));
    };
    // The view box placed as SVG's default preserveAspectRatio places it,
    // `xMidYMid meet`: scaled alike both ways to fit, and centred. An
    // editor's rounding leaves a view box a hair off its size's shape.
    let scale = (size.0 / view.width()).min(size.1 / view.height());
    let centred = (
        (size.0 - view.width() * scale) / 2.0,
        (size.1 - view.height() * scale) / 2.0,
    );
    Ok((
        size,
        Affine::translate(centred) * Affine::scale(scale) * Affine::translate((-view.x0, -view.y0)),
    ))
}

/// `side`, in design pixels, as the nearest whole number of them within
/// the pack's bound, one at the least.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a whole number from 1 to the largest side"
)]
fn side(side: f64) -> Option<u16> {
    let whole = side.round().max(1.0);
    (whole <= f64::from(atomos_icon_pack::LARGEST_SIDE)).then_some(whole as u16)
}

/// What an element is drawn by, from the elements above it.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Above {
    /// The transform into the design.
    transform: Affine,
    /// What its presentation inherits.
    inherited: Inherited,
    /// The opacity of the groups above it.
    opacity: f64,
}

/// What a shape takes from its groups.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Inherited {
    /// Whether it is filled: its fill is not `none`.
    filled: bool,
    /// Whether its fill is a reference, to a gradient.
    referenced: bool,
    /// Its fill's opacity.
    fill_opacity: f64,
    /// Its fill rule.
    fill_rule: FillRule,
    /// Whether it is visible.
    visible: bool,
}

impl Default for Inherited {
    fn default() -> Self {
        Self {
            filled: true,
            referenced: false,
            fill_opacity: 1.0,
            fill_rule: FillRule::NonZero,
            visible: true,
        }
    }
}

/// An element's presentation: its presentation attributes, then the
/// declarations of its style, which win.
#[derive(Debug, Default)]
struct Presentation {
    /// Each property given, by its name, and its value.
    given: Vec<(String, String)>,
}

impl Presentation {
    /// The presentation of `element`, every attribute and property outside
    /// the lists refused.
    fn of(element: &Element<Space>) -> Result<Self, String> {
        let mut given = Vec::new();
        for attribute in &element.attributes {
            let name = attribute.name.as_str();
            if attribute.space == Space::Editor || OWN.contains(&name) {
                continue;
            }
            given.push((name.to_owned(), attribute.value.trim().to_owned()));
        }
        if let Some(style) = element.attribute("style") {
            for declaration in style.split(';').map(str::trim) {
                if declaration.is_empty() {
                    continue;
                }
                let Some((name, value)) = declaration.split_once(':') else {
                    return Err(format!("its style `{declaration}` is no declaration"));
                };
                given.push((name.trim().to_owned(), value.trim().to_owned()));
            }
        }
        // A stroke of no width, given on the same element, draws nothing.
        let unstroked = given
            .iter()
            .rev()
            .find(|(name, _)| name == "stroke-width")
            .is_some_and(|(_, width)| number(width) == Some(0.0));
        for (name, value) in &given {
            if name == "stroke" && unstroked {
                continue;
            }
            known(name, value)?;
        }
        Ok(Self { given })
    }

    /// The value of the property `name`, the last given.
    fn value(&self, name: &str) -> Option<&str> {
        self.given
            .iter()
            .rev()
            .find(|(given, _)| given == name)
            .map(|(_, value)| value.as_str())
    }
}

/// That `name` at `value` is a property this reader reads.
fn known(name: &str, value: &str) -> Result<(), String> {
    if READ.contains(&name) || NO_EFFECT.contains(&name) {
        return Ok(());
    }
    match AT_REST.iter().find(|(property, _)| *property == name) {
        Some((_, values)) if values.contains(&value) => Ok(()),
        Some(_) => Err(format!("its {name} `{value}`")),
        None => Err(format!("its attribute or property `{name}`")),
    }
}

/// A walk of an icon's tree: the design's area, and the layers found with
/// their bounds and the groups left out.
struct Walk {
    /// The design, in design pixels.
    design: Rect,
    /// The layers so far.
    layers: Vec<Layer>,
    /// Each layer's bounds.
    bounds: Vec<Rect>,
    /// The groups left out, by their places.
    left_out: Vec<String>,
}

impl Walk {
    /// The layers of `group`, drawn by what is `above` it; `root` for the
    /// root element.
    fn group(&mut self, group: &Element<Space>, above: &Above, root: bool) -> Result<(), String> {
        let here = |why: String| placed(group, &why);
        let transform = above.transform * own_transform(group).map_err(here)?;
        if !root && reach(group, transform)?.is_some_and(|reach| !overlaps(reach, self.design)) {
            self.left_out.push(group.at.to_string());
            return Ok(());
        }
        let presentation = Presentation::of(group).map_err(here)?;
        let inherited = inherit(&above.inherited, &presentation).map_err(here)?;
        if presentation.value("display") == Some("none") {
            return Ok(());
        }
        let own = opacity(&presentation, "opacity").map_err(here)?;
        let beneath = Above {
            transform,
            inherited,
            opacity: above.opacity * own,
        };
        let first = self.layers.len();
        for child in group
            .children
            .iter()
            .filter(|child| child.space != Space::Editor)
        {
            // An element of no namespace is none of SVG's.
            let name = match child.space {
                Space::Svg => child.name.as_str(),
                _ => "",
            };
            if name == "g" {
                self.group(child, &beneath, false)?;
            } else if SHAPES.contains(&name) {
                self.shape(child, &beneath)?;
            } else if !(DEFINITIONS.contains(&name) || SILENT.contains(&name)) {
                // A definition is drawn only where something within the
                // design refers to it, which is refused.
                return Err(placed(child, "an element this reader does not read"));
            }
        }
        // An opacity of the group's own is the group's, drawn once: a
        // layer each at it is the same only where no two overlap.
        let drawn = &self.bounds[first..];
        let overlap = drawn.iter().enumerate().any(|(at, bounds)| {
            drawn[at + 1..]
                .iter()
                .any(|other| overlaps(*bounds, *other))
        });
        if own < 1.0 && overlap {
            return Err(placed(group, "an opacity over shapes that overlap"));
        }
        Ok(())
    }

    /// The layer of `shape`, drawn by what is `above` it.
    fn shape(&mut self, shape: &Element<Space>, above: &Above) -> Result<(), String> {
        let here = |why: String| placed(shape, &why);
        let presentation = Presentation::of(shape).map_err(here)?;
        let inherited = inherit(&above.inherited, &presentation).map_err(here)?;
        let gtk_fills = FILLED.contains(&shape.name.as_str());
        if !gtk_fills && inherited.referenced {
            return Err(placed(shape, "a fill of a gradient"));
        }
        let role = role(shape).map_err(here)?;
        let drawn = presentation.value("display") != Some("none")
            && inherited.visible
            && (gtk_fills || inherited.filled);
        let own = opacity(&presentation, "opacity").map_err(here)?;
        let transform = above.transform * own_transform(shape).map_err(here)?;
        let Some(mut outline) = outline(shape).map_err(here)?.filter(|_| drawn) else {
            return Ok(());
        };
        outline.apply_affine(transform);
        let alpha = inherited.fill_opacity * own * above.opacity;
        let bounds = outline.bounding_box();
        // What is not seen is left out: a shape of no opacity, or one
        // wholly outside the design.
        if alpha <= 0.0 || !overlaps(bounds, self.design) {
            return Ok(());
        }
        self.bounds.push(bounds);
        self.layers.push(Layer {
            role,
            alpha: byte(alpha),
            fill_rule: inherited.fill_rule,
            segments: segments(&outline).map_err(|why| placed(shape, why))?,
        });
        Ok(())
    }
}

/// Whether `one` and `other` share an area.
fn overlaps(one: Rect, other: Rect) -> bool {
    one.x0 < other.x1 && other.x0 < one.x1 && one.y0 < other.y1 && other.y0 < one.y1
}

/// The bounds of every shape and picture beneath `group`, drawn by
/// `transform`, its own already in it; `None` where it holds none. What
/// cannot be read is said by its element's place.
fn reach(group: &Element<Space>, transform: Affine) -> Result<Option<Rect>, String> {
    let mut reach: Option<Rect> = None;
    for child in group
        .children
        .iter()
        .filter(|child| child.space == Space::Svg)
    {
        let name = child.name.as_str();
        let here = |why: String| placed(child, &why);
        let transform = transform * own_transform(child).map_err(here)?;
        let inner = if name == "g" {
            self::reach(child, transform)?
        } else if SHAPES.contains(&name) {
            outline(child)
                .map_err(here)?
                .map(|outline| (transform * outline).bounding_box())
        } else if name == "image" {
            Some(transform.transform_rect_bbox(picture(child).map_err(here)?))
        } else {
            None
        };
        reach = match (reach, inner) {
            (Some(reach), Some(inner)) => Some(reach.union(inner)),
            (reach, inner) => reach.or(inner),
        };
    }
    Ok(reach)
}

/// What a child of an element of `presentation` inherits, `inherited`
/// above it.
fn inherit(inherited: &Inherited, presentation: &Presentation) -> Result<Inherited, String> {
    let mut own = *inherited;
    if let Some(fill) = presentation.value("fill") {
        own.filled = fill != "none";
        own.referenced = fill.starts_with("url(");
    }
    if presentation.value("fill-opacity").is_some() {
        own.fill_opacity = opacity(presentation, "fill-opacity")?;
    }
    match presentation.value("fill-rule") {
        None | Some("inherit") => {}
        Some("nonzero") => own.fill_rule = FillRule::NonZero,
        Some("evenodd") => own.fill_rule = FillRule::EvenOdd,
        Some(other) => return Err(format!("its fill-rule `{other}`")),
    }
    match presentation.value("visibility") {
        None | Some("inherit") => {}
        Some("visible") => own.visible = true,
        Some("hidden" | "collapse") => own.visible = false,
        Some(other) => return Err(format!("its visibility `{other}`")),
    }
    // Every display but `none` draws a shape and its group as they are.
    Ok(own)
}

/// The opacity `name` of `presentation`, from nought to one: one where it
/// gives none.
fn opacity(presentation: &Presentation, name: &str) -> Result<f64, String> {
    let Some(value) = presentation.value(name) else {
        return Ok(1.0);
    };
    let number = match value.strip_suffix('%') {
        Some(percent) => number(percent).map(|percent| percent / 100.0),
        None => number(value),
    };
    number
        .map(|number| number.clamp(0.0, 1.0))
        .ok_or_else(|| format!("its {name} `{value}`"))
}

/// The role `shape` is filled in, by its class.
fn role(shape: &Element<Space>) -> Result<Role, String> {
    let mut role = Role::Foreground;
    for class in shape
        .attribute("class")
        .unwrap_or_default()
        .split_whitespace()
    {
        let Some((_, named)) = ROLES.iter().find(|(name, _)| *name == class) else {
            return Err(format!("its class `{class}`"));
        };
        if role != Role::Foreground {
            return Err("classes of two roles".to_owned());
        }
        role = *named;
    }
    Ok(role)
}

/// The transform `element` gives itself.
fn own_transform(element: &Element<Space>) -> Result<Affine, String> {
    element
        .attribute("transform")
        .map_or(Ok(Affine::IDENTITY), transform)
}

/// The transform list `value`, its first function outermost.
fn transform(value: &str) -> Result<Affine, String> {
    let refused = || format!("its transform `{value}`");
    let mut affine = Affine::IDENTITY;
    let mut rest = value.trim();
    while !rest.is_empty() {
        let (name, after) = rest.split_once('(').ok_or_else(refused)?;
        let (arguments, after) = after.split_once(')').ok_or_else(refused)?;
        let arguments = numbers(arguments).map_err(|_| refused())?;
        affine *= match (name.trim(), arguments.as_slice()) {
            ("matrix", [scale_x, skew_y, skew_x, scale_y, across, down]) => {
                Affine::new([*scale_x, *skew_y, *skew_x, *scale_y, *across, *down])
            }
            ("translate", [x]) => Affine::translate((*x, 0.0)),
            ("translate", [x, y]) => Affine::translate((*x, *y)),
            ("scale", [both]) => Affine::scale(*both),
            ("scale", [x, y]) => Affine::scale_non_uniform(*x, *y),
            ("rotate", [angle]) => Affine::rotate(angle.to_radians()),
            ("rotate", [angle, x, y]) => Affine::rotate_about(angle.to_radians(), (*x, *y)),
            _ => return Err(refused()),
        };
        rest = after
            .trim_start_matches(|character: char| character.is_whitespace() || character == ',');
    }
    Ok(affine)
}

/// The numbers of `value`, apart by whitespace or commas.
fn numbers(value: &str) -> Result<Vec<f64>, String> {
    value
        .split(|character: char| character.is_whitespace() || character == ',')
        .filter(|part| !part.is_empty())
        .map(|part| number(part).ok_or_else(|| format!("`{part}` is no number")))
        .collect()
}

/// `value` as a finite number.
fn number(value: &str) -> Option<f64> {
    value
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|number| number.is_finite())
}

/// The attribute `name` of `element` as a length in pixels -- a number,
/// `px` after it or nothing -- where it gives one.
fn geometry(element: &Element<Space>, name: &str) -> Result<Option<f64>, String> {
    element
        .attribute(name)
        .map(|value| {
            let trimmed = value.trim();
            number(trimmed.strip_suffix("px").unwrap_or(trimmed))
                .ok_or_else(|| format!("its {name} `{value}`"))
        })
        .transpose()
}

/// The area of the picture `image` in its own coordinates.
fn picture(image: &Element<Space>) -> Result<Rect, String> {
    let at = |name| geometry(image, name).map(Option::unwrap_or_default);
    let (x, y) = (at("x")?, at("y")?);
    Ok(Rect::new(x, y, x + at("width")?, y + at("height")?))
}

/// The outline of `shape` in its own coordinates; `None` where it draws
/// nothing -- empty path data, a side or a radius of nought.
fn outline(shape: &Element<Space>) -> Result<Option<BezPath>, String> {
    let at = |name| geometry(shape, name).map(Option::unwrap_or_default);
    let path = match shape.name.as_str() {
        "path" => {
            let data = shape.attribute("d").unwrap_or_default();
            if data.trim().is_empty() {
                return Ok(None);
            }
            path_data(data)?
        }
        "rect" => {
            let (x, y, width, height) = (at("x")?, at("y")?, at("width")?, at("height")?);
            if width <= 0.0 || height <= 0.0 {
                return Ok(None);
            }
            let (rx, ry) = match (geometry(shape, "rx")?, geometry(shape, "ry")?) {
                (Some(rx), Some(ry)) => (rx, ry),
                (rx, ry) => {
                    let both = rx.or(ry).unwrap_or_default();
                    (both, both)
                }
            };
            let (rx, ry) = (rx.min(width / 2.0), ry.min(height / 2.0));
            if (rx - ry).abs() > 1e-9 {
                return Err("a corner of two radii".to_owned());
            }
            let rect = Rect::new(x, y, x + width, y + height);
            if rx > 0.0 {
                RoundedRect::from_rect(rect, rx).to_path(TOLERANCE)
            } else {
                rect.to_path(TOLERANCE)
            }
        }
        "circle" => {
            let radius = at("r")?;
            if radius <= 0.0 {
                return Ok(None);
            }
            Circle::new((at("cx")?, at("cy")?), radius).to_path(TOLERANCE)
        }
        _ => {
            let (rx, ry) = (at("rx")?, at("ry")?);
            if rx <= 0.0 || ry <= 0.0 {
                return Ok(None);
            }
            Ellipse::new((at("cx")?, at("cy")?), (rx, ry), 0.0).to_path(TOLERANCE)
        }
    };
    Ok(Some(path))
}

/// The tolerance an arc of path data is made cubic curves within, in the
/// file's own coordinates.
const ARC_TOLERANCE: f64 = 0.1;

/// The bound a symbolic icon's path data is read and made a path within:
/// a work unit a command and an element, and their bytes. A design of the
/// theme's holds some hundred commands; a path past this is no icon.
const PATH_DATA: atomos_budget::Limits = atomos_budget::Limits {
    bytes: 1 << 24,
    work: 1 << 20,
};

/// `data`, a `d` attribute, read whole and made a path: a refusal, even
/// past commands SVG 2 would draw before it, refuses the icon.
fn path_data(data: &str) -> Result<BezPath, String> {
    let budget = atomos_budget::Budget::new(PATH_DATA);
    let read = atomos_svg::read(data, &budget)
        .map_err(|error| format!("its path data: {}", atomos_error::said(&error)))?;
    let (path, _bytes) = read
        .converted(ARC_TOLERANCE, &budget)
        .map_err(|error| format!("its path data: {}", atomos_error::said(&error)))?;
    Ok(path)
}

/// `alpha`, from nought to one, as a byte.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a whole number from 0 to 255"
)]
fn byte(alpha: f64) -> u8 {
    (alpha.clamp(0.0, 1.0) * 255.0).round() as u8
}

/// The segments of `outline`, in units of a design pixel.
fn segments(outline: &BezPath) -> Result<Vec<Segment>, &'static str> {
    let point = |point: atomos_geometry::Point| -> Result<Point, &'static str> {
        Ok(Point {
            x: units(point.x)?,
            y: units(point.y)?,
        })
    };
    outline
        .elements()
        .iter()
        .map(|element| {
            Ok(match *element {
                PathEl::MoveTo(to) => Segment::Move(point(to)?),
                PathEl::LineTo(to) => Segment::Line(point(to)?),
                PathEl::QuadTo(control, to) => Segment::Quad(point(control)?, point(to)?),
                PathEl::CurveTo(first, second, to) => {
                    Segment::Cubic(point(first)?, point(second)?, point(to)?)
                }
                PathEl::ClosePath => Segment::Close,
            })
        })
        .collect()
}

/// `coordinate`, in design pixels, as the nearest unit of one.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a whole number within the pack's bound"
)]
fn units(coordinate: f64) -> Result<i32, &'static str> {
    let scaled = (coordinate * f64::from(UNITS_PER_PIXEL)).round();
    if scaled.is_finite() && scaled.abs() <= f64::from(atomos_icon_pack::FARTHEST_COORDINATE) {
        Ok(scaled as i32)
    } else {
        Err("a coordinate past the pack's bound")
    }
}
