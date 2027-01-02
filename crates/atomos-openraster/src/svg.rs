// SPDX-License-Identifier: Apache-2.0

//! A layer's drawing: its text, shapes and strokes, kept editable beside
//! the pixels they were rendered to, in a subset of SVG 1.1 that atomos
//! writes and reads strictly.
//!
//! The subset is what the editor draws, and nothing else: rectangles,
//! ellipses, lines, paths of straight and cubic segments -- a pen's
//! stroke, smoothed, is cubic -- and text of lines in one font, each with
//! a fill and a stroke of constant width, a matrix, and groups of them.
//! An `atomos:role` says what a group or a figure is to the editor -- an
//! arrow, a step marker -- where its geometry alone does not. Every other
//! element, attribute or form of a value -- a relative or a quadratic
//! path command, a transform other than `matrix`, a style sheet, a
//! reference -- is refused, not passed over: the drawing is atomos's own,
//! and a drawing some program changed outside the subset is no longer
//! one atomos can edit faithfully. Other programs never read it; they show
//! the layer's rendered pixels.
//!
//! Every number is finite, and a coordinate within ten million pixels of
//! the origin, beyond any canvas; a size, a radius, a width is not
//! negative. A text keeps its spaces as written (`xml:space="preserve"`),
//! and a line of it holds no tab and no line break, so that every SVG
//! renderer sets it as the editor does.

use std::fmt::Write as _;

use atomos_xml::Bounds;

use crate::document::{Element, Space, held};
use crate::limits::Limits;
use crate::numbers::{decimal, written};
use crate::{NAMESPACE, Unwritable, unwritable};

/// SVG's namespace.
pub const SVG: &str = "http://www.w3.org/2000/svg";

/// The farthest a coordinate may lie from the origin.
const FARTHEST: f64 = 1e7;

/// The most elements a drawing may hold: 65,536. A drawing is what a
/// person drew on one layer -- captions, arrows, markers, strokes -- a few
/// hundred figures in the busiest; a pen's stroke is one path however
/// long.
const ELEMENTS: usize = 65_536;

/// The most attributes an element of the subset may have: a text has
/// twelve, and the reader refuses any other.
const ATTRIBUTES: usize = 32;

/// The most namespace declarations in scope: 8. A drawing declares SVG's
/// and atomos's.
const DECLARATIONS: usize = 8;

/// A drawing: its size, which is the layer's, and its figures, the lowest
/// first, as SVG paints them.
#[derive(Debug, Clone, PartialEq)]
pub struct Drawing {
    /// Its width in pixels.
    pub width: f64,
    /// Its height in pixels.
    pub height: f64,
    /// Its figures, the lowest first.
    pub figures: Vec<Figure>,
}

/// A figure, its place and what it is to the editor.
#[derive(Debug, Clone, PartialEq)]
pub struct Figure {
    /// Its matrix: `a b c d e f`, as SVG's `matrix()` orders them.
    pub transform: [f64; 6],
    /// What it is to the editor, where its geometry alone does not say:
    /// lower-case letters, digits and hyphens, at most 64.
    pub role: Option<String>,
    /// Its shape.
    pub shape: Shape,
}

/// The matrix that moves nothing.
pub const IDENTITY: [f64; 6] = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];

/// What a figure is.
#[derive(Debug, Clone, PartialEq)]
pub enum Shape {
    /// A group of figures, the lowest first (`<g>`).
    Group(Vec<Figure>),
    /// A rectangle, its corners rounded by a radius (`<rect>`).
    Rectangle {
        /// Its left edge.
        x: f64,
        /// Its top edge.
        y: f64,
        /// Its width.
        width: f64,
        /// Its height.
        height: f64,
        /// Its corners' radius.
        radius: f64,
        /// How it is painted.
        style: Style,
    },
    /// An ellipse (`<ellipse>`).
    Ellipse {
        /// Its centre's x.
        centre_x: f64,
        /// Its centre's y.
        centre_y: f64,
        /// Its radius across.
        radius_x: f64,
        /// Its radius down.
        radius_y: f64,
        /// How it is painted.
        style: Style,
    },
    /// A straight line (`<line>`).
    Line {
        /// Where it starts.
        from: Point,
        /// Where it ends.
        to: Point,
        /// How it is painted.
        style: Style,
    },
    /// A path of segments (`<path>`).
    Path {
        /// Its segments, the first a move.
        segments: Vec<Segment>,
        /// How it is painted.
        style: Style,
    },
    /// Lines of text in one font (`<text>` with a `<tspan>` a line).
    Text(Text),
}

/// A point.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Point {
    /// Across.
    pub x: f64,
    /// Down.
    pub y: f64,
}

/// A segment of a path, in absolute coordinates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Segment {
    /// A move to a point, beginning a subpath (`M`).
    Move(Point),
    /// A straight line to a point (`L`).
    Line(Point),
    /// A cubic Bezier curve through two control points to a point (`C`).
    Cubic(Point, Point, Point),
    /// The subpath closed (`Z`).
    Close,
}

/// How a shape is painted.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Style {
    /// Its inside.
    pub fill: Paint,
    /// Its outline.
    pub stroke: Paint,
    /// Its outline's width, the same along all of it.
    pub stroke_width: f64,
    /// How its open ends end.
    pub cap: Cap,
    /// How its corners join.
    pub join: Join,
}

/// A paint.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Paint {
    /// None.
    None,
    /// A colour, sRGB, and its opacity from 0 to 1.
    Colour {
        /// Red.
        red: u8,
        /// Green.
        green: u8,
        /// Blue.
        blue: u8,
        /// Its opacity.
        opacity: f64,
    },
}

/// How an open line ends (`stroke-linecap`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cap {
    /// At its end.
    Butt,
    /// Rounded, half its width past its end.
    Round,
    /// Squared, half its width past its end.
    Square,
}

/// How a line's corners join (`stroke-linejoin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Join {
    /// Pointed.
    Miter,
    /// Rounded.
    Round,
    /// Cut off.
    Bevel,
}

/// Text: lines set one below the other in one font, each starting at the
/// same x.
#[derive(Debug, Clone, PartialEq)]
pub struct Text {
    /// Where the first line's baseline starts, across.
    pub x: f64,
    /// Where it starts, down.
    pub y: f64,
    /// The font's family, as fontconfig matches it.
    pub family: String,
    /// The font's size in pixels.
    pub size: f64,
    /// Its weight, 1 to 1000; 400 is normal, 700 bold.
    pub weight: u16,
    /// Whether it is italic.
    pub italic: bool,
    /// How it is painted.
    pub fill: Paint,
    /// How far each line lies below the one before, in pixels: written as
    /// `atomos:line-height`, so that a text of one line keeps it, and as
    /// each later line's `dy`, so that SVG sets the lines as the editor
    /// does.
    pub line_height: f64,
    /// The lines.
    pub lines: Vec<String>,
}

impl Default for Style {
    /// An opaque black fill, no outline, an outline's width of a pixel,
    /// butt ends and pointed corners: SVG's initial values, what every SVG
    /// renderer paints a shape that says nothing of its style with.
    fn default() -> Self {
        Self {
            fill: Paint::Colour {
                red: 0,
                green: 0,
                blue: 0,
                opacity: 1.0,
            },
            stroke: Paint::None,
            stroke_width: 1.0,
            cap: Cap::Butt,
            join: Join::Miter,
        }
    }
}

impl Cap {
    /// Its word in `stroke-linecap`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Butt => "butt",
            Self::Round => "round",
            Self::Square => "square",
        }
    }
}

impl Join {
    /// Its word in `stroke-linejoin`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Miter => "miter",
            Self::Round => "round",
            Self::Bevel => "bevel",
        }
    }
}

atomos_error::error! {
    /// Why a drawing was refused.
    #[derive(Debug)]
    pub enum Error {
        /// No well-formed XML, or none the reader takes within the limits:
        /// said as the reader says it, the place and then the reason, the
        /// project saying once which drawing it is.
        #[error(transparent)]
        Xml(#[from] atomos_xml::Error),
        /// No `<svg>` root.
        #[error("the drawing's root is no SVG `<svg>`")]
        Root,
        /// An element outside the subset.
        #[error("the drawing holds `<{0}>`, which is no element of atomos's subset of SVG")]
        Element(String),
        /// An attribute outside the subset.
        #[error(
            "the drawing's `<{element}>` has `{attribute}`, which is no attribute of atomos's subset of it"
        )]
        Attribute {
            /// The element.
            element: String,
            /// The attribute.
            attribute: String,
        },
        /// An attribute the subset requires, missing.
        #[error("the drawing's `<{element}>` lacks its `{attribute}`")]
        Missing {
            /// The element.
            element: &'static str,
            /// The attribute.
            attribute: &'static str,
        },
        /// A value out of what it may be.
        #[error("the drawing's `<{element}>` says {attribute}={value:?}, which {why}")]
        Value {
            /// The element.
            element: &'static str,
            /// The attribute.
            attribute: &'static str,
            /// What it says, cut to a hundred characters.
            value: String,
            /// What it may be.
            why: &'static str,
        },
        /// Text where the subset has none.
        #[error("the drawing's `<{0}>` holds text, which only a line of text may")]
        Text(&'static str),
        /// More figures, path segments and lines than the budget.
        #[error(
            "the drawing brings the figures, path segments and lines of text read past the {limit} they may be"
        )]
        Figures {
            /// The bound.
            limit: usize,
        },
        /// A line of text that holds a tab or a line break.
        #[error("the drawing's `<tspan>` holds a tab or a line break, which a line of text does not")]
        Line,
    }
}

/// The refusal of `value` of `attribute` on `element`, which `why`.
fn refused(
    element: &'static str,
    attribute: &'static str,
    value: &str,
    why: &'static str,
) -> Error {
    Error::Value {
        element,
        attribute,
        value: value.chars().take(100).collect(),
        why,
    }
}

/// What the drawings read so far may still hold: figures, path segments
/// and lines of text, each one -- what reading a drawing costs, beyond its
/// bytes.
pub(crate) struct Budget {
    /// What is left.
    left: usize,
    /// The bound.
    limit: usize,
}

impl Budget {
    /// A budget of `limit`.
    pub(crate) fn new(limit: usize) -> Self {
        Self { left: limit, limit }
    }

    /// One more figure, segment or line, within the budget.
    fn spent(&mut self) -> Result<(), Error> {
        self.left = self
            .left
            .checked_sub(1)
            .ok_or(Error::Figures { limit: self.limit })?;
        Ok(())
    }
}

/// The drawing `input` says, read under `limits`: its size, its depth,
/// its elements, and its figures, path segments and lines of text.
///
/// # Errors
///
/// [`Error`], naming what is outside the subset or out of range.
pub fn read(input: &[u8], limits: &Limits) -> Result<Drawing, Error> {
    within(input, limits, &mut Budget::new(limits.figures))
}

/// The drawing `input` says, read under `limits`, what it holds spent
/// from `budget`: what all drawings of a project together may hold.
pub(crate) fn within(input: &[u8], limits: &Limits, budget: &mut Budget) -> Result<Drawing, Error> {
    let root: Element = atomos_xml::read(
        input,
        &Bounds {
            bytes: limits.document_bytes,
            depth: limits.depth,
            elements: ELEMENTS,
            attributes: ATTRIBUTES,
            declarations: DECLARATIONS,
            // A line of text is as long as the document lets it be.
            text: limits.document_bytes,
            namespaces: DECLARATIONS,
            definitions: 0,
        },
    )?;
    if !root.is(Space::Svg, "svg") {
        return Err(Error::Root);
    }
    let attributes = Attributes::of(
        &root,
        "svg",
        &["version", "width", "height", "viewBox"],
        &[],
        &[],
    )?;
    let width = attributes.size("width")?;
    let height = attributes.size("height")?;
    let view = attributes.required("viewBox")?;
    if numbers(view).as_deref() != Some(&[0.0, 0.0, width, height][..]) {
        return Err(refused(
            "svg",
            "viewBox",
            view,
            "is not the drawing's own size from the origin",
        ));
    }
    if attributes.required("version")? != "1.1" {
        return Err(refused(
            "svg",
            "version",
            attributes.required("version")?,
            "is not 1.1",
        ));
    }
    if !root.text.trim_matches(is_space).is_empty() {
        return Err(Error::Text("svg"));
    }
    Ok(Drawing {
        width,
        height,
        figures: figures(&root, budget)?,
    })
}

/// Whether `character` is whitespace as XML and SVG say it.
fn is_space(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\r')
}

/// The numbers of `text`, separated by whitespace or a comma; none where
/// one is no number.
fn numbers(text: &str) -> Option<Vec<f64>> {
    text.split(|character: char| is_space(character) || character == ',')
        .filter(|part| !part.is_empty())
        .map(decimal)
        .collect()
}

/// The figures inside `element`, spent from `budget`.
fn figures(element: &Element, budget: &mut Budget) -> Result<Vec<Figure>, Error> {
    element
        .children
        .iter()
        .map(|child| figure(child, budget))
        .collect()
}

/// An element's attributes, each of the subset's, as a figure is read.
struct Attributes<'a> {
    /// The element.
    element: &'a Element,
    /// Its name, for an error.
    name: &'static str,
}

impl<'a> Attributes<'a> {
    /// The attributes of `element`, named `name`, which may be `allowed`
    /// and, of atomos's namespace, `atomos`, and of XML's, `xml`; any
    /// other refused.
    fn of(
        element: &'a Element,
        name: &'static str,
        allowed: &[&str],
        atomos: &[&str],
        xml: &[&str],
    ) -> Result<Self, Error> {
        for attribute in &element.attributes {
            let known = match attribute.space {
                Space::None => allowed.contains(&attribute.name.as_str()),
                Space::Atomos => atomos.contains(&attribute.name.as_str()),
                Space::Xml => xml.contains(&attribute.name.as_str()),
                Space::Svg | Space::Other => false,
            };
            if !known {
                return Err(Error::Attribute {
                    element: name.to_owned(),
                    attribute: attribute.name.chars().take(100).collect(),
                });
            }
        }
        Ok(Self { element, name })
    }

    /// The value of `attribute`, which must be there.
    fn required(&self, attribute: &'static str) -> Result<&'a str, Error> {
        self.element.attribute(attribute).ok_or(Error::Missing {
            element: self.name,
            attribute,
        })
    }

    /// The coordinate `attribute` says, 0 where it says none.
    fn coordinate(&self, attribute: &'static str) -> Result<f64, Error> {
        self.element.attribute(attribute).map_or(Ok(0.0), |value| {
            decimal(value)
                .filter(|value| value.abs() <= FARTHEST)
                .ok_or_else(|| {
                    refused(
                        self.name,
                        attribute,
                        value,
                        "is no number within ten million of the origin",
                    )
                })
        })
    }

    /// The size `attribute` says, which must be there.
    fn size(&self, attribute: &'static str) -> Result<f64, Error> {
        let value = self.required(attribute)?;
        self.sized(attribute, value)
    }

    /// `value` of `attribute` as a size: no negative number, within ten
    /// million.
    fn sized(&self, attribute: &'static str, value: &str) -> Result<f64, Error> {
        decimal(value)
            .filter(|value| (0.0..=FARTHEST).contains(value))
            .ok_or_else(|| {
                refused(
                    self.name,
                    attribute,
                    value,
                    "is no number from 0 to ten million",
                )
            })
    }

    /// The size `attribute` says, `default` where it says none.
    fn size_or(&self, attribute: &'static str, default: f64) -> Result<f64, Error> {
        self.element
            .attribute(attribute)
            .map_or(Ok(default), |value| self.sized(attribute, value))
    }

    /// The paint `attribute` and its opacity, `opacity`, say: SVG's none
    /// where `attribute` is `none`, `default` where it says nothing.
    fn paint(
        &self,
        attribute: &'static str,
        opacity: &'static str,
        default: Paint,
    ) -> Result<Paint, Error> {
        let Some(value) = self.element.attribute(attribute) else {
            if self.element.attribute(opacity).is_some() {
                return Err(Error::Missing {
                    element: self.name,
                    attribute,
                });
            }
            return Ok(default);
        };
        if value == "none" {
            if self.element.attribute(opacity).is_some() {
                return Err(refused(self.name, opacity, "", "is said of no paint"));
            }
            return Ok(Paint::None);
        }
        let colour = value
            .strip_prefix('#')
            .filter(|hex| hex.len() == 6 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            .ok_or_else(|| {
                refused(
                    self.name,
                    attribute,
                    value,
                    "is neither none nor a colour as #rrggbb",
                )
            })?;
        let opacity = match self.element.attribute(opacity) {
            None => 1.0,
            Some(text) => decimal(text)
                .filter(|value| (0.0..=1.0).contains(value))
                .ok_or_else(|| refused(self.name, opacity, text, "is no number from 0 to 1"))?,
        };
        let [_, red, green, blue] = colour.to_be_bytes();
        Ok(Paint::Colour {
            red,
            green,
            blue,
            opacity,
        })
    }

    /// The style the element's presentation attributes say.
    fn style(&self) -> Result<Style, Error> {
        let initial = Style::default();
        let cap = match self.element.attribute("stroke-linecap") {
            None | Some("butt") => Cap::Butt,
            Some("round") => Cap::Round,
            Some("square") => Cap::Square,
            Some(other) => {
                return Err(refused(
                    self.name,
                    "stroke-linecap",
                    other,
                    "is not butt, round or square",
                ));
            }
        };
        let join = match self.element.attribute("stroke-linejoin") {
            None | Some("miter") => Join::Miter,
            Some("round") => Join::Round,
            Some("bevel") => Join::Bevel,
            Some(other) => {
                return Err(refused(
                    self.name,
                    "stroke-linejoin",
                    other,
                    "is not miter, round or bevel",
                ));
            }
        };
        Ok(Style {
            fill: self.paint("fill", "fill-opacity", initial.fill)?,
            stroke: self.paint("stroke", "stroke-opacity", initial.stroke)?,
            stroke_width: self.size_or("stroke-width", initial.stroke_width)?,
            cap,
            join,
        })
    }

    /// The matrix `transform` says, the identity where it says none.
    fn transform(&self) -> Result<[f64; 6], Error> {
        let Some(value) = self.element.attribute("transform") else {
            return Ok(IDENTITY);
        };
        value
            .trim_matches(is_space)
            .strip_prefix("matrix(")
            .and_then(|rest| rest.strip_suffix(')'))
            .and_then(numbers)
            .and_then(|numbers| <[f64; 6]>::try_from(numbers).ok())
            .filter(|matrix| matrix.iter().all(|value| value.abs() <= FARTHEST))
            .ok_or_else(|| {
                refused(
                    self.name,
                    "transform",
                    value,
                    "is no matrix() of six numbers within ten million",
                )
            })
    }

    /// The value of the attribute `name` in `space`.
    fn of_space(&self, space: Space, name: &str) -> Option<&'a str> {
        self.element
            .attributes
            .iter()
            .find(|attribute| attribute.space == space && attribute.name == name)
            .map(|attribute| attribute.value.as_str())
    }

    /// What `atomos:role` says.
    fn role(&self) -> Result<Option<String>, Error> {
        match self.of_space(Space::Atomos, "role") {
            None => Ok(None),
            Some(role) if named(role) => Ok(Some(role.to_owned())),
            Some(role) => Err(refused(
                self.name,
                "atomos:role",
                role,
                "is no role: lower-case letters, digits and hyphens, at most 64",
            )),
        }
    }
}

/// Whether `role` is one: lower-case letters, digits and hyphens,
/// beginning with a letter, at most 64.
fn named(role: &str) -> bool {
    role.len() <= 64
        && role.starts_with(|character: char| character.is_ascii_lowercase())
        && role
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// The presentation attributes every painted shape may have.
const PAINTED: [&str; 8] = [
    "fill",
    "fill-opacity",
    "stroke",
    "stroke-opacity",
    "stroke-width",
    "stroke-linecap",
    "stroke-linejoin",
    "transform",
];

/// `element` read as a figure, spent from `budget` with all it holds.
fn figure(element: &Element, budget: &mut Budget) -> Result<Figure, Error> {
    budget.spent()?;
    let allowed = |own: &[&'static str]| -> Vec<&'static str> {
        own.iter().chain(PAINTED.iter()).copied().collect()
    };
    let (name, attributes): (&'static str, Vec<&'static str>) =
        match (element.space, element.name.as_str()) {
            (Space::Svg, "g") => ("g", vec!["transform"]),
            (Space::Svg, "rect") => ("rect", allowed(&["x", "y", "width", "height", "rx"])),
            (Space::Svg, "ellipse") => ("ellipse", allowed(&["cx", "cy", "rx", "ry"])),
            (Space::Svg, "line") => ("line", allowed(&["x1", "y1", "x2", "y2"])),
            (Space::Svg, "path") => ("path", allowed(&["d"])),
            (Space::Svg, "text") => (
                "text",
                vec![
                    "x",
                    "y",
                    "font-family",
                    "font-size",
                    "font-weight",
                    "font-style",
                    "fill",
                    "fill-opacity",
                    "transform",
                ],
            ),
            _ => return Err(Error::Element(element.name.chars().take(100).collect())),
        };
    let (atomos, xml): (&[&str], &[&str]) = if name == "text" {
        (&["role", "line-height"], &["space"])
    } else {
        (&["role"], &[])
    };
    let read = Attributes::of(element, name, &attributes, atomos, xml)?;
    if name != "text" && !element.text.trim_matches(is_space).is_empty() {
        return Err(Error::Text(name));
    }
    if !matches!(name, "g" | "text")
        && let Some(child) = element.children.first()
    {
        return Err(Error::Element(child.name.chars().take(100).collect()));
    }
    let shape = match name {
        "g" => Shape::Group(figures(element, budget)?),
        "rect" => Shape::Rectangle {
            x: read.coordinate("x")?,
            y: read.coordinate("y")?,
            width: read.size("width")?,
            height: read.size("height")?,
            radius: read.size_or("rx", 0.0)?,
            style: read.style()?,
        },
        "ellipse" => Shape::Ellipse {
            centre_x: read.coordinate("cx")?,
            centre_y: read.coordinate("cy")?,
            radius_x: read.size("rx")?,
            radius_y: read.size("ry")?,
            style: read.style()?,
        },
        "line" => Shape::Line {
            from: Point {
                x: read.coordinate("x1")?,
                y: read.coordinate("y1")?,
            },
            to: Point {
                x: read.coordinate("x2")?,
                y: read.coordinate("y2")?,
            },
            style: read.style()?,
        },
        "path" => Shape::Path {
            segments: path(read.required("d")?, budget)?,
            style: read.style()?,
        },
        _ => Shape::Text(text(element, &read, budget)?),
    };
    Ok(Figure {
        transform: read.transform()?,
        role: read.role()?,
        shape,
    })
}

/// The segments of the path data `data`, each spent from `budget`:
/// absolute commands `M`, `L`, `C` and `Z`, each a token of its own before
/// its numbers -- as [`write`] writes them -- the first a move.
///
/// The data is read by the one reader of SVG's path data, `atomos-svg`,
/// and the subset held to what it read: no implied, relative or other
/// command, every letter and every number a token of its own between
/// whitespace and commas, every coordinate within [`FARTHEST`].
fn path(data: &str, budget: &mut Budget) -> Result<Vec<Segment>, Error> {
    let malformed = || {
        refused(
            "path",
            "d",
            data,
            "is no path of absolute M, L, C and Z beginning with M",
        )
    };
    // A work unit a command, as many as the figures `budget` has left, so
    // that a path of more is refused as it was always refused: as more
    // figures than the budget. Its bytes are bounded by that work, a
    // command's each.
    let reading = atomos_budget::Budget::new(atomos_budget::Limits {
        bytes: u64::MAX,
        work: u64::try_from(budget.left).unwrap_or(u64::MAX),
    });
    let read = match atomos_svg::read(data, &reading) {
        Ok(read) => read,
        Err(atomos_svg::Error::Stopped(_)) => {
            return Err(Error::Figures {
                limit: budget.limit,
            });
        }
        Err(atomos_svg::Error::Malformed { .. }) => return Err(malformed()),
    };
    // Each token between whitespace and commas one letter or one number:
    // as many tokens as the letters and numbers read.
    let tokens = data
        .split(|character: char| is_space(character) || character == ',')
        .filter(|part| !part.is_empty())
        .count();
    let read_alone: usize = read
        .commands()
        .iter()
        .map(|command| usize::from(!command.implied) + command.parameters.numbers().count())
        .sum();
    if tokens != read_alone {
        return Err(malformed());
    }
    let point = |pair: atomos_svg::Pair| {
        if pair.x.abs() <= FARTHEST && pair.y.abs() <= FARTHEST {
            Ok(Point {
                x: pair.x,
                y: pair.y,
            })
        } else {
            Err(malformed())
        }
    };
    let mut segments = Vec::new();
    for command in read.commands() {
        budget.spent()?;
        if command.implied || command.coordinates != atomos_svg::Coordinates::Absolute {
            return Err(malformed());
        }
        segments.push(match command.parameters {
            atomos_svg::Parameters::Move { to } => Segment::Move(point(to)?),
            atomos_svg::Parameters::Line { to } => Segment::Line(point(to)?),
            atomos_svg::Parameters::Cubic { first, second, to } => {
                Segment::Cubic(point(first)?, point(second)?, point(to)?)
            }
            atomos_svg::Parameters::Close => Segment::Close,
            _ => return Err(malformed()),
        });
    }
    if matches!(segments.first(), Some(Segment::Move(_))) {
        Ok(segments)
    } else {
        Err(malformed())
    }
}

/// The text `element`, a `<text>` whose attributes `read` reads: a
/// `<tspan>` a line, each at the text's x, the first at its y, each
/// after one line height below the one before.
///
/// Whitespace between its lines is refused too: a text keeps its spaces,
/// and a renderer would set it.
fn text(element: &Element, read: &Attributes<'_>, budget: &mut Budget) -> Result<Text, Error> {
    if !element.text.is_empty() {
        return Err(Error::Text("text"));
    }
    let x = read.coordinate("x")?;
    let weight = match element.attribute("font-weight") {
        None => 400,
        Some(value) => value
            .parse::<u16>()
            .ok()
            .filter(|weight| (1..=1000).contains(weight))
            .ok_or_else(|| refused("text", "font-weight", value, "is no weight from 1 to 1000"))?,
    };
    let italic = match element.attribute("font-style") {
        None | Some("normal") => false,
        Some("italic") => true,
        Some(other) => {
            return Err(refused(
                "text",
                "font-style",
                other,
                "is neither normal nor italic",
            ));
        }
    };
    let family = read.required("font-family")?;
    if family.is_empty() {
        return Err(refused("text", "font-family", family, "names no family"));
    }
    match read.of_space(Space::Xml, "space") {
        Some("preserve") => {}
        Some(other) => {
            return Err(refused("text", "xml:space", other, "is not preserve"));
        }
        None => {
            return Err(Error::Missing {
                element: "text",
                attribute: "xml:space",
            });
        }
    }
    let line_height = match read.of_space(Space::Atomos, "line-height") {
        None => {
            return Err(Error::Missing {
                element: "text",
                attribute: "atomos:line-height",
            });
        }
        Some(value) => read.sized("atomos:line-height", value)?,
    };
    let lines = lines(element, x, line_height, budget)?;
    Ok(Text {
        x,
        y: read.coordinate("y")?,
        family: family.to_owned(),
        size: read.size("font-size")?,
        weight,
        italic,
        fill: read.paint("fill", "fill-opacity", Style::default().fill)?,
        line_height,
        lines,
    })
}

/// The lines of the text `element`, whose lines start at `x`, each
/// `line_height` below the one before, each spent from `budget`: a
/// `<tspan>` a line, holding no tab and no line break.
fn lines(
    element: &Element,
    x: f64,
    line_height: f64,
    budget: &mut Budget,
) -> Result<Vec<String>, Error> {
    let mut lines = Vec::new();
    for (index, child) in element.children.iter().enumerate() {
        budget.spent()?;
        if !child.is(Space::Svg, "tspan") {
            return Err(Error::Element(child.name.chars().take(100).collect()));
        }
        let span = Attributes::of(child, "tspan", &["x", "dy"], &[], &[])?;
        if let Some(inner) = child.children.first() {
            return Err(Error::Element(inner.name.chars().take(100).collect()));
        }
        if span.coordinate("x")?.to_bits() != x.to_bits() || span.element.attribute("x").is_none() {
            return Err(refused(
                "tspan",
                "x",
                child.attribute("x").unwrap_or_default(),
                "is not the text's own x",
            ));
        }
        let step = if index == 0 { 0.0 } else { line_height };
        if span.coordinate("dy")?.to_bits() != step.to_bits()
            || span.element.attribute("dy").is_none()
        {
            return Err(refused(
                "tspan",
                "dy",
                child.attribute("dy").unwrap_or_default(),
                "is not 0 on the first line and the line height on every other",
            ));
        }
        if child.text.contains(['\t', '\n', '\r']) {
            return Err(Error::Line);
        }
        lines.push(child.text.clone());
    }
    Ok(lines)
}

/// `value` written as a coordinate of `what`: a number within ten million
/// of the origin.
fn coordinate(what: &str, value: f64) -> Result<String, Unwritable> {
    if value.abs() <= FARTHEST {
        Ok(written(value))
    } else {
        Err(unwritable(
            what,
            "has a coordinate that is no number within ten million of the origin",
        ))
    }
}

/// `value` written as a size of `what`: a number from 0 to ten million.
fn size(what: &str, value: f64) -> Result<String, Unwritable> {
    if (0.0..=FARTHEST).contains(&value) {
        Ok(written(value))
    } else {
        Err(unwritable(
            what,
            "has a size that is no number from 0 to ten million",
        ))
    }
}

/// `paint` written as the attribute `attribute` and its opacity,
/// `opacity`, the opacity only where it is not 1.
fn painted(what: &str, attribute: &str, opacity: &str, paint: Paint) -> Result<String, Unwritable> {
    match paint {
        Paint::None => Ok(format!(" {attribute}=\"none\"")),
        Paint::Colour {
            red,
            green,
            blue,
            opacity: alpha,
        } => {
            if !(0.0..=1.0).contains(&alpha) {
                return Err(unwritable(
                    what,
                    "has a paint whose opacity is out of 0 to 1",
                ));
            }
            let mut out = format!(
                " {attribute}=\"#{}\"",
                atomos_hexadecimal::encode([red, green, blue])
            );
            if alpha.to_bits() != 1.0_f64.to_bits() {
                let _ = write!(out, " {opacity}=\"{}\"", written(alpha));
            }
            Ok(out)
        }
    }
}

/// `style` written as presentation attributes.
fn styled(what: &str, style: &Style) -> Result<String, Unwritable> {
    Ok(format!(
        "{}{} stroke-width=\"{}\" stroke-linecap=\"{}\" stroke-linejoin=\"{}\"",
        painted(what, "fill", "fill-opacity", style.fill)?,
        painted(what, "stroke", "stroke-opacity", style.stroke)?,
        size(what, style.stroke_width)?,
        style.cap.word(),
        style.join.word()
    ))
}

/// `point` written as two numbers.
fn point(what: &str, point: Point) -> Result<String, Unwritable> {
    Ok(format!(
        "{} {}",
        coordinate(what, point.x)?,
        coordinate(what, point.y)?
    ))
}

/// `drawing` written in the subset: the same drawing is the same bytes,
/// and reads back as itself.
///
/// # Errors
///
/// [`Unwritable`], for what [`read`] would refuse: a number out of its
/// range, a path that does not begin with a move, a weight out of 1 to
/// 1000, a family of no name, a role that is none, a character XML
/// cannot hold.
pub fn write(drawing: &Drawing) -> Result<String, Unwritable> {
    let width = size("the drawing", drawing.width)?;
    let height = size("the drawing", drawing.height)?;
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg xmlns=\"{SVG}\" xmlns:atomos=\"{NAMESPACE}\" \
         version=\"1.1\" width=\"{width}\" height=\"{height}\" viewBox=\"0 0 {width} {height}\">\n"
    );
    written_figures(&mut out, &drawing.figures, 1)?;
    out.push_str("</svg>\n");
    Ok(out)
}

/// `figures` written into `out`, indented `depth` levels.
fn written_figures(out: &mut String, figures: &[Figure], depth: usize) -> Result<(), Unwritable> {
    for figure in figures {
        let indent = "  ".repeat(depth);
        let mut common = String::new();
        if figure.transform != IDENTITY {
            let numbers: Vec<String> = figure
                .transform
                .iter()
                .map(|value| coordinate("a figure's matrix", *value))
                .collect::<Result<_, _>>()?;
            let _ = write!(common, " transform=\"matrix({})\"", numbers.join(" "));
        }
        if let Some(role) = &figure.role {
            if !named(role) {
                return Err(unwritable(
                    role,
                    "is no role: lower-case letters, digits and hyphens, at most 64",
                ));
            }
            let _ = write!(common, " atomos:role=\"{role}\"");
        }
        out.push_str(&indent);
        match &figure.shape {
            Shape::Group(figures) => {
                let _ = writeln!(out, "<g{common}>");
                written_figures(out, figures, depth + 1)?;
                out.push_str(&indent);
                out.push_str("</g>\n");
            }
            Shape::Rectangle {
                x,
                y,
                width,
                height,
                radius,
                style,
            } => {
                let _ = writeln!(
                    out,
                    "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{}\"{}{common}/>",
                    coordinate("a rectangle", *x)?,
                    coordinate("a rectangle", *y)?,
                    size("a rectangle", *width)?,
                    size("a rectangle", *height)?,
                    size("a rectangle", *radius)?,
                    styled("a rectangle", style)?
                );
            }
            Shape::Ellipse {
                centre_x,
                centre_y,
                radius_x,
                radius_y,
                style,
            } => {
                let _ = writeln!(
                    out,
                    "<ellipse cx=\"{}\" cy=\"{}\" rx=\"{}\" ry=\"{}\"{}{common}/>",
                    coordinate("an ellipse", *centre_x)?,
                    coordinate("an ellipse", *centre_y)?,
                    size("an ellipse", *radius_x)?,
                    size("an ellipse", *radius_y)?,
                    styled("an ellipse", style)?
                );
            }
            Shape::Line { from, to, style } => {
                let _ = writeln!(
                    out,
                    "<line x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\"{}{common}/>",
                    coordinate("a line", from.x)?,
                    coordinate("a line", from.y)?,
                    coordinate("a line", to.x)?,
                    coordinate("a line", to.y)?,
                    styled("a line", style)?
                );
            }
            Shape::Path { segments, style } => {
                let _ = writeln!(
                    out,
                    "<path d=\"{}\"{}{common}/>",
                    path_data(segments)?,
                    styled("a path", style)?
                );
            }
            Shape::Text(text) => written_text(out, text, &common)?,
        }
    }
    Ok(())
}

/// `segments` written as a path's data: each command a token of its own
/// before its numbers.
fn path_data(segments: &[Segment]) -> Result<String, Unwritable> {
    if !matches!(segments.first(), Some(Segment::Move(_))) {
        return Err(unwritable("a path", "does not begin with a move"));
    }
    let mut data = Vec::new();
    for segment in segments {
        data.push(match segment {
            Segment::Move(to) => format!("M {}", point("a path", *to)?),
            Segment::Line(to) => format!("L {}", point("a path", *to)?),
            Segment::Cubic(first, second, to) => format!(
                "C {} {} {}",
                point("a path", *first)?,
                point("a path", *second)?,
                point("a path", *to)?
            ),
            Segment::Close => "Z".to_owned(),
        });
    }
    Ok(data.join(" "))
}

/// `text` written into `out`, with the attributes `common` all figures
/// have.
fn written_text(out: &mut String, text: &Text, common: &str) -> Result<(), Unwritable> {
    if !(1..=1000).contains(&text.weight) {
        return Err(unwritable("a text", "has a weight out of 1 to 1000"));
    }
    if text.family.is_empty() {
        return Err(unwritable("a text", "names no font family"));
    }
    let x = coordinate("a text", text.x)?;
    let _ = write!(
        out,
        "<text x=\"{x}\" y=\"{}\" font-family=\"{}\" font-size=\"{}\" font-weight=\"{}\" \
         font-style=\"{}\"{} atomos:line-height=\"{}\" xml:space=\"preserve\"{common}>",
        coordinate("a text", text.y)?,
        held("a text's font family", &text.family)?,
        size("a text", text.size)?,
        text.weight,
        if text.italic { "italic" } else { "normal" },
        painted("a text", "fill", "fill-opacity", text.fill)?,
        size("a text", text.line_height)?
    );
    let height = written(text.line_height);
    for (index, line) in text.lines.iter().enumerate() {
        if line.contains(['\t', '\n', '\r']) {
            return Err(unwritable("a line of text", "holds a tab or a line break"));
        }
        let _ = write!(
            out,
            "<tspan x=\"{x}\" dy=\"{}\">{}</tspan>",
            if index == 0 { "0" } else { &height },
            held("a line of text", line)?
        );
    }
    out.push_str("</text>\n");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        Cap, Drawing, Error, Figure, IDENTITY, Join, Paint, Point, SVG, Segment, Shape, Style,
        Text, read, write,
    };
    use crate::NAMESPACE;
    use crate::limits::Limits;

    fn drawing_of(body: &str) -> String {
        format!(
            "<svg xmlns=\"{SVG}\" xmlns:atomos=\"{NAMESPACE}\" version=\"1.1\" width=\"10\" height=\"5\" \
             viewBox=\"0 0 10 5\">{body}</svg>"
        )
    }

    fn read_ok(text: &str) -> Drawing {
        read(text.as_bytes(), &Limits::default())
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
    }

    fn refusal(text: &str) -> String {
        atomos_error::said(&read(text.as_bytes(), &Limits::default()).expect_err("refused"))
    }

    fn red(opacity: f64) -> Paint {
        Paint::Colour {
            red: 255,
            green: 0,
            blue: 16,
            opacity,
        }
    }

    fn text_figure() -> Figure {
        Figure {
            transform: [1.0, 0.0, 0.0, 1.0, 3.0, 4.0],
            role: None,
            shape: Shape::Text(Text {
                x: 12.0,
                y: 40.0,
                family: "Cantarell & \"Sans\"".to_owned(),
                size: 24.0,
                weight: 700,
                italic: true,
                fill: red(0.75),
                line_height: 30.0,
                lines: vec![
                    " first <line> ".to_owned(),
                    String::new(),
                    "third  line".to_owned(),
                ],
            }),
        }
    }

    fn plain_text() -> Figure {
        Figure {
            transform: IDENTITY,
            role: None,
            shape: Shape::Text(Text {
                x: 0.0,
                y: 0.0,
                family: "Sans".to_owned(),
                size: 10.0,
                weight: 400,
                italic: false,
                fill: Paint::None,
                line_height: 12.0,
                lines: vec!["one".to_owned()],
            }),
        }
    }

    fn every_figure() -> Drawing {
        let style = Style {
            fill: red(0.5),
            stroke: Paint::None,
            stroke_width: 2.5,
            cap: Cap::Round,
            join: Join::Bevel,
        };
        Drawing {
            width: 640.0,
            height: 480.5,
            figures: vec![
                Figure {
                    transform: [0.5, 0.1, -0.1, 0.5, 10.0, -20.0],
                    role: Some("arrow".to_owned()),
                    shape: Shape::Group(vec![
                        Figure {
                            transform: IDENTITY,
                            role: None,
                            shape: Shape::Line {
                                from: Point { x: 1.0, y: 2.0 },
                                to: Point { x: -3.0, y: 4.25 },
                                style: Style::default(),
                            },
                        },
                        Figure {
                            transform: IDENTITY,
                            role: Some("head".to_owned()),
                            shape: Shape::Path {
                                segments: vec![
                                    Segment::Move(Point { x: 0.0, y: 0.0 }),
                                    Segment::Line(Point { x: 1.0, y: 1.0 }),
                                    Segment::Cubic(
                                        Point { x: 2.0, y: 3.0 },
                                        Point { x: 4.0, y: 5.0 },
                                        Point { x: 6.0, y: 7.0 },
                                    ),
                                    Segment::Close,
                                    Segment::Move(Point { x: 9.0, y: 9.0 }),
                                ],
                                style,
                            },
                        },
                    ]),
                },
                Figure {
                    transform: IDENTITY,
                    role: None,
                    shape: Shape::Rectangle {
                        x: -5.0,
                        y: 6.0,
                        width: 100.0,
                        height: 50.0,
                        radius: 4.0,
                        style,
                    },
                },
                Figure {
                    transform: IDENTITY,
                    role: Some("step-marker".to_owned()),
                    shape: Shape::Ellipse {
                        centre_x: 50.0,
                        centre_y: 60.0,
                        radius_x: 7.0,
                        radius_y: 0.0,
                        style: Style {
                            stroke: red(1.0),
                            ..style
                        },
                    },
                },
                text_figure(),
                plain_text(),
            ],
        }
    }

    #[test]
    fn a_drawing_of_every_figure_written_reads_back_as_itself() {
        let drawing = every_figure();
        let text = write(&drawing).expect("written");
        assert_eq!(write(&drawing).as_ref(), Ok(&text));
        assert_eq!(read_ok(&text), drawing);
        assert!(
            text.contains("<path d=\"M 0 0 L 1 1 C 2 3 4 5 6 7 Z M 9 9\""),
            "{text}"
        );
        assert!(
            text.contains("transform=\"matrix(0.5 0.1 -0.1 0.5 10 -20)\" atomos:role=\"arrow\""),
            "{text}"
        );
    }

    #[test]
    fn what_the_subset_leaves_unsaid_reads_as_svg_s_initial_values() {
        let drawing = read_ok(&drawing_of(
            "<rect width=\"1\" height=\"2\"/><text font-family=\"Sans\" font-size=\"9\" \
             atomos:line-height=\"0\" xml:space=\"preserve\"/>",
        ));
        let Shape::Rectangle {
            x,
            y,
            radius,
            style,
            ..
        } = &drawing.figures[0].shape
        else {
            panic!("a rectangle")
        };
        assert_eq!((*x, *y, *radius), (0.0, 0.0, 0.0));
        assert_eq!(*style, Style::default());
        let black = Paint::Colour {
            red: 0,
            green: 0,
            blue: 0,
            opacity: 1.0,
        };
        assert_eq!(
            (style.fill, style.stroke, style.stroke_width),
            (black, Paint::None, 1.0),
            "filled black, not outlined, as SVG 1.1 paints a shape that says nothing"
        );
        assert_eq!((style.cap, style.join), (Cap::Butt, Join::Miter));
        let Shape::Text(text) = &drawing.figures[1].shape else {
            panic!("a text")
        };
        assert_eq!(
            (text.weight, text.italic, text.lines.len()),
            (400, false, 0)
        );
        assert_eq!(
            text.fill,
            Paint::Colour {
                red: 0,
                green: 0,
                blue: 0,
                opacity: 1.0
            }
        );
        assert_eq!(drawing.figures[0].transform, IDENTITY);
    }

    #[test]
    fn a_root_that_is_not_the_drawing_s_own_is_refused() {
        assert_eq!(refusal("<svg/>"), "the drawing's root is no SVG `<svg>`");
        let root = |attributes: &str| refusal(&format!("<svg xmlns=\"{SVG}\" {attributes}/>"));
        assert_eq!(
            root("width=\"1\" height=\"1\" viewBox=\"0 0 1 1\""),
            "the drawing's `<svg>` lacks its `version`"
        );
        assert!(
            root("version=\"1.1\" width=\"1\" height=\"1\" viewBox=\"0 0 2 1\"")
                .contains("is not the drawing's own size")
        );
        assert!(
            root("version=\"1.1\" width=\"1\" height=\"1\" viewBox=\"0 0 x 1\"")
                .contains("is not the drawing's own size")
        );
        assert!(
            root("version=\"2\" width=\"1\" height=\"1\" viewBox=\"0 0 1 1\"")
                .contains("is not 1.1")
        );
        assert!(
            root("version=\"1.1\" width=\"-1\" height=\"1\" viewBox=\"0 0 -1 1\"")
                .contains("from 0 to ten million")
        );
        assert!(
            root("version=\"1.1\" height=\"1\" viewBox=\"0 0 1 1\"").contains("lacks its `width`")
        );
        assert!(
            root("version=\"1.1\" width=\"1\" height=\"1\" viewBox=\"0 0 1 1\" id=\"a\"")
                .contains("has `id`")
        );
        assert_eq!(
            refusal(&drawing_of("text")),
            "the drawing's `<svg>` holds text, which only a line of text may"
        );
        assert_eq!(
            refusal("<svg"),
            "line 1, column 1: a start tag is not closed before the document ends"
        );
        let few = Limits {
            figures: 3,
            ..Limits::default()
        };
        let spent = |body: &str| read(drawing_of(body).as_bytes(), &few).map(|_| ());
        assert!(spent("<g/><path d=\"M 0 0\"/>").is_ok(), "exactly three");
        for over in [
            "<g/><g/><g/><g/>",
            "<path d=\"M 0 0 L 1 1 Z\"/>",
            "<text font-family=\"S\" font-size=\"9\" atomos:line-height=\"1\" xml:space=\"preserve\"><tspan x=\"0\" dy=\"0\">a</tspan><tspan x=\"0\" dy=\"1\">b</tspan><tspan x=\"0\" dy=\"1\">c</tspan></text>",
        ] {
            assert!(
                matches!(spent(over), Err(Error::Figures { limit: 3 })),
                "{over}"
            );
        }
        let most = drawing_of(&"<g/>".repeat(65_535));
        assert_eq!(read_ok(&most).figures.len(), 65_535);
        let crowded = drawing_of(&"<g/>".repeat(65_536));
        // Refused at the element past the bound: the last `<g/>`, on the
        // drawing's one line.
        let column = crowded.len() - "<g/></svg>".len() + 1;
        assert_eq!(
            refusal(&crowded),
            format!(
                "line 1, column {column}: the document holds more than the 65536 elements it may"
            )
        );
    }

    /// Verifies: REQ-FORMAT-65. Technique: syntax. Oracle: specification (a path's data read by SVG's grammar through atomos-svg, its numbers SVG 1.1's (section 8.3.9: `1.` one), then held to the subset: an empty path, a number SVG reads as none, a comma the grammar has no place for, two numbers in one token, an implied or a relative command and a letter run into its number each refused; the subset's forms read).
    #[test]
    fn a_path_is_read_by_svg_s_grammar_and_held_to_the_subset() {
        let refused = |data: &str| refusal(&drawing_of(&format!("<path d=\"{data}\"/>")));
        for data in [
            "",
            "  ",
            "M . 1",
            "M ,1 1",
            "M 1 1,",
            "M 1,,1",
            "M 1-1",
            "M 1.5.5",
            "M 1 1 2 2",
            "M 1 1 z",
            "M 1 1 L1 1",
        ] {
            assert!(refused(data).contains("is no path"), "{data:?}");
        }
        let drawing = read_ok(&drawing_of(
            "<path d=\" M 1,2 L 3e1 .5 C +1 2 , 3 4 5 6 Z \"/>",
        ));
        let at = |x, y| Point { x, y };
        let read = [
            Segment::Move(at(1.0, 2.0)),
            Segment::Line(at(30.0, 0.5)),
            Segment::Cubic(at(1.0, 2.0), at(3.0, 4.0), at(5.0, 6.0)),
            Segment::Close,
        ];
        let shape = &drawing.figures[0].shape;
        assert!(
            matches!(shape, Shape::Path { segments, .. } if segments[..] == read),
            "{shape:?}"
        );
        // A point that ends a number's digits, as SVG 1.1 writes it, each
        // number a token of its own.
        let drawing = read_ok(&drawing_of("<path d=\"M 1. 2. L 3. 4.\"/>"));
        let read = [Segment::Move(at(1.0, 2.0)), Segment::Line(at(3.0, 4.0))];
        let shape = &drawing.figures[0].shape;
        assert!(
            matches!(shape, Shape::Path { segments, .. } if segments[..] == read),
            "{shape:?}"
        );
    }

    #[test]
    fn what_is_outside_the_subset_is_refused_by_name() {
        let refused = |body: &str| refusal(&drawing_of(body));
        assert_eq!(
            refused("<circle/>"),
            "the drawing holds `<circle>`, which is no element of atomos's subset of SVG"
        );
        assert!(refused("<g xmlns=\"urn:x\"/>").contains("`<g>`, which is no element"));
        assert!(
            refused("<rect width=\"1\" height=\"1\" style=\"fill:red\"/>").contains("has `style`")
        );
        assert!(
            refused("<rect width=\"1\" height=\"1\" atomos:line-height=\"1\"/>")
                .contains("has `line-height`")
        );
        assert!(
            refused("<rect xmlns:o=\"urn:o\" width=\"1\" height=\"1\" o:x=\"1\"/>")
                .contains("has `x`")
        );
        assert!(refused("<rect width=\"1\" height=\"1\">x</rect>").contains("`<rect>` holds text"));
        assert!(
            refused("<rect width=\"1\" height=\"1\"><rect/></rect>").contains("holds `<rect>`")
        );
        assert!(refused("<line x1=\"1e8\"/>").contains("within ten million of the origin"));
        assert!(refused("<rect width=\"1\"/>").contains("lacks its `height`"));
        assert!(refused("<ellipse rx=\"1\" ry=\"-1\"/>").contains("ry=\"-1\""));
        assert!(refused("<path/>").contains("lacks its `d`"));
        for data in [
            "L 1 1",
            "m 1 1",
            "M1 1",
            "M 1",
            "M 1 1 Q 1 1 2 2",
            "M 1 1 C 1 1 2 2",
            "M 1 1e8",
        ] {
            assert!(
                refused(&format!("<path d=\"{data}\"/>")).contains("is no path"),
                "{data}"
            );
        }
        let painted =
            |attributes: &str| refused(&format!("<rect width=\"1\" height=\"1\" {attributes}/>"));
        assert!(painted("fill=\"red\"").contains("is neither none nor a colour as #rrggbb"));
        assert!(painted("fill=\"#12345\"").contains("#rrggbb"));
        assert!(painted("fill=\"#12345g\"").contains("#rrggbb"));
        assert!(
            painted("fill=\"#123456\" fill-opacity=\"2\"").contains("is no number from 0 to 1")
        );
        assert!(painted("fill=\"none\" fill-opacity=\"1\"").contains("is said of no paint"));
        assert!(painted("stroke-opacity=\"1\"").contains("lacks its `stroke`"));
        assert!(painted("stroke-linecap=\"pointy\"").contains("is not butt, round or square"));
        assert!(painted("stroke-linejoin=\"arcs\"").contains("is not miter, round or bevel"));
        assert!(painted("stroke-width=\"-2\"").contains("from 0 to ten million"));
        for transform in [
            "rotate(4)",
            "matrix(1 0 0 1 0)",
            "matrix(1 0 0 1 0 1e8)",
            "matrix(1 0 0 1 0 0",
        ] {
            assert!(
                painted(&format!("transform=\"{transform}\"")).contains("is no matrix()"),
                "{transform}"
            );
        }
        assert!(painted("atomos:role=\"Arrow\"").contains("is no role"));
        let drawing = read_ok(&drawing_of(
            "<rect width=\"1\" height=\"1\" stroke-linecap=\"square\" stroke-linejoin=\"round\" \
             transform=\" matrix(1,0,0,1,2,3) \"/>",
        ));
        assert_eq!(drawing.figures[0].transform, [1.0, 0.0, 0.0, 1.0, 2.0, 3.0]);
        let Shape::Rectangle { style, .. } = &drawing.figures[0].shape else {
            panic!("a rectangle")
        };
        assert_eq!((style.cap, style.join), (Cap::Square, Join::Round));
        // Written as it was read: each word its own.
        let text = write(&drawing).expect("written");
        assert!(
            text.contains("stroke-linecap=\"square\" stroke-linejoin=\"round\""),
            "{text}"
        );
        assert_eq!(read_ok(&text), drawing);
    }

    #[test]
    fn text_is_held_to_its_lines_and_its_font() {
        let text = |attributes: &str, spans: &str| {
            refusal(&drawing_of(&format!(
                "<text font-family=\"Sans\" font-size=\"9\" atomos:line-height=\"5\" xml:space=\"preserve\" {attributes}>{spans}</text>"
            )))
        };
        assert!(text("font-weight=\"0\"", "").contains("is no weight from 1 to 1000"));
        assert!(text("font-weight=\"bold\"", "").contains("is no weight"));
        assert!(text("font-style=\"oblique\"", "").contains("is neither normal nor italic"));
        assert!(text("", "loose").contains("`<text>` holds text"));
        assert!(
            text("", " <tspan x=\"0\" dy=\"0\">a</tspan>").contains("`<text>` holds text"),
            "a space between lines would be set"
        );
        assert!(text("", "<rect/>").contains("holds `<rect>`"));
        assert!(text("", "<tspan x=\"0\" dy=\"0\"><tspan/></tspan>").contains("holds `<tspan>`"));
        assert!(text("", "<tspan x=\"1\" dy=\"0\">a</tspan>").contains("is not the text's own x"));
        assert!(text("", "<tspan dy=\"0\">a</tspan>").contains("is not the text's own x"));
        assert!(
            text("", "<tspan x=\"0\" dy=\"5\">a</tspan>").contains("is not 0 on the first line")
        );
        assert!(text("", "<tspan x=\"0\">a</tspan>").contains("is not 0 on the first line"));
        assert!(
            text(
                "",
                "<tspan x=\"0\" dy=\"0\">a</tspan><tspan x=\"0\" dy=\"4\">b</tspan>"
            )
            .contains("the line height on every other")
        );
        assert!(
            text("", "<tspan x=\"0\" dy=\"0\" font-size=\"1\">a</tspan>")
                .contains("`<tspan>` has `font-size`")
        );
        assert_eq!(
            text("", "<tspan x=\"0\" dy=\"0\">a&#9;b</tspan>"),
            "the drawing's `<tspan>` holds a tab or a line break, which a line of text does not"
        );
        assert_eq!(
            text("", "<tspan x=\"0\" dy=\"0\">a&#10;b</tspan>"),
            "the drawing's `<tspan>` holds a tab or a line break, which a line of text does not"
        );
        let missing = refusal(&drawing_of(
            "<text font-family=\"Sans\" font-size=\"9\" xml:space=\"preserve\"/>",
        ));
        assert_eq!(
            missing,
            "the drawing's `<text>` lacks its `atomos:line-height`"
        );
        assert_eq!(
            refusal(&drawing_of(
                "<text font-family=\"Sans\" font-size=\"9\" atomos:line-height=\"1\"/>"
            )),
            "the drawing's `<text>` lacks its `xml:space`"
        );
        assert_eq!(
            refusal(&drawing_of(
                "<text font-family=\"Sans\" font-size=\"9\" atomos:line-height=\"1\" xml:space=\"default\"/>"
            )),
            "the drawing's `<text>` says xml:space=\"default\", which is not preserve"
        );
        assert!(
            refusal(&drawing_of(
                "<rect width=\"1\" height=\"1\" xml:space=\"preserve\"/>"
            ))
            .contains("has `space`")
        );
        let family = refusal(&drawing_of(
            "<text font-family=\"\" font-size=\"9\" atomos:line-height=\"1\" xml:space=\"preserve\"/>",
        ));
        assert!(family.contains("names no family"));
        assert!(
            refusal(&drawing_of(
                "<text font-size=\"9\" atomos:line-height=\"1\" xml:space=\"preserve\"/>"
            ))
            .contains("lacks its `font-family`")
        );
        assert!(
            refusal(&drawing_of(
                "<text font-family=\"S\" font-size=\"9\" atomos:line-height=\"-1\" xml:space=\"preserve\"/>"
            ))
            .contains("line-height=\"-1\"")
        );
    }

    #[test]
    fn what_read_would_refuse_is_not_written() {
        let refused = |drawing: &Drawing| write(drawing).expect_err("refused").to_string();
        let with = |shape: Shape| Drawing {
            width: 1.0,
            height: 1.0,
            figures: vec![Figure {
                transform: IDENTITY,
                role: None,
                shape,
            }],
        };
        let mut drawing = every_figure();
        drawing.width = f64::INFINITY;
        assert_eq!(
            refused(&drawing),
            "the drawing has a size that is no number from 0 to ten million"
        );
        drawing = every_figure();
        drawing.figures[0].transform[4] = 1e8;
        assert!(refused(&drawing).contains("within ten million"));
        drawing = every_figure();
        drawing.figures[0].role = Some("No".to_owned());
        assert!(refused(&drawing).contains("is no role"));
        let path = |segments: Vec<Segment>| {
            with(Shape::Path {
                segments,
                style: Style::default(),
            })
        };
        assert_eq!(refused(&path(vec![])), "a path does not begin with a move");
        assert_eq!(
            refused(&path(vec![Segment::Close])),
            "a path does not begin with a move"
        );
        let far = Point {
            x: f64::NAN,
            y: 0.0,
        };
        for segments in [
            vec![Segment::Move(far)],
            vec![Segment::Move(Point { x: 0.0, y: 0.0 }), Segment::Line(far)],
            vec![
                Segment::Move(Point { x: 0.0, y: 0.0 }),
                Segment::Cubic(far, far, far),
            ],
        ] {
            assert!(refused(&path(segments)).contains("within ten million"));
        }
        let style = Style {
            fill: red(1.5),
            ..Style::default()
        };
        assert!(
            refused(&with(Shape::Line {
                from: far,
                to: far,
                style
            }))
            .contains("within ten million")
        );
        let origin = Point { x: 0.0, y: 0.0 };
        assert!(
            refused(&with(Shape::Line {
                from: origin,
                to: origin,
                style
            }))
            .contains("opacity is out of 0 to 1")
        );
        assert!(
            refused(&with(Shape::Rectangle {
                x: 0.0,
                y: 0.0,
                width: -1.0,
                height: 1.0,
                radius: 0.0,
                style: Style::default()
            }))
            .contains("size")
        );
        assert!(
            refused(&with(Shape::Ellipse {
                centre_x: 0.0,
                centre_y: 0.0,
                radius_x: 1.0,
                radius_y: f64::NAN,
                style: Style::default()
            }))
            .contains("size")
        );
    }

    #[test]
    fn a_text_read_would_refuse_is_not_written() {
        let refused = |drawing: &Drawing| write(drawing).expect_err("refused").to_string();
        let text = |change: &dyn Fn(&mut Text)| {
            let mut drawing = every_figure();
            if let Shape::Text(text) = &mut drawing.figures[3].shape {
                change(text);
            }
            refused(&drawing)
        };
        assert!(text(&|text| text.weight = 0).contains("weight out of 1 to 1000"));
        assert!(text(&|text| text.weight = 1001).contains("weight out of 1 to 1000"));
        assert!(text(&|text| text.family.clear()).contains("names no font family"));
        assert!(text(&|text| text.family = "\u{0}".to_owned()).contains("cannot hold"));
        assert!(text(&|text| text.lines.push("\u{ffff}".to_owned())).contains("cannot hold"));
        for broken in ["a\tb", "a\nb", "a\rb"] {
            assert_eq!(
                text(&|text| text.lines.push(broken.to_owned())),
                "a line of text holds a tab or a line break"
            );
        }
        assert!(text(&|text| text.line_height = -1.0).contains("size"));
        assert!(text(&|text| text.size = f64::NAN).contains("size"));
        assert!(text(&|text| text.y = 2e7).contains("within ten million"));
    }

    #[test]
    fn every_refusal_of_a_value_says_its_element_and_attribute() {
        let error = Error::Value {
            element: "rect",
            attribute: "x",
            value: "y".to_owned(),
            why: "is wrong",
        };
        assert_eq!(
            error.to_string(),
            "the drawing's `<rect>` says x=\"y\", which is wrong"
        );
    }
}
