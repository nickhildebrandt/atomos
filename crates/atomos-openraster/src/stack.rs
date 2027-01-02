// SPDX-License-Identifier: Apache-2.0

//! The layer stack: `stack.xml`, as the OpenRaster specification 0.0.6
//! defines it, with the extensions every editor takes -- `selected`,
//! `edit-locked` and `alpha-preserve` -- and atomos's own attributes in its
//! namespace ([`crate::NAMESPACE`]), each read and written here.
//!
//! The tree is generic over what a layer's content is: [`Files`], the
//! names `stack.xml` gives -- what [`read`] hands over and [`write()`]
//! writes -- or the bytes of a whole project ([`crate::Content`]).
//!
//! What other programs write beyond the standard is passed over and said
//! (a [`Notice`]): Krita's `<filter>`, the undefined `<text>`, a blend mode
//! of a program's own (`krita:`, `mypaint:`), read as normal blending, as
//! the specification's baseline intent asks, and attributes of another
//! namespace. The root stack's own attributes, which the specification
//! forbids and MyPaint writes, are passed over, and so are `x` and `y` on
//! a stack, which it says a reader may discard: each counted, and said.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_xml::Bounds;

use crate::document::{Element, Space, held};
use crate::limits::Limits;
use crate::numbers::{decimal, integer, written};
use crate::{NAMESPACE, Notice, Unwritable, unwritable};

/// The version of OpenRaster a project is written in.
pub const VERSION: &str = "0.0.6";

/// The attributes of atomos's namespace that are no parameter.
const RESERVED: [&str; 4] = ["rendered-sha256", "original", "mask", "drawing"];

/// The most parameters a layer may carry: 256. The editor's adjustments
/// of a layer are a few dozen; each is an attribute its reader holds.
const PARAMETERS: usize = 256;

/// The most bytes a parameter's value may have: 4 KiB, a curve of a few
/// hundred points written out, the longest value an adjustment has.
const PARAMETER_BYTES: usize = 4096;

/// The longest a parameter's name may be: 64, a few words joined by
/// hyphens.
const PARAMETER_NAME: usize = 64;

/// The most attributes an element of the stack may have: a layer's
/// parameters, its baseline attributes and atomos's reserved ones, and a
/// few of other programs' beside them.
const ATTRIBUTES: usize = PARAMETERS + 64;

/// The most namespace declarations in scope: 32. A stack declares one or
/// two -- atomos's, a program's own.
const DECLARATIONS: usize = 32;

/// A layer stack: the canvas, its resolution and its layers and groups,
/// the uppermost first.
#[derive(Debug, Clone, PartialEq)]
pub struct Stack<C> {
    /// The canvas's width in pixels: what is shown and exported is cropped
    /// to it, and a layer may reach beyond it.
    pub width: u32,
    /// The canvas's height in pixels.
    pub height: u32,
    /// Its nominal resolution, where it says one: 72 pixels an inch where
    /// it does not.
    pub resolution: Option<Resolution>,
    /// The root stack's layers and groups, the uppermost first.
    pub nodes: Vec<Node<C>>,
}

/// A nominal resolution, in pixels per inch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolution {
    /// Across.
    pub horizontal: u32,
    /// Down.
    pub vertical: u32,
}

/// A member of a stack.
#[derive(Debug, Clone, PartialEq)]
pub enum Node<C> {
    /// A layer.
    Layer(Layer<C>),
    /// A group of layers: a stack inside a stack.
    Group(Group<C>),
}

/// What a layer and a group have alike.
#[derive(Debug, Clone, PartialEq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four independent flags the specification and its extensions define, each its own attribute"
)]
pub struct Properties {
    /// Its name.
    pub name: String,
    /// Its opacity, from 0 to 1.
    pub opacity: f64,
    /// Whether it is shown.
    pub visible: bool,
    /// How it is blended over what is below it.
    pub composite: Composite,
    /// Whether the person had it selected (a ratified extension).
    pub selected: bool,
    /// Whether it is locked against edits (a ratified extension).
    pub edit_locked: bool,
    /// Whether painting keeps its transparency (Krita's and Drawpile's
    /// `alpha-preserve`).
    pub alpha_preserve: bool,
}

impl Default for Properties {
    /// No name, opaque, shown, blended normally, neither selected nor
    /// locked: the specification's defaults.
    fn default() -> Self {
        Self {
            name: String::new(),
            opacity: 1.0,
            visible: true,
            composite: Composite::SourceOver,
            selected: false,
            edit_locked: false,
            alpha_preserve: false,
        }
    }
}

/// A layer: a picture placed on the canvas.
#[derive(Debug, Clone, PartialEq)]
pub struct Layer<C> {
    /// What it has alike with a group.
    pub properties: Properties,
    /// Where its picture's left edge lies on the canvas, in pixels.
    pub x: i32,
    /// Where its picture's top edge lies.
    pub y: i32,
    /// What it holds.
    pub content: C,
}

/// A group: layers and groups composited together.
#[derive(Debug, Clone, PartialEq)]
pub struct Group<C> {
    /// What it has alike with a layer.
    pub properties: Properties,
    /// Whether it is composited apart, on a transparent backdrop, and
    /// then blended as one (`isolate`, the default), or its members
    /// straight onto what is below (`auto`).
    pub isolated: bool,
    /// Its layers and groups, the uppermost first.
    pub nodes: Vec<Node<C>>,
}

/// What `stack.xml` names for a layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Files {
    /// The PNG of its rendered pixels (`src`).
    pub source: String,
    /// What atomos's namespace says of it, where it says anything.
    pub extension: Option<Extension>,
}

/// What atomos's namespace says of a layer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Extension {
    /// The SHA-256 of its `src` as atomos wrote it (`rendered-sha256`):
    /// what tells a layer another program repainted.
    pub rendered: Option<[u8; 32]>,
    /// The picture it was rendered from, as it was opened, byte for byte.
    pub original: Option<String>,
    /// Its mask: a PNG of 8-bit grey, the size of its pixels.
    pub mask: Option<String>,
    /// Its drawing: text, shapes and strokes in the SVG subset.
    pub drawing: Option<String>,
    /// Every other attribute of the namespace, by its local name: the
    /// editor's parameters, which this crate carries and does not read.
    pub parameters: BTreeMap<String, String>,
}

/// How a layer or group is blended: Compositing and Blending Level 1's
/// separable and non-separable blend modes over source-over, and its
/// Porter-Duff operators, as OpenRaster names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Composite {
    /// Normal blending (`svg:src-over`).
    SourceOver,
    /// `svg:multiply`.
    Multiply,
    /// `svg:screen`.
    Screen,
    /// `svg:overlay`.
    Overlay,
    /// `svg:darken`.
    Darken,
    /// `svg:lighten`.
    Lighten,
    /// `svg:color-dodge`.
    ColourDodge,
    /// `svg:color-burn`.
    ColourBurn,
    /// `svg:hard-light`.
    HardLight,
    /// `svg:soft-light`.
    SoftLight,
    /// `svg:difference`.
    Difference,
    /// `svg:color`.
    Colour,
    /// `svg:luminosity`.
    Luminosity,
    /// `svg:hue`.
    Hue,
    /// `svg:saturation`.
    Saturation,
    /// Porter-Duff's lighter (`svg:plus`).
    Plus,
    /// Porter-Duff's destination in (`svg:dst-in`).
    DestinationIn,
    /// Destination out (`svg:dst-out`).
    DestinationOut,
    /// Source atop (`svg:src-atop`).
    SourceAtop,
    /// Destination atop (`svg:dst-atop`).
    DestinationAtop,
}

impl Composite {
    /// Every blend mode and operator, in the specification's order.
    pub const ALL: [Self; 20] = [
        Self::SourceOver,
        Self::Multiply,
        Self::Screen,
        Self::Overlay,
        Self::Darken,
        Self::Lighten,
        Self::ColourDodge,
        Self::ColourBurn,
        Self::HardLight,
        Self::SoftLight,
        Self::Difference,
        Self::Colour,
        Self::Luminosity,
        Self::Hue,
        Self::Saturation,
        Self::Plus,
        Self::DestinationIn,
        Self::DestinationOut,
        Self::SourceAtop,
        Self::DestinationAtop,
    ];

    /// Its word in `composite-op`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::SourceOver => "svg:src-over",
            Self::Multiply => "svg:multiply",
            Self::Screen => "svg:screen",
            Self::Overlay => "svg:overlay",
            Self::Darken => "svg:darken",
            Self::Lighten => "svg:lighten",
            Self::ColourDodge => "svg:color-dodge",
            Self::ColourBurn => "svg:color-burn",
            Self::HardLight => "svg:hard-light",
            Self::SoftLight => "svg:soft-light",
            Self::Difference => "svg:difference",
            Self::Colour => "svg:color",
            Self::Luminosity => "svg:luminosity",
            Self::Hue => "svg:hue",
            Self::Saturation => "svg:saturation",
            Self::Plus => "svg:plus",
            Self::DestinationIn => "svg:dst-in",
            Self::DestinationOut => "svg:dst-out",
            Self::SourceAtop => "svg:src-atop",
            Self::DestinationAtop => "svg:dst-atop",
        }
    }

    /// The blend mode `word` names, none for a word the specification has
    /// not.
    fn of(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|composite| composite.word() == word)
    }
}

impl<C> Node<C> {
    /// What it has alike with the other kind.
    #[must_use]
    pub fn properties(&self) -> &Properties {
        match self {
            Self::Layer(layer) => &layer.properties,
            Self::Group(group) => &group.properties,
        }
    }
}

/// Every layer below `nodes`, in the order of the document: the uppermost
/// first, a group's members where the group is.
pub fn layers<C>(nodes: &[Node<C>]) -> Vec<&Layer<C>> {
    let mut out = Vec::new();
    let mut pending: Vec<&Node<C>> = nodes.iter().rev().collect();
    while let Some(node) = pending.pop() {
        match node {
            Node::Layer(layer) => out.push(layer),
            Node::Group(group) => pending.extend(group.nodes.iter().rev()),
        }
    }
    out
}

atomos_error::error! {
    /// Why a layer stack was refused.
    #[derive(Debug)]
    pub enum Error {
        /// No well-formed XML, or none the reader takes within the limits:
        /// said as the reader says it, the place and then the reason, the
        /// project saying once that it is its layer stack.
        #[error(transparent)]
        Xml(#[from] atomos_xml::Error),
        /// No `<image>` holding one `<stack>`.
        #[error("the layer stack's root is no `<image>` holding one `<stack>`")]
        Root,
        /// An attribute a layer or a stack must have, missing.
        #[error("the layer stack's `<{element}>` lacks its `{attribute}`")]
        Missing {
            /// The element.
            element: &'static str,
            /// The attribute.
            attribute: &'static str,
        },
        /// An attribute's value out of what it may be.
        #[error("the layer stack's `<{element}>` says {attribute}={value:?}, which {why}")]
        Value {
            /// The element.
            element: &'static str,
            /// The attribute.
            attribute: String,
            /// What it says, cut to a hundred characters.
            value: String,
            /// What it may be.
            why: &'static str,
        },
        /// More layers and groups than the limit.
        #[error("the layer stack holds more than the {limit} layers and groups it may")]
        Layers {
            /// The bound.
            limit: usize,
        },
        /// A layer of more parameters than it may carry.
        #[error("the layer stack's `<layer>` carries more than the {limit} parameters it may")]
        Parameters {
            /// The bound.
            limit: usize,
        },
    }
}

/// The refusal of `value` of `attribute` on `element`, which `why`.
fn refused(element: &'static str, attribute: &str, value: &str, why: &'static str) -> Error {
    Error::Value {
        element,
        attribute: attribute.to_owned(),
        value: value.chars().take(100).collect(),
        why,
    }
}

/// The layer stack `input` says, read under `limits`, and what was passed
/// over in it.
///
/// # Errors
///
/// [`Error`], naming the element and the attribute that is wrong.
pub fn read(input: &[u8], limits: &Limits) -> Result<(Stack<Files>, Vec<Notice>), Error> {
    let root: Element = atomos_xml::read(
        input,
        &Bounds {
            bytes: limits.document_bytes,
            depth: limits.depth,
            // A stack may hold elements of other programs beside its layers
            // -- Krita's filters -- never more than a few a layer: four, and
            // the image and the root stack.
            elements: limits.layers.saturating_mul(4).saturating_add(2),
            attributes: ATTRIBUTES,
            declarations: DECLARATIONS,
            // No element of a stack has text but the whitespace that
            // indents it, which the document's own bound holds.
            text: limits.document_bytes,
            namespaces: DECLARATIONS,
            definitions: 0,
        },
    )?;
    if !root.is(Space::None, "image") {
        return Err(Error::Root);
    }
    let mut reading = Reading {
        limits,
        nodes: 0,
        notices: Vec::new(),
        attributes: 0,
    };
    let width = reading.side(&root, "w")?;
    let height = reading.side(&root, "h")?;
    if root.attribute("version").is_none() {
        return Err(Error::Missing {
            element: "image",
            attribute: "version",
        });
    }
    let resolution = match (root.attribute("xres"), root.attribute("yres")) {
        (None, None) => None,
        (Some(horizontal), Some(vertical)) => Some(Resolution {
            horizontal: resolution("xres", horizontal)?,
            vertical: resolution("yres", vertical)?,
        }),
        (Some(_), None) => {
            return Err(Error::Missing {
                element: "image",
                attribute: "yres",
            });
        }
        (None, Some(_)) => {
            return Err(Error::Missing {
                element: "image",
                attribute: "xres",
            });
        }
    };
    reading.attributes += foreign(&root);
    let mut stacks = root
        .children
        .iter()
        .filter(|child| child.is(Space::None, "stack"));
    let (Some(stack), None) = (stacks.next(), stacks.next()) else {
        return Err(Error::Root);
    };
    for other in root
        .children
        .iter()
        .filter(|child| !child.is(Space::None, "stack"))
    {
        reading.passed(other);
    }
    // The root stack's own attributes are forbidden, and passed over: the
    // root is composited as an isolated group over the application's
    // background, whatever it says.
    reading.attributes += stack
        .attributes
        .iter()
        .filter(|attribute| says_more(attribute))
        .count();
    let nodes = reading.nodes(stack)?;
    if reading.attributes > 0 {
        reading.notices.push(Notice::Attributes {
            count: reading.attributes,
        });
    }
    Ok((
        Stack {
            width,
            height,
            resolution,
            nodes,
        },
        reading.notices,
    ))
}

/// A resolution's value, `xsd:int` from 1.
fn resolution(attribute: &'static str, value: &str) -> Result<u32, Error> {
    integer(value)
        .and_then(|value| u32::try_from(value).ok())
        .filter(|value| (1..=0x7fff_ffff).contains(value))
        .ok_or_else(|| {
            refused(
                "image",
                attribute,
                value,
                "is no whole number from 1 to 2^31 - 1",
            )
        })
}

/// How many of `element`'s attributes are of a namespace neither
/// OpenRaster's nor atomos's.
fn foreign(element: &Element) -> usize {
    element
        .attributes
        .iter()
        .filter(|attribute| !matches!(attribute.space, Space::None | Space::Atomos))
        .count()
}

/// Whether `attribute`, passed over -- of the root stack, or a group's
/// offset -- says more than the specification's default, and so loses
/// something passed over: Krita writes every default on every stack.
fn says_more(attribute: &atomos_xml::Attribute<Space>) -> bool {
    let value = attribute.value.as_str();
    attribute.space != Space::None
        || !match attribute.name.as_str() {
            "name" => value.is_empty(),
            "opacity" => decimal(value) == Some(1.0),
            "visibility" => value == "visible",
            "composite-op" => value == "svg:src-over",
            "isolation" => value == "isolate",
            "x" | "y" => integer(value) == Some(0),
            _ => false,
        }
}

/// A reading of a layer stack, as it goes.
struct Reading<'a> {
    /// The bounds.
    limits: &'a Limits,
    /// How many layers and groups were read.
    nodes: usize,
    /// What was passed over.
    notices: Vec<Notice>,
    /// How many attributes were passed over: of other namespaces, the
    /// root stack's, a group's `x` and `y`.
    attributes: usize,
}

impl Reading<'_> {
    /// The side `attribute` of the `<image>` `element` gives, a whole
    /// number of pixels from 1 to the limit.
    fn side(&self, element: &Element, attribute: &'static str) -> Result<u32, Error> {
        let value = element.attribute(attribute).ok_or(Error::Missing {
            element: "image",
            attribute,
        })?;
        integer(value)
            .and_then(|value| u32::try_from(value).ok())
            .filter(|value| (1..=self.limits.side).contains(value))
            .ok_or_else(|| {
                refused(
                    "image",
                    attribute,
                    value,
                    "is no whole number of pixels from 1 to the limit",
                )
            })
    }

    /// `element`, which is no layer or stack, passed over and said.
    fn passed(&mut self, element: &Element) {
        self.notices.push(Notice::Element {
            name: element.name.chars().take(100).collect(),
        });
    }

    /// The members of the stack `element`.
    fn nodes(&mut self, element: &Element) -> Result<Vec<Node<Files>>, Error> {
        let mut out = Vec::new();
        for child in &element.children {
            let node = if child.is(Space::None, "layer") {
                self.counted()?;
                Node::Layer(self.layer(child)?)
            } else if child.is(Space::None, "stack") {
                self.counted()?;
                let properties = self.properties(child, "stack")?;
                self.attributes += child
                    .attributes
                    .iter()
                    .filter(|attribute| {
                        attribute.space == Space::None
                            && matches!(attribute.name.as_str(), "x" | "y")
                            && says_more(attribute)
                    })
                    .count();
                let isolated = match child.attribute("isolation") {
                    None | Some("isolate") => true,
                    Some("auto") => false,
                    Some(other) => {
                        return Err(refused(
                            "stack",
                            "isolation",
                            other,
                            "is neither isolate nor auto",
                        ));
                    }
                };
                Node::Group(Group {
                    properties,
                    isolated,
                    nodes: self.nodes(child)?,
                })
            } else {
                self.passed(child);
                continue;
            };
            out.push(node);
        }
        Ok(out)
    }

    /// One more layer or group, within the limit.
    fn counted(&mut self) -> Result<(), Error> {
        self.nodes += 1;
        if self.nodes > self.limits.layers {
            return Err(Error::Layers {
                limit: self.limits.layers,
            });
        }
        Ok(())
    }

    /// The properties `element`, a `<layer>` or a `<stack>`, says.
    fn properties(&mut self, element: &Element, kind: &'static str) -> Result<Properties, Error> {
        self.attributes += foreign(element);
        let name = element.attribute("name").unwrap_or_default().to_owned();
        let opacity = match element.attribute("opacity") {
            None => 1.0,
            Some(value) => decimal(value)
                .filter(|opacity| (0.0..=1.0).contains(opacity))
                .ok_or_else(|| refused(kind, "opacity", value, "is no number from 0 to 1"))?,
        };
        let visible = match element.attribute("visibility") {
            None | Some("visible") => true,
            Some("hidden") => false,
            Some(other) => {
                return Err(refused(
                    kind,
                    "visibility",
                    other,
                    "is neither visible nor hidden",
                ));
            }
        };
        let composite = match element.attribute("composite-op") {
            None => Composite::SourceOver,
            Some(word) => Composite::of(word).unwrap_or_else(|| {
                self.notices.push(Notice::Composite {
                    name: name.chars().take(100).collect(),
                    word: word.chars().take(100).collect(),
                });
                Composite::SourceOver
            }),
        };
        Ok(Properties {
            opacity,
            visible,
            composite,
            selected: boolean(element, kind, "selected")?,
            edit_locked: boolean(element, kind, "edit-locked")?,
            alpha_preserve: boolean(element, kind, "alpha-preserve")?,
            name,
        })
    }

    /// The `<layer>` `element`.
    fn layer(&mut self, element: &Element) -> Result<Layer<Files>, Error> {
        let properties = self.properties(element, "layer")?;
        let offset = |attribute: &'static str| -> Result<i32, Error> {
            element.attribute(attribute).map_or(Ok(0), |value| {
                integer(value)
                    .and_then(|value| i32::try_from(value).ok())
                    .ok_or_else(|| {
                        refused(
                            "layer",
                            attribute,
                            value,
                            "is no whole number from -2^31 to 2^31 - 1",
                        )
                    })
            })
        };
        let source = element
            .attribute("src")
            .ok_or(Error::Missing {
                element: "layer",
                attribute: "src",
            })?
            .to_owned();
        Ok(Layer {
            properties,
            x: offset("x")?,
            y: offset("y")?,
            content: Files {
                source,
                extension: extension(element)?,
            },
        })
    }
}

/// The boolean `attribute` of `element`, a `<kind>`, as `xsd:boolean`
/// writes it; false where it is not written.
fn boolean(element: &Element, kind: &'static str, attribute: &'static str) -> Result<bool, Error> {
    match element
        .attribute(attribute)
        .map(|value| value.trim_matches([' ', '\t', '\n', '\r']))
    {
        None | Some("false" | "0") => Ok(false),
        Some("true" | "1") => Ok(true),
        Some(other) => Err(refused(kind, attribute, other, "is neither true nor false")),
    }
}

/// What atomos's namespace says of the layer `element`, none where it
/// says nothing.
fn extension(element: &Element) -> Result<Option<Extension>, Error> {
    let mut extension = Extension::default();
    let mut any = false;
    for attribute in &element.attributes {
        if attribute.space != Space::Atomos {
            continue;
        }
        any = true;
        let value = attribute.value.clone();
        match attribute.name.as_str() {
            "rendered-sha256" => {
                let digest: [u8; 32] = atomos_hexadecimal::decode(&value).map_err(|_| {
                    refused(
                        "layer",
                        "atomos:rendered-sha256",
                        &value,
                        "is no SHA-256 in hexadecimal",
                    )
                })?;
                extension.rendered = Some(digest);
            }
            "original" => extension.original = Some(value),
            "mask" => extension.mask = Some(value),
            "drawing" => extension.drawing = Some(value),
            name => {
                if let Some(why) = fault(name, &value) {
                    return Err(refused("layer", &format!("atomos:{name}"), &value, why));
                }
                extension.parameters.insert(name.to_owned(), value);
                if extension.parameters.len() > PARAMETERS {
                    return Err(Error::Parameters { limit: PARAMETERS });
                }
            }
        }
    }
    Ok(any.then_some(extension))
}

/// What keeps `name` and `value` from making a parameter, none where
/// nothing does: a parameter's name is lower-case letters, digits and
/// hyphens, beginning with a letter, at most 64 of them, and no reserved
/// attribute's; its value at most 4 KiB.
fn fault(name: &str, value: &str) -> Option<&'static str> {
    let named = name.len() <= PARAMETER_NAME
        && name.starts_with(|character: char| character.is_ascii_lowercase())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    if !named || RESERVED.contains(&name) {
        return Some("is no parameter's name: lower-case letters, digits and hyphens, at most 64");
    }
    if value.len() > PARAMETER_BYTES {
        return Some("is longer than the 4 KiB a parameter may be");
    }
    None
}

/// `stack` written as `stack.xml`: the declaration, the image, every
/// layer and group with every baseline attribute said, and atomos's
/// namespace declared. The same stack is the same bytes.
///
/// # Errors
///
/// [`Unwritable`], for a value the specification does not allow -- a side
/// or a resolution of none, an opacity out of 0 to 1 -- a name with a
/// character XML cannot hold, or a parameter [`read`] would refuse.
pub fn write(stack: &Stack<Files>) -> Result<String, Unwritable> {
    if stack.width == 0 || stack.height == 0 {
        return Err(unwritable("the canvas", "has a side of no pixels"));
    }
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = write!(
        out,
        "<image xmlns:atomos=\"{NAMESPACE}\" version=\"{VERSION}\" w=\"{}\" h=\"{}\"",
        stack.width, stack.height
    );
    if let Some(resolution) = stack.resolution {
        let largest = 0x7fff_ffff;
        if !(1..=largest).contains(&resolution.horizontal)
            || !(1..=largest).contains(&resolution.vertical)
        {
            return Err(unwritable(
                "the resolution",
                "is not from 1 to 2^31 - 1 pixels an inch",
            ));
        }
        let _ = write!(
            out,
            " xres=\"{}\" yres=\"{}\"",
            resolution.horizontal, resolution.vertical
        );
    }
    out.push_str(">\n  <stack>\n");
    written_nodes(&mut out, &stack.nodes, 2)?;
    out.push_str("  </stack>\n</image>\n");
    Ok(out)
}

/// `nodes` written into `out`, indented `depth` levels.
fn written_nodes(out: &mut String, nodes: &[Node<Files>], depth: usize) -> Result<(), Unwritable> {
    for node in nodes {
        let indent = "  ".repeat(depth);
        match node {
            Node::Layer(layer) => {
                out.push_str(&indent);
                out.push_str("<layer");
                written_properties(out, &layer.properties)?;
                let _ = write!(out, " x=\"{}\" y=\"{}\"", layer.x, layer.y);
                let _ = write!(
                    out,
                    " src=\"{}\"",
                    held("a layer's `src`", &layer.content.source)?
                );
                if let Some(extension) = &layer.content.extension {
                    written_extension(out, &layer.properties.name, extension)?;
                }
                out.push_str("/>\n");
            }
            Node::Group(group) => {
                out.push_str(&indent);
                out.push_str("<stack");
                written_properties(out, &group.properties)?;
                out.push_str(if group.isolated {
                    " isolation=\"isolate\">\n"
                } else {
                    " isolation=\"auto\">\n"
                });
                written_nodes(out, &group.nodes, depth + 1)?;
                out.push_str(&indent);
                out.push_str("</stack>\n");
            }
        }
    }
    Ok(())
}

/// `properties` written as attributes into `out`.
fn written_properties(out: &mut String, properties: &Properties) -> Result<(), Unwritable> {
    let name = &properties.name;
    if !(0.0..=1.0).contains(&properties.opacity) {
        return Err(unwritable(name, "has an opacity out of 0 to 1"));
    }
    let _ = write!(
        out,
        " name=\"{}\" opacity=\"{}\" visibility=\"{}\" composite-op=\"{}\"",
        held(name, name)?,
        written(properties.opacity),
        if properties.visible {
            "visible"
        } else {
            "hidden"
        },
        properties.composite.word()
    );
    for (set, attribute) in [
        (properties.selected, "selected"),
        (properties.edit_locked, "edit-locked"),
        (properties.alpha_preserve, "alpha-preserve"),
    ] {
        if set {
            let _ = write!(out, " {attribute}=\"true\"");
        }
    }
    Ok(())
}

/// `extension` of the layer `name` written as attributes into `out`.
fn written_extension(
    out: &mut String,
    name: &str,
    extension: &Extension,
) -> Result<(), Unwritable> {
    if let Some(rendered) = extension.rendered {
        let _ = write!(
            out,
            " atomos:rendered-sha256=\"{}\"",
            atomos_hexadecimal::encode(rendered)
        );
    }
    for (attribute, file) in [
        ("original", &extension.original),
        ("mask", &extension.mask),
        ("drawing", &extension.drawing),
    ] {
        if let Some(file) = file {
            let _ = write!(
                out,
                " atomos:{attribute}=\"{}\"",
                held(&format!("the layer {name}'s `atomos:{attribute}`"), file)?
            );
        }
    }
    if extension.parameters.len() > PARAMETERS {
        return Err(unwritable(name, "carries more than 256 parameters"));
    }
    for (parameter_name, value) in &extension.parameters {
        let what = format!("the layer {name}'s parameter {parameter_name}");
        if let Some(why) = fault(parameter_name, value) {
            return Err(unwritable(&what, why));
        }
        let _ = write!(out, " atomos:{parameter_name}=\"{}\"", held(&what, value)?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;

    use super::{
        Composite, Error, Extension, Files, Group, Layer, Node, Properties, Resolution, Stack,
        layers, read, write,
    };
    use crate::limits::Limits;
    use crate::{NAMESPACE, Notice, Unwritable};

    fn stack_of(body: &str) -> String {
        format!(
            "<image version=\"0.0.6\" w=\"8\" h=\"6\" xmlns:atomos=\"{NAMESPACE}\"><stack>{body}</stack></image>"
        )
    }

    fn read_ok(text: &str) -> (Stack<Files>, Vec<Notice>) {
        read(text.as_bytes(), &Limits::default())
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
    }

    fn refusal(text: &str) -> String {
        atomos_error::said(&read(text.as_bytes(), &Limits::default()).expect_err("refused"))
    }

    fn files(source: &str) -> Files {
        Files {
            source: source.to_owned(),
            extension: None,
        }
    }

    #[test]
    fn a_stack_of_every_attribute_reads_as_it_says() {
        let (stack, notices) = read_ok(&stack_of(
            "<layer name=\"Top &amp; more\" src=\"data/a.png\" x=\"-3\" y=\"+4\" opacity=\"0.5\" \
             visibility=\"hidden\" composite-op=\"svg:multiply\" selected=\"true\" edit-locked=\"1\" \
             alpha-preserve=\" true \"/>\
             <stack name=\"G\" opacity=\".25\" isolation=\"auto\" composite-op=\"svg:dst-atop\" x=\"5\">\
             <layer src=\"data/b.png\"/></stack>\
             <stack><layer src=\"data/c.png\" selected=\"false\" edit-locked=\"0\"/></stack>",
        ));
        // The group's `x`, which a reader may discard, passed over and said.
        assert_eq!(notices, [Notice::Attributes { count: 1 }]);
        assert_eq!((stack.width, stack.height, stack.resolution), (8, 6, None));
        let Node::Layer(top) = &stack.nodes[0] else {
            panic!("a layer first")
        };
        assert_eq!(
            top.properties,
            Properties {
                name: "Top & more".to_owned(),
                opacity: 0.5,
                visible: false,
                composite: Composite::Multiply,
                selected: true,
                edit_locked: true,
                alpha_preserve: true,
            }
        );
        assert_eq!(
            (top.x, top.y, top.content.source.as_str()),
            (-3, 4, "data/a.png")
        );
        let Node::Group(group) = &stack.nodes[1] else {
            panic!("a group second")
        };
        assert!(!group.isolated);
        assert_eq!(group.properties.opacity, 0.25);
        assert_eq!(group.properties.composite, Composite::DestinationAtop);
        assert_eq!(stack.nodes[2].properties(), &Properties::default());
        let Node::Group(isolated) = &stack.nodes[2] else {
            panic!("a group third")
        };
        assert!(isolated.isolated);
        let sources: Vec<&str> = layers(&stack.nodes)
            .iter()
            .map(|layer| layer.content.source.as_str())
            .collect();
        assert_eq!(sources, ["data/a.png", "data/b.png", "data/c.png"]);
    }

    #[test]
    fn the_resolution_is_read_in_pairs_and_held_to_its_range() {
        let with = |attributes: &str| {
            format!("<image version=\"0\" w=\"1\" h=\"1\" {attributes}><stack/></image>")
        };
        let (stack, _) = read_ok(&with("xres=\"300\" yres=\"150\""));
        assert_eq!(
            stack.resolution,
            Some(Resolution {
                horizontal: 300,
                vertical: 150
            })
        );
        assert_eq!(
            refusal(&with("xres=\"300\"")),
            "the layer stack's `<image>` lacks its `yres`"
        );
        assert_eq!(
            refusal(&with("yres=\"300\"")),
            "the layer stack's `<image>` lacks its `xres`"
        );
        assert_eq!(
            refusal(&with("xres=\"0\" yres=\"1\"")),
            "the layer stack's `<image>` says xres=\"0\", which is no whole number from 1 to 2^31 - 1"
        );
        assert!(refusal(&with("xres=\"1\" yres=\"2147483648\"")).contains("yres=\"2147483648\""));
    }

    #[test]
    fn what_other_programs_write_beyond_the_standard_is_passed_over_and_said() {
        let (stack, notices) = read_ok(
            "<image xmlns:k=\"urn:krita\" version=\"0.0.1\" w=\"8\" h=\"6\" k:x=\"1\"><stack opacity=\"0.5\" \
             composite-op=\"mypaint:spectral-wgm\" isolation=\"auto\"><layer name=\"L\" src=\"a.png\" \
             composite-op=\"krita:linear-burn\" k:y=\"2\"/><filter type=\"applications:krita:blur\"/><text/>\
             </stack><thumbnail/></image>",
        );
        assert_eq!(stack.nodes.len(), 1);
        assert_eq!(stack.nodes[0].properties().composite, Composite::SourceOver);
        assert_eq!(
            notices,
            [
                Notice::Element {
                    name: "thumbnail".to_owned()
                },
                Notice::Composite {
                    name: "L".to_owned(),
                    word: "krita:linear-burn".to_owned()
                },
                Notice::Element {
                    name: "filter".to_owned()
                },
                Notice::Element {
                    name: "text".to_owned()
                },
                Notice::Attributes { count: 5 },
            ]
        );
    }

    #[test]
    fn what_passing_over_loses_nothing_of_is_not_said() {
        let (_, notices) = read_ok(
            "<image xmlns:k=\"urn:krita\" version=\"0.0.1\" w=\"8\" h=\"6\"><stack name=\"\" \
             opacity=\"1\" visibility=\"visible\" composite-op=\"svg:src-over\" isolation=\"isolate\" \
             x=\"0\" y=\"0\"><stack x=\"0\" y=\"0\" k:x=\"0\"/></stack></image>",
        );
        assert_eq!(
            notices,
            [Notice::Attributes { count: 1 }],
            "the foreign one alone"
        );
        for (attribute, value) in [
            ("name", "Root"),
            ("opacity", "0.5"),
            ("visibility", "hidden"),
            ("composite-op", "svg:multiply"),
            ("isolation", "auto"),
            ("x", "3"),
            ("y", "-1"),
            ("unknown", ""),
        ] {
            let (_, notices) = read_ok(&format!(
                "<image version=\"0.0.6\" w=\"8\" h=\"6\"><stack {attribute}=\"{value}\"/></image>"
            ));
            assert_eq!(notices, [Notice::Attributes { count: 1 }], "{attribute}");
        }
    }

    #[test]
    fn atomos_s_namespace_is_read_by_its_uri_into_the_extension() {
        let digest = "ab".repeat(32);
        let (stack, _) = read_ok(&format!(
            "<image version=\"0.0.6\" w=\"8\" h=\"6\" xmlns:x=\"{NAMESPACE}\"><stack><layer src=\"data/1.png\" \
             x:rendered-sha256=\"{digest}\" x:original=\"data/1.original.jpg\" x:mask=\"data/1.mask.png\" \
             x:drawing=\"data/1.svg\" x:exposure=\"0.7\" x:straighten=\"-1.5\"/><layer src=\"data/2.png\"/>\
             </stack></image>"
        ));
        let found: Vec<&Option<Extension>> = layers(&stack.nodes)
            .iter()
            .map(|layer| &layer.content.extension)
            .collect();
        assert_eq!(
            found,
            [
                &Some(Extension {
                    rendered: Some([0xab; 32]),
                    original: Some("data/1.original.jpg".to_owned()),
                    mask: Some("data/1.mask.png".to_owned()),
                    drawing: Some("data/1.svg".to_owned()),
                    parameters: BTreeMap::from([
                        ("exposure".to_owned(), "0.7".to_owned()),
                        ("straighten".to_owned(), "-1.5".to_owned())
                    ]),
                }),
                &None
            ]
        );
    }

    #[test]
    fn a_value_out_of_what_it_may_be_is_refused_by_element_and_attribute() {
        let layer =
            |attributes: &str| refusal(&stack_of(&format!("<layer src=\"a\" {attributes}/>")));
        assert_eq!(
            layer("opacity=\"1.5\""),
            "the layer stack's `<layer>` says opacity=\"1.5\", which is no number from 0 to 1"
        );
        assert!(layer("opacity=\"NaN\"").contains("no number from 0 to 1"));
        assert!(layer("visibility=\"gone\"").contains("is neither visible nor hidden"));
        assert!(
            layer("selected=\"yes\"").contains("selected=\"yes\", which is neither true nor false")
        );
        assert!(layer("x=\"2147483648\"").contains("no whole number from -2^31"));
        assert!(layer("y=\"1.5\"").contains("y=\"1.5\""));
        assert!(layer("atomos:rendered-sha256=\"zz\"").contains("is no SHA-256 in hexadecimal"));
        assert!(layer("atomos:Exposure=\"1\"").contains("is no parameter's name"));
        // A local name beginning with a digit is no qualified name, so the
        // XML reader refuses it before it could be a parameter's.
        assert!(layer("atomos:9a=\"1\"").contains("\"atomos:9a\" is no qualified name"));
        assert!(
            layer(&format!("atomos:{}=\"1\"", "a".repeat(65))).contains("is no parameter's name")
        );
        assert!(
            layer(&format!("atomos:a=\"{}\"", "1".repeat(4097))).contains("longer than the 4 KiB")
        );
        let parameters = |count: usize| -> String {
            (0..count).fold(String::new(), |mut out, index| {
                let _ = write!(out, " atomos:p{index}=\"1\"");
                out
            })
        };
        let many = parameters(257);
        assert_eq!(
            layer(&many),
            "the layer stack's `<layer>` carries more than the 256 parameters it may"
        );
        let fewest = parameters(256);
        let (stack, _) = read_ok(&stack_of(&format!("<layer src=\"a\"{fewest}/>")));
        assert_eq!(
            layers(&stack.nodes)[0]
                .content
                .extension
                .as_ref()
                .map(|extension| extension.parameters.len()),
            Some(256)
        );
        assert_eq!(
            refusal(&stack_of("<stack isolation=\"never\"/>")),
            "the layer stack's `<stack>` says isolation=\"never\", which is neither isolate nor auto"
        );
        assert_eq!(
            refusal(&stack_of("<layer/>")),
            "the layer stack's `<layer>` lacks its `src`"
        );
        let long = refusal(&stack_of(&format!(
            "<layer src=\"a\" opacity=\"{}\"/>",
            "9".repeat(300)
        )));
        assert!(long.len() < 250, "{long}");
    }

    #[test]
    fn the_image_must_say_its_canvas_and_hold_one_stack() {
        let refused = |text: &str| refusal(text);
        let root = "the layer stack's root is no `<image>` holding one `<stack>`";
        assert_eq!(refused("<stack/>"), root);
        assert_eq!(refused("<image version=\"1\" w=\"1\" h=\"1\"/>"), root);
        assert_eq!(
            refused("<image version=\"1\" w=\"1\" h=\"1\"><stack/><stack/></image>"),
            root
        );
        assert_eq!(
            refused("<image w=\"1\" h=\"1\"><stack/></image>"),
            "the layer stack's `<image>` lacks its `version`"
        );
        assert_eq!(
            refused("<image version=\"1\" h=\"1\"><stack/></image>"),
            "the layer stack's `<image>` lacks its `w`"
        );
        assert!(
            refused("<image version=\"1\" w=\"0\" h=\"1\"><stack/></image>").contains("w=\"0\"")
        );
        assert!(
            refused("<image version=\"1\" w=\"1\" h=\"65536\"><stack/></image>")
                .contains("h=\"65536\"")
        );
        assert!(
            refused("<image version=\"1\" w=\"1\" h=\"-1\"><stack/></image>").contains("h=\"-1\"")
        );
        assert_eq!(
            refused("<image"),
            "line 1, column 1: a start tag is not closed before the document ends"
        );
    }

    #[test]
    fn the_layers_and_the_depth_are_held_to_their_limits() {
        let limits = Limits {
            layers: 3,
            depth: 4,
            ..Limits::default()
        };
        let three = stack_of("<layer src=\"a\"/><stack><layer src=\"b\"/></stack>");
        assert!(read(three.as_bytes(), &limits).is_ok());
        let four =
            stack_of("<layer src=\"a\"/><stack><layer src=\"b\"/><layer src=\"c\"/></stack>");
        assert!(matches!(
            read(four.as_bytes(), &limits),
            Err(Error::Layers { limit: 3 })
        ));
        let deep = stack_of("<stack><stack><layer src=\"a\"/></stack></stack>");
        assert!(matches!(
            read(deep.as_bytes(), &limits),
            Err(Error::Xml(atomos_xml::Error {
                why: atomos_xml::Refused::Unread(atomos_xml::Unread::Depth { limit: 4 }),
                ..
            }))
        ));
        let larger = Limits {
            document_bytes: 10,
            ..Limits::default()
        };
        assert!(matches!(
            read(three.as_bytes(), &larger),
            Err(Error::Xml(atomos_xml::Error {
                why: atomos_xml::Refused::Unread(atomos_xml::Unread::Bytes { limit: 10 }),
                ..
            }))
        ));
    }

    fn every_kind() -> Stack<Files> {
        let properties = Properties {
            name: "a \"b\" <c> & d\te\nf".to_owned(),
            opacity: 0.3,
            visible: false,
            composite: Composite::SoftLight,
            selected: true,
            edit_locked: true,
            alpha_preserve: true,
        };
        Stack {
            width: 4032,
            height: 3024,
            resolution: Some(Resolution {
                horizontal: 300,
                vertical: 72,
            }),
            nodes: vec![
                Node::Layer(Layer {
                    properties: properties.clone(),
                    x: -7,
                    y: 9,
                    content: Files {
                        source: "data/1.png".to_owned(),
                        extension: Some(Extension {
                            rendered: Some([7; 32]),
                            original: Some("data/1.original.jpg".to_owned()),
                            mask: Some("data/1.mask.png".to_owned()),
                            drawing: Some("data/1.svg".to_owned()),
                            parameters: BTreeMap::from([("exposure".to_owned(), "0.7".to_owned())]),
                        }),
                    },
                }),
                Node::Group(Group {
                    properties: Properties::default(),
                    isolated: false,
                    nodes: vec![Node::Layer(Layer {
                        properties: Properties::default(),
                        x: 0,
                        y: 0,
                        content: files("data/2.png"),
                    })],
                }),
                Node::Group(Group {
                    properties,
                    isolated: true,
                    nodes: vec![],
                }),
            ],
        }
    }

    #[test]
    fn a_stack_written_reads_back_as_itself_and_is_the_same_bytes_each_time() {
        let stack = every_kind();
        let text = write(&stack).expect("written");
        assert_eq!(write(&stack).as_ref(), Ok(&text));
        assert!(text.starts_with(&format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<image xmlns:atomos=\"{NAMESPACE}\" version=\"0.0.6\" w=\"4032\" h=\"3024\" xres=\"300\" yres=\"72\">"
        )));
        let (read, notices) = read_ok(&text);
        assert_eq!(read, stack);
        assert_eq!(notices, []);
    }

    #[test]
    fn an_extension_without_its_digest_is_written_and_read_back_so() {
        let mut stack = every_kind();
        if let Node::Layer(layer) = &mut stack.nodes[0]
            && let Some(extension) = &mut layer.content.extension
        {
            extension.rendered = None;
        }
        let text = write(&stack).expect("written");
        assert!(!text.contains("rendered-sha256"), "{text}");
        assert_eq!(read_ok(&text).0, stack);
    }

    #[test]
    fn what_the_specification_or_xml_cannot_hold_is_not_written() {
        let refused = |stack: &Stack<Files>| write(stack).expect_err("refused");
        let mut empty = every_kind();
        empty.width = 0;
        assert_eq!(
            refused(&empty).to_string(),
            "the canvas has a side of no pixels"
        );
        let mut resolution = every_kind();
        resolution.resolution = Some(Resolution {
            horizontal: 0,
            vertical: 1,
        });
        assert_eq!(
            refused(&resolution).to_string(),
            "the resolution is not from 1 to 2^31 - 1 pixels an inch"
        );
        resolution.resolution = Some(Resolution {
            horizontal: 1,
            vertical: 0x8000_0000,
        });
        assert_eq!(
            refused(&resolution).to_string(),
            "the resolution is not from 1 to 2^31 - 1 pixels an inch"
        );
        let mut opaque = every_kind();
        if let Node::Group(group) = &mut opaque.nodes[1] {
            group.properties.name = "G".to_owned();
            group.properties.opacity = f64::NAN;
        }
        assert_eq!(
            refused(&opaque),
            Unwritable {
                what: "G".to_owned(),
                why: "has an opacity out of 0 to 1"
            }
        );
        let mut control = every_kind();
        if let Node::Layer(layer) = &mut control.nodes[0] {
            layer.properties.name = "a\u{1}b".to_owned();
        }
        assert_eq!(refused(&control).why, "holds a character XML cannot hold");
        let mut source = every_kind();
        if let Node::Layer(layer) = &mut source.nodes[0] {
            layer.content.source = "\u{fffe}".to_owned();
        }
        assert_eq!(
            refused(&source).to_string(),
            "a layer's `src` holds a character XML cannot hold"
        );
        let parameter = |name: &str, value: &str| {
            let mut stack = every_kind();
            if let Node::Layer(layer) = &mut stack.nodes[0]
                && let Some(extension) = &mut layer.content.extension
            {
                extension
                    .parameters
                    .insert(name.to_owned(), value.to_owned());
            }
            write(&stack)
        };
        let name = "is no parameter's name: lower-case letters, digits and hyphens, at most 64";
        assert_eq!(parameter("mask", "1").map_err(|error| error.why), Err(name));
        assert_eq!(
            parameter("Upper", "1").map_err(|error| error.why),
            Err(name)
        );
        assert_eq!(
            parameter("long", &"1".repeat(4097)).map_err(|error| error.why),
            Err("is longer than the 4 KiB a parameter may be")
        );
        assert_eq!(
            parameter("control", "\u{0}").map_err(|error| error.to_string()),
            Err("the layer a \"b\" <c> & d\te\nf's parameter control holds a character XML cannot hold".to_owned())
        );
        let mut many = every_kind();
        if let Node::Layer(layer) = &mut many.nodes[0]
            && let Some(extension) = &mut layer.content.extension
        {
            for index in 0..300 {
                extension
                    .parameters
                    .insert(format!("p{index}"), String::new());
            }
        }
        assert_eq!(refused(&many).why, "carries more than 256 parameters");
        let mut original = every_kind();
        if let Node::Layer(layer) = &mut original.nodes[0]
            && let Some(extension) = &mut layer.content.extension
        {
            extension.original = Some("\u{0}".to_owned());
        }
        assert_eq!(
            refused(&original).to_string(),
            "the layer a \"b\" <c> & d\te\nf's `atomos:original` holds a character XML cannot hold"
        );
    }

    #[test]
    fn every_blend_mode_is_its_own_word_and_read_back_from_it() {
        for composite in Composite::ALL {
            assert_eq!(Composite::of(composite.word()), Some(composite));
            assert!(composite.word().starts_with("svg:"));
        }
        assert_eq!(Composite::of("svg:xor"), None);
    }
}
