// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! atomos's one diagram engine (decision 0314 section 7, roadmap M14.52):
//! every diagram atomos generates -- the release document's, the
//! Management Plane's views, and the manual's once it moves (M14.53) -- is
//! drawn by it, in safe Rust, with no external program.
//!
//! This is its core, which every layout draws through:
//!
//! - [`drawing`]: the drawing model -- nodes with a title and detail,
//!   clusters with a heading, edges and buses with their ends and labels,
//!   lines that jump the lines they cross -- each element with the stable
//!   id its caller's model gives it, the house style's meanings and an
//!   optional link into the document;
//! - [`text`]: each text measured from the face the page embeds
//!   (`atomos-font`), so that what a layout reserves is what a browser
//!   draws;
//! - [`check`]: the geometric check every drawing passes before it can be
//!   written, which refuses a drawing with every rule it breaks;
//! - [`svg`]: the writer of a checked drawing, with semantic classes and
//!   ids of the figure's own, and [`style`], the house style sheet those
//!   classes are given their look by;
//! - [`geometry`]: the grid of a tenth of a pixel everything lies on, so
//!   that the same drawing is the same bytes everywhere.
//!
//! The layouts each make a [`Drawing`](drawing::Drawing) and hand it here:
//!
//! - [`bus`]: the network plan -- each site a cluster, each network a bus,
//!   the routers as bars, every machine on a stub;
//! - [`layered`]: a directed graph in ranks -- zones and conduits,
//!   services, backups, updates -- laid out by dagre's algorithm, adopted
//!   (decision 0439), its cycles found by `atomos-graph`;
//! - trees and sequences (parts 4 and 5 of M14.52).
//!
//! ```
//! use atomos_diagram::drawing::{Block, Drawing, ElementId, End, Head, Kind, Line, Meaning, Node};
//! use atomos_diagram::geometry::{Length, Point};
//! use atomos_diagram::text::Setting;
//!
//! let id = |id: &str| ElementId::new(id).expect("an id");
//! let at = |x: i32, y: i32| Point::new(Length::whole(x), Length::whole(y));
//! let mut drawing = Drawing::new(id("update"), id("update-caption"), Length::whole(600));
//! let image = Block::new(("Image", Setting::Prose), &[("signed", Setting::Prose)]).expect("measured");
//! let machine = Block::new(("gw01", Setting::Code), &[]).expect("measured");
//! let mut node = Node::fitted(id("image"), &image, at(0, 0));
//! node.meanings.insert(Meaning::Store);
//! drawing.add_node(node).expect("a new id");
//! drawing.add_node(Node::fitted(id("machine-gw01"), &machine, at(200, 0))).expect("a new id");
//! drawing
//!     .add_line(Line {
//!         id: id("update-gw01"),
//!         kind: Kind::Edge,
//!         meanings: Default::default(),
//!         corners: vec![at(60, 18), at(200, 18)],
//!         radius: Length::ZERO,
//!         from: End::at(id("image"), Head::Plain),
//!         to: End::at(id("machine-gw01"), Head::Arrow),
//!         labels: Vec::new(),
//!         jumps: false,
//!         link: None,
//!     })
//!     .expect("a new id");
//! let checked = drawing.check().expect("no rule broken");
//! let svg = atomos_diagram::svg::write(&checked);
//! assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
//! assert!(svg.contains("<g class=\"node store\" id=\"update-image\">"));
//! ```

#![forbid(unsafe_code)]

pub mod bus;
pub mod check;
pub mod drawing;
pub mod geometry;
pub mod layered;
pub mod style;
pub mod svg;
pub mod text;
