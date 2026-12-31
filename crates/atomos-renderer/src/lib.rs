// SPDX-License-Identifier: Apache-2.0

//! Draws a scene into a buffer on OpenGL ES 3: the user interface's one
//! renderer (decision 0393; design C1, §2.1), on the graphics card alone
//! (the owner, 2026-12-26, D-20261226-1714: there is no processor renderer,
//! not as a fallback either, D-20261224-1343). It reads an
//! [`atomos_scene::Scene`] and knows no widget, so that a confined drawing
//! service could draw an application's scene one day with it alone.
//!
//! # Programs
//!
//! A handful of fixed programs written by hand ([`Kind`]), one per kind of
//! primitive and never one per widget or effect, so that whatever an
//! application draws, a start links the same few -- only those its first
//! frame needs, given to the driver together as soon as the frame is
//! planned ([`Renderer::prepare`]), compiled on the driver's threads where
//! it has `GL_KHR_parallel_shader_compile`, and waited for only when a
//! draw needs one. A rounded rectangle and a border are quads whose
//! distance to their edge is computed only in the bands their corners lie
//! in; their interiors and straight sides are plain fills, drawn without
//! blending where they are opaque (drawing §2.4).
//!
//! # Batching
//!
//! Every primitive is one instance of a quad; a run of instances of one
//! program, one texture and one scissor, in painter's order, is one draw,
//! or two where its opaque pieces can go first: those replacing what is
//! there, then the rest blended over them ([`Counts`] counts both).
//!
//! # Damage
//!
//! The renderer keeps what it drew of each node, and draws again only the
//! union of the bounds of the fragments that changed, moved, came or went,
//! and of the textures whose pixels changed, each rectangle cleared and
//! drawn under its scissor; a fragment whose bounds miss it is passed over,
//! children and all, and what reaches past a fragment's bounds -- a child's
//! fragment too -- is cut there. A scene drawn so over its last frame is
//! the scene drawn whole. Until a target says its age (roadmap M22.476), a
//! frame drawn into the target the last one was drawn into is drawn by
//! damage, and one drawn into another target whole.
//!
//! # Clips, transforms and groups
//!
//! A rectangle clip is the scissor where its edges land on whole pixels; a
//! rounded clip, or one turned, stretched or moved between pixels with its
//! space, cuts each piece inside it by its distance, exactly -- where its
//! edges land on whole pixels only in the rows its corners reach, the rows
//! between cut by the scissor and drawn as if unclipped. Transforms are
//! any affine ones, applied to every quad, and every edge is smoothed over
//! one device pixel however they turn or stretch it. A group at an opacity
//! below the whole, and a shape clip inside another, are drawn apart into a texture the size of their bounds
//! and laid over the target as a picture. A layer is drawn in place, cut
//! to its area, where the display makes no subsurface of it.
//!
//! # Not yet
//!
//! The masks of glyphs, symbolic icons and paths -- the atlas, its coverage
//! rasteriser and the fifth program -- are uirenderer2's (roadmap
//! M22.475); buffers of GBM, their age and the render fence uirenderer3's
//! (M22.476).
//!
//! ```
//! use atomos_display_scale::Scale;
//! use atomos_graphics::{Display, Size};
//! use atomos_renderer::Renderer;
//! use atomos_scene::{Area, Colour, Fragment, Item, Node, Outline, Radii, RoundedRectangle, Scene};
//!
//! let display = Display::surfaceless()?;
//! let mut renderer = Renderer::new(&display)?;
//! let size = Size { width: 32, height: 32 };
//! let mut target = renderer.context().offscreen(size)?;
//! let whole = Area::new(0, 0, 32, 32)?;
//! let card = Item::RoundedRectangle(RoundedRectangle {
//!     outline: Outline::new(Area::new(4, 4, 28, 28)?, Radii::uniform(6 * 64)),
//!     colour: Colour::straight(0x35, 0x84, 0xe4, 255),
//! });
//! let mut scene = Scene::new(Scale::ONE, Node(1));
//! scene.insert(Node(1), Fragment::new(whole, vec![card])?)?;
//! let counts = renderer.draw(&scene, &mut target)?;
//! assert_eq!(counts.damaged_area, 32 * 32);
//! let pixels = renderer.context().read(&target, atomos_graphics::Rect::of(size))?;
//! // The card's middle is its colour, its corner's outside nothing.
//! assert_eq!(pixels[(16 * 32 + 16) * 4..][..4], [0x35, 0x84, 0xe4, 255]);
//! assert_eq!(pixels[(4 * 32 + 4) * 4..][..4], [0, 0, 0, 0]);
//! // Nothing changed: nothing is drawn.
//! assert_eq!(renderer.draw(&scene, &mut target)?.draws, 0);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod bounds;
mod damage;
mod error;
mod instance;
mod plan;
mod program;
mod renderer;

pub use error::Error;
pub use program::Kind;
pub use renderer::{Counts, Renderer};
