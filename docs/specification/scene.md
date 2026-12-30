# Specification: the user interface's scene

The requirements of the scene, the closed set of drawing primitives the
user interface library hands from its runtime to its renderer, and its
serial form (`atomos-scene`, roadmap M22.473, [decision
0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
points 7 and 8), each once, with a stable identifier that is never reused
(decision 0259: the test strategy's specification, a page per area). Each
row is written as [the specification's README](README.md) says; this page's
ids are `REQ-SCENE-<n>`. The scene is drawn by the application that made it
today; its serial form is kept so that a confined drawing service can read
it from applications it does not trust later, so its reader is of major
integrity, as input from outside a trust boundary (CONTRIBUTING §7a rule
10).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-SCENE-1 | The scene shall draw with eleven kinds of item alone -- a rectangle, a rounded rectangle, a border, a box shadow, a run of masks, a texture by its handle, a clip, a transform, an opacity group, a layer and a node's fragment by reference -- and hold no trait object and no callback. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.completeness | major | test: partition |
| REQ-SCENE-2 | When a scene is built from logical units at a scale of 120ths from 1 to 4, the scene shall hold every edge of an area as the nearest whole device pixel, a half away from nought as the compositor rounds, snapped edge by edge, so that two areas that share a logical edge share its device pixel and an application's layer lands on the pixel the compositor places its subsurface on. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: property, metamorphic, boundary, partition, differential, exhaustive |
| REQ-SCENE-3 | The scene shall place each mask at a quarter of a device pixel across and a whole device pixel down. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: partition, boundary, property |
| REQ-SCENE-4 | The scene shall hold each colour in sRGB with its alpha premultiplied, no channel above its alpha. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: partition, boundary |
| REQ-SCENE-5 | When a rounded rectangle's radii overlap along a side, the scene shall scale every radius down by the factor that makes the most crowded side's two radii fill it, as CSS Backgrounds and Borders Level 3 §5.5 does. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: partition, boundary, decision-table |
| REQ-SCENE-6 | When a scene is written, the reader shall read the writing as the same scene. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: property, syntax; analysis: fuzz targets `read_scene` |
| REQ-SCENE-7 | The reader shall read only what the writer writes, so that every input it reads is written back as the same bytes. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | security.integrity | major | test: property, partition, decision-table; analysis: fuzz targets `read_scene` |
| REQ-SCENE-8 | If an input is cut short, changed, nested deeper than 256 or holds more fragments, items or masks than its bounds, then the reader shall refuse it at a byte within it, never panic, and hold no more than the bounds and the input's length allow. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md); CONTRIBUTING §7 | in force | reliability.fault-tolerance | major | test: property, boundary, partition, state-transition; analysis: fuzz targets `read_scene` |
| REQ-SCENE-9 | The scene shall hold each node's drawing as a fragment with its bounds that draws its children's fragments by reference, so that one node's fragment is replaced while every other is kept. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: state-transition, partition |
| REQ-SCENE-10 | If a fragment would draw a node a second time, draw a node that draws it, draw the root or a node without a fragment, or hold a layer's key another holds, then the scene shall refuse it and stay as it was. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | reliability.fault-tolerance | major | test: decision-table, state-transition, partition |
| REQ-SCENE-11 | The writer shall write the drawing strand's list window of 200 rows in at most 65,536 bytes, on any machine. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | performance.resource-utilisation | major | test: scenario, boundary |
| REQ-SCENE-13 | When a group's fixed-point transform is converted into the plane geometry's transform and back, the scene shall return the same transform; if a geometry transform has a coefficient that is no finite number or lies beyond what its 32-bit fixed point holds, then the scene shall refuse it. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md); [0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md) point 5 | in force | functional.correctness | major | test: property, boundary, partition |
| REQ-SCENE-14 | The scene shall hold each node's fragment in the node's own coordinates, placed by the reference that draws it at a whole device pixel, so that every edge lands on the device pixel the window's coordinates give it at every scale, and a node its parent moves by whole device pixels keeps its fragment, except where an edge of it, or its origin, on a half pixel crosses the window's left or top edge; a node moved by part of a pixel is recorded anew. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: property, metamorphic, scenario, boundary |
| REQ-SCENE-15 | The scene shall state the nodes whose fragments its open frame changed, each with its fragment as the frame began and now, and no other node, and give each fragment the frame it took its content in as its revision, so that no consumer compares fragments. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: property, differential, state-transition, scenario |

REQ-SCENE-2's edges are snapped where the scene is built, from the
layout's logical units; the scene holds device pixels, never a logical
edge, so that an unsnapped edge cannot be written. Corners' radii and a
shadow's blur are curves, and are held in sixty-fourths of a device pixel
unsnapped.

REQ-SCENE-2's scale and rounding are `atomos-display-scale`'s, the one
type of a scale in atomos and the one home of its rounding (decision
0341, REQ-DISPLAY-12; the coordinator's ruling of 2026-12-26,
D-20261226-2153): the scene holds that crate's `Scale`, from 1 to 4, and
snaps by its `physical_in_parts`. Its `physical`, which the compositor
applies to each edge, is the oracle of a differential test
(`tests/pixels.rs`), every tie of every scale from 1 to 4 included.

REQ-SCENE-14's origin of a node is snapped as an edge is, and its
fragment holds each edge snapped where it lies in the window less that
origin; a reference places its node at the node's origin less its
parent's, so the origins cancel along every path from the root and every
edge lands where the window's coordinates put it, by any rounding
(`tests/local.rs`: a property over generated trees at 1.25 and 1.5 that
the origins cancel; the rounding's tests are its property of a node moved
by whole pixels and its two boundary cases, and the placement's the
renderer's differential). A whole offset on the reference rather than a
transform around it: it cannot place a fragment between two pixels, and
it costs the reference two small numbers. With REQ-SCENE-2's half away
from nought, a node moved by whole device pixels keeps its fragment but
where an edge of it, or its origin, on a half pixel crosses the window's
left or top edge; the rounding a half up (09-onegeometry decides it)
would keep it there too.

REQ-SCENE-15's changes are kept by the scene as it is edited: the first
time the open frame changes a node, the scene keeps the node's fragment as
the frame began, and a fragment inserted equal to that one, or to the one
it replaces, is no change. The oracle is the comparison of every fragment
with the frame's first, the survey a renderer did before
(`tests/changes.rs`, over generated edits). A renderer's damage is each
topmost change's bounds, before and after, where the node lies now: a
fragment's bounds hold its children's, and a node whose parent did not
change lies where it lay.

REQ-SCENE-11's window is the one the drawing strand of the user interface
library's study measured GTK and its prototypes with: a header bar, an
entry and a boxed list of rows in a scrolled view, 800 by 600 at a scale
of one. Its text is laid out by a stand-in in the test, each glyph's key
two bytes long as most of a Latin face's are; the bound is its measured
size rounded up to the next 4 KiB.

The oracles: each item's writing is held to bytes worked out by hand from
the form the crate's page gives (`tests/encoding.rs`), each refusal to the
byte the page puts it at (`tests/refusals.rs`); the round trip, the cuts
and the changed writings are properties over generated scenes
(`tests/serial.rs`); the fuzz target `read_scene` counts a scene's totals
again from its fragments, as a renderer walks them.
