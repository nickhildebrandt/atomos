# Specification: plane geometry

The requirements of atomos's one plane geometry (`atomos-geometry`, roadmap
M22.708, [decision
0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md)
point 5): points, vectors, rectangles, affine transforms, Bezier paths and
the shapes that become them, and a path's stroke and dash, adopted from
kurbo 0.13.2 and atomos's own since; each once, with a stable identifier
that is never reused (decision 0259: the test strategy's specification, a
page per area). A test names the requirement it verifies in the first line
of its doc comment, as `Verifies: REQ-GEOMETRY-<n>`. The geometry is fed
paths and transforms that documents and files from outside the machine
chose -- a PDF page's content, an SVG icon -- so the crate is of major
integrity (CONTRIBUTING §7a rule 10). The stroke and the dash are bounded
as decision 0423 point 8 asks the drawing of documents to be ("hostile
files end in bounded time and memory with a sentence").

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-GEOMETRY-1 | The geometry shall compose and invert affine transforms and apply them to points, paths and rectangles' bounds as kurbo 0.13.2 defines them. | [0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md) point 5 | in force | functional.correctness | major | test: property, partition, boundary |
| REQ-GEOMETRY-2 | The geometry shall give a path's elements, its segments, its exact bounding box from its curves' extrema, its signed area, its reversal and its transform. | [0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md) point 5 | in force | functional.correctness | major | test: property, partition, boundary |
| REQ-GEOMETRY-3 | The geometry shall make Bezier paths of a rectangle, a rounded rectangle, a circle, an ellipse, an arc and SVG's endpoint arc within the caller's tolerance and with a bounded number of segments. | [0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md) point 5 | in force | functional.correctness | major | test: property, boundary, partition |
| REQ-GEOMETRY-4 | The geometry shall convert the scene's fixed-point transform -- four coefficients in 65,536ths and a translation in sixty-fourths of a device pixel -- to its own transform exactly, and a transform of its own back to the nearest fixed-point one, refusing one that is not finite or lies beyond the fixed-point range. | [0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md) point 5; [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: property, boundary |
| REQ-GEOMETRY-5 | The stroker shall make the outline of a path stroked with a width, a join of bevel, miter or round, a cap of butt, square or round at each end and a miter limit, within the caller's tolerance, as kurbo 0.13.2 makes it; round joins and caps are drawn within a fixed thousandth of the half width, as kurbo draws them, whatever the caller's tolerance. | [0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md) point 1; ISO 32000-2 §8.4.3 | in force | functional.correctness | major | test: differential, property, partition, boundary |
| REQ-GEOMETRY-6 | The dash shall cut a path by a dash array and its phase, the lengths measured along the path in its own space, as kurbo 0.13.2 cuts it. | [0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md) point 1; ISO 32000-2 §8.4.3.6 | in force | functional.correctness | major | test: differential, property, boundary |
| REQ-GEOMETRY-7 | If a stroke or a dash would make more segments than the caller's bound, or the caller's request becomes stale, then the stroker shall stop with a refusal that names the bound or the stop, and allocate no more than the bound allows. | [0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md) point 8 | in force | reliability.fault-tolerance | major | test: boundary, fault-injection; analysis: fuzz targets `stroke_path` |
| REQ-GEOMETRY-8 | The geometry shall never panic, hang or allocate without bound on any input, finite or not. | [0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md) point 8; CONTRIBUTING §7 | in force | reliability.fault-tolerance | major | test: boundary, property; analysis: fuzz targets `stroke_path` |

The oracle of REQ-GEOMETRY-5 and REQ-GEOMETRY-6 is kurbo 0.13.2 as
published: its stroke and dash of a seeded set of paths were compared with
atomos's while kurbo was a development dependency of this block, and frozen
as golden figures, which the tests hold the stroker to since kurbo left
the workspace (decision 0423 point 5).
