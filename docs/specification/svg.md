# Specification: SVG read once

The requirements of SVG's path data, read once (`atomos-svg`, roadmap
M22.708, the coordinator's ruling R10 (a) of 2026-12-28 under [decision
0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md)
point 5): the grammar of a path's `d` attribute (SVG 2 §9.3.9), each
command as it is written, and its conversion into atomos-geometry's paths,
SVG's endpoint arcs included; each once, with a stable identifier that is
never reused (decision 0259: the test strategy's specification, a page per
area). A test names the requirement it verifies in the first line of its
doc comment, as `Verifies: REQ-SVG-<n>`. Path data comes from files from
outside the machine -- an icon, a drawing -- so the reader is of major
integrity, as input from outside a trust boundary (CONTRIBUTING §7a rule
10). The command record is SVG's syntax, not a second path type: a path is
atomos-geometry's.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-SVG-1 | The reader shall read path data by the grammar of SVG 2 §9.3.9, its numbers by SVG 1.1 §8.3.9's, in which a point may end a number's digits as OpenRaster's drawings, bound to SVG 1.1, write it, and refuse what the grammar does not derive at the byte where it stops deriving, handing over the commands read before it, as SVG 2 §9.5.4 renders a path up to its error. | [0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md) point 5; SVG 2 §9.3.9, §9.5.4; SVG 1.1 §8.3.9, amended 2026-12-31 (norms-r25) | in force | functional.correctness | major | test: syntax, partition, boundary; analysis: fuzz targets `read_svg_path` |
| REQ-SVG-2 | The reader shall report each command as it is written: its letter, whether it is absolute or relative, its numbers and the byte it begins at. | [0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md) point 5 | in force | functional.completeness | major | test: partition, property |
| REQ-SVG-3 | When it reads a command, the reader shall spend the work and reserve the bytes of it from the caller's budget, and stop when the budget refuses or the caller's request becomes stale. | [0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md) point 8 | in force | performance.resource-utilisation | major | test: boundary, fault-injection; analysis: fuzz targets `read_svg_path` |
| REQ-SVG-4 | The reader shall convert commands into a path of atomos-geometry -- relative coordinates resolved, smooth curves reflected, an endpoint arc converted to its centre form and its radii corrected as SVG 2's implementation notes B.2.4 and B.2.5 say, and made cubic within the caller's tolerance -- except where atomos-geometry's conversion, kurbo's, answers no arc: radii within 1e-5 of nought, and radii whose centre a double cannot hold, are drawn as the chord (roadmap M22.708). | [0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md) point 5; SVG 2 §9.5, B.2 | in force | functional.correctness | major | test: property, partition, boundary |
| REQ-SVG-5 | The reader shall never panic, hang or allocate without bound on any input. | [0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md) point 8; CONTRIBUTING §7 | in force | reliability.fault-tolerance | major | test: boundary, property; analysis: fuzz targets `read_svg_path` |
