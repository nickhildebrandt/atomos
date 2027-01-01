# Specification: the font index

The requirements of the font index, what every face the image carries
says of itself and the order in which faces stand in for one another,
written once by the image builder onto the verity-protected image and read
by every program of atomos's that draws text in place of fontconfig, its
configuration and its cache (`atomos-font-index`, its writer in
`atomos-engine`'s phase of the image's caches; roadmap M22.477,
[decision
0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
point 9), each once, with a stable identifier that is never reused
(decision 0259: the test strategy's specification, a page per area). A
test names the requirement it verifies in the first line of its doc
comment, as `Verifies: REQ-FONTINDEX-<n>`. The index lies on the signed
image, but every program that maps it reads it as input it checks whole,
so its reader is of major integrity (CONTRIBUTING §7a rule 10).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-FONTINDEX-1 | When an image carries font files beneath `/usr/share/fonts`, the image builder shall write, at the build's end, the font index of every face of them -- its file and its place in the file, its family, style and other names, its weight, width and slant, whether it is of fixed pitch, its PANOSE classification, IBM class and code pages, its variation axes and the characters it covers -- read by `atomos-font`, the one reader of TrueType and OpenType, with the fallback chains of the one table of the faces' order. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.completeness | major | test: partition, scenario |
| REQ-FONTINDEX-2 | When the same font files are laid at the same paths, the image builder shall write the same index bytes, whatever the order they were laid in. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: scenario |
| REQ-FONTINDEX-3 | When an index is written, the reader shall read it as the same index. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: property, partition, scenario; analysis: fuzz targets `read_font_index` |
| REQ-FONTINDEX-4 | The reader shall read only what the writer writes -- faces in the order of their files and places, chains in the order of their generic family, script and language, every number in its fewest bytes and nothing after the last chain -- so that every input it reads is written back as the same bytes. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | security.integrity | major | test: property, decision-table; analysis: fuzz targets `read_font_index` |
| REQ-FONTINDEX-5 | If an input is cut short, changed, of another version or past a bound of its faces, chains, names, axes, families, ranges or texts, then the reader shall refuse it at a byte within it or at its end, never panic, and hold no more than the bounds and the input's length allow. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md); CONTRIBUTING §7 | in force | reliability.fault-tolerance | major | test: property, boundary, partition, decision-table; analysis: fuzz targets `read_font_index` |
| REQ-FONTINDEX-6 | When a face is asked for by a family -- its family or another of its names, regardless of ASCII case -- and a style, the index shall answer the face of the family nearest the style as CSS Fonts Level 4 §5.2 chooses one: by width, then slant, then weight, a variable face's weight axis drawing every weight in its range. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: decision-table, boundary; analysis: fuzz targets `read_font_index` |
| REQ-FONTINDEX-7 | When a face is asked for a character of a generic family, a script and a language, the index shall answer the first face of the most specific chain's families -- of the language, then of its shorter tags, then of no language, each first for the script and then for any -- that covers the character, else the first face in the index's order that covers it and is of the generic family asked -- of fixed pitch for `monospace`, with serifs for `serif` and without for `sans-serif` (by PANOSE, else the IBM class, else the family's name), neither of fixed pitch -- else the first face in the index's order that covers it, and never a face that does not cover it. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | functional.correctness | major | test: decision-table, partition; analysis: fuzz targets `read_font_index` |
| REQ-FONTINDEX-8 | If a font file beneath `/usr/share/fonts` is no font the one reader reads, or a face of it is one the index refuses, then the image builder shall stop the build, naming the file and why. | [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md) | in force | reliability.fault-tolerance | major | test: partition |
