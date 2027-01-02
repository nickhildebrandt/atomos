# Specification: the text stack's Unicode

The requirements of the user interface library's text (`atomos-text`,
[decision 0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
point 9, roadmap M22.478) as far as they are built: the one version of
Unicode its libraries read ([decision
0205](../decisions/0205-the-central-search-s-names-index.md), [decision
0397](../decisions/0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md)),
the one bidirectional algorithm (UAX #9) it runs and the terminal's
emulator runs, the joining forms of the letters a terminal shows apart,
and its lines' breaks and its graphemes, words and sentences (UAX #14 and
#29, [decision 0426](../decisions/0426-segmentation-by-icu4x-s-neo-segmenters-with-icu-s-dictionaries.md)),
each once, with a stable identifier that is never reused (decision 0259: the
test strategy's specification, a page per area). A test names the
requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-TEXT-<n>`. A wrong property misplaces a break, a caret or a
glyph, or orders right-to-left text wrongly, visibly and recoverably: the
area is of major integrity. Unicode's annexes are cited by their numbers
(UAX #9, UAX #14, UAX #29, UAX #44).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-TEXT-1 | Every property of Unicode a library of the text stack with tables of its own reads shall give every code point the value the tree's Unicode Character Database gives it, of its one version. | [0397](../decisions/0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md) §1, §2; [0205](../decisions/0205-the-central-search-s-names-index.md); UAX #44; UAX #15 | in force | functional.correctness | major | test: exhaustive, decision-table, property, state-transition; analysis: the lint stage's rule C-UNICODE-1, the deps stage's rule C-UNICODE-2, fuzz target `read_character_database` |
| REQ-TEXT-2 | The bidirectional algorithm shall run on one data source of the tree's version, pairing canonically equivalent brackets alike. | [0397](../decisions/0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md) §3; UAX #9 BD16 | in force | functional.correctness | major | test: exhaustive, differential, partition; analysis: the deps stage's rule C-UNICODE-2 |
| REQ-TEXT-3 | The terminal's emulator shall run the bidirectional algorithm on the one data source the user interface runs it on. | [0397](../decisions/0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md) §3; [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md); UAX #9 | in force; not met until M22.593 | functional.correctness | major | test: exhaustive, scenario |
| REQ-TEXT-4 | A line of text shall end only at an opportunity of UAX #14 of the tree's version, within a run of Thai, Lao, Khmer or Burmese at a boundary of ICU's dictionary of its language, there never inside a grapheme; and it shall end after a mandatory break and at the text's end. | [0426](../decisions/0426-segmentation-by-icu4x-s-neo-segmenters-with-icu-s-dictionaries.md) §2, §3; [0397](../decisions/0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md) §4; UAX #14 | in force | functional.correctness | major | test: exhaustive, decision-table, combinatorial, scenario; analysis: fuzz target `segment_text` |
| REQ-TEXT-5 | The segmentation of a text shall give its graphemes, words and sentences as UAX #29 of the tree's version does, but that a word of Thai, Lao, Khmer or Burmese is what a line may not split. | [0426](../decisions/0426-segmentation-by-icu4x-s-neo-segmenters-with-icu-s-dictionaries.md) §4; [0397](../decisions/0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md) §4; UAX #29 | in force | functional.correctness | major | test: exhaustive, combinatorial, differential, boundary, partition, scenario; analysis: fuzz target `segment_text` |
| REQ-TEXT-6 | The bidirectional algorithm's resolution of a text shall give its paragraphs, their embedding levels and each line's runs in the order they are shown as UAX #9 of the tree's version does, on the one data source. | [0397](../decisions/0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md) §3; [0426](../decisions/0426-segmentation-by-icu4x-s-neo-segmenters-with-icu-s-dictionaries.md) §6; UAX #9 | in force | functional.correctness | major | test: exhaustive, boundary, property; analysis: fuzz target `segment_text` |
| REQ-TEXT-7 | Where a character of a joining script is shown apart from its neighbours, as a terminal shows a cell, it shall take the form -- isolated, initial, medial or final -- that its `Joining_Type` of the tree's version and its neighbours' give it, read in logical order by the rules R1 to R7 of Cursive Joining, joining only characters of one embedding level. | [0397](../decisions/0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md) §1, §2; M22.722; Unicode 18.0 §9.2 | in force | functional.correctness | major | test: exhaustive, decision-table, partition |
