# Specification: the text stack's Unicode

The requirements of the user interface library's text (`atomos-text`,
[decision 0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
point 9, roadmap M22.478) as far as they are built: the one version of
Unicode its libraries read ([decision
0205](../decisions/0205-the-central-search-s-names-index.md), [decision
0397](../decisions/0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md)),
and the one bidirectional algorithm (UAX #9) it runs and the terminal will,
each once, with a stable identifier that is never reused (decision 0259: the
test strategy's specification, a page per area). A test names the
requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-TEXT-<n>`. A wrong property misplaces a break, a caret or a
glyph, or orders right-to-left text wrongly, visibly and recoverably: the
area is of major integrity. Unicode's annexes are cited by their numbers
(UAX #9, UAX #44).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-TEXT-1 | Every property of Unicode a library of the text stack with tables of its own reads shall give every code point the value the tree's Unicode Character Database gives it, of its one version. | [0397](../decisions/0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md) §1, §2; [0205](../decisions/0205-the-central-search-s-names-index.md); UAX #44; UAX #15 | in force | functional.correctness | major | test: exhaustive, decision-table, property, state-transition; analysis: the lint stage's rule C-UNICODE-1, the deps stage's rule C-UNICODE-2, fuzz target `read_character_database` |
| REQ-TEXT-2 | The bidirectional algorithm shall run on one data source of the tree's version, pairing canonically equivalent brackets alike. | [0397](../decisions/0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md) §3; UAX #9 BD16 | in force | functional.correctness | major | test: exhaustive, differential, partition; analysis: the deps stage's rule C-UNICODE-2 |
| REQ-TEXT-3 | The terminal's emulator shall run the bidirectional algorithm on the one data source the user interface runs it on. | [0397](../decisions/0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md) §3; [0393](../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md); UAX #9 | in force; not met until M22.593 | functional.correctness | major | test: exhaustive, scenario |
