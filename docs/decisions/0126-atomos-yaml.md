# 0126 -- atomos reads its YAML with a reader of its own

**Date:** 2026-12-20 · **Status:** accepted 2026-12-20: a reader of atomos's
own in place of `serde-saphyr` and `granit-parser` by the owner's voice
("everything we can get out of it": speed, stability, security, messages,
integration, the developer's experience); the subset, the spellings, the
limits and the error model the implementer's, within it · **Supersedes in
part:** [0007](0007-initial-dependencies.md)'s `serde-saphyr`,
[0021](0021-a-value-is-one-value.md)'s and
[0101](0101-the-configuration-editor.md)'s `granit-parser` · **Paragraphs:**
§4, §5, §6, §13 · [measurement 0111](../measurements/0111-atomos-yaml.md)

## Context

Every file a person writes for atomos is YAML: the project and machine
files, the settings file the installer leaves on a disk, a template's
output, the manual's front matter and terminology. Four readers read it:
`serde-saphyr` (decision 0007) for typed values, `granit-parser` -- the
parser under `serde-saphyr` -- for the configuration editor (decision 0101)
and for the template's placing of values (decision 0021), and the
editor's and the template's own checks that the two agreed.

That stack was a full YAML 1.2 implementation for files that use a small
part of it, and the rest of it was work atomos did to keep it at bay:

- **Two dialects in one reader.** `serde-saphyr` 1.3 reads `yes`, `on` and
  `True` as true and `0x10`, `0o17`, `1_000` and `+5` as numbers (probed
  2026-12-20), YAML 1.1's habits under a 1.2 name -- the Norway problem in
  every field of truth and number.
- **Messages in the parser's terms.** "expected mapping start", "use
  `Option<String>`", "invalid type: string, expected u16" -- rewritten after
  the fact by two copies of one formatter (`InTheFileSTerms`, in
  `atomos-config` and in `atomos-settings`), stripped of a position the
  parser printed twice, and still saying "duplicate mapping key" and
  "multiple found".
- **A cross-check because two parsers read one file.** The editor laid a
  file out from `granit-parser`'s events and held its reading to
  `serde-saphyr`'s, since a gap between the two was an edit to the wrong
  value; the template read every rendered text twice for the same reason.
- **Constructs no file uses, each a refusal written by hand.** Anchors,
  aliases, merge keys, tags, several documents, folded scalars, explicit
  keys: the editor refused each in its own words, the template each in its
  own.

The census of 2026-12-20 ([measurement 0111](../measurements/0111-atomos-yaml.md))
read every YAML file of the repository and every YAML listing of its
documentation, 126 files and 191 listings: no configuration holds an
anchor, an alias, a tag, a directive, a second document or a folded scalar
-- only the manual's style guide shows a front matter between `---` lines,
and the fuzz corpus holds them all; a plain scalar over several lines is in
the fuzz corpus alone; 21 files hold literal
blocks (SSH signatures); flow lists and tables are common; the deepest
nesting is 6.

## Decision

**`atomos-yaml`, a crate of atomos's own, reads every YAML text atomos
reads, by one grammar: into events with their byte spans for the editor and
the template, and through serde into typed values for everything else.**

1. **A subset of YAML 1.2, written down.** Block tables and lists; lists and
   tables in brackets, over any lines; plain, single- and double-quoted
   scalars, each on its line, every YAML escape in double quotes; literal
   block scalars (`|`) with chomping and an explicit indentation; comments;
   a leading byte order mark. Refused, each at its line and column with
   what to write instead: anchors, aliases, tags, directives, `---` and
   `...` (inside brackets too), explicit keys and a `?` before any text
   inside brackets, folded scalars, a plain or quoted scalar continued on
   the next line, a list or a table as a key, `[key: value]`, `{key}`
   without its colon, `{key:}` -- a plain key's colon with a bracket or a
   comma right after it, which YAML 1.2, libyaml and others read three
   ways -- block scalars and block lists inside brackets, tabs
   as indentation, carriage returns, control characters, a byte order mark
   past the start, U+FFFE and U+FFFF, and a key written twice -- both lines
   named. A construct is added when a file needs it, with the measurement
   that shows it.
2. **One spelling for each kind** of plain scalar: null is nothing, `~` or
   `null`; a truth value `true` or `false`; a whole number
   `-?(0|[1-9][0-9]*)`; a number with a fraction or an exponent JSON's
   grammar; everything else is text. A field of text takes any scalar as
   the text written -- `on`, `2026.12`, `0644` alike; a field of truth or
   number takes only a plain scalar, and refuses a quoted one as text.
   `yes`, `True`, `0x1f`, `007`, `+5` and `1_000` are refused where a truth
   or a number goes, named as what another reader of YAML would take them
   for.
3. **Refusals in the file's terms, by the reader itself.** One error type,
   `atomos_yaml::Error`: a place (line, column in characters, byte offset)
   and a `Kind` whose message says what was expected and what was found --
   by its kind, never by its text, which may be a secret pasted in the
   wrong place; a key, a field's name and a known trap word of at most
   eight characters are the exceptions. Unknown fields list the fields the
   block reads. No formatter downstream rewrites anything.
4. **Where a value is written is part of reading it.** `Spanned<T>` -- a
   value and its `Location` -- is read wherever a `T` would be, at the
   places the event table of `atomos_yaml::events` documents; every
   refusal of a value names that place (§6).
5. **Bounded.** 16 MiB of text, 64 levels of nesting, a million values and
   comments together, keys of 1,024 characters: past each, a refusal at the place, before the
   work. The parser is recursive descent over bytes with no `unsafe`, and
   each bound is a test and a fuzz invariant.
6. **One reader, so no cross-check.** The editor lays a file out from the
   same events the deserializer reads; its check that the two readers
   agreed is gone, and so are its hand-written refusals of what the reader
   refuses. The template places values by the same events, and refuses at
   the reader's fault.
7. **serde stays the interface.** Every type of the schema derives
   `Deserialize` as before; `atomos_yaml::read::<T>(text)` replaces
   `serde_saphyr::from_str`. `serde` and `thiserror` are the crate's only
   dependencies.

## Consequences

- `serde-saphyr` and `granit-parser` leave both lock files. `atomos-yaml`
  is a leaf both sides of the workspace reach (§5): the configuration, the
  engine, the modules, the settings file, the template and the workspace's
  tasks.
- Measured 2026-12-20 ([0111](../measurements/0111-atomos-yaml.md)): the
  repository's configurations and listings read 4.2 to 4.4 times as fast
  as with `serde-saphyr`, typed into JSON values (122 MB/s against
  27-29 MB/s); the largest, 22.6 KB, in 101 µs instead of 343 µs; a list
  of 20,000 tables, 1.14 MB, in 29 ms instead of 121 ms.
- Every YAML file and listing of the repository that `serde-saphyr` read,
  `atomos-yaml` reads to the same value -- 272 of 278 documents, the other
  six templates and an example front matter both refuse; the readings of
  the files are frozen as a differential test, 141 of them on develop
  `dcac38f1`, 140 read alike and one refused by design (Q-525, below).
- A file that read before may now be refused, with the reason: a quoted
  truth value or number, YAML 1.1's words in a field of truth, a number
  with a sign, a base or separators, a plain scalar over several lines.
  No compatibility is kept before 1.0.
- Where a value of any kind goes -- a variable, a command's structured
  output, a mode, an untagged choice -- a plain word YAML 1.1 or 1.2 reads
  as another kind than text is refused, to be written in quotes (Q-525,
  the coordinator's decision of 2026-12-20): `yes`, `on`, `Null`, `0644`,
  `0x1f`, `1:30`, `.inf`, `.nan`, `2026-12-20`. YAML 1.2's core schema is
  held as the specification writes it, YAML 1.1's truth values as its type
  repository lists them and its numbers and dates as `PyYAML` resolves them
  (`atomos_yaml::elsewhere`). The Norway problem never reaches a machine:
  no other reader of the file reads another value there. A field that says
  its kind still reads the word as that kind or refuses it in its own
  terms; a field of text takes it as the text written.
- A mode is quoted octal text, `"0644"`, and an unquoted number is refused
  with a message naming the quoted form (the owner's F22 b of 2026-12-10,
  Q-337): `0644` by the rule above, `644` as decimal.
- An unknown word of a choice is not repeated in its refusal, which names
  the field's place and lists the words it takes (Q-525); quoted truth
  values and numbers are refused where a truth value or a number goes,
  one spelling for each value (Q-525).
- A number past what its field holds is refused, never read as an
  infinity, and the template refuses to print a number that is no finite
  one.
- The template's values nest at most 32 deep, half the reader's 64, which
  leaves the other half to the configuration around them.
- `fuzz/` feeds the reader through `read_yaml`, the editor's and the
  template's targets through it too.

## Alternatives

- **Keep `serde-saphyr` and configure it strictly.** Its options narrow
  some spellings, not all (a quoted truth value, `+5`), and leave the
  messages, the second parser under the editor and the template, and the
  agreement check between them.
- **`saphyr`, `yaml-rust2`, `serde_yaml`'s forks.** Full YAML parsers, the
  same gap; `serde_yaml` is archived.
- **JSON or TOML instead of YAML.** YAML is the configuration's language
  (master prompt), and changing it is no part of this decision; the subset
  keeps YAML's readability and leaves out its ambiguity.
- **A tokenizer kept for the Text Editor.** The Text Editor of the atomos
  Desktop highlights YAML through GtkSourceView's language definitions and
  reads no YAML at all: nothing to keep.

## Amendment 2026-12-24: one writer beside the reader

*Amended 2026-12-24* (the block writtenfiles, archreview-r22 R22-10,
roadmap M3.231): YAML's written form stood three times with three sets of
escapes -- the configuration editor's, the template's and the settings
file's -- so a value holding U+202E (RIGHT-TO-LEFT OVERRIDE, the "Trojan
Source" attack, CVE-2021-42574) was escaped where the template printed it
and written as it is where atomos edited the project's YAML. The reader
now has one writer beside it, `atomos_yaml::write`: a double-quoted scalar and a
literal block, and the one class of characters written only escaped --
Unicode's controls (Cc), format characters (Cf: the bidirectional
controls, the zero-width characters, the tags), line and paragraph
separators (Zl, Zp) and default-ignorable code points, and what the reader
holds only escaped -- held character by character to Unicode's own tables
by its tests. A character beyond the Basic Multilingual Plane is escaped
as `\U` and eight digits, the one form that reads back as it. The editor
and the settings file write through it; a comment, which has no escapes,
refuses every character of the class. The template's copy goes with
03-yamlsubstitution, which puts values into the parsed tree as data.
