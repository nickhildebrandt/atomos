# 0459 -- atomos's messages: PO and gettext's syntax kept, CLDR's plural categories, counts said, sentences never composed, every desktop message named

**Date:** 2026-12-31 · **Status:** accepted 2026-12-31: the coordinator's,
to whom the owner handed F4 of decision 0393 (dictated, 18:32,
D-20261231-1832: which message format carries translations is decided on a
study and may be atomos's own where it is better than gettext;
internationalisation belongs in the own user interface library from the
start, one way for apps, desktop and command line); the design is the
study messagestudy's (2026-12-31, its design (a′) and its draft of this
record, revised after the study's independent review), accepted as drafted
by the coordinator (D-20261231-2118-5), recorded by the block
messagerecord; it takes the place of the coordinator's reading of F4 as
(a), PO kept and looked up in Rust, in the reconciliation of the owner's
open questions of 2026-12-26 (cited by D-20261230-0005-2), whose substance
it keeps · **Answers:** F4 of
[0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
point 12 · **Amends:**
[0105](0105-the-message-catalogues-are-ours.md) (each catalogue's plural
forms CLDR's categories),
[0108](0108-the-clocks-places-are-libgweather-s.md) (point 4: a place's
name translated in an atomos domain taken in at build, not in
libgweather's domain at run time),
[0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
(point 9's last sentence, F4 in point 12, the reason of the refused
alternative "Fluent or MessageFormat 2"), the desktop rulebook's R5.4, R9.2,
R9.4 and R9.5 · **Builds on:**
[0413](0413-the-person-s-language-region-and-keyboard-the-machine-s-time-zone-an-english-command-line.md)
(the 25 languages, point 8; the command line English, point 6),
[0042](0042-the-warnings-catalogue.md),
[0120](0120-the-c-library-s-text-domains-bound-by-atomos-s-own-binding.md),
[0256](0256-one-standard-of-logging-and-diagnosis.md),
[0302](0302-what-a-machine-says-of-itself.md),
[0397](0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md),
D-20261226-1701 (no stopgaps) · **Research:** the study messagestudy
(2026-12-31: a census of develop 2e09ef8e6bc's messages, four labs on build
VMs, and two strands of sources on MessageFormat 2, ICU MessageFormat,
Fluent, Qt, Apple, Android, KDE, GNU gettext 1.x and the translators'
tools), kept with the project's coordination records · **Paragraphs:**
CONTRIBUTING §1, §4, §6, §7; the desktop rulebook R9.1 to R9.7 · **Rows:**
M22.826 (this record); M22.820, M22.821, M22.822 (the blocks that build
it); M22.494 (the lookup's rest)

## Context

On develop 2e09ef8e6bc the desktop's 15 programs have 3,311 messages (104
plural, 557 with a context, 328 with a value) in 24 languages beside
English: 78,350 translated entries, 21,079 of them atomos's own
translations made with a language model, the rest GNOME's. The Rust lookup
that replaces the C library's (`mo::Lookup`, compiled plural programs,
`tr!` with typed values, isolates by the message's medium) is staged on the
tree of the block uigettextruntime (roadmap M22.494), not yet on develop;
its rest is the block uimessages'.

The census found where gettext's model fails real messages of ours:

| Case | Messages | Today |
| --- | --- | --- |
| "one or several" said without the count, as a plural message | 5 texts, 38 entries: the kit's three "operation" messages in 12 apps, Console's two "A command is still running ..." | the singular sentence for 21, 31, ... things in hr, lt, lv and in the five apps whose Ukrainian catalogue has three forms; for 101 in sl; sl's Console says the plural for 1. The other ten Ukrainian catalogues mend it with a form for exactly 1: one language, two plural rules |
| the same shape, mended by translators | 3 (the System Monitor's "End/Force Stop/Temporarily Stop Selected Process?") | right: the translations put `%d` in every form |
| a decimal count | 2 (Clocks' "%s hours ahead/behind", counted by the truncated hour) | wrong in 41 of 100 pairs of an offset (1.5, 2.5, 4.5, 5.75 hours) and a language: "1.5 hour ahead", "1,5 Stunde voraus", "o 2,5 hodiny" for CLDR's `many` |
| a translated word inside a sentence | 2 (Weather's compass point after "from the", 16 points) | cs, et, fi, fr, hr, lv, pl, sk, sl, uk write "direction: %s" to keep the case; lt and ro govern a case with a preposition of their own (ro "dinspre %s") around a word from libgweather's catalogue |
| a translated word standing alone in a sentence | 3 (Calculator's "Angle Unit: %s"; Weather's condition after a colon, "%1$s: %2$s, low %3$s, high %4$s", and before a comma, "%s, %s") | right: label and value, apposition |
| lists joined in code | 3 sites (Clocks' weekdays; the System Monitor's graph descriptions) | `", "` in every language |
| a second placeholder syntax | 2 (Camera's "Photo/Recording from {date}") and 1 translation (uk Clocks "One minute" -> "{} khvylyna", transliterated) | a second filler; a literal "{}" shown |
| grammatical gender of a value; two counts each choosing a form; a range | 0 | -- |
| a date or a time inside a sentence | 33 | right: written by the time writer; translators phrase around the case |
| text direction | no right-to-left language among the 25; values isolated where laid out | right |

## Decision

1. **PO is the one catalogue format and gettext's message syntax the one
   syntax** (`%s`, `%d`, `%1$s`, R9.2). The MO file atomos-gettext writes,
   byte for byte as `msgfmt` (0105), is the one run-time form, mapped and
   looked up in Rust. No MessageFormat 2, Fluent or `{name}` placeholders
   in a catalogue; Camera's `{date}` becomes `%s`, its translations
   carried, its filler removed.
2. **A catalogue's plural forms are CLDR's categories.** Each catalogue of
   a language holds one form for each of CLDR's cardinal categories of that
   language; its `Plural-Forms` is one expression per language (one table
   for the 25), giving for every whole number the form of CLDR's category,
   in the order GNOME's team of the language writes its forms, with the
   categories gettext has no form for appended: `many` (decimals) for cs,
   sk and lt, `other` (decimals) for pl and uk, `many` (millions) for es,
   fr, it, pt and pt_BR. The table is held at build to the tree's CLDR
   `plurals.xml`, for every whole number to 10^6 and for every sample CLDR
   gives. The form is chosen by the CLDR category of the count **as it is
   written**: a whole count by the compiled program, a decimal count (a
   decimal with the fraction digits it is shown with) by CLDR's operands. A
   catalogue taken from GNOME is laid onto the table by category (`cargo
   xtask messages`), Ukrainian's form for exactly 1 folded by point 3; a
   foreign catalogue is never read at run time: its messages are taken into
   an atomos domain the same way.
3. **A plural message says its count.** Both English forms hold the
   count's placeholder; the declaration says the counts the message takes
   (written as GNU's `#, range:` flag); a translated form may leave the
   count out only where its category holds a single whole number in that
   range. "One thing or several" without a number is a choice in code
   between two complete messages, and so is any exact wording a program
   offers ("About a year ago").
4. **A sentence is never put together from translated pieces** (R9.2, held
   by the type): a `Text` is a value of a message only in a slot the
   declaration marks standalone -- an item of a list, or a value after a
   label or in apposition -- and the translator's note says so. A choice
   among a closed set that a sentence governs (a compass point after "from
   the") is one complete message per member. Lists are written by the one
   list writer with CLDR's list patterns.
5. **Values are written by the one writers.** Numbers, quantities, dates
   and times enter a message as values written by atomos-quantity-notation
   and atomos-time-notation in the person's region; no catalogue holds a
   date or time pattern as a message.
6. **Every desktop message has an identity: its domain and its declared
   name** (`atomos-files::DELETE`). The template writes it as the entry's
   reference comment (`#:`); every `Text` carries it; the semantic tree can
   give it beside the shown text and the language (the block aiinterface
   decides how). The catalogue's key stays context and identifier, GNOME's.
   0302's status items and 0042's warnings keep their catalogue ids as
   identity, and 0256's journal entries their `MESSAGE_ID`; where Settings
   shows their texts translated, those translations are catalogues of point
   1's format.
7. **One message form for the desktop, its services' notices and the
   tests.** A program on the UI library: `tr!` -> `Text` -> the `Domain`
   its app layer holds (the app's domain, then the one shared domain of the
   kit's words), never a process-wide language set once. The command line
   keeps 0413 point 6: commands carry no catalogue and no lookup, their text
   the source and errors their `Display`; a `Message` reaches a terminal
   only where a program shares it with the desktop, in its English, without
   isolates (`Medium::Plain`). A person's change of language takes effect
   at the next sign-in (the block languagesetting), as the coordinator
   ruled on the study's question 1 under D-20261231-1832
   (D-20261231-2118-10).
8. **What a missing or stale translation does.** A message without a
   translation shows its English; a release refuses a catalogue with an
   untranslated or fuzzy entry (R9.5), the fuzzy flag read in either of
   gettext 1.x's flag lines (`#,`, `#=`); a changed English text that keeps
   its meaning carries its translations (`cargo xtask messages`), one that
   changes it is untranslated until translated; a placeholder a translation
   lacks or adds, `{...}` included, fails the build.
9. **A language is added** by the owner's word (0413 point 8): its row in
   the table, its catalogues from GNOME's by key and category, then by
   atomos's translation in R9.5's order, its faces by R9.7.

The requirements these points make are REQ-FORMAT-292 to REQ-FORMAT-307
(the page of the shared formats, `atomos-gettext`'s area) and the
rulebook's R9.2, R9.4 and R9.5 as amended here.

## Alternatives

- **MessageFormat 2 inside PO for the messages that need more** (design
  b): with points 2-4 every failing text of the census is mended without
  it; what (b) would add -- exact-number variants a translator writes on
  their own, and a default variant `*` that spares a form a language rarely
  needs (the millions) -- does not outweigh a second syntax in one
  catalogue, a parser and formatter of our own (no kept Rust
  implementation: ICU4X has a private parser only) and a raw text field in
  every translator's tool (Weblate: "waiting for demand").
- **MessageFormat 2 or Fluent for every message** (design c): the plural
  rules of every catalogue map onto CLDR's categories (with an exact `1`
  for Ukrainian's four-form catalogues) for every whole count the lab
  sampled, so the plural forms themselves are not lost -- 0393's "a lossy
  conversion of about a million lines" is narrowed to this. But MF2 has no
  file format (W3C's Message Resources incubating), no translators' tool
  and Draft date, time and unit functions; translators in Weblate, Poedit
  and Damned Lies would edit plurals as raw text; every later import of
  GNOME's PO would be converted again, leaving out markup and date
  patterns. Fluent's Rust library is barely kept (fluent-bundle 0.16.0 of
  2025-05) and its plural data (intl_pluralrules, about CLDR 35) is wrong
  for lt, lv and ro, so converted catalogues would not render as today in
  those three; it needs identifiers in place of the English key, has no
  fuzzy state, and parses at start what a mapped MO does not (measured:
  about 2 ms and 2.7 MiB for the 15 apps' German).
- **gettext as built, unchanged** (design a): leaves the failing texts
  wrong and cannot choose a form for a decimal.

**What (a′) gives up, said:** a translator cannot add an exact-number
wording on their own; the program offers it (point 3). Ukrainian's form for
exactly 1 (27 entries today) folds into the split messages; one wording,
"Blyzko roku tomu" ("about a year ago", transliterated), needs its own
message to stay.

**Revisit** only on new evidence, as a new decision (D-20261226-1701): a
measured need points 2-4 cannot meet (for example the grammatical gender of
a person the system knows), together with a translators' tool and a kept
Rust implementation of MessageFormat 2, the standard to watch.

## Consequences

- **0105** reads, after its Decision: "Amended 2026-12-31 by 0459: PO
  stays the one format; each catalogue's plural forms are CLDR's categories
  (0459 point 2), held at build by atomos-gettext; the MO writer stays
  `msgfmt`'s."
- **0108** point 4: a place's name is looked up in an atomos domain its
  translations are taken into at build from libgweather's catalogue, by the
  same context and identifier, no longer in `libgweather-4.0-locations` at
  run time (point 2; M22.820).
- **R5.4** (a translatable string keeps upstream's exact text): the
  messages this record changes on purpose -- Camera's `{date}` (point 1),
  the plural messages split and "About a year ago" (point 3), Weather's
  compass sentences (point 4) -- leave upstream's text. Camera's `{date}`
  messages keep their translations, carried by `cargo xtask messages`
  (points 1 and 8); the new messages -- the split plural messages, "About
  a year ago" and the compass sentences -- are untranslated until
  translated, in R9.5's order (point 8).
- **0393** point 9's last sentence reads "The message format is decision
  0459's"; F4 is answered; the refused alternative "Fluent or MessageFormat
  2" keeps its refusal with this record's reasons.
- **R9.2** reads "one placeholder syntax and one filler; a translated piece
  is a value only in a standalone slot". **R9.4**: GNOME's catalogue is
  taken "by context and identifier, its plural forms laid on the table by
  category". **R9.5**: "the plural forms of the language's rule" reads "of
  the table's row for the language"; its paragraph on plural rules reads
  "one form per CLDR category, as the table orders them"; the team's own
  rules (Ukrainian's form for 1, the millions folded) end.
- Blocks: messagesexact (roadmap M22.820: points 2, 3, 8's flag lines,
  foreign domains), messagescompose (M22.821: point 1's `{date}`, 4, 5's
  patterns where no other block moves them, 8's placeholder check),
  messageidentity (M22.822: point 6); the lookup's rest -- point 7's
  `Domain`, point 8's English where no translation is and its translations
  carried over a changed English text -- is the block uimessages'
  (M22.494); addenda to the blocks uimessages, uicomponentmodel2,
  uiapplication2 and quantities, and a note to aiinterface.
- Cost: about 8.5 work-days in three blocks, 1,040 new forms among them
  (520 decimal, 520 millions), translated in R9.5's order. CLDR's operands
  from ICU4X's `icu_plurals` held to the tree's `plurals.xml` (0397's
  pattern) or from atomos-gettext's own reader of that file: messagesexact
  chooses by the adoption rules and a measurement.
- Reversing it to MessageFormat 2 later would convert the catalogues once:
  the study's lab showed the plural forms survive such a move.
