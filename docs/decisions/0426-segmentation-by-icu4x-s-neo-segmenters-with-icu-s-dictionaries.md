# 0426 -- Segmentation by ICU4X's `neo` segmenters, with ICU's dictionaries for Thai, Lao, Khmer and Burmese

**Date:** 2026-12-28 · **Status:** proposed by the block uilinebreak
(roadmap M22.480), a detail of means within 0393 and 0397; its question
of the dictionary of Chinese and Japanese is the owner's (below) ·
**Overtaken in part by:** the owner's D-20261227-1953 (2026-12-27 19:53):
`icu_segmenter` is not taken for good; it stands, as ICU4X's other crates
do, until 03-owntexttables (M22.767, by 2027-03-26) ·
**Builds on:**
[0397](0397-the-text-stack-s-unicode-is-the-tree-s-one-database-s.md)
(point 4: `icu_segmenter` taken in on `icu_properties`' terms, its data in
the total comparison, its decision paragraphs this block's),
[0393](0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
(point 9: segmentation by ICU4X),
[0205](0205-the-central-search-s-names-index.md) (one version of Unicode,
18.0.0) · **Paragraphs:** §4, §6b · **Requirements:** REQ-TEXT-4,
REQ-TEXT-5, REQ-TEXT-6

## Context

The user interface's text needs to know where a line may end (UAX #14),
and its graphemes, words and sentences (UAX #29), for the paragraph layout
(uiparagraph1) and the editable text (uiediting1); and the bidirectional
algorithm's runs per line. The catalogues hold Thai (15 apps), Khmer (9),
Lao (7) and Burmese (6), whose words are written without spaces: their
characters are of the line breaking class `SA`, which UAX #14's rule LB1
leaves to "criteria outside the scope of this algorithm" -- a dictionary
or a model. The study (uikit, text §1.5) measured ICU4X 2.4's stable line
segmenter at UAX #14 15.1 (328 of LineBreakTest 18.0's 19,346 cases
failed), its `neo` machines at 18.0 (every case) but breaking no Thai, and
proposed composing the two: `neo` for the text, the stable segmenter's
model for runs of `SA`.

Measured on atomos-build5, 2026-12-28, icu_segmenter 2.4.0 with its
compiled data (Unicode 18.0.0), against Unicode 18.0.0's files:

| | LineBreakTest (19,346) | GraphemeBreakTest (853) | WordBreakTest (1,944) | SentenceBreakTest (512) |
| --- | --- | --- | --- | --- |
| stable machines | 19,018 | 843 | 1,944 | 512 |
| `neo` machines | 19,346 | 853 | 1,944 | 512 |
| `neo` with the dictionaries | 19,344 | -- | 1,893 | -- |
| `neo` with the LSTM models | 19,346 | -- | 1,944 | -- |

- **`neo` breaks Thai itself.** ICU4X 2.4 loads a dictionary or its LSTM
  models into a `neo` segmenter (`load_dictionary`, `load_lstm` on
  `new_neo_for_non_complex_scripts`): the study had measured the
  constructor without them. The composition of two rule sets is not
  needed; the study's Thai sentence breaks into its words by both.
- **But not every run.** Given a whole text, ICU4X 2.4's breaker hands
  only the first run of `SA` it meets in one step to the dictionary
  (`rule_segmenter_v2.rs`): a run its rules reach without a break is left
  whole -- Thai after a Thai digit (`NU`, LB23): ICU4C's case of Trac
  ticket 5595, 504 bytes of Thai with a Thai digit near its start, broke
  only after its first word -- and an offset can come twice (`!` before
  `U+0E31 U+0E01`). Each run given alone is broken in full.
- **The two failures of the dictionaries are theirs.** LineBreakTest's
  `U+0E31 U+0E01` and `U+102C U+102C` are broken between: a run that
  begins with a mark, and both of its boundaries a grapheme's (`U+102C`
  is no spacing mark of Grapheme_Cluster_Break). With the runs of two
  scripts that touch parted where UAX #29 parts two words (point 2), a
  third case comes out otherwise too: `U+102C U+0E01`, a Burmese mark
  before a Thai consonant, which UAX #14 resolves as `AL AL`, unbroken.
  WordBreakTest's 51 are
  the dictionary of Chinese and Japanese parting a kana from the mark
  after it, every one inside a grapheme.
- **Dictionary against LSTM**, by ICU4C's own cases of the four languages
  (51 cases of `rbbitst.txt`, 375 boundaries) and by the 30 Thai sentences
  of the BEST corpus, as people segmented them, that ICU4X tests its
  models by:

  | | ICU4C's cases whole | their boundaries found, more found | F1 | BEST Thai F1 | speed (Thai) | a program's size |
  | --- | --- | --- | --- | --- | --- | --- |
  | dictionaries | 37 of 51 | 355 of 375, 32 | 0.932 | 0.959 | 63 MB/s | +1.05 MB |
  | LSTM models | 11 of 51 | 321 of 375, 55 | 0.855 | 0.971 | 0.59 MB/s | +0.32 MB |

  The sizes are a stripped release program's that breaks lines, against
  one that does not (0.38 MB); the speed is the 30 sentences, 2,909 bytes,
  broken 200 times. ICU4X's models were trained on BEST, which flatters
  them there; on Lao, Khmer and Burmese they fall far behind. The models'
  code carries `unsafe` (`complex/lstm/matrix.rs`) and two more crates
  (`core_maths`, `libm`).
- **Words of Chinese and Japanese.** ICU4X's word segmenter loads the
  dictionaries of Thai, Lao, Khmer and Burmese only together with its
  dictionary of Chinese and Japanese: 3.43 MB for a program that parts
  words against 1.44 MB for one that breaks lines, about 2.0 MB more in
  every program that moves or selects by words. GTK's words of those
  languages are UAX #29's: a Han character each, a run of kana by its
  script.
- `icu_segmenter_data` compiles 79 lines with `unsafe` into the program
  (the two unchecked constructors of each table, as `icu_properties_data`
  does; 49 more are of the LSTM models, not built), `icu_segmenter`'s code
  none without the models, `icu_locale_fallback` 1 and its data 12, which
  `compiled_data` brings for the locale tailorings no constructor here
  uses.

## Decision

1. **`icu_segmenter` 2.4 is taken in** as a direct dependency of
   `atomos-text`, with its compiled data and the feature `unstable`, which
   alone builds the `neo` machines of UAX #14 and #29 of Unicode 18.0.0;
   without `lstm` and `auto`. `icu_locale_core` stays beneath
   `icu_properties` and is not taken in directly: no constructor here takes
   a locale -- the line breaker is strict, UAX #14 itself with no tailoring
   of Japanese or Chinese, as Pango's is. The tests read the segmenters'
   tables through the constants of the compiled data, `icu_segmenter`'s
   own way to them (`Baked::SINGLETON_SEGMENTER_BREAK_LINE_V2` and its
   three siblings), which ICU4X hides from its documentation: no crate
   more is taken in for them. They also read the unstable layout of its
   `SegmenterStateMachine` -- a transition at `state + symbol * states`,
   pseudo symbols from `pseudo_symbol_shift` on. That is taken as test
   code alone, held to the lock's version (the coordinator's ruling of
   2026-12-28 on the block's review). A test names the version read,
   ICU4X 2.4.0, and stops by that name when the lock holds another. A
   second test holds that the machines as read tell apart characters
   their rules treat apart, so a layout read wrongly fails. Planted
   breakers show the comparison finds a code point answered unlike its
   class.
2. **Lines by `neo` with the dictionaries**, the dictionaries for their
   precision on all four languages, their speed and no `unsafe` of code;
   the LSTM models are not built. The `neo` rules break the whole text
   with no dictionary; each run of class `SA` of one script -- the run
   ICU4X gives one dictionary, which a test holds over every code point
   of the class -- is then broken by the dictionaries alone, and its
   breaks within the run are taken; where two such runs of two scripts
   touch, a line may end between them where UAX #29 parts two words.
3. **No dictionary break inside a grapheme**, as Pango holds ("if it's
   not a grapheme boundary, it's not a line break either",
   `pango/break.c`): ICU4X's dictionary ends each word on a grapheme's
   boundary, which the tests hold. UAX #14 and #29 place a few boundaries
   inside a grapheme themselves -- a line after a space before a combining
   mark (LB10), a word after `U+0600 ARABIC NUMBER SIGN`, which a grapheme
   joins to what follows it (GB9b) -- which their conformance files hold;
   they stand, where Pango drops a line's. Every case of the four files
   holds outside the runs of class `SA`; inside them the dictionary's
   breaks stand (LB1), three cases of LineBreakTest broken differently
   (above).
4. **A word of Thai, Lao, Khmer or Burmese is what a line may not split:**
   UAX #29's words, but inside a run of class `SA` of one script the line
   breaker's breaks, each a word of letters. Within the runs these are
   ICU4X's own word segmenter's words with the dictionaries, measured
   equal on every text the tests try; at a run's edges ICU4X's parts the
   run from a format character or a mark of another script beside it and
   calls the segment before the run letters, where UAX #29, kept here,
   does neither. Without the dictionary of Chinese and Japanese, the words
   of Han, kana and Hangul are UAX #29's, as GTK's are -- the owner's
   question below.
5. **The comparison is total**, as 0397 point 2 holds it: the four
   machines read every code point as a symbol of their compiled tries, and
   the tests hold that code points the tree's values of the properties
   each machine's rules read -- Line_Break with East_Asian_Width, the
   general categories LB1, LB15a, LB15b and LB30b name,
   Extended_Pictographic, DOTTED CIRCLE and the dictionaries' scripts;
   Grapheme_Cluster_Break with Indic_Conjunct_Break and
   Extended_Pictographic; Word_Break with Extended_Pictographic,
   Line_Break and the scripts; Sentence_Break -- do not tell apart are
   answered alike, symbols of the same transitions being one. A code point
   of another version's value is answered as that value's code points are,
   apart from its value's in the tree: the comparison fails. A code point
   whose tuple of values no other has is named in the test, and is
   either a character of a case of the machine's conformance file or
   answered as another code point of its value of the machine's property
   (19 of the line machine's, 4 of the grapheme machine's, 26 of the word
   machine's, 2 of the sentence machine's). The dictionaries hold words,
   no property of a character.
6. **The bidirectional algorithm's runs** are `atomos_text::bidirectional::Paragraphs`,
   unicode-bidi on `Properties` alone (0397 point 3), held to every case of
   BidiCharacterTest and BidiTest of 18.0.0.

## The owner's question

Moving and selecting by words in Chinese and Japanese: a word of
UAX #29, a Han character each, as GTK has it today (recommended; this
block builds it), or ICU's dictionary of the two languages, words as
Chrome and Firefox select them, at about 2.0 MB in every program that
moves or selects by words.

## Alternatives

- **The study's composition** (`neo` for the text, the stable
  segmenter's model for `SA` runs): the stable segmenter is UAX #14 15.1,
  and `neo` loads the model itself.
- **ICU4X's breaker with the dictionaries over the whole text**: leaves
  runs unbroken and gives offsets twice (Context).
- **The LSTM models**: a third of the size, a hundredth of the speed,
  less exact on ICU4C's cases of Lao, Khmer and Burmese, and `unsafe` in
  their code.
- **The stable machines**: Unicode 15.1's line rules and 17's grapheme
  rules (10 of GraphemeBreakTest 18.0's cases fail).
- **ICU4X's word segmenter with every dictionary**: the dictionary of
  Chinese and Japanese, 2.0 MB a program, which also parts kana from its
  marks (51 cases of WordBreakTest).
- **A provider of atomos's own that gives the word segmenter the
  dictionaries of the four languages alone**: a provider 0397 refuses.
- **The segmenters' tables read through `icu_provider`'s trait**, the way
  ICU4X documents to its data, as a development dependency: a crate taken
  in directly whose one record would be this proposed one, which C-DEPS-1
  refuses, and a debt of it the owner has not granted (C-LISTS-2).
- **unicode-segmentation and unicode-linebreak**: no dictionaries;
  unicode-linebreak of Unicode 15 and stale (the study).

## Consequences

- `ci/unicode-libraries.tsv` holds `icu_segmenter` (none: its code),
  `icu_segmenter_data` (tables, held by the machines' comparison),
  `icu_locale_fallback` and its data (none: locales, no property of a
  character).
- ICU4X marks the `neo` constructors unstable, so a release of ICU4X may
  change them: the lock holds 2.4.0, and every update of it runs the four
  conformance files and the comparison again.
- Breaking a line, every program that breaks Thai, Lao, Khmer or Burmese
  carries the four dictionaries, about 1.05 MB.
- A debug build writes "ICU4X data error: No segmentation model for
  complex script" to standard error for each character of class `SA` the
  rules without a dictionary read, and for each of Han or kana the word
  rules read -- more than once where a pass reads it again: `icu_provider`
  reports a segmenter without a model so in debug builds alone, the tests'
  and the fuzz target's runs among them. A release build writes nothing.
