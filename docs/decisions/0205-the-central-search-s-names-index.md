# 0205 -- The central search's names index, and one matching for the desktop

**Date:** 2026-12-21 · **Status:** amended; accepted; built in part (roadmap
M22.46 and M22.47 built, M22.48 and M22.54 in part; M22.48 to M22.55
open) · **Amends:**
[decision 0108](0108-the-clocks-places-are-libgweather-s.md) (the Clocks'
search folds through `atomos-matching`), [decision
0125](0125-atomos-syscall.md) (SC-10, a descriptor passed over a socket);
the records' "no indexer" (decided.md, roadmap M22.23) is reversed by the
owner · **Measurements:** [0151](../measurements/0151-the-names-index-s-memory-and-speed.md), [0518](../measurements/0518-files-folder-listing-by-the-folder-s-descriptor.md), [0538](../measurements/0538-a-walk-opened-name-by-name.md), [0393](../measurements/0393-the-rank-for-files-search-and-the-kit-s-sorter-of-names.md)
· **Paragraphs:** §4, §5, §7, §13a · **Amended by:**
[0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md),
[0366](0366-one-percent-encoding-and-one-file-uri.md); 2026-12-25 (the order of names, 5.); 2026-12-28 (the order of file names, 5.)

**Amended 2026-12-23** by [decision
0319](0319-every-name-atomos-coins-is-built-from-one-namespace.md)
(Q-417): the feed's interface, now `de.ts13.atomos.SearchFeed`, and its socket, now `/run/atomos-search-feed/de.ts13.atomos.SearchFeed` -- built from atomos's one namespace, `de.ts13.atomos`, and
the former name read nowhere (decision 0082).

**Amended 2026-12-25** (block interfacecrates, roadmap M3.262; archreview-r3
R3-7, the coordinator's structure under Q-339): the protocol both sides
speak is a crate of its own, `atomos-search-feed-interface` -- the
interface's description, its refusals and frames written and read, and the
client -- on which the feed's service and the person's search both depend;
the person's search links nothing of the privileged program's crate, its
tests neither: the tests that run the real feed with the search's index
are the feed's own (`tests/followed.rs`, `tests/namespaced.rs`), the
search a development dependency of them. Where
the Consequences below call the feed's crate "a library too, the protocol
both sides speak", the protocol is the interface crate's, and the feed's
library is what its program and its tests link (CONTRIBUTING §5d rule 4).
The old reading, kept for the record: one crate, the feed's, held both the
program's library and the client, because a crate of its own for what two
programs share was not yet the rule.

**Amended 2026-12-25** (roadmap M22.368; the coordinator's answer to
archreview-r3's Q-C2, 2026-12-22 15:20: "one matching" includes the
order of names): the one matching orders names too, by one collation in
`atomos-matching` that every list of the desktop ordering names uses
(5. below); the 2026-12-22 amendment's "the order of names (a collation)"
among what stays apart is struck.

**Amended 2026-12-28** (block foldtraini, the coordinator's ruling,
D-20261226-2153): `atomos-matching`'s collation is the one order of names
for lists of files too. Files' views and the Image Viewer's pictures of a
folder order by it, with GNOME Files' rule that a name beginning with `.`
or `#` comes last (`compare_file_names`), and the leaf crate
`atomos-name-order`, Files' GPL port of GLib's filename collation key,
is removed. A name has one key, the bytes of its collation key, which
Files and the Image Viewer hold for each name and nothing else (5.
below).

**Amended 2026-12-27** (block answeredrefusal, roadmap M22.627): a
refusal, said to the peer
and to the journal as point 6 has it, ends the feed's instance with
success, as does anything else its peer caused -- a call not known, a
message that is none, a peer gone or silent; only a fault of the service's
own (its connection not taken, its mount table unread, the kernel's refusal
of the mark, its capabilities not shed, the group's relay broken) fails its
unit (CONTRIBUTING §6, "A peer's fault never fails the instance of its
connection"). A descriptor passed that the kernel will not examine -- its
file system, which may be the caller's own (FUSE), refuses every other
user or is gone -- is refused as `Unexamined`, the caller's, no longer as
the service's `Kernel`. Until then every refusal failed the unit, which failed
`systemd-boot-check-no-failures`, and a desktop that takes updates fell
back from a version on trial whenever a person's session asked the feed
before the check ran.

**Amended 2026-12-29** (block filesonsearch, roadmap M22.54;
archreview-r24 R24-5, r101 P101-3, clarity round 36 A36-3): **Files
searches through the index**, and **the walk is the repository's one
walk by descriptor**.

- *Find.* The service's own interface `de.ts13.atomos.Search.Index1`
  gains `Find(s folder, s text, b hidden) -> (b held, as found, b
  complete, as closed)`: the names beneath a folder -- its `file` URI as
  the one codec writes it (decision 0366) -- that match the text by the
  desktop's one pattern, ranked as 2. ranks them but by their depth
  beneath the folder, at most 10,000, whether they are all, and the
  directories beneath it held closed (4.), where the index has not
  reached. `hidden` is Files' own question, whether names hidden by a
  leading dot are wanted, as its Show Hidden Files says; Files never reads
  the shell's answer for it. `held` says whether the index holds the
  folder: a directory of the index, not held closed, once the index was
  walked or read from the file kept (7.) -- so what changed between two
  sessions is found once the walk at the start has swapped in; a folder
  outside the home, one 4. leaves out or beneath it, or a home not walked
  yet is not held, and Files walks it itself. Find shares the provider's
  bound of searches (8.); Files asks each search on a connection of its
  own, so no numbering of a sender's searches gives one up, and an answer
  to a search Files has moved past is dropped. What both sides say is the
  interface crate's, `atomos-search-interface` -- the provider's calls,
  Find and the client Files asks it by -- which the service, Files and
  the shell's tests depend on, never the service's own crate (§5d rule
  4).
- *Left out, held closed.* A name 4. leaves out is held from now on
  without all beneath it -- a directory as a closed one, as a tagged
  cache is -- so that Find names it to Files; the shell's search never
  shows it, as before, and a change beneath it is no change of the index.
- *Files.* Files asks a folder of the home by Find and lists what the
  index found, each entry read as a listing reads it, a folder's
  `.hidden` names and a backup's `~` hidden on the way down as a walk
  hides them, and walks each directory the index holds closed beneath
  the folder -- `.git`, `node_modules`, a tagged cache, a mount the index
  does not walk -- so that a search finds there what a walk finds; it
  walks a folder the index does not hold and one outside the home. Files'
  walk runs on its search's own worker thread alone, each folder read and
  searched before the next is opened (rulebook R4.6: a model spawns no
  thread). A service that cannot be asked -- no session bus, a refusal,
  an answer that is none -- is said to the journal
  (`files-index-not-asked`) and ends the search as cut short with nothing
  found: no walk stands in for an index that is there and failing, so a
  broken index is seen. Files' own ranking is gone (its views never sorted
  by it), and so is its bound of 64 folders deep: the index holds names
  at any depth, and a walk's depth is bounded by `PATH_MAX`, to which the
  walk holds every path it opens. The file chooser, which Files
  draws (05-portalchooser), searches the same way with it.
- *One walk.* 3.'s walk -- a directory opened beneath the root name by
  name (amended below, block confinedwalk), held to the
  mounts the walk is allowed by `statx(2)`'s mount identifier, its entries
  read from its descriptor with their types, by several threads while the
  caller's thread alone decides what is walked next -- is the crate
  `atomos-tree-walk`, a foundation on the kernel's interface alone. The
  index walks the home by it, Files' search walks a folder the index does
  not hold by it, and the command line's `find` (M24.36) is to walk by it.
  Files' listing of a folder reads each entry against the folder's
  descriptor (`statat`) rather than by its path, so a folder replaced
  while it is listed is never read through; the measurement the brief
  asked, before and after on a folder of 10,000 entries, is
  [measurement 0518](../measurements/0518-files-folder-listing-by-the-folder-s-descriptor.md):
  0.63 to 0.72 of the time before.
- *Contents.* Find answers names alone; the contents index (M22.51) is to
  answer through it too, and M22.54's part of contents waits for it.

**Amended 2026-12-29** (block confinedwalk, roadmap M22.741;
[measurement 0538](../measurements/0538-a-walk-opened-name-by-name.md)):
**the walk opens each directory name by name**, never by `openat2(2)`.
systemd's `RestrictSUIDSGID=`, which Files' and its thumbnailer's units
keep (the coordinator's ruling of 2026-12-29: it is not loosened for a
walk), answers `openat2` `ENOSYS` as a whole, as its filter cannot read the
call's flags; a walk by it read nothing in such a unit. atomos's one
opener beneath a directory, `atomos_syscall::fs::open_beneath`, opens each
name of a path with `openat(2)` from the directory the name before it
opened (`O_PATH` for the names before the last, as the kernel's own
resolution only searches them), with `O_NOFOLLOW` on every name, a name
that is empty, `.` or `..` refused before anything is opened, and the
path held to `PATH_MAX`: a chain of lookups one directory down, none
through a link. What `RESOLVE_BENEATH` gives beyond it on such a path is
`complete_walk`'s last check that the file reached still lies beneath the
root, which refuses a directory on the path renamed out of the tree during
the call; the walk judges the directory's mount as before. Each reading
thread of a walk opens through a descent of its own
(`atomos_tree_walk::Descent`), which keeps the directories on its way down
-- 32 at most, a deeper one opened from the deepest kept -- so that a
directory beside the last is opened by one `openat`: a walk by one thread
takes about `openat2`'s time, where opening each directory from the root
took twice it. A kept directory is the one its name named when it was
opened, so no link put in its place is walked through; one renamed out of
the tree while it is kept leads the walk on where it went until the walk
leaves its path (the coordinator, 2026-12-29). A directory asked by its
path alone -- a change the feed tells -- is opened from the root. The
search service's lift of `RestrictSUIDSGID=` (its crate's
`opens_beneath`) is gone with it: the service runs under the whole
unprivileged baseline.

## Context

The owner, voice, 2026-12-20 from about 22:00: the overview's search
becomes as useful as Spotlight -- programs, files, calculations, places,
settings -- and as fast, from one engine, with no matching written twice
across the shell, Files and the apps. The research
(`research/central-search.md` of the coordination) proposed it; the owner
then decided, between about 23:20 and 23:47:

- **The layout stays GNOME's**: Super opens the overview, its search field
  on top; only the app grid goes (the dock replaces it).
- **Our own indexer (F2)**: names always, in memory; contents on mains
  power and idle, through tantivy and a sandboxed extractor, in the
  person's encrypted home. This reverses the indexer the records dropped
  (M22.23's "no ... indexer"). No OCR; no live web suggestions.
- **Apps are search providers over the standard D-Bus
  `org.gnome.Shell.SearchProvider2`**, the shell's side improved:
  per-provider deadlines, cancellation of stale queries, no fixed debounce,
  prefix routing, results streamed. The research had proposed a Varlink
  service of atomos's own and no SearchProvider2; the owner's rule of one
  protocol per layer -- D-Bus between the desktop and its apps, Varlink in
  the system layer -- decides it.

Three apps of the desktop each matched what a person types in their own
way: the Clocks folded with `unicode-normalization` and compared prefixes
(decision 0108), the Archive Manager compared lower case, and the Text
Editor ported GLib's fuzzy matcher with a GLib oracle. A person who types
"cafe" was found `Caf\u{E9}` in one app and not in the next.

This decision records the first slice: the one matching, the names index
and the privileged step its change feed needs. The content index, the
person's service on the session bus, the shell's side and the apps as
providers are the rows after it.

## Decision

### One matching: `atomos-matching`

A crate of its own, a leaf every list, filter and search of the desktop
depends on -- a model crate may (R3.1 amended).

1. **One folding**: Unicode's compatibility caseless match (Unicode §3.13,
   D146: `NFKD(toCasefold(NFKD(toCasefold(NFD(X)))))`), then every mark
   that stacks on its base removed -- a character of a canonical combining
   class other than 0, save the nukta (7) and the virama (9) -- so that
   `caf\u{E9}`, `CAFE` and the fullwidth `\u{FF43}\u{FF41}\u{FF46}\u{FF45}`
   fold alike, `Stra\u{DF}e` folds to `strasse` and `\u{FB01}le` to
   `file`. A mark of class 0 is part of a letter, not an accent: the vowel
   signs of Devanagari, Tamil or Thai tell words apart (Hindi
   `\u{915}\u{93F}\u{924}\u{93E}\u{92C}`, a book, and
   `\u{915}\u{93E}\u{924}\u{93F}\u{92C}`, a scribe, differ by them
   alone), as the nukta and the virama do; removing every mark of the
   General_Category Mark would make such words one, and is not done.
   The full case-folding (`C` and `F` of `CaseFolding.txt`) is a table
   that `ci/folding-tables.py` writes from the Unicode Character Database's
   own `CaseFolding.txt` of the very version `unicode-normalization`'s
   decompositions and combining classes are of (18.0.0, the file's SHA-256
   pinned in the script), so that one folding is of one Unicode version; a
   compile-time assertion holds the table's version to the crate's. An
   oracle test holds the whole folding to CPython's for every code point
   Python's Unicode (15.1 in Debian 13) assigns -- Unicode's stability
   policy keeps case folding, normalization and combining classes of an
   assigned character -- with zero differences; it is ignored in the
   commit tier and run by the mechanism stage, which has Python. ASCII
   takes a fast path. Each character is folded on its own, so a text is
   not put in canonical order first: of the marks kept, only a nukta
   written after a virama -- an order no keyboard of the scripts of India
   types, and normalization would turn round -- folds otherwise than D146.

   > **Amended 2026-12-23** (roadmap M22.290): the folding drops every
   > default-ignorable code point first, as `NFKC_Casefold` does -- the
   > property `Default_Ignorable_Code_Point`, a second table the same
   > script (named `ci/folding-tables.py` since, as it writes both) takes
   > from the same version's `DerivedCoreProperties.txt`, its SHA-256
   > pinned too: the soft hyphen a translation breaks a long word with, so
   > that "bildschirm" finds `Bild\u{AD}schirm` as GNOME Settings does,
   > the zero-width space, the word joiner, the byte order mark, the marks
   > of bidirectional text, the variation selectors, the tag characters
   > and the Hangul fillers -- none shown as a letter. Save two, which
   > `NFKC_Casefold` drops and the folding keeps: the zero-width
   > non-joiner U+200C and joiner U+200D. They are no formatting a text
   > picks up on its way but part of how its words are spelled, typed on
   > purpose and seen: Persian writes the non-joiner between a word's
   > parts, its half space
   > (`\u{645}\u{6CC}\u{200C}\u{62E}\u{648}\u{627}\u{647}\u{645}`, "I
   > want", typed with a keystroke of its own on Persian keyboards), and
   > the scripts of India write either after a virama to choose a
   > conjunct's half or full form, a virama the folding keeps for the same
   > reason; in an emoji sequence the joiner makes one picture of several.
   > IDNA 2008 (RFC 5892, CONTEXTJ) keeps both in a name for these uses,
   > where it refuses every other default-ignorable. Kept, the non-joiner
   > also counts as no part of a word, so a Persian word's part after it
   > earns a word start's bonus. The cost, as with the virama: a word
   > typed without the joiner its text is spelled with is found by the
   > fuzzy match alone, not as a contained word. Dropping the zero-width
   > space, the word separator of Khmer, Lao, Thai and Myanmar, costs
   > ranking alone: the character after it earns no word start's bonus,
   > so `\u{1780}\u{200B}\u{1781}` is found by `\u{1781}` but ranks below
   > a text where `\u{1781}` follows white space. The oracle derives the
   > property as UAX #44 does -- Python's general category Cf with the
   > contributory properties of `PropList.txt` -- and drops it with the
   > same two kept. Generating a
   > table of 17 runs from the file the case folding's version already
   > fixes is chosen over a crate of Unicode properties, which would bring
   > a second Unicode version.
2. **One score**, the shape of fzf's version 2 (its constants and its bonus
   for a word's start, a delimiter, camel case; Gotoh's affine gaps),
   written anew: an exact dynamic programme over the folding, held by a
   property test to the best of every alignment of small texts, and a
   *contained* match -- every term a substring -- scored on the same scale,
   never above the fuzzy one. A term's first character after another
   matched earns the greater of its bonus and the run's, where fzf carries
   the run's first bonus along; that keeps the programme exactly optimal,
   which the property test asserts. Ties go to the earlier start, then the
   shorter text, then an order of the caller's (a name, an identifier), so
   that a list is the same every time.
3. **What is typed**: words split at white space, at most 8 of 128
   characters each; a text is matched by its first 1024 folded characters.
   A match says the parts of the *written* text it matched, merged, for
   highlighting.
4. **The apps moved onto it**: the Clocks' place search (every word
   contained, ranked by the match within the reader's name, then the
   English name, then the country -- decision 0108 amended), the Archive
   Manager's filter, and the Text Editor's open and recent lists (its port
   of GLib's matcher, its GLib oracle and its fixtures gone; the bold parts
   of a row are the match's). The Calculator stays apart: a unit's symbol
   and a function's name are identifiers to look up, not text to search,
   and folding would make `\u{C5}`, the angstrom, and `A`, the ampere, one
   key.

   > **Amended 2026-12-22** (roadmap M22.179): the matches the first slice
   > left behind moved onto it too. Files' search folds each word and each
   > name by `folded` -- its own NFD and lowering had put a text's marks in
   > canonical order with a mark after it, so that `\u{E8}` missed a name
   > where U+0316 or U+10EF0 follows it -- and keeps upstream's rank over
   > the folding until M22.54 takes it to the index (done 2026-12-29:
   > Files lists the index's names, its rank gone); the Settings' panel
   > search, the System Monitor's process filter, the Text Editor's
   > language and encoding search and the Calculator's history filter fold
   > by it, each keeping upstream's way of combining words; the Sound
   > Recorder's search is the contained match. Each splits what is typed
   > into words at white space -- Unicode's, the ideographic space an input
   > method types too -- before it folds, as 3. has it. Still apart, as no
   > search of text: the Calculator's units and functions, which it looks
   > up and completes, being identifiers (the angstrom `\u{C5}` and the
   > ampere `A` are two), the Archive Manager's "Files:" patterns, which
   > choose the files an extraction or a deletion takes, ~~and the order of
   > names (a collation)~~ (struck 2026-12-25: the order of names is within
   > the one matching, by the coordinator's answer to Q-C2 of 2026-12-22
   > 15:20; the reason it stood here -- a collation orders, it does not
   > match -- gave way to one order the search and the lists agree on,
   > 5.). Still apart
   > until their rows: the overview's search of the apps, GLib's
   > `g_desktop_app_info_search` with GLib's folding (M22.50), and the
   > search within a document -- the Text Editor's search bar and the
   > Console's find, with their own options of case and of regular
   > expressions. The default-ignorable code points the folding kept then
   > -- the soft hyphen U+00AD among them, which GNOME Settings drops --
   > it drops since 2026-12-23, save the zero-width joiner and non-joiner
   > (the amendment to 1., roadmap M22.290).

5. **One order of names** (amended 2026-12-25, roadmap M22.368; the
   coordinator's answer to Q-C2): `compare_names`, and a name's one key,
   made once, `collation_key`: a text whose order as bytes is the one
   order (amended 2026-12-28: the one key; `NameKey`, which held each
   unit's marks apart, is removed, the coordinator's ruling). Every list of the desktop that orders names
   orders them so -- the dock, the System Monitor's columns
   and its dialogs' lists, the greeter's people, the Clocks' alarm
   sounds, the Calculator's converter's categories, the Text Editor's
   encodings, its folder pane and its language dialog, the shell's
   providers and the actions apps offer on files, the Settings' networks,
   the microphones offered, the Camera's cameras and the places' ties --
   and a list of GTK's by the kit's sorter of names
   (`atomos_desktop_kit::order::names`) where `gtk::StringSorter`
   collated by the language: GTK's string sorter over each name's
   collation key (`collation_key`, a text whose order as bytes is the one
   order), made once for each item of a sort as GTK makes its own keys
   (measurement 0393); and every list of files -- Files' views and the
   Image Viewer's pictures of a folder, which a person walks in the order
   Files shows them -- by `compare_file_names`, the one order with GNOME
   Files' rule that a name beginning with `.` or `#` comes after every
   other, or, where a sort makes each name's key once, by
   `file_collation_key`, the collation key after one character that
   puts those names last, compared as bytes (amended 2026-12-28, the
   coordinator's ruling, D-20261226-2153). It orders as
   GLib documents its filename
   collation (`g_utf8_collate_key_for_filename`), which Files ported:
   a name is read as parts -- text, numbers and dots --, a number by its
   value (`file2` before `file10`) and a dot before anything else
   (`event.c`, `event.h`, `eventgenerator.c`). It is written anew in the
   Apache-2.0 crate, not moved from Files' port, which is GPL (decision
   0103: the desktop takes Apache-2.0 code, never the other way). ~~Files'
   views and the Image Viewer's pictures of a folder order by that port,
   the leaf crate `atomos-name-order` (2026-12-27: which of the two is the
   one order, the coordinator's to say).~~ (struck 2026-12-28: the
   coordinator ruled `atomos-matching`'s order the one order, and the port
   removed; what Files and the Image Viewer showed otherwise then -- the
   port weighed each part's accents and case before the next part, folded
   by Unicode's lower case alone, kept the soft hyphen, and read only ASCII
   digits as numbers and only `.` as a full stop -- they show as the rest
   of the desktop does.) Five plain examples of what changed for them:

   - accents and case across parts: `\u{E9}.a` before `e.b`, the
     letters of the whole name first;
   - the full case folding: `Stra\u{DF}e` before `Strat`, the sharp s
     read as `ss`;
   - the soft hyphen: `Bild\u{AD}schirm1` before `Bildschirm2`, the soft
     hyphen read as nothing;
   - compatibility digits: `file\u{FF12}` before `file10`, a full-width
     2 read as a number;
   - the ellipsis: `a\u{2026}b` before `a.b`, an ellipsis read as three
     full stops.

   A name is folded
   character by character (1.), and each character the folding
   makes is a unit -- a full stop, a digit, or a letter --, the stacking
   marks the folding removes kept with the unit before them: so a
   full-width digit is a digit, `\u{2026}` three full stops, a soft hyphen
   nothing, and a Hindi vowel sign a letter (`kitab` and `katib` differ by
   their letters, not by an accent). Two names are compared at four
   levels, each deciding only where every level before found them alike,
   as the Unicode Collation Algorithm's levels do (UTS #10 §1.1): the
   parts -- full stops, numbers by value, texts by their folded letters;
   then the marks, unit by unit, in canonical order, a unit without marks
   first; then the case, unit by unit, lower case first; then the
   numbers' leading zeros (`file1` before `file01`); and last the bytes,
   so that the order is total. Two names that fold alike are alike at the
   first level, so that only names of the same letters and numbers can
   sort between them. That each level spans the whole name is a
   consequence of the levels, and where the order departs from GLib's:
   GLib weighs a part's every level before the next part's, so that
   `Resume 10` comes before `R\u{E9}sum\u{E9} 2` there, the accent of the
   first part deciding before the numbers; here the letters and numbers
   of the whole name decide first, and `R\u{E9}sum\u{E9} 2` comes first, 2
   being less than 10. As built, the letters are in the order of their
   code points, the same in every language and on every machine. Whether
   a person's own language decides the alphabetical order instead --
   Swedish's `\u{E5}`, `\u{E4}`, `\u{F6}` after `z`, where GLib's lists
   followed the C library's collation of the person's language -- is
   **open** until the owner answers [Q-701](../QUESTIONS.md): (a) as
   built, (b) the Unicode Collation Algorithm with CLDR's root and its
   per-language tailorings inside `atomos-matching`. This landing builds
   (a), the coordinator's ruling for it. Two names are compared at the
   first level as they are folded, without a key, which decides most
   comparisons a list makes; the keys are made only where it does not.
   Still apart: the Calculator's functions and variables, identifiers it
   looks up and completes (4.); the Archive Manager's two orders, until
   Files takes its archives (M12.32); and the login daemon's list of
   accounts, which no person sees before the greeter orders it.

### The names index: `atomos-search`

1. **In memory, one scan.** Every name of the home is a node: its
   directory, its kind (a file, a directory, or a directory *closed* --
   held without its contents), its name. The foldings lie one after
   another in one arena of bytes, each followed by a NUL and its node's
   number in five bytes of 0x80 to 0xBF -- bytes that only continue a UTF-8
   character -- so that a query's longest word is found by one `memmem`
   scan of the arena, a hit can never start inside a number, and the NUL
   after it leads to its node. A name renamed or removed leaves its folding
   behind, recognised as stale where it is met, until half the arena is
   stale and it is written anew. A directory keeps its children in the
   order of their names and its handle.
2. **The search**: each name found is ranked by the contained match of
   every word (an ASCII name without making a candidate:
   `Pattern::contained_rank`, held equal to the general path by a property
   test), then not hidden before hidden, then shallower; the best `limit`
   are taken with every one that ranks as the last of them, sorted by path,
   and only those are matched whole for their highlighted parts. The arena
   is scanned in parts of at least 256 KiB on up to eight threads. The
   index searches names, not paths: "atlas map" does not find
   `atlas/map.svg`; the path is shown beside the name.
3. **The walk** (amended 2026-12-29, block confinedwalk, above: each
   directory opened name by name with `openat(2)` and `O_NOFOLLOW`, by
   each reading thread's descent from the directories it keeps, no longer
   with `openat2(2)`) opens every directory by its path from the home's
   descriptor with `openat2(2)` beneath it, following no link
   (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`), and keeps it only where it
   lies on the home's own mount or a granted dataset's (6.), as `statx(2)`
   names its mount: a dataset is walked into, any other mount point is
   held closed, as `RESOLVE_NO_XDEV` would hold it. A dataset is known by
   its mount, not its path, so a directory above it renamed -- the mount
   moves with it -- leaves it a dataset where it went. Its entries come from getdents64 with their types
   (statx where the file system writes none) and its identity from
   `fstatfs(2)` and `name_to_handle_at(2)`: the file system's identifier
   beside the handle, since a handle names a directory on its own file
   system alone. Several threads list; the caller's thread alone
   changes the index, each listing sorted, so the index is the same however
   many threads walked it (a test holds the written index equal for 1 to 16
   threads).
4. **What is left out**: `.git`, `.hg`, `.svn`, `.bzr`, `.jj` and
   `node_modules` anywhere; `.cache` at the home's root;
   `.local/share/Trash`; and every directory tagged by the Cache Directory
   Tagging Specification (a regular file `CACHEDIR.TAG` beginning with its
   signature) is held closed. The Settings page of F6 will add the
   person's own exclusions (M22.54).
5. **The change feed**: a fanotify(7) group reporting a change by the
   directory's handle, the name and the target's own handle
   (`FAN_REPORT_DIR_FID | FAN_REPORT_NAME | FAN_REPORT_TARGET_FID`) for
   names made, removed and renamed, directories too. A change is applied as
   what it is -- made, removed, moved -- whatever the index held, so a
   change told twice, or already seen by the walk, changes nothing; a
   directory made is walked, which finds what was made in it before its
   handle was known; a directory moved is walked where it went when the
   index knows it by another handle than the event's; a cache's tag made
   or removed walks its directory again; a directory the index does not
   know is passed over. **The kernel merges the events of one name that
   wait together**, across other events between them, and then says no
   more of their order than `FAN_CREATE | FAN_DELETE`; so after each batch
   every name it touched is *settled*: asked of the file system once, in a
   directory reached by its path and proven by its handle to be the one
   the index knows -- otherwise the path leads elsewhere now, and the
   directory is walked by its handle instead, keeping what it held where
   it cannot be listed. A walk clears a directory only once its listing
   succeeded. Events lost (`FAN_Q_OVERFLOW`) walk the whole home again.
   A directory whose cache tag is a regular file without the signature
   yet is listed, and asked again after each batch until the tag is
   signed or gone. At a session's start the feed is asked for *before*
   the walk, so nothing changed in between is lost. An event names its
   directory by its file system's identifier and its handle, so a change
   in a dataset beneath the home is found as one in the home itself.
6. **The one privileged step** is a program of its own,
   `atomos-search-feed`, apart from the person's service, which shares
   nothing with it but a protocol: a socket-activated service
   (`Accept=yes`, the connection its standard input) holding
   `CAP_SYS_ADMIN` alone, because only that capability may mark a whole
   file system (`FAN_MARK_FILESYSTEM`) -- inotify instead would pin an inode
   for every directory of the home -- and the kernel grants that mark in
   the first user namespace alone. **It speaks Varlink** (decision 0136,
   `atomos-varlink`), interface `de.ts13.atomos.SearchFeed`: one method,
   `Grant() -> (datasets: []string)`, the home passed as the call's one
   descriptor, never a path, and the call made with `upgrade`; a refusal is
   one of the interface's typed errors (`NoHome`, `ExpectedUpgrade`,
   `NoDirectory`, `Foreign`, `NoMountRoot`, `Unmounted`, `Part`,
   `NotAHome`, `Elsewhere`, `Unexamined`, `MountsUnreadable`, `Kernel`),
   said to the
   journal too, and only a reply that names the datasets is a grant. The
   service answers `org.varlink.service` as every atomos Varlink service
   does. The peer is the kernel's `SO_PEERCRED`; the service reads its
   mount table only after the descriptor came, and grants a feed only
   where the home's file system is the peer's alone: a directory the peer
   owns, the root of a mount (`STATX_ATTR_MOUNT_ROOT`), and among the
   mounts of the service's own table that show that file system -- found
   by its device, `major:minor` as the table writes it, never by the
   mount's identifier, which the service's own mount namespace (its
   unit's) numbers anew -- one whose root is `/` -- the whole file
   system, no bind mount of a part -- that is **a home dataset atomos
   made**, and whose mount point, opened as the table names it without
   following a symbolic link (`openat2(2)`, `RESOLVE_NO_SYMLINKS`), is
   the home's very directory (device and inode), so that no other mount
   of that file system, nor one mounted over it since, grants it.
   **A home dataset** is a ZFS file system named
   `<pool>/atomos-homes/<name>`: the name the home module gives a person's
   home (M6.27), under a parent no configuration can name, since a dataset
   name beginning `atomos-` is atomos's own. The service reads the file
   system's type and the source from the line of the table that shows the
   home's file system whole, and takes ZFS alone, which names its dataset there; the
   type is the kernel's, and a FUSE mount, whose source its user names as
   they like, is `fuse` or `fuse.<subtype>`, never ZFS. Only root names a
   dataset -- or an account root lets create, rename or receive one
   (`zfs allow`), which atomos lets none beneath `atomos-homes`; a backup
   hub receives a machine's datasets beneath a parent of its own, deeper
   than a home's name -- and only root gives its root an owner: so the
   name says the file system is a home, all of it the person's, and the
   owner of its root whose -- the home module sets both, and one source of
   truth each. A snapshot of a home (`<dataset>@<snapshot>`, mounted
   beneath `.zfs/snapshot` as it is looked into) is no home, nor a
   dataset beneath one.
   Owning a mount's root says neither. A FAT or exFAT stick mapped to the
   person, a file system another account writes too, a volume an
   administrator handed a person by its root -- a mark of any of them
   would tell the person the names of files they may not read, past every
   permission beneath the root, since a mark of a whole file system is
   checked against no directory's. Each is refused (`NotAHome`, with its
   type and source); a Btrfs subvolume, which shows its part (`/@`), is
   refused before that as `Part`.
   Marks per directory are no fallback for the service: it would make
   them with its own privilege, against which the kernel checks nothing of
   the person's. A home that is no home dataset is the person's own
   service's to follow, with marks per directory of a group of its own,
   made without privilege, each checked by the kernel against the
   person's permissions (M22.48).
   **The datasets beneath the home** -- its child datasets, mounted inside
   it -- are the person's files too, and marked with it: each mount of the
   table that lies beneath the home's mount point, is a file system of the
   home's own type and a child dataset of the home's by its name
   (`<pool>/atomos-homes/<name>/...`), shows its file system whole, is
   reached there beneath the home without a link as that very mount's
   root, and is the peer's directory. One that is not -- a bind mount of a
   part, another's, another dataset or a snapshot mounted there, a stick
   or a FUSE mount, which is not even opened, so that no file system of another kind
   can stall the service -- is left out, and the index holds its place
   closed. The reply names each by its path beneath the home.
   **Nothing is held after the grant.** The group is made and marked with
   the capability; then the reply is sent, the service gives up every
   capability -- effective, permitted, inheritable, and so the ambient
   set -- and sets `no_new_privs`, before a byte of the feed is read: the
   relay, which lasts a session, runs as a process that may do nothing its
   user may not -- which is why the unit runs it as an account of its
   own, `atomos-search-feed`, never root, the capability an ambient one
   (M22.48): a root without capabilities still owns root's files. The bounding set is left, since dropping it needs
   `CAP_SETPCAP`, and `no_new_privs` already keeps an executed program from
   gaining. The service has one thread, whose sets these are.
   **The group never leaves the service.** A group made with privilege
   reports every process's identifier, and a peer holding it could mark
   further file systems at the service's expense; so the service relays on
   the upgraded connection: asked with `?`, it passes on every event
   waiting, 256 reads of the group at most -- 16 MiB, more than the
   kernel's queue of 16384 events holds when full, so that an answer takes
   a full queue whole, its overflow last, and still ends however fast the
   home changes -- as frames (a 32-bit little-endian length, then the bytes of one
   read), each event's process cleared to 0 as the kernel clears them for a
   group made without privilege, then an empty frame; after the first ask
   it passes on what becomes readable, so the kernel's queue drains into
   the connection, and before it nothing, so that no frame races the
   reply. Bytes the session sent past its call are its first asks
   (`atomos-varlink`'s connection is handed over upgraded with what it read
   ahead). It ends when the peer closes or says anything else. The grant's
   call must come within 10 s of the connection, whatever the peer asked
   before it, so that no peer keeps a privileged process by asking what it
   is; the person's service waits for each part of an answer no longer; each wait is bounded by `poll(2)` and made again
   with what is left where a signal breaks it off, never by a socket's
   timeout, which a signal turns into a failed read (§5d rule 38). A peer
   granted a feed holds its service for as long as it keeps the
   connection, which is the design: how many one person may hold is the
   socket unit's to bound (`MaxConnectionsPerSource=`, with the units,
   M22.48). The events report by handle, which opens nothing without
   `CAP_DAC_READ_SEARCH`.
7. **Kept between sessions** in `~/.cache/atomos/search/names`: after
   `atomos-search names\n`, one record a name -- the record number of its
   directory (four bytes, little-endian, 0 the home), its kind, its
   length, its name -- every directory before what it holds. No version
   (§13a); anything malformed is refused whole and the home walked, as it
   is at every start anyway. Written beside, synced, renamed over, the
   directory synced.
8. **The provider's semantics**, without a transport yet: a result's
   identifier is its file's URI (RFC 8089), percent-encoded but for the
   unreserved characters and `/`, read back strictly -- the scheme, the
   home's own path, names beneath it, and only the spelling the provider
   writes, a home spelt with a trailing `/` alike; a result shows its name
   and its folder as `~/...`; at most 64 results, a narrower query searched
   again, exact, not filtered.

   > **Amended 2026-12-25** by [decision
   > 0366](0366-one-percent-encoding-and-one-file-uri.md): the identifier is
   > written and read by atomos's one `file` URI codec, `atomos-uri`, its
   > path escaped as GLib's `g_filename_to_uri` escapes it -- `=` and
   > `!$&'()*+,:@` bare among the unreserved characters and `/` -- so that
   > Files and the search name one file by one URI; read back strictly, in
   > the one spelling the provider writes, as before.

   > **Amended 2026-12-31** (block searchhidden, roadmap M22.780; clarity
   > rounds 26 and 36, the coordinator's ruling of 2026-12-29 11:33): the
   > provider leaves out every name that is hidden or lies beneath a hidden
   > directory -- a dot at the start of any name of its path, the hit's own
   > `Hit::hidden` -- whatever is typed. The index holds them, and Files
   > finds them by its own Show Hidden Files, its own search not changed by
   > this. Seen in a session: "clocks", typed to start the Clocks, offered
   > under the app one folder, `atomos-clocks` in `~/.local/state`, the
   > app's own state, which the person never made and never opens; hidden
   > names ranking after the rest, they were what the overview's rows
   > showed whenever none of the person's own files matched -- the very
   > case of an app's name. The upstreams keep them out of what a person
   > searches: Nautilus 51.2's shell provider asks with hidden files off,
   > whatever is typed (`nautilus_query_set_show_hidden_files (query,
   > FALSE)`, `nautilus-shell-search-provider.c:427`); localsearch 3.12.0
   > indexes no hidden file or directory below a root
   > (`src/indexer/tracker-indexing-tree.c:631-633`); KDE's Baloo 6.33.0
   > leaves out every path with a part starting with a dot unless "index
   > hidden folders" is set, off by default (`baloosettings.kcfg:16-19`,
   > `shouldFileBeIndexed` in `fileindexerconfig.cpp:197-203`); Windows
   > leaves each person's AppData out of its index (Microsoft's page, as
   > dated for Windows 7 and Vista).
   >
   > The order the index ranks by is binding as its `Ranking` keys it, its
   > first key whether the name is hidden: every hidden name ranks after
   > every name that is not, however well it matches; 2.'s "then not hidden
   > before hidden" is read so, its words naming the keys, not their order.
   > So the index's best 64 hold the best 64 of the names not hidden, or all
   > of them, and leaving the hidden out loses no other. This is what the
   > provider offers, apart from the "exact, not filtered" above, which says
   > that a narrower query is searched again, not taken from the last
   > result set.

### `atomos-syscall` and `atomos-mounts`

`atomos-syscall` gains `fanotify_init`, `fanotify_mark`, a strict reader
of the events and the clearing of their processes (fuzzed),
`name_to_handle_at` as `FileHandle`, a file system's identifier from
`statfs(2)`, statx's attributes and mount id, `RESOLVE_NO_XDEV`, a
directory entry's type, `EPIPE` and `ETIMEDOUT`; a descriptor passed over a
socket is the crate's `net::message`, which the Varlink connection uses.
`atomos-varlink` hands a connection over *upgraded*, with the bytes it read
past the reply, on either side.
`atomos-mounts` reads each mount's identifier and root -- what `statx`
names a mount by, and the part of its file system it shows.

### Dependencies

- **`unicode-normalization`** 0.1.26 (MIT or Apache-2.0, `tinyvec` alone)
  moves from the Clocks' model to `atomos-matching`: the canonical and
  compatibility decompositions and the canonical combining classes. The
  alternative, generating those tables too, is the same work as the
  case-folding table three times over, for nothing a maintained crate does
  not already do; dropping it would cost exactly that. Its Unicode version
  (18.0.0) is the folding's tables', which are generated anew from that
  version's `CaseFolding.txt` and `DerivedCoreProperties.txt` whenever the
  crate moves to another (the compile-time assertion fails until they
  are). The tables are derived from the Unicode Character Database under
  the Unicode License v3, whose notice
  `atomos-matching`'s ATTRIBUTION.md carries.
- **`memchr`** 2.8.3 (MIT or Unlicense; already in the lock beneath
  `regex` among others): the vectorised `memmem` the scan of the arena is,
  and `memchr` for a record's end. The alternative, the standard library's
  `windows().position()`, compares a position at a time where `memmem`
  rules out sixteen or thirty-two at once (SSE2, AVX2); dropping it costs
  the scan that difference, at every keystroke.

- **`hex`** (MIT or Apache-2.0, no dependencies; already the workspace's,
  decision 0053): the two digits of a percent-encoded byte, written and
  read. The alternative is digits written by hand, which the contract
  forbids beside a crate that has them.

  > **Amended 2026-12-25** by [decision
  > 0366](0366-one-percent-encoding-and-one-file-uri.md): no longer a
  > dependency of the search; a percent-encoded byte is `atomos-uri`'s.

## Alternatives

- **inotify** for the feed: unprivileged, but one watch per directory,
  each pinning an inode -- tens of thousands for a home, against the
  per-user limit -- and a race at every new directory. Rejected.
- **fanotify marks per directory**: unprivileged since Linux 5.13 with a
  FID report, but again one mark per directory. Rejected; the tests use
  them, since a test may not mark a whole file system.
  **Amended 2026-12-24** (block searchserve): rejected as the way of a
  home dataset; taken, as point 6 has it, for a home that is no home
  dataset -- every home of an image until M6.27 names them -- since
  nothing else follows such a home without privilege. Each mark keeps
  its directory's inode in memory, as an inotify watch does, a home's
  directories' worth, and a directory the kernel refuses a mark (the
  limit of marks a person holds) is said and found at the next walk.
- **plocate or a database on disk**: an index refreshed on a timer, stale
  in between. Rejected: the index is current within a keystroke.
- **Tracker**: an indexer GNOME ships, a SPARQL store, and the reasons the
  records dropped it (memory, wake-ups, its extractors outside a sandbox).
  Rejected by the owner's F2 for atomos's own.
- **A trigram index** beside the arena: about four times the memory, for a
  scan that takes 5 ms at a million names (measurement 0151). Not now.
- **`nucleo-matcher`** (Helix's fzf-class matcher): a differential test
  against it was the research's plan; the exhaustive property test over
  every alignment and the CPython oracle hold the score and the folding
  more tightly, so the dependency was not taken.

## Consequences

- Three `cargo` crates more -- the matching, the search and the feed's
  service; CONTRIBUTING §5 counts and directs them. The privileged step
  and the person's service are two programs (`atomos-search-feed` now,
  the service with M22.41), each with its own link test; the feed's crate
  is a library too, the protocol both sides speak.
- A grant served whole -- the home a file system of its own, a dataset
  beneath it, the capabilities shed, the index walked into the dataset
  and following it -- is tested in a user and mount namespace of the
  test's own, with marks per directory, since the kernel refuses the mark
  of a file system there (the test asserts that refusal too). The
  program's success, which needs that mark, runs only on the image:
  `ci/coverage-gaps.tsv` lists its line, and the VM tier is to claim it
  (M22.55).
- The D-Bus side waits for `atomos-dbus` to serve calls (M22.41 builds its
  client); the provider's semantics are built and tested without it.
- Closed: the grant took the owner of a file system's root for the owner
  of the file system, so a volume handed a person by its root, with
  others' directories in it, would have told that person the names made
  in them. The service now grants a home dataset alone, ZFS's
  `<pool>/atomos-homes/<name>`, and its child datasets by their names;
  every other mount is refused as `NotAHome` (tests/grant.rs claims each,
  a stick's and a shared dataset's among them). The home module (M6.27)
  is to name every home so, and the image's claims (M22.55) to show a
  shared volume refused.
- Open: a burst of changes beneath a part left out (a build in
  `node_modules`, say) still fills the kernel's queue, since a mark of a
  whole file system sees them, and every overflow walks the home again.
  Ignore marks on the closed directories (`FAN_MARK_IGNORE`) are the way
  out; they need the relay to take requests to mark, and come with the
  person's service (M22.48).
- **Amended 2026-12-24** (roadmap M22.48, block searchserve): the person's
  service is built, `atomos-search serve`, a unit of the person's service
  manager started by its bus name `de.ts13.atomos.Search` too. It asks for
  the feed before it walks (5.), answers from the file kept (7.) until the
  walk -- beside the index held, on a thread of its own -- is done and
  swapped in, follows the changes by `poll(2)` with the descriptor that
  ends it, and keeps the file after the walk, five minutes after the first
  change since, and at the session's end with the changes that wait then.
  It serves `org.gnome.Shell.SearchProvider2` (8.) over `atomos-dbus`, a
  search on a thread of its own: each sender's queries are numbered, and a
  search whose number is no longer its sender's last asks so every 4096
  names it finds, gives up and is answered empty -- the shell drops it
  anyway. A home that is no home dataset (6.) is followed by marks per
  directory of the service's own group, each made as the walk opens the
  directory and before it lists it, so nothing made in between is missed;
  a directory the kernel refuses to mark -- its limit of marks a person
  holds -- is said. A directory's handle (3.) is asked for as the file's
  identifier (`AT_HANDLE_FID`, Linux 6.5), the very bytes fanotify
  reports: the image's homes lie on overlayfs, which opens nothing by a
  handle and so gave none -- the image's claim found the home walked to
  nothing, `EOPNOTSUPP` -- while it gives an identifier, as a handle is
  only ever compared here. A walk says the first directory it could not
  list, and why. A result is opened, and the search launched, by
  Files' application actions (decision 0262 amended). Still open: the
  ignore marks above, and Landlock within the program (the unit's sandbox
  holds it to local sockets now).
- **Amended 2026-12-24** (review of block searchserve, the coordinator's
  ruling): **the home's mount is found by its file system** (6.): the
  feed's unit gives it a mount namespace of its own, whose copies of the
  person's mounts bear identifiers of its own, so the identifier the
  home's descriptor carries named none of them and every grant was
  refused. The service now reads the table of the namespace its own
  thread opens the mount points in (`atomos_mounts::thread_table`), finds
  the mounts that show the home's device
  (`Unmounted` names the device where none does), takes one whose root
  is `/` and that is a home dataset, and grants where its mount point,
  opened, is the home's device and inode; the namespaced test grants
  across a second mount namespace. **The feed runs as an account of its
  own**, `atomos-search-feed`, rather than a user of the moment, since
  systemd lays `RestrictSUIDSGID=` on every unit of a user of the moment,
  and that filter answers `openat2(2)` -- with which the feed opens each
  mount point beneath no link -- `ENOSYS` as a whole: it cannot read the
  flags `openat2` holds in a struct. The lift is the named case
  `Exception::ChangeFeed`'s, with its reason in the unit, harmless because
  the feed writes nowhere (`ProtectSystem=strict`, no writable path,
  `NoNewPrivileges=yes`), which the unit's test holds; the person's
  service's own lift was its program's declaration that it opens beneath
  a directory (`opens_beneath`, read by `person::baseline_of`; gone since
  the block confinedwalk, amended above).
  The relay's bound of 256 reads (above) bounds the person's service's
  reading of its own group as well, so the index's lock is let go however
  fast the home changes; the names one reading removes from a directory
  are taken out of it in one pass. The test of the feed served whole
  found that the person's service never asked the feed: the service
  passes nothing on before the first `?`, and the follower waited for the
  connection to be readable first. It now asks once at once after the
  walk -- which applies what changed during it, as 5. has it -- and keeps
  the file only where an answer held changes.
  **Amended 2026-12-24** (searchserve's mend in lane foldv, §5d rule 44:
  a wait on an event, never a while): beside GNOME's interface the object
  has one of the service's own, `de.ts13.atomos.Search.Index1`, whose one
  method `CatchUp` takes nothing and answers nothing, once the follower
  has read the home's changes after the call and taken in every one that
  waited, until a reading takes in none. The kernel queues a change in the
  call that makes it, so a caller that has just changed the home -- the
  image's claim, a file saved and then searched for -- waits on that
  answer and searches once, rather than asking the search again and
  again; and no name of the home is said to the journal for a caller to
  wait on. At most 64 such calls wait at once; one more is refused.
  **Still waits:**
  - *The service's unit* is a unit of the person's service manager, in
    `session.slice` -- not yet the form of every app's and service's of a
    session that 12-appunits lays down (D-20261223-0822: a unit of the
    system's manager with `User=`, in `user-<uid>-app.slice`); it moves to
    that form when 12-appunits lands.
  - *The image's claim* asks the provider on the session bus by `busctl`,
    as the shell would, not from the shell's search: the session starts
    no shell until M22.152, and the claim moves to the shell's search
    then.
- Memory is about 66 bytes a name resident, twice the research's guess
  (measurement 0151); a single-character query at a million names takes
  60 to 75 ms, longer words about 5 ms.

