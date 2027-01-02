# 0101 -- The configuration editor: atomos's own, over the parser `validate` reads with

**Date:** 2026-12-17 · **Status:** superseded in part; accepted 2026-12-17,
the explicit-choices design's block A1 (Q-518, its §2.5), built by the
builder; `granit-parser` and the check of the editor's reading against
`serde-saphyr`'s superseded by [0126](0126-atomos-yaml.md) (2026-12-20): the
editor lays a file out from the events of the one reader the configuration
is read with · **Paragraphs:** §4, §5c, §5d, §6, §7 · **Superseded in part
by:** [0126](0126-atomos-yaml.md)

## Context

The configuration assistant (roadmap M3.58 to M3.63) writes files a person
also edits: it adds a module's block, sets a choice, removes an entry. A
person's file holds what no reader keeps -- comments, blank lines, the
order of keys, the indentation, a list written `[a, b]` or as a block --
and an assistant that rewrote it from a value tree would change every line
of it to change one. Until now the one place atomos changed a
configuration file was `atomos admin`, with a private editor of its own:
lines counted by their indentation and keys found by a prefix match
(`block`, `depth`, `field_of`), which knew nothing of YAML's grammar and
re-read the file as a project only afterwards.

## Decision

> **Amended 2026-12-25** (roadmap M3.97, the architecture review's round 5,
> R5-8; a builder's detail): the editor is the crate `atomos-yaml-edit`, no
> longer the module `atomos_config::edit`. It used nothing of
> `atomos-config` but itself, and since decision 0126 its grammar is
> `atomos-yaml`'s: it stands beside that reader, as a crate of its own
> rather than a module of it, because the editor writes files and the
> reader reaches no file, process or clock (CONTRIBUTING.md §5). The
> journal of a write of several files moved with it, its only user being
> the editor's own writer; its tests, property tests and the fuzz targets
> `edit` and `read_edit_journal` moved unchanged. What follows names the
> module as it was.

**`atomos_config::edit` is atomos's own surgical editor over the events of
`granit-parser`**, the parser `serde-saphyr` reads every configuration
with:

- **One parser, and held to the reader.** A file is laid out from the
  parser's own events and their places -- each node with where its text
  begins and ends, a block scalar from its indicator and to the end of its
  last line, a list item from its dash -- the same crate at the same
  version `serde-saphyr` parses with. That alone does not make the two
  read alike: `serde-saphyr` parses under its own limits
  (`Budget::parser_options`), and what a plain scalar means -- text, or a
  null, a boolean, a number -- is the editor's own model of the reader's
  resolution. So every file the editor reads, and every result it writes,
  is also read by `serde-saphyr` itself, and the two readings must agree: a
  value the editor takes for text is that text to the reader, and every
  mapping and list has the same entries and items. A file the reader
  refuses, or reads otherwise, is not edited.
- **Seven operations, each one replacement of a range of the text**: set a
  single value; insert an entry at its canonical position (the keys'
  canonical order, which the schema registry, M3.59, will give) and insert
  a block; remove an entry with the comments directly above it, and an
  item of a list; append to a list, block or flow; rename a key; write a
  one-line comment above an entry, never over a person's.
- **The file's own style.** The indentation step and whether a list's
  dashes stand under their key or deeper are the file's own, the
  reference's where it has none. An empty flow collection or a null that gains something is new,
  and becomes a block in a block unless it fits in 100 columns as a flow
  collection; a flow collection with something in it stays one. Text is
  written plain where it reads back as the same text, a literal block
  where it has a line break, quoted otherwise -- quoted wherever the
  reader could take it for another type: a null in any case (`nULL`), a
  boolean of YAML 1.2 or 1.1 in any case, `nan` and `inf` without their
  point, whatever begins as a number does, the merge key and `=` -- a set
  wider than `serde-saphyr`'s own (`is_ambiguous`), and held to it by a
  test that writes every spelling. A block the document's root gains is
  set apart by a blank line, as the reference writes one.
- **Comments stay with what they are about.** A comment beside a value
  stays beside it; a comment above an entry, at its column, stays above
  it; the comment lines after an entry indented deeper than it are its
  own. An entry removed takes exactly its own -- those above it, the one
  beside it, the deeper ones after it -- and no neighbour's: a flow
  collection's child is removed with its comma and its comment but never
  the comment beside the child before it, a collection left empty keeps
  its parent's comment (`a: {} # about a`), and the first entry after a
  list item's dash is refused where the comment above the next entry would
  have to move onto the dash's line. An entry inserted goes after the
  comment beside the child before and before the comments above the child
  after. The comment lines that begin the document, or follow its `---`,
  are its header, not its first entry's: removing that entry keeps them,
  and an entry inserted first goes below them.
- **Every edit verified, three ways.** The result is read again by the
  same parser and its meaning -- every value with how it reads, a plain
  scalar that is a null, a boolean or a number kept apart from the same
  characters quoted -- compared with the meaning before plus the intended
  change; it is read by `serde-saphyr` and held to agree with that
  meaning; and its comments are compared with those before, the parser's
  own: every one before the replaced range at its place, every one after
  it moved by what the range changed in length, those inside it written
  again in order or the removed child's own, and each kept still beside
  the same text, or above the same line -- but on the first and last lines
  of the node the operation is made on. Any other difference refuses the
  operation and leaves the document as it was. The tests and the fuzz
  target judge with none of the editor's own model: `serde-saphyr`'s
  reading of the result against its reading before with the change, the
  parser's comment events against the rule of what each operation may take
  and change, and proof 3 -- an entry inserted and removed again, an item
  appended and removed again, give the file back byte for byte.
- **Written whole.** `edit::replaced` puts every file a command changes in
  place together: each new text written beside its file under a name of
  its own, given the file's own mode, owner and group, and synced; each
  file held to what it was when it was read; a symbolic link refused,
  never written through. Against an error it is all or nothing: a rename
  that fails puts back every file renamed before it. Against a crash it
  is all, a step later: a write of several files first records them in a
  journal beside the first -- each file's path and the SHA-256 of what it
  held and is to hold -- renamed into place once synced, which is the
  point from which the write is the whole of it; the next atomos command
  that reads a configuration of that directory, or writes there, finishes
  it (`edit::recovered`) and says so
  ([`write-finished`](../warnings/write-finished.md)). What it does not
  cover, said openly: a file a person changes between the crash and that
  command refuses the journal, named, and is put back by hand from the
  repository; a crash while a failed write is being put back leaves the
  same refusal; a directory that cannot be synced after every rename is
  said as done but not yet durable, never as nothing done. The writer
  holds a lock on the journal and on each new text while it runs, so that
  a second command never takes a running write for a crashed one.
  *Amended 2026-12-29* (roadmap M0.646): "held to what it was when it was
  read" is one step with the rename. The writer locks every directory it
  writes in -- `flock(2)` on the directory, in the order of the canonical
  paths, so that two writes of several directories never wait for each
  other -- from its recovery of the directory to its last rename: of two
  writes at once of one file one is put in place whole, the other refused
  whole with nothing written; recovery leaves a directory a write holds,
  which recovered it as it began. A write that finds a directory held
  waits for it, and never writes without it: a write holds one for a few
  file system steps, so that one waited for past two seconds is a command
  stopped in the middle of its write -- by Ctrl-Z -- and the person is
  told which, by its process and name as the kernel records the lock
  (`/proc/locks`), while the write waits on.
- **The journal is authenticated per user, because a project's content is
  untrusted.** A project's directory comes from a repository, and recovery
  runs before every read: a committed `.atomos-edit.<id>.journal` beside a
  new text, with digests that fit the files as they are, would otherwise
  rewrite the vault or the project's file on the next read while a
  reviewer of the commit sees them unchanged -- and a malformed one would
  block every read, a planted new text be taken away, a planted name stand
  in a real write's way. So everything the writer puts beside a file is
  sealed under a key of the user's own, and nothing else is ever honoured.
  The key is 32 bytes from OpenSSL's private generator in
  `$XDG_STATE_HOME/atomos/journal.key` (`~/.local/state/atomos/` where
  that is not set), at mode 0600 in a directory at 0700, made once --
  written whole under a name of its own and renamed into place with
  `RENAME_NOREPLACE`, so that two commands making it at once end with one
  -- and refused, named (`Error::Key`), where it or its directory is a
  symbolic link, another user's, or open to anyone else; root keeps its
  own under its own home. *Amended 2026-12-22* (roadmap M0.125): the
  directory `$XDG_STATE_HOME/atomos/` is atomos's alone; no other program
  of the project keeps state in it, so that none makes it first at a mode
  atomos refuses -- the CI's driver did, and keeps its history in
  `$XDG_STATE_HOME/atomos-ci/` now. Every write is named
  `<pid>-<n>-<seal>`, the seal of `<pid>-<n>` under the key -- a 96-bit
  random nonce and a 128-bit tag, so that no planted name is one a write
  gives and none can be foreseen -- and every journal ends with `seal
  <seal>`, over its text, its canonical directory and its write's name.
  The seal is the policy's own, AES-256-GCM-SIV over nothing with what it
  vouches for bound to it (`atomos_cryptography::seal`): the cryptography
  standard keeps HMAC for the protocols that dictate it, and atomos's own
  integrity is an AEAD or a signature. Whatever under the editor's names
  does not open under the user's key -- a name or a journal sealed by
  nobody or by somebody else, bytes that are no journal -- or is no
  regular file of the user's own, is *foreign*: left where it is, read no
  further, never taken away and never in the way, and said by the warning
  [`write-foreign`](../warnings/write-foreign.md) while the read goes on.
  A new text is taken away only where it is the user's own file and named
  by a journal of theirs, or carries their sealed name; a journal never
  renamed and cut short as it was written goes on its sealed name alone. A
  journal that opens under the key is the user's own, and the crash it
  records is real: there recovery keeps its strict refusals. Such a
  journal is honoured only bound to its directory -- its first file there
  -- and to its own write -- every new text under the name that write
  gives it, `.atomos-edit.<its id>.joined.<name>` -- and a file it names
  changes only where it holds the digest recorded before or after. Every
  file recovery reads is opened as a regular file of its own, never
  through a link and never waiting on a pipe or a device (`O_NOFOLLOW`,
  `O_NONBLOCK`), and read to at most 16 MiB; what another writer holds is
  left to it; a journal whose write never began takes nothing away outside
  its directory. A journal names files of other directories -- `atomos
  admin renew` writes the project's file, its vault and the key beside the
  person's in one write. What the key does not cover, said openly: a
  journal of the user's own copied to where it was written before -- the
  same directory, after it was committed by mistake -- replays that write
  where its files hold again what they held, which is the user's own text;
  a write's name copied likewise lets recovery take away a file under it;
  a key removed makes every journal of a crash before it foreign, finished
  by hand; and a write cut short by root in a user's directory leaves new
  texts that are the user's files, which root's recovery leaves. `atomos
  admin` writes the vault first, then the project's file, so that whom the
  vault is encrypted to changes before the list that says it; `atomos
  admin init` writes the founder's vault and the file in one such write,
  and every other file `atomos admin` and `atomos init` write -- a public
  key, the vault alone, a `.gitignore` -- goes through the same writer.
  *Amended 2027-01-01* (vaultmac; D-20270101-1108-6, codequality-r12-9):
  what the writer puts beside a file is *tagged*, not sealed, by atomos's
  own keyed integrity -- HMAC-SHA-256 under the key HKDF-SHA-256 derives
  from the user's key under the label `atomos edit tag`
  (`mac::Key::derived`), never under that key itself. A write is named
  `<pid>-<n>-<nonce and tag>`: a 96-bit random nonce and the first 128 bits
  of the tag of `<pid>-<n>` and the nonce, so a name is as long and as
  unforeseeable as before; a journal ends with `tag <tag>`, the whole tag
  over what the seal covered. Above, "sealed" reads as tagged and "opens" as
  holds. A name or a journal of before is foreign, as one of another user is
  (no compatibility before 1.0, decision 0082); a write cut short across the
  change is finished by hand.
- **Refused rather than guessed.** Several documents, anchors and aliases,
  merge keys, tags, a key that is not a single value, a key that is a
  null, a key written twice, a carriage return, a file the reader refuses
  or reads otherwise than the editor, and -- until Jinja leaves the YAML
  (Q-270, roadmap M3.1) -- a template statement anywhere or an expression
  outside a value, at its first line. So are the forms the fuzz target
  found whose reading changes with what an edit writes beside them: an
  explicit key (`? `), a key over several lines, a flow list's entry
  without its braces (`[a: 1]`), a plain value over several lines in a
  flow collection, a tab before a block's key or dash on its line, a tab
  that indents a line of a flow collection, a comma that begins one, a block scalar whose last line is white space or that has
  nothing but white space. A value, a key or a comment that would write a
  template statement (`{%`, `{#`), a key longer than the 1024 characters
  YAML reads on its line, a value given to a null that stands below a
  comment on the lines after its key, and an edit after which a block
  scalar would take in the lines that follow it -- white space, or a
  comment as deep as its text -- are refused before anything is written. A value a template expression
  fills -- Jinja's `{{ name }}`, or the `${name}` M3.1 keeps -- is set only
  where the caller says a person agreed (`Substitution::Replaced`); `atomos
  admin` never says so, and names the variable instead. A byte order mark
  is passed over and kept. *Amended 2026-12-23* (roadmap M3.1, decision
  0282 T2): no template statements exist; `${name}` is the one reference
  form. `{{ }}`, `{% %}` and `{# #}` are text and written as text, and a
  `${` in a key or a comment, which is never substituted, is no refusal;
  a value set unasked is refused where it holds a `${` that is no part of
  a `$${`, and a value given as text writes each `${` as `$${`, so that it
  reads back as that text.

**`atomos admin` is its first user**: the administrators' list and the
recovery key's block are changed through it -- an entry's `mail`, and the
`external` and `rights` an admission appoints to (decision 0096), among its
fields -- and the project's file and its vault are put in place together by
`edit::replaced` -- `admin add`, `admin remove` by an owner or by oneself,
`admin rights` and an admission by the recovery key wrote them one after the
other before. The private line editor (`block`, `depth`, `field_of`,
`entry_of`, `spliced`, `edited`, the appointment's `lines`), the
renewal's own writer of several files (`Change`, `Kind`, `written`), and
the check that the file did not change meanwhile (`unchanged`, now a
replacement's `before`) are gone: one way.

**`granit-parser` becomes a direct dependency of `atomos-config`.** It is
one already, of `atomos-template` ([decision 0021](0021-a-value-is-one-value.md)),
at the version `serde-saphyr` uses, which `cargo-deny` holds to one: no new
third-party code is linked.

- **Licence:** MIT OR Apache-2.0, as `serde-saphyr`'s; both are on the
  licences `deny.toml` admits.
- **Maintenance:** a fork of `saphyr-parser`, kept by `serde-saphyr`'s own
  author (repository `bourumir-wyngs/granit-parser`): one maintainer for
  the parser and the reader alike -- the same as `yaml-edit`'s, said here
  so that the comparison below is fair. It forbids `unsafe`, runs its own
  fuzzing and an API-compatibility check for its 1.3 line in CI; a 2.x
  line exists beside it, which `serde-saphyr` 1.3 does not use.
- **Pin:** the workspace pins `granit-parser = "=1.3.0"`, the version
  `serde-saphyr` 1.3.0 asks for (`^1.3`); `cargo-deny`'s
  `multiple-versions = "deny"` refuses a second. When `serde-saphyr` moves
  to another, the pin follows it, and the editor's corpus, property tests
  and fuzz target are what tells whether the editor still reads alike.

## Why

- **One parser.** The edit is computed on the events of the parser the
  reader is built on, at its version -- not under the reader's limits, and
  with the editor's own model of what a scalar means, which is why every
  edit is also held to the reader's own reading. A second YAML library
  would be a second grammar besides, whose disagreements with
  `serde-saphyr` would surface as refused edits or, worse, as edits to a
  structure the reader does not see -- what decision 0021 found once
  already with a reader of atomos's own.
- **Proven on everything atomos has.** Every example, every YAML file of
  the brain and the manual -- the reference configuration among them --
  every machine the command line's tests build, and every YAML listing of
  a page: 262 documents, 261 of them read and written back to the byte,
  the one templated listing refused at its line; and each operation at
  every place it can be made -- 22,036 edits -- read by `serde-saphyr` as
  the reading before with the change, every byte outside the replaced
  range as it was, and 1,604 more refused for a reason the operation names
  (`tests/edit.rs`). The corpus found a comment continued on the lines
  below a value that a literal block set there would take for its text;
  property tests on generated files -- comments, blank lines, block
  scalars that keep their line breaks, flow collections, lists of mappings
  -- found three cases no file shows, a kept block scalar's blank lines
  taken or added to; each is fixed, the property tests' kept as
  regressions. The fuzz target `edit` holds the same for any input, judged
  as the tests judge, and takes an edit the verification refused for a
  fault of the plan; nine rounds of AFL++ on it in the review's fix round
  (2026-12-17, about 11.7 million runs) found 111 such inputs of some
  thirty kinds -- a comment between two flow children taken with one, an
  entry inserted after a block scalar at the end of a file with no last
  line break, white space a block scalar took in, the forms now refused
  as they are read; twelve were the judge's own fault, a file ending in
  `...` read as no mapping -- each fixed, with a test of its own in
  `tests/edit.rs` and the telling ones as seeds of the corpus; the ninth
  round, 1.3 million runs, found none.
- **Narrow and ours.** About seven typed operations, an interface another
  implementation could stand behind.
- **Fast enough not to matter, though no longer well under a
  millisecond**: on the largest file of the corpus, under other load, a
  read takes 0.7 ms and an operation 0.8 ms more -- its two verifying
  readings, the editor's and `serde-saphyr`'s, included; a mapping of
  100,000 keys reads in 0.19 s, linear
  ([measurement 0100](../measurements/0100-the-configuration-editor.md)).

## Alternatives

- **`yaml-edit`** 0.3.6 (rowan CST, Apache-2.0): lossless on the corpus and
  exact on top-level inserts and removals in the design's spike. A parser
  of its own, one maintainer, and rowan, countme and text-size with it. It
  is the **documented fallback**: the operations are an interface, and it
  could implement them. Not added.
- **`yaml-rust2`, `saphyr`, `serde_yaml`**: value trees whose scanners drop
  comments, or deprecated.
- **Reformatting on write** (ruamel's way): even ruamel normalises
  indentation; a person's file would change where nobody edited it.
- **The admin commands' line editor, generalised**: it reads no YAML, and
  could not tell a key from the same characters in a block scalar.
- **HMAC-SHA-256 over the journal**, as the review's finding first had it:
  the same strength, but the cryptography standard keeps HMAC for the
  protocols whose peer dictates it (EX-5), and atomos's own integrity is an
  AEAD or a signature; the policy's seal over an empty text is that AEAD,
  with nothing new in the crate. A signature would vouch to others, and
  nobody but the user who wrote the journal ever checks it. *Amended
  2027-01-01* (D-20270101-1108-6): taken -- atomos's own keyed integrity is
  HMAC-SHA-256 in one construction, under a key derived for the use alone,
  and the policy's seal is no longer used as a MAC.
- **Recovery trusting a journal bound to its directory and to the digests
  of the files**, as built first: the digests are anyone's to compute, so a
  committed journal could be bound by construction.
- **A key per project, kept in the project**: it would travel with the
  repository the attacker writes to.

## Consequences

- The assistant's commands (M3.61) and its terminal interface (M3.62) write
  through `atomos_config::edit`; nothing else edits a configuration file.
- A file that is not YAML as written cannot be edited until M3.1 removes
  Jinja from the YAML; the refusal names the line.
- Text is written exactly: the line editor gave every signature a final
  line break whether it had one or not; `atomos admin` now ends an armoured
  signature with one itself, as `ssh-keygen` writes it, and the editor
  writes what it is given.

## To drop it

The seven operations are the interface. Replacing the implementation means
another one behind it -- `yaml-edit`'s -- held to the same corpus test,
property tests and fuzz target. Should `serde-saphyr` change its parser,
the editor follows it, as decision 0021 does.
