# 0320 -- The schema registry, described beside the reader's types

**Date:** 2026-12-23 · **Status:** proposed: the implementation details of
roadmap M3.59 (block R1 of the research "explicit choices and the
assistant", §2.4) and the first part of M3.56, decided by the lane
`schemaregistry` within Q-518, decisions 0100, 0119, 0200 and 0282,
CONTRIBUTING §5d rules 11 and 44, and the coordinator's ruling of
2026-12-23 on the first review and of 2026-12-26 on the review of block
schemaregistry3 · **Amends:** [0148](0148-k3s-the-cluster-of-a-site.md)
(the cluster's network among several, a choice: `advertised_on`) ·
**Paragraphs:** §5d rules 11 and 44, §7,
§8, §11c · roadmap M3.59, M3.56, M3.2 · [the
rulebook](../schema/rules.md#defaults-and-absence) · [the field
table](../schema/fields.md)

> **Restacked 2026-12-29** (block schemaregistry4): the block that built
> this record, schemaregistry3, was laid onto train P's line and is laid
> anew onto develop by schemaregistry4, on develop's file model (decision
> 0282's one home per key: `ImageFile`, `docs/schema/image.schema.json`).
> The keys only train P's line reads -- a site's, a room's and a machine's
> power feeds and supplies, a bond's `switches`, `telemetry.security`, a
> test's `report`, the target `test_world`, the project's `authorities` --
> are not described here: develop reads none of them, and the block that
> brings each describes it, as a field without a description does not
> compile. Develop's own keys since -- a workload's `minimum_replicas` and
> `maximum_replicas` (decision 0431), the supplier's `security_documents`
> of a copy and of a workload, the hardware `nvidia_graphics` and
> `bluetooth` -- are described from the code that reads them.

## Context

Every field a person writes was described in five places: its Rust
comment, `docs/schema/fields.md` (hand-kept), the reference and the module
pages' tables, and a walk of the reader's types through serde in
`atomos-config`'s tests (`tests/common/schema.rs`, cirust5c's port of the
shell's `schema_fields` and `ci/field-kinds.py`), which held the table,
the words and the expectations' claims to them (`tests/field_kinds.rs`,
`tests/schema_fields.rs`). The research of 2026-12-17 (§2.4) asked for one source: the reader's
types carrying the schema, as clap's derive carries a command line, through
a derive of atomos's own, and the registry
`atomos_config::schema::registry()` built from it; generated from it the
field table, the JSON Schema an editor reads (Q-270, M3.2) and the paths
`--set` completes (M3.61).

On 2026-12-21 the owner decided that **the workspace writes no procedural
macros** (CONTRIBUTING §5d rule 44); a derive is one. A first build read
the reader's source with `syn` -- each field's kind and absence a grammar in
the last paragraph of its comment -- into a checked-in table; the
coordinator ruled it a makeshift on 2026-12-23 and asked for this design.

## Decision

1. **Each block's type is described beside it, in plain Rust.** A struct
   the reader reads a block into implements
   `schema::registry::Described`, whose one item is a const `Block`: its
   name, its help, whether it refuses a key it does not take, and a
   `Field` for each field serde reads -- key, kind of the rulebook's, help,
   what its absence means (`Absence`, below) and, for a choice atomos
   recommends an answer for, the function that says the answer as a file
   writes it (`Field::recommend`, a function path the compiler checks:
   `choices::recommended_keyboard`, ...). **Completeness is construction:**
   the const destructures the type with no `..` into one binding per field
   -- a field serde skips bound to `_` -- and each binding is what
   `Field::of` takes, so a field without a description is a pattern that
   misses it, which does not compile, or a binding left unused, which the
   build's denied warnings refuse.
2. **A field's shape is its type's.** `Field::of` reads it from the
   binding's type through `schema::registry::Shaped`: a block's type is
   shaped as its block; `Option` and `Spanned` as what they hold, an
   `Option` optional; `Vec` and `BTreeSet` a list; `Removed<_>` a key
   refused wherever it is written; a variable's value data of any shape
   (`Datum`), the one field of any shape (S-SHAPE-1) -- no map keyed by
   data has a shape, so a field read as one does not compile; `bool`, `String` and `f64` a truth value, text and degrees;
   each integer a count from nought to the most its type holds; each type
   with a reader of its own (`Size`, `Duration`, `VaultRef`, a file's
   `Mode`, ...) the value of the rulebook's it is; an enum of words its
   words, every variant matched in the same const, so a variant without
   its word does not compile. An application of the atomos Desktop is a
   word of the one list the table of programs' generator writes from the
   manifests, `atomos_programs::APPLICATIONS`, each with its desktop
   entry's `Name` and `Comment` as its help: the schema's words, the
   reader's and its refusal's suggestions all read that list (the
   coordinator, 2026-12-27, ruling on the closed list of applications). The const refuses, where it is evaluated
   while the crate builds, a field its type lets a file leave out described
   as one a file has to write, and a removed key described with another
   kind or the other way round.
3. **What a field's absence means is one of the rulebook's classes**
   (`Absence`): refused, with why; a choice not written where it applies;
   nothing; the standard; derived; a fact assumed conservatively; the
   tool's own limit; or a value filled in, which no kind but a record's
   explains. `Kind::explains` is the classes' table (rules.md, "Defaults
   and absence"). The registry's test holds every field to it, the
   departures the reader still has listed by name -- eighteen fields that
   fill in a value (a link's `port` left them on 2026-12-30, when its name
   came to lead to it), `FileCopy.owner`, `Pool.external` and a test's
   `method` among them, a test's step's five beside its test's -- until
   M3.56 holds the reader's defaults to the classes; its breakers are
   fields of fixture types described with an absence their kind does not
   explain. Clippy's `disallowed_methods`
   denying `Option::unwrap_or` and `unwrap_or_else` in `atomos-config`
   waits: the one owner table (decision 0259 §14, CONTRIBUTING §7a rule
   17) refuses a crate's own `clippy.toml` and grants a lift only by a row
   of the workspace's, which has no refusal of one crate's (M3.56).
4. **One walk.** `schema::registry::registry()` collects every block the
   roots reach -- `ImageFile`, `Project` and the variables, a list of
   entries (decision 0282, S-SUBST-4) either file's reader reads alone
   before the rest can be read (`Declarations`) -- and
   `Registry::paths(file)` gives every path in the reader's order with
   its field and whether a list holds it on the way;
   `Registry::block(name)` a block by its type; `Registry::settable(file)`
   the paths a value can be set at. The language's checks, `module show`
   (M3.60) and the assistant (M3.61) read this walk and build no second
   one.
5. **Generated from it, byte for byte with `ATOMOS_BLESS=1`:** the field
   table of `docs/schema/fields.md` (`Registry::field_table`), its prose
   the author's; and each file's JSON Schema, `docs/schema/image.schema.json`
   and `project.schema.json` (`Registry::json_schema`): each block a
   definition, a field's help its `description`, its kind, absence, value
   and recommendation as `x-atomos-kind`, `x-atomos-absent`,
   `x-atomos-value` and `x-atomos-recommended`, a count's `minimum` and
   `maximum`, a closed block's other keys refused, a required field
   `required`, a removed key `not: {}`. **Draft-07**, the one draft every
   yaml-language-server reads: Debian 13 packages none, so an editor's is
   upstream's (npm, which the editors' YAML extensions bundle); its
   releases read draft-04 and draft-07, and from 1.20.0 (2026-02-17) 2019-09
   and 2020-12 too -- 1.19.0 has no validator for them, 1.20.0 and 2.0.0
   have (their packages, read on 2026-12-23).
6. **The JSON Schema's oracle is the reader**, never a validator of
   atomos's own (decision 0119's checker is for CycloneDX alone): a
   generator of the test's own writes documents from each file's schema --
   one with every property it reads, each recommended value where there is
   one, one with its required keys alone at every level, one for each
   further word of every closed set, one for each key the schema does not
   require left out, in every block and every list's entry -- which the
   reader reads; and single
   violations the schema forbids -- a key a closed block does not take, a
   word outside its set, text for a count or a truth value and a count past
   its most, each refused at its line, and a required key left out --
   which the reader refuses. The same violations are made of every
   document people write, the reference project and each example, each
   line placed in the registry by its path (metamorphic). The keys and the
   requiredness a description writes are held to serde's by these, both
   ways: a misspelled key of a closed block is refused in the documents, a
   key described as required that serde defaults is read when left out, and
   a key described as one a file may leave out that serde requires is
   refused when left out.
7. **§11c is a conformance rule**, C-SCHEMA-1 (`atomos-conformance`,
   `reached`, class C): every type that derives `Deserialize` under the
   reader's directories is reached from the roots through the fields serde
   reads, and no field is read by serde's `deserialize_with`, `with` or
   `flatten` -- a value with a reader of its own is a type of its own (a
   copy's and a test's file's `mode`, now `files::Mode`). And what would
   let a field through undescribed and still compile is refused, reading
   every description in `atomos-config`: a struct read field by field
   shaped as one value (`impl Shaped`), and a description that
   destructures its type with `..` or not at all, binds a field serde reads
   to `_` (which is for a field serde skips) or to another pattern than its
   name, or binds it and gives it to no `Field::of`. The `compile_fail`
   examples on `Described` are the breakers of the construction itself: a
   field the pattern misses, one bound and left unused under denied
   warnings, and an optional one described as one a file has to write.
8. **Removed:** the serde walk of the tests (`tests/common/schema.rs`) and
   the tests on it -- the table's (`tests/field_kinds.rs`), whose job is
   the registry's golden now, the documented fields', which the generated
   table holds by construction, and the words' and the expectations'
   claims (`tests/schema_fields.rs`), which are the registry's tests now,
   over its walk, the derivation's string literals read as Rust's tokens;
   §11c's test of it is the conformance rule above.
9. **A module's block** is a type of the module's crate, which depends on
   `atomos-config` and implements `Described` from there: `atomos-modulekit`
   re-exports nothing of it, as no crate re-exports another workspace
   crate's items (§5d rule 11). No module reads a block from text yet; a
   module's block joining the registry's walk, as a root of its own, waits
   on roadmap M3.59.
10. **What describing the base's new keys found, settled by the
    coordinator's rulings of 2026-12-26 on the review of block
    schemaregistry3** (amending [0148](0148-k3s-the-cluster-of-a-site.md)):
    - **The cluster's network among several is a choice**, under a key of
      its own, `sites.cluster.advertised_on` -- Kubernetes's advertise
      address -- refused as `choice-not-written` with nothing recommended,
      and refused written where the members share one network at fixed
      addresses, which is the cluster's. `network` stays one word of one
      kind, the fact an attachment names (S-CLASS-13); written in a
      cluster's block it is a key nobody knows, refused with the keys the
      block takes, `advertised_on` among them, and no removal (Q-331;
      rules.md's removed keys; the coordinator's note of 2026-12-30 03:30
      on simpler-r21-4). It is asked with
      the project's other choices, all at once (S-CLASS-7;
      `choices::settle`): which networks each member is to be on at a fixed
      address is known from its file and the project before any machine is
      assembled, as assembling it puts them (the coordinator's ruling of
      2026-12-29 on block schemaregistry4's review, finding 1); the tests'
      helper writes the first of them, as it writes any choice nothing
      recommends.
    - **`workloads.own_access` is refused** wherever it is written
      (`schema::removed::OwnAccess`), as nothing read it (S-CLASS-14), until
      the per-service restore reads it (roadmap M10.30, M10.31).
    - **A help is plain**: one sentence a person reads in an editor, without
      references into atomos's records or the field's kind said again,
      which the table says beside it; the references stay in the type's
      comment. A test holds the types this block described to it.

## Alternatives

- **The derive** (the brief's). Compile-time construction, the idiom of
  serde and clap; refused by §5d rule 44.
- **The reader's source read by `syn`**, each field's kind and absence a
  grammar in its comment, generated into a checked-in table (the first
  build). One source, but a language of its own in comments, read by a test
  -- the coordinator's ruling.
- **schemars.** It derives a JSON Schema, but a recommendation is code,
  which a schema cannot hold; and it is a procedural macro too.
- **A deserializer that traces serde's own calls** at run time gives keys
  and shapes, but neither help nor kind.

## Consequences

- A field's key and help are written in its description, beside the type.
  The field's `///` comment stays the code's reader's; nothing holds the
  two texts together, and review does.
- The table gains a column, the value each field holds; the JSON Schema a
  count's most and a choice's recommendation.
- Not yet, and named on their rows: where a choice applies as a function of
  `choices` (`applies`), and M3.56's three properties on it and on the
  recommendation (a recommended value raises no warning, a choice removed
  gives exactly one `choice-not-written` whose line restores it, a choice
  refused where it does not apply); the module pages' and the reference's
  tables; the settings file as a third root; the warnings a field can
  raise (01-standardsweakenings); the JSON Schema laid out with a
  release's files (01-releaselay); a module's block in the walk.

## Amended 2027-01-01: each field described once

(Block onedescription, roadmap M3.423; the standing clarity review, Nick,
2026-12-26 21:22; clarity rounds 7, 18, 29, 40 and 62; the coordinator's
ruling of 2026-12-30 16:4x on simpler-r34 item 8, option (a).) A field's
help is its one text. Every other text of the field is generated from it,
held byte for byte by its test and written again with `ATOMOS_BLESS=1`, or
names only what it adds:

- **The glossary.** A key word only one field writes has its `sense` in
  `docs/schema/glossary.yaml` generated from that field's help
  (`tests/glossary.rs`); a word several fields write keeps a row of its
  own, whose sense is the word's, and each field's help names what its
  path adds. Every key word has a row; a removed key has none.
- **The comments a person is given.** The comment after the line `atomos
  validate` proposes for a choice and after the value `atomos init` writes
  is the field's `comment`, beside its help in the registry
  (`Field::commented`); the comment `atomos init` writes above a block is
  the field's help. The comment above each key of the reference
  configuration is generated from the field's help, its absence and its
  recommendation (`Field::explained`), above the first key at each path.
- **What a text holds.** A field that holds text names what the text is,
  in a person's words (`Field::naming`: `an XKB layout name`, `network
  names`); the field table and the JSON Schema say that, never `text`.
- **A value the code holds** is rendered from where it is kept
  (`Field::stating`: the brake's standards from `Class::default_limit`),
  never typed into a help or an absence.
- **A removed key** is described by its removal (`Field::removed`): its
  key, its reason and the keys it is told apart by are its `Removal`
  type's, and the registry's walk is the one list of removals and of the
  paths each is refused at (`Registry::removals`). A removed word of a
  value is a row beside the field that refused it (`Field::removing`),
  listed in the field table as a removed key is. The refusal of a removed
  key keeps naming the decision that took it, the rulebook's rule for a
  removal (S-CLASS-12).
- **The field's `///` comment** links its entry, `Described in
  [`Self::BLOCK`] as `<key>`.`, and keeps only what the help does not say:
  a record's number, a note for a developer, the design's reason. A test
  holds every described field to its link, not review. An editor's hover
  over the field in the code now shows the shorter comment; the person's
  sentence is the help, which the JSON Schema an editor of a configuration
  shows.
- **Each text is a person's:** no record, question, decision, register or
  roadmap number, no rule's identifier, no Rust name, no `default` (an
  absence is the standard, nothing, derived or refused), no field's kind
  said again, no note for a developer and no notice of a part not built;
  a test reads every help, absence and word's help of the registry.
- **Exempt by kind.** A container -- a list, a feature or a part -- and a
  removed key are exempt from a claim of their own by their kind; the
  table of fields nothing asserts lists neither, and a row whose path an
  expectation carries is refused.

The Consequences' "nothing holds the two texts together, and review does"
is replaced by the above.
