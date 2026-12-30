# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| clubcard | crates.io | 0.3.4 | 0.3.4 | MPL-2.0 |
| clubcard-crlite | crates.io | 0.6.2 | 0.6.2 | MPL-2.0 |

This crate is adopted code: the query of **clubcard** 0.3.4 (repository
<https://github.com/mozilla/clubcard/>, crates.io's `clubcard-0.3.4.crate`,
SHA-256 `1f8c5e5335283f9165377506b6b99cdc34fa9634927b201cca7d79fa4d0c8259`)
and of **clubcard-crlite** 0.6.2 (repository
<https://github.com/mozilla/clubcard-crlite/>, crates.io's
`clubcard-crlite-0.6.2.crate`, SHA-256
`345a8de7ab744a39098db70ae604c87dc3e709594c9cf1d6efd164c17305e4bd`), by
John M. Schanck of Mozilla, taken in, restructured and cut down to what
atomos asks of a CRLite filter, as decision 0415 records. The two crates
are named here as the origin only; the code is held to atomos's whole
standard and compatible with nothing upstream. Upstream is watched: the CI
driver (`cargo xtask __adopted`) fails the `deps` stage where an advisory
names a version followed, and a newer release that changes a file named
below is a dated work item. The crate's origin is declared in its
manifest's `[package.metadata.atomos.origin]`, the upstream files it
follows are hashed in `ci/adopted/clubcard.sha256` and
`ci/adopted/clubcard-crlite.sha256`, and stage 1's conformance rule
C-ORIGIN-1 holds the three equal.

## Licence

Both upstreams are licensed under the Mozilla Public License, version 2.0,
whose text is in `LICENSES/MPL-2.0.txt` (upstream's `LICENSE`, byte for
byte). The licence is copyleft of the file (its section 3.1): every file of
this crate follows a file of theirs and is a Modification of it, so this
crate is licensed MPL-2.0 as a whole, each file carrying the licence's
notice (its Exhibit A) beside the SPDX identifier, as upstream's files
carry it:

    This Source Code Form is subject to the terms of the Mozilla Public
    License, v. 2.0. If a copy of the MPL was not distributed with this
    file, You can obtain one at http://mozilla.org/MPL/2.0/.

Upstream's files carry no copyright line; their manifests name their
author, John M. Schanck <jschanck@mozilla.com>, here named without the
address. The source of these files is this repository, which a program
linking the crate names (decision 0068). What atomos writes beside them --
the reader of Mozilla's files, the machine's list, its verdict -- is
`atomos-revocation`'s, under atomos's own licence, Apache-2.0: the Mozilla
Public License lets a Larger Work join files under it with files under
another licence (its section 3.3), and a crate carries one licence
(CONTRIBUTING §11, C-LICENCE-2), so the boundary is the crate's.

## What was taken

The query alone, as CRLite asks it: a key -- the SHA-256 of its issuer's
SubjectPublicKeyInfo and the SHA-256 of that and its serial -- hashed to an
equation over the field of two elements, its issuer's block found, the
equation evaluated against each of the block's approximate columns and
then the exact column, the block's exceptions and its inversion applied,
and the whole asked only where one of the certificate's Certificate
Transparency moments lies in the filter's coverage.

What was changed:

- **A filter asked where it lies.** clubcard's `Clubcard` held its columns
  as vectors of words, deserialised by bincode; here a filter is the
  [`Clubcard`](src/query.rs) trait, which its reader implements over the
  file's bytes, and a [`Column`](src/equation.rs) reads its little-endian
  words in place. The reader of Mozilla's encoding is
  `atomos-revocation`'s own (no bincode, no serde).
- **No panic on any filter.** clubcard indexes `approx_filter[i]` for
  every `i` below a block's rank, which panics on a filter whose rank
  exceeds its columns; here the reader refuses such a filter, and a column
  asked past the filter reads as zeros, as clubcard's evaluation already
  reads the words past a column's end. A start and an offset are added
  saturating, never overflowing.
- **No hash computed.** clubcard-crlite's `CRLiteKey::new` computed the
  key's SHA-256 with the `sha2` crate; here the caller hands both hashes in,
  computed by atomos-cryptography's digest over OpenSSL (decision 0261,
  D-20261227-1526-10), as `CRLiteKey::with_hash` already allowed.
- **The equation homogeneous and aligned by construction.** A query's
  equation has its lowest coefficient set, so clubcard's alignment
  (`Equation::add` with the zero equation) changes nothing of it and is
  not taken; nor is the inhomogeneous equation, the builder's.
- **One status.** clubcard's `Membership` and clubcard-crlite's
  `CRLiteStatus` are one [`Status`](src/query.rs); `contains` asks at the
  first covered moment, as clubcard-crlite's loop does.

Not taken within the files followed, as nothing of atomos uses them:
`ApproximateSizeOf` (Firefox's memory report), the `Display` of a filter,
the `Queryable` and `Filterable` traits' generality over universes and
partitions (CRLite's alone is kept), and serde's derives.

## Tests

clubcard 0.3.4's kept files hold two tests (`src/equation.rs`), and its
`builder.rs`, not taken, seven; clubcard-crlite 0.6.2's kept files hold
none, its `codec.rs` five and its `builder.rs` three. Neither crate has
documentation examples in a file kept (clubcard-crlite's four are in
`codec.rs`, not taken). Each is listed here with the atomos test that ports
it or why it does not apply.

| Upstream | atomos |
| --- | --- |
| `clubcard:src/equation.rs` `test_equation_eval` | `src/equation.rs::a_window_counts_the_bits_from_its_start_and_none_past_the_column` |
| `clubcard:src/equation.rs` `test_equation_add` | does not apply: `Equation::add` is the builder's, not taken |
| `clubcard:src/builder.rs` `test_solve_identity`, `test_solve_empty`, `test_solve_random`, `test_total_approx_filter`, `test_inverted_block`, `test_inverted_ribbon_rejects_item_outside_encoded_set`, `test_rank_0_approx_filter` | do not apply: the builder is not taken; what they assert of a built filter's answers -- every key built in answers as built, an inverted block, a block of rank nought -- `atomos-revocation`'s `tests/properties.rs` holds over filters its own test builder solves |
| `clubcard-crlite:src/codec.rs` five tests | do not apply: encoding 4 is not read |
| `clubcard-crlite:src/builder.rs` `test_crlite_clubcard`, `test_inverted_issuer` | ported as `atomos-revocation`'s `tests/properties.rs::every_key_a_filter_was_built_with_answers_as_it_was_built` and `tests/properties.rs::an_inverted_block_answers_as_its_set_was_built`: revoked, good, not enrolled and not covered keys, and an issuer whose block is inverted |
| `clubcard-crlite:src/builder.rs` `test_serialization_roundtrip` | does not apply: atomos writes no filter |

Beyond them, `src/query.rs` holds every stage of the query as a decision
table, `atomos-revocation`'s `tests/differential.rs` asks clubcard-crlite
0.6.2 itself, unchanged, the same keys of the same filters, and its
`tests/encoding.rs` holds the reader and this query to a filter
clubcard-crlite's own builder and writer made, in encoding 3, and the
answers it gave of it (`tests/fixtures/crlite/`, with its generator).

## Not taken

What of its upstreams' `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/<upstream>.units`).

- `clubcard:src/builder.rs` -- the builder of filters; atomos asks Mozilla's filters and builds none
- `clubcard-crlite:src/builder.rs` -- the builder of CRLite's filters; atomos builds none
- `clubcard-crlite:src/codec.rs` -- encoding 4, which Mozilla does not publish; Mozilla's encoding 3 is read by `atomos-revocation`'s own reader

## Files

- `clubcard:src/clubcard.rs` -> `src/query.rs` -- `Clubcard`'s query as a trait asked in place; its index entry as `Block`; its `Membership` folded into `Status`
- `clubcard:src/equation.rs` -> `src/equation.rs` -- `Equation` homogeneous and aligned by construction, evaluated against a `Column` read in place
- `clubcard:src/lib.rs` -> `src/lib.rs` -- the crate's description
- `clubcard:src/query.rs` -> `src/query.rs` -- `AsQuery`'s equation of a key as `Key::equation`; `Queryable`'s coverage as `Interval::covers`
- `clubcard-crlite:src/lib.rs` -> `src/lib.rs` -- the width of CRLite's equations, `WORDS`
- `clubcard-crlite:src/query.rs` -> `src/query.rs` -- `CRLiteKey` as `Key`, its hashes handed in; `CRLiteQuery::as_query` as `Key::equation`; `contains` over the certificate's moments as `Clubcard::status`; `CRLiteStatus` as `Status`
