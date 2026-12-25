# 0182 -- The tests sampled against the test strategy, region against line coverage, and AddressSanitizer on the stable toolchain

**Date:** 2026-12-22
**Question:** Decision 0259 builds a test strategy on the owner's
impression that some tests are "oddly specific". Before the framework
is written: what are atomos's tests, read against ISO/IEC/IEEE 29119-4's
techniques and the oracles they use? What does line coverage leave
unseen that region coverage, which the stable toolchain gives, would
see? Can a sanitizer run on the pinned stable toolchain without an
unstable flag? And which of the CI's `check_` functions and the tests'
assertions only prove that something is absent?
**Answer:** **In a uniform random sample of 60 tests, 55 are sound -- a
requirement, a technique and an oracle that decides -- 4 have an oracle
too weak to tell a plausible wrong output from the right one, 1 tests one
case of a class its comment claims whole, and none is oddly specific,
tautological or redundant**: the share of oddly specific tests is below
5 % at 95 % confidence. Of 60 requirements, 16 are written in the code's
rustdoc alone. Of the 26 places whose comments cite an incident, 14 are
sound tests, 2 single cases of a class, 10 explain a harness or a
fixture, and none is oddly specific. On three crates at 99.87 % of lines,
regions are at 99.62 %: 16 of 4,250 regions are not run, 7 of them in
files whose every line is covered, each a `?` whose error no test takes. And the Tier-2 target
`x86_64-unknown-linux-gnuasan` of Rust 1.100.1 runs AddressSanitizer
with no unstable flag: a read after free is reported. Of the 101
`check_` functions of `ci/legacy.sh`, 51 are positive, 6 security
invariants, 31 a project rule held by an absence scan, 12 mixed and 1 a
guard of former names; of the tests' assertions that an output lacks
something, a seeded 15 holds no past defect's symptom.

---

## Input and hardware

- The tree: `develop` at `b38da90c7` (2026-12-22), in the worktree
  `atomos-teststrategy`, unbuilt but for the runs below.
- The host: AMD Ryzen 7 PRO 8700G, 16 threads, 60 GiB, Debian 13, kernel
  6.12.121; Rust 1.100.1 as `rust-toolchain.toml` pins it;
  cargo-llvm-cov 0.9.1.

## 1. The sample of tests

**The population**: every `#[test]` attribute of the workspace, 12,380 of
them, `grep -rnE '^\s*#\[test\]' crates --include=*.rs` -- property tests
inside `proptest!` among them, since each carries the attribute; the
`harness = false` window tests are not, and are left to phase 2.

**The draw**, uniform and reproducible:

```sh
grep -rnE '^\s*#\[test\]' crates --include=*.rs \
  | shuf -n 60 --random-source=<(openssl enc -aes-256-ctr \
      -pass pass:teststrategy-20261222 -nosalt </dev/zero 2>/dev/null) \
  | sort
```

**The reading**: each test read whole, and the code under test as far as
needed, by one reader that had written none of them -- an agent briefed
with the categories below and nothing of the hypothesis -- and its
requirement searched in `docs/decisions/`, the roadmap, CONTRIBUTING,
`docs/` and the rustdoc. The categories were fixed in the brief before
any test was read:

| Verdict | Defined as |
| --- | --- |
| sound | a requirement, a technique and an oracle that decides |
| weak oracle | sound in requirement and technique, but a plausible wrong output passes |
| instance of a class | one specific input that stands for a nameable class it does not test whole |
| oddly specific | one incidental input or incident, with no identifiable class or requirement |
| tautological | the oracle restates the implementation, or it tests the standard library |
| redundant | another test of the file verifies the same partition |

**The limits**: one reader; a uniform draw over a suite most of which
is older than the lanes of December, so that the newest tests are no
more likely to be drawn than any other; and the window tests outside it.
Phase 2 (roadmap M0.130) reads every test, and settles all three.

### Results

| Verdict | Tests |
| --- | --- |
| sound | 55 |
| weak oracle | 4 (#8, #10, #24, #52) |
| instance of a class | 1 (#55) |
| oddly specific, tautological, redundant | 0 |

With 0 of 60 oddly specific, the share in the suite is below 3/60 = 5 %
at 95 % confidence (the rule of three); the weak oracles' 4 of 60 are
6.7 %, between 2.6 % and 16 % at 95 % (Wilson).

| Source of the requirement | Tests |
| --- | --- |
| a decision | 20 |
| a page of `docs/` (QUESTIONS among them) | 20 |
| the roadmap or CONTRIBUTING | 4 |
| the code's rustdoc alone | 16 |

| Technique | Tests | Oracle | Tests |
| --- | --- | --- | --- |
| equivalence partitioning | 32 | specification | 51 |
| boundary values | 7 | a reference implementation or tool | 5 |
| state transitions | 5 | a relation or round trip | 3 |
| scenarios | 4 | an invariant | 1 |
| fault injection | 3 | a golden | 0 |
| decision tables, properties, differential | 2 each | the implementation restated | 0 |
| metamorphic, syntax, one instance | 1 each | | |

The weak oracles: #8 accepts any table of more than 4,000 places where
4,348 are documented; #10, a property test, asserts only where `read`
succeeds, which a random line almost never makes it; #24 holds a pie at
"all of it" to a bounding box the pie at three quarters has too; #52 sets
a timer and observes only that the call returned. #55 tests one extra
layer of an overlay whose comment claims any number of them.

Every test of the sample:

| # | Test | Technique | Oracle | Verdict |
| --- | --- | --- | --- | --- |
| 1 | `atomos-archive-manager-model::tests/archives.rs::added_files_join_the_archive_and_replace_their_namesakes` | equivalence partitioning (3 formats) | specification | sound |
| 2 | `atomos-archive-manager-model::tests/failures.rs::a_header_that_does_not_hold_is_said_as_damage` | fault injection (bit flip, bad offset) | specification (error variant) | sound |
| 3 | `atomos-cli::src/machine.rs::what_the_configuration_binds_is_settings_of_its_own` | equivalence partitioning (binds / binds nothing) | specification | sound |
| 4 | `atomos-cli::src/testing/qemu.rs::a_hypervisor_whose_socket_has_no_address_is_not_asked_saying_whose` | equivalence partitioning (invalid class, 3 operations) | specification (message) | sound |
| 5 | `atomos-cli::tests/allocator.rs::the_program_allocates_through_debian_s_jemalloc` | scenario (whole binary) | reference tool (ld.so `LD_DEBUG=bindings`) | sound |
| 6 | `atomos-cli::tests/qemu.rs::a_configuration_becomes_a_machine_that_starts` | scenario / use case (acceptance) | specification (claims, journal lines) | sound |
| 7 | `atomos-cli::tests/vault.rs::a_link_s_two_keys_are_made_into_the_project_s_vault_one_for_each_end` | scenario / use case | specification | sound |
| 8 | `atomos-clocks-model::src/locations/mod.rs::the_embedded_table_reads` | single instance (domain of one) | specification (loose lower bound) | weak oracle |
| 9 | `atomos-compositor::src/input/bindings.rs::the_workspace_keys_show_one_and_with_shift_carry_the_window` | decision table (keys x modifiers) | specification (GNOME bindings) | sound |
| 10 | `atomos-compositor::src/input/layout.rs::a_read_layout_holds_xkb_characters_alone` | property-based | invariant (in practice: no panic only) | weak oracle |
| 11 | `atomos-config::src/expectations/updates/mod.rs::the_ordering_claim_holds_where_the_target_is_after_every_check` | equivalence partitioning + boundary (prefix name) | specification | sound |
| 12 | `atomos-config::src/expectations/wire.rs::a_crossing_is_its_two_networks_and_then_the_port_where_it_names_one` | equivalence partitioning (port / none) | specification (documented wire format) | sound |
| 13 | `atomos-config::src/schema/recovery.rs::a_use_that_is_no_record_of_the_recovery_key_is_refused_at_its_field` | equivalence partitioning (8 invalid classes, mutating a valid record) | specification | sound |
| 14 | `atomos-config::tests/coherence/networks.rs::a_wireless_network_needs_the_machine_to_say_it_has_a_wireless_card` | equivalence partitioning (other hardware / none) | specification (field, line) | sound |
| 15 | `atomos-config::tests/expectations/hardware.rs::every_hardware_category_claims_that_its_own_keystone_package_is_installed` | equivalence partitioning (all 5 categories, exhaustive) | specification (doc table) | sound |
| 16 | `atomos-config::tests/expectations/ingress.rs::a_card_plugged_in_names_every_network_kea_serves_on_it` | equivalence partitioning (shared card) | specification | sound |
| 17 | `atomos-config::tests/expectations/vault.rs::a_vault_nothing_opens_at_boot_yet_makes_no_claim_it_could_not_keep` | equivalence partitioning (tpm / none) | specification (absence) | sound |
| 18 | `atomos-config::tests/inputs.rs::a_recursive_copy_of_a_directory_is_accepted` | equivalence partitioning (valid class) | specification (accepted) | sound |
| 19 | `atomos-config::tests/schema/telemetry.rs::a_machine_ships_its_journal_where_its_vault_opens_at_boot` | equivalence partitioning (unlock kinds) | specification | sound |
| 20 | `atomos-config::tests/spellings.rs::a_test_s_dnssec_is_no_key_and_authenticated_is_said` | equivalence partitioning (one of an enumerated set of former spellings) | specification | sound |
| 21 | `atomos-config::tests/spellings.rs::a_project_s_test_from_a_machine_is_refused_and_by_is_said` | equivalence partitioning | specification (field, line, remedy) | sound |
| 22 | `atomos-console::src/host.rs::an_owner_is_there_until_its_process_ends` | state transition (alive to ended) | specification | sound |
| 23 | `atomos-crc::tests/properties.rs::the_tables_agree_with_the_bitwise_definition` | property-based | reference implementation (bitwise definition) | sound |
| 24 | `atomos-desktop-kit::src/operations/pie/imp.rs::all_of_it_and_more_is_the_whole_disc` | boundary value analysis (1.0, above) | specification (bounding box) | weak oracle |
| 25 | `atomos-engine::src/programs/cargo_config.rs::a_setting_that_would_reach_the_compile_unchecked_is_refused_by_line` | equivalence partitioning + syntax (15 invalid inputs) | specification (variant, line) | sound |
| 26 | `atomos-engine::src/recorded.rs::a_record_is_read_as_the_inputs_it_names` | equivalence partitioning (archive / null) | round trip (Manifest writer to Recorded reader) | sound |
| 27 | `atomos-engine::tests/lock.rs::an_image_held_to_its_lock_list_holds_exactly_what_it_pins` | decision table (exact / more / less / unindexed / no lock) | specification | sound |
| 28 | `atomos-event-loop::tests/dispatch.rs::a_disabled_source_is_told_nothing_until_it_is_enabled_again` | state transition | specification | sound |
| 29 | `atomos-files-model::src/search.rs::a_folder_walked_before_is_neither_found_nor_walked_again` | equivalence partitioning (white-box: seeds `visited`) | specification | sound |
| 30 | `atomos-files-model::tests/operation.rs::a_deletion_removes_a_tree_through_no_link_and_stops_when_cancelled` | equivalence partitioning (3 partitions) | specification | sound |
| 31 | `atomos-files-model::tests/trash.rs::an_undo_never_restores_what_took_its_name_in_the_trash` | state transition / scenario | specification | sound |
| 32 | `atomos-image::src/format.rs::a_format_is_told_by_its_file_s_ending_and_by_no_other` | equivalence partitioning + boundary (near-miss endings) | specification (second half pins constant tables) | sound |
| 33 | `atomos-image::tests/disk.rs::a_full_slot_s_hash_tree_and_parity_fit_its_verity_partition` | boundary value analysis (worst case: full slot) | specification (format formula, derived independently) | sound |
| 34 | `atomos-image::tests/disk.rs::a_system_larger_than_its_slot_is_refused_naming_both_sizes` | boundary value analysis (exact, +1 block, +1 byte) | specification | sound |
| 35 | `atomos-image::tests/read.rs::on_a_disk_with_a_system_in_its_slot_the_newest_version_s_uki_is_read` | state transition (untried, spent, blessed) | specification (systemd-boot 257 ranking) | sound |
| 36 | `atomos-ingress::src/program.rs::a_load_that_fails_says_so_and_fails_its_unit` | fault injection (stand-in kernel) | specification | sound |
| 37 | `atomos-jinja::src/compiler/lexer.rs::an_identifier_may_begin_with_an_underscore_but_not_with_a_digit` | syntax (identifier grammar) | specification (Jinja grammar) | sound |
| 38 | `atomos-location::src/asking.rs::the_host_is_said_and_the_key_never` | equivalence partitioning (key / no key / unparsable URL) | specification | sound |
| 39 | `atomos-login::tests/session.rs::the_session_unit_of_the_person_is_started` | scenario | specification | sound |
| 40 | `atomos-manual-build::src/desktop/entry.rs::a_value_is_unescaped_as_the_specification_reads_it` | equivalence partitioning + boundary (trailing `\`) | specification | sound |
| 41 | `atomos-manual-build::src/manual/commands.rs::the_reference_of_the_real_grammar_misses_no_command_and_no_option` | differential (exhaustive against the grammar) | reference (clap grammar) | sound |
| 42 | `atomos-matching::src/pattern.rs::every_term_must_match_and_the_scores_add_up` | metamorphic | metamorphic relation (score additivity) | sound |
| 43 | `atomos-matching::src/scoring.rs::a_contained_term_is_its_best_occurrence_and_a_scattered_one_is_none` | differential + equivalence partitioning | reference (general path) + specification | sound |
| 44 | `atomos-modules::tests/networks.rs::kea_answers_only_where_the_ingress_program_protects` | equivalence partitioning (untagged, VLAN) | specification | sound |
| 45 | `atomos-modules::tests/networks.rs::the_names_of_leases_written_by_anybody_are_held_to_what_a_lease_may_be_named` | fault injection (hostile leases, one per refusal class) | specification (inline expected lists) | sound |
| 46 | `atomos-modules::tests/packages.rs::a_step_whose_packages_are_all_installed_asks_dpkg_that_none_is_half_installed` | equivalence partitioning (all installed) | specification (recorded argv) | sound |
| 47 | `atomos-modules::tests/time.rs::a_machine_asks_its_router_s_clock_first_over_nts_where_it_serves_one` | equivalence partitioning (clock / none) | specification | sound |
| 48 | `atomos-network-manager::tests/reconciler.rs::a_port_whose_bridge_is_not_there_waits_down_and_joins_it_down` | equivalence partitioning (conflict class, fake kernel) | specification | sound |
| 49 | `atomos-peer::tests/judged.rs::a_pidfd_handed_over_is_judged_as_a_socket_peer_is` | equivalence partitioning (allowed / not / unnamable) | specification | sound |
| 50 | `atomos-pgwire::src/body.rs::every_field_kind_is_read_back` | boundary value analysis (0xFFFF, i32::MIN) + round trip | round trip + specification | sound |
| 51 | `atomos-portal::src/gvariant.rs::a_string_ends_at_its_one_zero_byte` | equivalence partitioning + syntax | specification | sound |
| 52 | `atomos-syscall::src/time.rs::a_moment_of_the_clock_is_set_and_nanoseconds_out_of_range_refused` | boundary value analysis (invalid side only) | specification (man page) | weak oracle |
| 53 | `atomos-testd::src/answer.rs::the_zone_this_machine_is_in_is_asked_of_the_c_library` | equivalence partitioning (here / elsewhere) | reference (host `/etc/localtime`) | sound |
| 54 | `atomos-testd::tests/journal.rs::journal_cursor_prints_where_the_journal_ends_and_fails_where_it_cannot_say` | equivalence partitioning (3 classes) | specification | sound |
| 55 | `atomos-testkit::src/oracle.rs::a_layer_above_the_environment_is_one_more_lower_layer_of_the_same_overlay` | equivalence partitioning (one extra layer) | specification (literal script) | instance of a class |
| 56 | `atomos-text-editor-model::tests/modeline.rs::the_lines_handed_are_read_in_order_once_each` | boundary value analysis (index = count) + equivalence partitioning | specification | sound |
| 57 | `atomos-update::tests/brake.rs::every_publication_wants_four_eyes_where_several_administrators_are_trusted` | state transition (blocked, short, released) | specification | sound |
| 58 | `atomos-update::tests/program.rs::the_fetcher_fetches_what_it_is_asked_for_and_nothing_else` | equivalence partitioning (4 classes) | specification | sound |
| 59 | `atomos-varlink::tests/client.rs::a_service_upgraded_keeps_what_came_after_the_call` | boundary value analysis (bytes coalesced with the call) | specification | sound |
| 60 | `atomos-vault::tests/vault.rs::a_name_a_vault_cannot_hold_is_refused_when_it_is_put_in` | equivalence partitioning (invalid name) | specification | sound |

## 2. The tests that cite an incident

**The population**: every comment in test code that cites an incident
-- a date in brackets, `stage 3 at <commit>`, QA's finding -- 26 places:

```sh
{ grep -rnE '\((QA, )?20[0-9]{2}-[0-9]{2}-[0-9]{2}\)|stage 3 at [0-9a-f]{6,}|found (in|on) (the )?(laptop|stage|QA)|regression of|once failed|failed (once|in QA)' crates --include=*.rs \
    | grep -E '/tests/|mod tests|_test|#\[test'
  grep -rnE '\(20[0-9]{2}-[0-9]{2}-[0-9]{2}\)|stage 3 at [0-9a-f]{6,}' crates --include=*.rs | grep '/tests/'
} | sort -u
```

Read the same way, each with the test or helper it belongs to:

| Verdict | Places |
| --- | --- |
| sound test | 14 |
| instance of a class | 2 |
| a harness's or a fixture's comment, no test | 10 |
| oddly specific, tautological, redundant | 0 |

The two instances: `a_line_with_a_zero_byte_is_refused_as_the_fuzzer_found_it`,
whose rows keep the fuzzer's noise and accept either of two errors, where
a property inserting a zero byte into any line and expecting its number
would say the class; and the resolver's netlink test, which names two
units where every unit reading `/etc/unbound` is meant. In 14 of the 16
tests the comment states the rule first and cites the incident as its
evidence, which is what keeps a case from being taken for an incidental
one; the citation itself often leads nowhere -- a stage-3 commit hash is
no file of the repository -- and one incident is told in up to three
places. The fixture `REAL_INIT` waits a fixed second before it powers
off (§5d rule 44); the rule that no test writes into the checkout lives
in a helper's rustdoc alone.

## 3. Region against line coverage

```sh
CARGO_TARGET_DIR=target nice -n 19 cargo llvm-cov \
  -p atomos-crc -p atomos-yaml -p atomos-matching --summary-only
nice -n 19 cargo llvm-cov report --text
```

Every test of the three crates, property tests among them (the coverage
stage leaves those out, so the numbers are an upper bound for it):

| | Total | Not run | Covered |
| --- | --- | --- | --- |
| Regions | 4,250 | 16 | 99.62 % |
| Lines | 3,171 | 4 | 99.87 % |
| Functions | 376 | 0 | 100 % |
| Branches | -- | -- | not measured on stable |

The files whose lines are all covered and whose regions are not:
`atomos-matching/src/scoring.rs` (99.73 % of regions), `atomos-yaml`'s
`events/parser.rs` (99.27 %) and `events/scalar.rs` (99.72 %). Each region
not run is a `?` whose error no test takes: `best?` in the scoring, five
`emit(...)?` and `rest_of_line(...)?` in the parser, one
`ok_or_else(refuse)?` in the scalar reader.

A crate of two functions shows the two blind spots alone:

```rust
pub fn admitted(signed: bool, trusted: bool) -> bool {
    signed && trusted
}
pub fn folded(x: i32) -> i32 {
    if x > 0 { 1 } else { -1 }
}
// its one test: admitted(false, true) and folded(5)
```

Lines 100 %, regions 88.24 % (15 of 17): `trusted` is never evaluated,
and the `else` arm never taken.

## 4. AddressSanitizer on the stable toolchain

```sh
rustup target list --toolchain 1.100.1 | grep -E 'asan|tsan|msan'
rustup target add --toolchain 1.100.1 x86_64-unknown-linux-gnuasan
cargo run --target x86_64-unknown-linux-gnuasan   # a vector freed, then read
rustup target remove --toolchain 1.100.1 x86_64-unknown-linux-gnuasan
```

The toolchain lists `x86_64-unknown-linux-gnuasan`,
`x86_64-unknown-linux-gnumsan` and `x86_64-unknown-linux-gnutsan`. The
program, built for the first with no `-Z` flag and no `RUSTFLAGS`, ends
with:

```text
ERROR: AddressSanitizer: heap-use-after-free on address ...
SUMMARY: AddressSanitizer: heap-use-after-free .../core/src/ptr/mod.rs:2163:9 in core::ptr::read_volatile::<u8>
```

The other two were not run. MemorySanitizer needs every library a
program links built with it, and atomos links Debian's C libraries
(§3), so it would report what they initialise as uninitialised;
ThreadSanitizer misses what happens inside an uninstrumented library.

## 5. The absence checks

The owner, 2026-12-22, 05:29 CET (the coordinator's note says 13:58),
rejected checks of the kind "make sure X never comes back" (decision
0259, section 14; §7a rule 17). Every `check_` function of
`ci/legacy.sh` -- which the commit, contract, lint, deps, docs,
docbuild, coverage and unsafe stages call -- was read for what it holds,
and the tests' assertions that an output lacks something were counted
and sampled. One reader, independent of the framework's author, read
each check's body and the rule it cites; a second reviewer checked
twelve of the rule rows, the security and the historical ones against
`ci/legacy.sh`, `Cargo.toml`, `clippy.toml`, `deny.toml` and
`Cargo.lock`, and the author corrected what that review found.

The classes: **positive**, a required property or presence, or a table
matched to the tree; **security**, an absence that is the requirement
itself; **rule**, the absence of a project rule's violation, which a
construction could make impossible; **historical**, a guard against one
past incident or a former name; **mixed**, partly one and partly
another. A lint is **not enabled** when it is neither on by default nor
set in `Cargo.toml` or `clippy.toml`; clippy's pedantic group is denied
workspace-wide, its restriction group is not.

### The 101 checks of `ci/legacy.sh`

| Class | Count | Checks |
| --- | --- | --- |
| positive | 51 | `breaker_list`, `skips_allowed`, `host_tools`, `dropped_languages`, `block_commits`, `license_headers`, `desktop_conformance`, `shipped_languages`, `allow_comments`, `dependency_direction`, `build_sweep`, `test_programs`, `processor_target`, `test_levels`, `documented_schema_fields`, `field_kinds`, `expectation_coverage`, `test_names`, `long_files`, `module_docs`, `item_docs`, `temporary_exceptions`, `module_golden_cases`, `module_contract`, `side_by_side`, `readme`, `test_kinds`, `crate_table`, `core_paths`, `derive_order`, `import_groups`, `dependency_docs`, `manifests`, `licence_fence`, `adopted`, `fuzz_lock`, `links`, `cut_to_atomos`, `unique_ids`, `api_standard`, `database_standards`, `manual_style`, `manual`, `manual_in_a_browser`, `documented_transcripts`, `version_identity`, `revision_statement`, `documented_examples`, `test_steps`, `property_names`, `sockets_out_of_reach` |
| security | 6 | `cryptography_dependents`, `no_external_commands`, `gtk_macros`, `linked_from_debian`, `licence_boundary`, `published_or_adopted` |
| rule | 31 | below |
| mixed | 12 | below |
| historical | 1 | `stale_components` |

`dropped_languages` holds a positive rule of §9 and of the desktop
rulebook's R9.5 -- a commit that takes languages out of an app names
them -- and stays.

Outside the 101: the `secrets` stage is security; the `unsafe` stage is
mixed (every crate root's level positive, `unsafe` only in the listed
modules security); the one rule of `atomos_conformance::RULES`
(`programs.rs`: no program started outside `atomos_ci::process`) holds
the same property of §3 as `no_external_commands`, for the CI's own
crates, and is security like it; and `clippy.toml`'s seven
`disallowed-methods` (`temp_dir`, the `File::lock` family) are already
the construction §7a rule 17 asks: refused at compile time by resolved
path, beside the one component that offers the sanctioned way.

**Why the six security checks stay.** Each absence is the requirement:
one audited boundary chooses cryptography (`cryptography_dependents`); a
build runs no unpinned, unaudited host program (`no_external_commands`,
§3); no macro expands to `unsafe` that `forbid(unsafe_code)` lets
through (`gtk_macros`); every C library is Debian's shared object, so
Debian's security updates reach it (`linked_from_debian`); no Apache-2.0
crate links a GPL one (`licence_boundary`); no package is built from a
path outside the workspace (`published_or_adopted`). Four decide on the
resolved dependency graph (`cargo metadata`, cargo-deny), every crate
and feature at once. Two decide by scanning the source's text, and a
scan misses what it does not spell: `no_external_commands`, whose own
comment records a way round it, and the conformance rule beside it, a
parser of `syn` that rebuilds clippy's resolution. Both stay as
invariants, their scans replaced by `disallowed-types` and
`disallowed-methods` (`std::process::Command`, the `exec` and `fork`
families of libc, nix and atomos-syscall) with a reasoned `#[expect]`
at each granted module (M0.155).

**The rule checks, and the construction that would replace each.** The
table has 32 rows: `warnings_catalogue`'s is the rule part of a mixed
check.

| Check | Forbids | Construction | Its positive test |
| --- | --- | --- | --- |
| `anyhow` | `anyhow` outside atomos-cli | cargo-deny `wrappers` naming atomos-cli and the six `mdbook-*` crates that pull it in today; a crate without the dependency cannot name it | -- |
| `tracing_without_log` | `tracing`'s `log` feature | cargo-deny `[[bans.features]]` | -- |
| `one_colour_policy` | clap's colour feature in shipped programs | cargo-deny `[[bans.features]]` on the release graph | -- |
| `no_async` | `async` outside atomos-oci and the desktop's crates | cargo-deny bans every executor outside them, glib's `futures-executor` named as wrapped; an `async fn` without one is inert | -- |
| `no_unwrap` | `unwrap`/`expect` outside tests | clippy `unwrap_used`, `expect_used` with `allow-*-in-tests` (restriction, not enabled) | -- |
| `error_bindings` | a binding named `e` or `err` | clippy `disallowed-names` with those two (the lint is on by default; its list holds neither) | -- |
| `one_way_of_speaking` | `print!`/`eprint!` outside the output crates | clippy `print_stdout`, `print_stderr` (restriction, not enabled), `#[expect]` in the exempt crates | -- |
| `warnings_catalogue` (its rule part) | `warn!` outside the catalogue | `disallowed-macros` with `#[expect]` in atomos-output | every warning raised by its page's code (the positive part) |
| `test_modules` | a test outside the last `mod tests` | none: `tests_outside_test_module` fires on every test of an integration test, as the check's own note says | -- |
| `attributes` | `#[non_exhaustive]`, `#[macro_use]`, a bare `unreachable!` | `macro_use_imports` (pedantic, enabled) for `#[macro_use] extern crate` alone; the rest has no lint | -- |
| `modules_leave_the_record` | a module calling `take_*` on the tree's record | modules handed a view of the tree without the `take_*` methods, the engine keeping the owning type (they live in atomos-modulekit and are called from atomos-engine, so no visibility separates the two). *Amended 2026-12-25 (roadmap M0.266, the coordinator's decision 2):* one tree type, its record taken only through the `Record` that `Rootfs::recorded` begins a custody with, which the build holds; `Rootfs::recorded` refused in atomos-modules' product by the owner table, so a module that takes the record does not compile, and one that swaps its tree is refused at the step | the custody refused at the step (atomos-engine's `declared` tests) |
| `no_configuration_from_code` | reading the operator's file outside the CLI | a reader taking a type only the CLI constructs. *Amended 2026-12-25 (roadmap M0.266, the coordinator's decision 2):* the CLI depends on the build's crates, so no type of its own can be named below it; the configuration's readers are refused in the product of atomos-engine, atomos-modulekit and atomos-modules by the owner table instead | -- |
| `modules_resolve_nothing` | `std::fs` in atomos-modules beside `Sources` | modules handed `Sources` alone; a crate-local `clippy.toml` replaces the workspace's rather than adding to it, so `disallowed-methods` there repeats the seven entries. *Amended 2026-12-25 (roadmap M0.263):* a crate's own `clippy.toml` is refused (§7a rule 17), so the owner table's `product of` rows generate the crate's configuration, which the `clippy` stage's job `clippy/refusals` points Clippy at; a step reads only what it declared (`Sources::declared`) | a changed declared input changes the step's key; a source not declared is refused at the step |
| `cache_epoch` | a module's epoch not `epochs::of(ID)` | the method taken out of the `Module` trait (43 identical bodies); the engine asks `epochs::of` | a changed source changes the epoch |
| `test_durations` | a literal `Duration` as a test's timeout | the testkit's waits take only its `Timeout` | -- |
| `property_cases` | a bare `cases: n` | one testkit `cases(n, why)` | -- |
| `executables_written_apart` | a test writing and running its own executable | `atomos_testkit::executable::write` alone, `disallowed-methods` on `set_mode` in tests | -- |
| `released_ports` | a port bound, read and dropped | a testkit `Port` obtainable only from a bound socket | -- |
| `bounded_programs` | `Command::output`/`status`/`wait_with_output` in tests | `disallowed-methods` with `#[expect]` in `atomos_testkit::run` | -- |
| `one_hypervisor_command_line` | a QEMU option outside `atomos_qemu::machine` | `Machine` the only builder | the golden of `Machine::arguments` (exists) |
| `one_power_writer` | cpufreq and EPP files named outside atomos-power | at run time only atomos-power's unit may write them (`ReadWritePaths`) | atomos-power sets the governor; another service's write fails |
| `kit_inhibitor` | an inhibit outside the kit | `disallowed-methods` on GTK's `inhibit`, `#[expect]` in the kit | the kit's inhibitor holds and lets go on drop |
| `shared_helpers` | six "written once" rules | `say(Priority, ...)` with `disallowed-macros` on `eprint!`; the build record one type; `systemd::verify` in the testkit; the literal-duplication parts have none | per helper |
| `error_causes` | a message printing its own `source` | none | a property: `atomos_error::said` names each cause once |
| `error_impls` | a hand-written `impl Error` | none | as `error_causes` |
| `string_errors` | `Result<_, String>` in a library | none | a public-API snapshot |
| `error_names` | a type named `...Error` but `Error` | clippy `module_name_repetitions` in part (restriction, not enabled: not raised under pedantic on clippy 0.1.99, raised when named) | -- |
| `text_methods` | other names for an enum's word | one shared trait | -- |
| `identifier_words` | a list of abbreviations and spellings | none; the positive form is a dictionary of the words allowed | -- |
| `public_surfaces` | an item with two public paths | none by lint (`pub_use`, restriction, refuses every re-export); a public-API snapshot | -- |
| `test_helpers` | a helper defined in two test files | none; review | -- |
| `own_binaries` | `target/debug` named in a test | a testkit locator over `CARGO_BIN_EXE_*`; a path string cannot be refused | -- |

Of the 31, **23 have a construction** -- a lint or a disallowed list,
cargo-deny over the graph, a type or a narrower interface, a unit's
confinement -- whole or in part (`attributes`, `error_names` and
`shared_helpers` in part); **8 have none**, and a positive test or
review replaces them: `test_modules`, `error_causes`, `error_impls`,
`string_errors`, `identifier_words`, `public_surfaces`, `test_helpers`
and `own_binaries`.

**The mixed checks**, by part: `one_commit_message` (form positive; no
bidirectional characters security; no attribution to a tool a rule of
§9 on free text, which the stage alone reads), `language` (UTF-8
positive; bidirectional characters security; ASCII letters an allow-list,
a positive form already), `toolchain` (the pin positive; `#![feature]`
refused by stable rustc, E0554, as long as nothing sets
`RUSTC_BOOTSTRAP`, which decision 0259's Q-642 would admit for an
analysis toolchain alone), `hardening` (the baseline matched to its
table positive; no other unit writer a rule, for a typed `Unit` and its
one writer), `schema_words` (words positive; a list of refused words a
rule, for an allow-list of the glossary's words), `test_gates` (an
`#[ignore]`'s reason positive; scattered `cfg(feature` a rule, for
`required-features` per test target), `module_names` and `parser_names`
(the naming positive; the refused forms a rule, for one `Read` trait
whose every implementer has a fuzz target), `data_places` (where data
lives positive; no path into another crate's tree a rule, with no
construction while the workspace publishes nothing),
`uninterrupted_streams` (no TLS stack or proxy but atomos-https's
security; the timeout setters a rule, `disallowed-methods`),
`error_chains` (`said` a rule; a secret-bearing crate holding no foreign
cause that could echo it security) and `warnings_catalogue` (above).

**The historical one.** `stale_components` (§5c "What is removed stays
removed", roadmap M1.8; 157 allowances) holds former names out of every
file. Where a removal matters it is structural already: no module, no
dependency and no reader of the configuration takes the component. The
configuration reader's refusals of a removed key or spelling
(`schema::removed`, the warning catalogue's removed entries) are a
different thing and stay: a positive requirement of what the reader says
to an operator who writes a former spelling, naming the decision, as
the configuration principles ask.

### The tests' absence assertions

`(?:prop_)?assert!\(\s*!\s*[^;]{0,300}?\.contains\(` (ripgrep, multi-line,
PCRE2) matches 881 times in test code -- 659 under `tests/`, 220 in
test modules, 2 in the testkit -- beside about 4,970 positive
`contains` assertions; 1.7 % of all assertions. The fuzz targets' 14
are not counted: a target asserts an invariant over every input, never
a case. A seeded sample of 15 (`shuf -n 15 --random-source=<(yes)` over
the sorted matches):

| Class | Of 15 |
| --- | --- |
| the other half of a stated requirement: what an output holds only, or what a refusal leaves unchanged | 9 |
| a security invariant (no ambient capability; a passphrase not printed) | 2 |
| a positive property read through a set's non-membership (a flag, a descriptor) | 2 |
| no absence at all (`!ok && said.contains(..)`) | 2 |
| a past defect's symptom | 0 |

Text absences, the first two rows, are 11 of 15: about 646 of the 881
(Wilson's 95 % interval 423 to 785). A search of the comments above all
881 for the words of an incident found 7, two of them a past symptom
asserted: `atomos-modules/tests/hardening.rs`, a removed setting and
unit that "may not come back", and `atomos-config/tests/inputs.rs`, a
path without `/./` where equality with the canonical path is the
positive oracle. An uncommented one escapes that search, so 2 is a
lower bound.

### What it says

The rule checks, 31 and the rule parts of 12 more, are where the owner's
objection holds: each guards one spelling of a fault by a text scan, and
23 of the 31 have a construction that removes the whole class -- a lint,
cargo-deny, a type or a narrower interface. The tests are another
matter: their absence assertions are, on this sample, the other half of
a positive requirement, not hunts for a past symptom; the two that are
found are the first to convert. M0.155 converts the first and reads
every one of the second.

## Conclusion

- The suite does not, on this evidence, consist of incidental tests. What
  is missing is a method a reader can see and a gate can hold: no test
  names what it verifies, a quarter of the requirements are written in
  the code alone, about one test in fifteen has an oracle too weak, and a
  requirement can stand with no test at all -- the frame of decision
  0259.
- Region coverage sees what lines do not, at a small cost where it was
  measured: 7 regions in three crates beyond what their lines show, each
  an error path.
- AddressSanitizer is available without bending §2's letter; its use is
  the owner's question Q-642 of decision 0259.
- Of the 101 `check_` functions of `ci/legacy.sh`, 31 hold a project
  rule by an absence scan and 12 more in part; 23 of the 31 have a
  construction that makes the scan redundant. Six are security
  invariants and stay, two of them with their text scans replaced by
  compile-time refusals; one guards former names and goes (M0.155). The
  tests' absence assertions are, in the sample, the other half of
  positive requirements.
