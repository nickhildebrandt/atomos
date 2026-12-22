# Specification: the CI

The requirements of atomos's CI -- its driver (`atomos-ci`, decision 0200)
and the stages it runs -- each once, with a stable identifier that is never
reused (decision 0259, proposed: the test strategy's specification, a page
per area). A test names the requirement it verifies in the first line of
its doc comment, as `Verifies: REQ-CI-<n>`. A check of the CI lets a gate
pass that should fail where it fails, so its integrity level is critical
(decision 0259, section 6).

| Id | Requirement | Source | Status | Characteristic | Integrity | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-CI-8 | Stages 2 and 3 shall run every crate's doc tests, `compile_fail` blocks included, as a job of the CI driver (`cargo test --locked --doc --workspace`), and shall fail where one fails. | The owner's test kinds (2026-12-06); CONTRIBUTING §7, §10; decision 0144; decision 0059, amended 2026-12-22 (the whole workspace in stage 2); archreview-r6 R-2 | In force | Maintainability: testability | Critical | Tests: `each_compile_fail_block_fails_the_job_once_its_type_is_send` (atomos-ci, `tests/doctests.rs`), `stages_2_and_3_run_the_doc_tests_and_replay_the_corpora` (atomos-ci) |
| REQ-CI-9 | Stages 2 and 3 shall build every fuzz target with the fuzz workspace's own lock held and run it once over every input its committed corpus holds; where a target crashes on an input, the replay shall fail, naming the input and how to run it again. | CONTRIBUTING §7; decision 0059, amended 2026-12-22 (every committed input, the seeds too); archreview-r6 R-2 | In force | Reliability: faultlessness | Critical | Tests: `every_target_built_and_every_committed_input_passing_passes`, `an_input_that_crashes_its_target_fails_the_job_naming_it`, `a_target_the_manifest_does_not_build_and_a_stale_lock_fail_the_build` (atomos-ci, `tests/replay.rs`); `each_way_a_target_ends_is_its_own_verdict`, `the_last_words_are_the_panic_or_the_last_line`, `a_finding_says_what_failed_and_how_to_run_it_again` (atomos-ci) |
| REQ-CI-10 | When a fuzz target runs past 20 s of the processor, 120 s of the clock or 4 GiB of address space on an input, the replay shall end it and fail, and shall run that target on none of its later inputs, saying how many. | CONTRIBUTING §7; decision 0059; stage2kinds review, finding 2 (2026-12-22) | In force | Performance efficiency: time behaviour | Critical | Tests: `an_input_past_a_bound_of_the_processor_the_clock_or_the_memory_fails` (atomos-ci, `tests/replay.rs`); `each_way_a_target_ends_is_its_own_verdict`, `a_finding_says_what_failed_and_how_to_run_it_again` (atomos-ci) |
| REQ-CI-11 | Every fuzz target shall have a committed corpus and every corpus shall be a target's; where one does not, or the index holds no target or cannot be read, the replay shall fail, saying which. | CONTRIBUTING §7 | In force | Functional suitability: completeness | Critical | Tests: `a_target_without_a_corpus_and_a_corpus_without_a_target_fail_the_job`, `no_target_and_no_index_fail_saying_why` (atomos-ci, `tests/replay.rs`); `targets_and_corpora_pair_by_name`, `a_finding_says_what_failed_and_how_to_run_it_again` (atomos-ci) |
| REQ-CI-12 | When a job of the CI driver is asked to end, it shall end every program it started, with its process group, and shall be cancelled. | Decision 0200 | In force | Reliability: fault tolerance | Major | Tests: `a_program_of_a_job_asked_to_end_is_ended_with_its_group` (atomos-ci); `a_replay_asked_to_end_is_cancelled`, `a_run_replays_in_the_driver_and_another_job_s_failure_ends_the_replay` (atomos-ci, `tests/replay.rs`) |
| REQ-CI-13 | Every program a job of the CI driver starts shall run within a bound, and where the job cannot start one, it shall fail, naming it. | CONTRIBUTING §10; decision 0200 | In force | Reliability: fault tolerance | Major | Test: `a_build_past_its_bound_and_a_program_not_found_fail_saying_why` (atomos-ci, `tests/replay.rs`) |
| REQ-CI-14 | `docs/ci.md` shall show the stages and their tiers as the CI driver lists them (`cargo xtask ci --list`). | CONTRIBUTING §8 | In force | Maintainability: analysability | Minor | Test: `the_page_shows_the_stages_as_the_driver_lists_them` (atomos-ci, `tests/plan.rs`) |

REQ-CI-1 to REQ-CI-7 are claimed by the block cirust4, whose rows join this
page where it lands.
