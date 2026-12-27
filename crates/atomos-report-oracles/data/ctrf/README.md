# CTRF 0.4.0's own example documents

The oracle of the CTRF report and the CTRF Stream events `atomos test`
writes (decision 0277 §6): the example documents of the Common Test Report
Format's repository at the tag `v0.4.0` (tag object
`fb02354f2956b013ce412a2b620f60685a631abe`), `examples/` and
`examples/stream/`, unchanged and pinned by `SHA256SUMS`. The conformance
checks of `atomos-report-oracles` (`src/ctrf.rs`, `src/stream.rs`) are
written from the specification's normative schema (`spec/ctrf.md`
Appendix A, `spec/ctrf-stream.md` Appendix A) and are themselves held to
these documents: each is the specification's own verdict of a valid document
(`stream/interrupted.jsonl` a valid, incomplete stream).

The files are CTRF's, under the MIT License in `LICENSE`.
