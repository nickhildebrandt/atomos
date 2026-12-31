// SPDX-License-Identifier: Apache-2.0

//! The texts a fixture's repository is given that are made rather than
//! written out: the register of technology choices, the table of budgets
//! and the escape ledger, which it writes into the fixture.

/// The register of technology choices in `docs/planning/performance.md`
/// (C-TECHNOLOGY-1): a row for each of its layers, chosen by the fixture's
/// settled question, looked at on `day`.
pub(super) fn register(day: &str) -> String {
    let mut rows = String::new();
    for layer in [
        "Kernel interfaces",
        "Storage and compression",
        "TLS and HTTP",
        "Network",
        "Journal and logs",
        "Image format and updates",
        "Start of the machine",
        "Build",
        "Test",
        "Databases",
        "Rendering",
        "Input",
        "Codecs",
        "Power",
    ] {
        rows.push_str("| ");
        rows.push_str(layer);
        rows.push_str(" | the fixture's | Q-1 | another | none | ");
        rows.push_str(day);
        rows.push_str(" |\n");
    }
    format!(
        "# Performance\n\n## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives \
         compared | Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
         {rows}"
    )
}

/// The table of budgets of a fixture, its one row stage 1's bound of
/// `seconds` of the processor: its instrument the fixture's program, its
/// breaker the one test a conformant fixture holds (`CONFORMANT`, the test's).
pub(super) fn budgets(seconds: &str) -> String {
    format!(
        "# kind: data\n# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\t\
         instrument\tmeasurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n\
         stage-one\tprocessor time of the commit tier\tprocessor-seconds\tstage:commit\t\
         cpu-gate\t<= {seconds}\tthe fixture's\tcrates/atomos-xtask/src/main.rs::main\t0220\t\
         STD-BUILD-09\tcrates/atomos-modules/tests/golden.rs::each_module_writes_its_cases\t\
         the fixture's\n"
    )
}

/// The escape ledger of no entry, written into `fixture`: in the words of
/// a fault as the passer of C-ESCAPES-1 writes them (\u{a7}7a rule 14),
/// its table of entries with its header alone; rule 13's keys, its
/// impacts, are the deps fixture's CONTRIBUTING's.
pub(super) fn ledger(fixture: &super::Fixture) {
    let columns = atomos_conformance::escapes::ENTRIES;
    let words = atomos_conformance::RULES
        .iter()
        .filter(|rule| rule.id == "C-ESCAPES-1")
        .flat_map(|rule| rule.passers)
        .flat_map(|case| case.files)
        .find(|(path, _)| *path == atomos_conformance::escapes::LEDGER)
        .map_or("", |(_, text)| text);
    fixture.write(
        atomos_conformance::escapes::LEDGER,
        &format!(
            "{words}\n| {} |\n|{}\n",
            columns.join(" | "),
            " --- |".repeat(columns.len())
        ),
    );
}
