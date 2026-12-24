// SPDX-License-Identifier: Apache-2.0

//! What the daemon says of the time service's record (decision 0207): a
//! source's part in the clock, read with the record's own reader
//! ([`atomos_time_record`]) from its file -- not by a claim's script
//! through `awk`, which the image does not carry (archreview-r26 R26-6).

use atomos_error::said;
use atomos_time_record::{State, Status};

use crate::answer::{Answer, value};

/// The answer to `time-source-answers <name>`, or `None` where the claim is
/// of another kind.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    let ("time-source-answers", [name]) = (kind, fields) else {
        return None;
    };
    let record = std::fs::read_to_string(atomos_time_record::FILE);
    Some(answered(name, record.map_err(|error| said(&error))))
}

/// Whether the record, as `record` holds it, lists `name` answering: the
/// record said where it does not, which says why.
fn answered(name: &str, record: Result<String, String>) -> Answer {
    let text = match record {
        Ok(text) => text,
        Err(why) => {
            return Answer::Failed(format!(
                "no status of the time service: {} cannot be read: {why}",
                atomos_time_record::FILE
            ));
        }
    };
    let status = match Status::read(&text) {
        Ok(status) => status,
        Err(error) => {
            return Answer::Failed(format!(
                "the time service's record is none: {}",
                said(&error)
            ));
        }
    };
    let listed = status.sources.iter().find(|source| source.name == name);
    match listed.map(|source| source.state) {
        Some(state @ (State::Agreeing | State::Outvoted | State::Unsynchronised)) => {
            Answer::Ok(value(format!("{name} {}", state.word())))
        }
        Some(State::Unreached) | None => Answer::Failed(format!(
            "{name} is not answering, as the time service's record says: {}",
            status.written().trim_end().replace('\n', "; ")
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::{about, answered};
    use crate::answer::Answer;

    /// A record as the time service writes it, with `source` its one source.
    fn record(source: &str) -> String {
        // The record's own example (atomos_time_record), its sources this.
        format!(
            "# atomos-time status (decision 0207)\nsynchronised yes\noffset -123456\n\
             uncertainty 456789\nquorum 2\nstratum 2\nreference c0000201\n\
             root-delay 12000000\nroot-dispersion 3000000\nupdated 1766400000123456789\n\
             leap none\ntrusted 1766400000123456789 42000000000\njumped no\n{source}\n"
        )
    }

    #[test]
    fn a_source_answers_where_the_record_lists_it_by_its_whole_name_in_an_answering_state() {
        // Technique: equivalence partitioning of the record's states, and
        // boundary values of the name. Oracle: decision 0207's record,
        // atomos_time_record's `State`.
        for state in [
            "agreeing 12000 300000",
            "outvoted 12000 300000",
            "unsynchronised - -",
        ] {
            let listed = record(&format!("source gw.home.arpa - {state}"));
            assert_eq!(answered("gw.home.arpa", Ok(listed)).word(), "ok", "{state}");
        }
        let silent = record("source gw.home.arpa - unreached - - no answer");
        let Answer::Failed(why) = answered("gw.home.arpa", Ok(silent)) else {
            panic!("an unreached source fails");
        };
        assert!(why.starts_with("gw.home.arpa is not answering"), "{why}");
        assert!(
            why.contains("source gw.home.arpa - unreached - - no answer"),
            "{why}"
        );
        // Another source's line is not its, nor one whose name differs where
        // a pattern's dot would match anything.
        for other in ["gw2.home.arpa", "gwXhome.arpa"] {
            let listed = record(&format!("source {other} - agreeing 12000 300000"));
            assert_eq!(
                answered("gw.home.arpa", Ok(listed)).word(),
                "failed",
                "{other}"
            );
        }
    }

    #[test]
    fn no_record_or_none_that_reads_fails_with_why() {
        let Answer::Failed(why) = answered("x", Err("gone".to_owned())) else {
            panic!("no record fails");
        };
        assert_eq!(
            why,
            "no status of the time service: /run/atomos-time/status cannot be read: gone"
        );
        let Answer::Failed(why) = answered("x", Ok("synchronised perhaps\n".to_owned())) else {
            panic!("a malformed record fails");
        };
        assert!(
            why.starts_with("the time service's record is none: "),
            "{why}"
        );
        assert!(about("file-equals", &["a", "b"]).is_none());
        // Asked of the machine the test runs on, which runs no time service
        // of atomos's that lists this name.
        assert_eq!(
            about("time-source-answers", &["atomos-nowhere.invalid"])
                .expect("judged")
                .word(),
            "failed"
        );
    }
}
