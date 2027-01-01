// SPDX-License-Identifier: Apache-2.0

//! The breaker of REQ-PERM-293 in a confined program's probe (decision
//! 0139 as amended 2026-12-30): each mapping a program taken over would
//! make to run code it was handed -- asked by its word, as
//! `atomos_confinement::runnable::Asked` names it -- under the program's
//! own layers and, the control, under every layer of them but its filter,
//! held to how the kernel must answer. One table for every probe that says
//! its answer on its channel and is ended by the test, so that each
//! program's breaker names only its own probe and layers.

use atomos_syscall::process::ChildStatus;
use atomos_syscall_process::process::Signal;

atomos_error::error! {
    /// A mapping a probe was asked that it did not answer as the rule says.
    #[derive(Debug)]
    pub enum Error {
        /// What the probe said, and how it ended, asked `word` under `layers`.
        #[error("{word} under {layers}: said {said:?}, ended {ended:?}")]
        Unheld {
            /// The layers it was asked under.
            layers: String,
            /// The mapping's word.
            word: &'static str,
            /// What it said.
            said: Option<String>,
            /// How it ended.
            ended: ChildStatus,
        },
    }
}

/// Each mapping asked of a probe by `run`, given the layers and the
/// mapping's word, which answers what the probe said and how it ended:
/// under `own`, the program's own confinement, new memory mapped to be read
/// and written is mapped and the probe ended by the test, while a mapping
/// to be run ends it by `SIGSYS`, nothing said; under `unfiltered`, every
/// layer but the filter, the kernel makes it, and the test ends the probe.
/// Memory made runnable after it was mapped is refused by the filter too,
/// but asked of no probe until the owner grants `mprotect(2)` its place
/// (mpr-1).
///
/// # Errors
///
/// [`Error::Unheld`]: the first answer that is not the rule's.
pub fn refused(
    own: &str,
    unfiltered: &str,
    mut run: impl FnMut(&str, &str) -> (Option<String>, ChildStatus),
) -> Result<(), Error> {
    let by_the_test = ChildStatus::Killed(Signal::KILL);
    let by_its_filter = ChildStatus::Killed(Signal::SYS);
    for (layers, word, answer, ended) in [
        (own, "written", Some("mapped"), by_the_test),
        (own, "executable", None, by_its_filter),
        (unfiltered, "executable", Some("mapped"), by_the_test),
    ] {
        let (said, status) = run(layers, word);
        if said.as_deref() != answer || status != ended {
            return Err(Error::Unheld {
                layers: layers.to_owned(),
                word,
                said,
                ended: status,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_syscall::process::ChildStatus;
    use atomos_syscall_process::process::Signal;

    use super::refused;

    /// A probe that answers as the rule says, or, where `strayed` names
    /// the word, as a filter that let the mapping run would.
    fn probe(strayed: &'static str) -> impl FnMut(&str, &str) -> (Option<String>, ChildStatus) {
        move |layers: &str, word: &str| match (layers, word) {
            ("own", "written") => (Some("mapped".to_owned()), ChildStatus::Killed(Signal::KILL)),
            ("own", word) if word != strayed => (None, ChildStatus::Killed(Signal::SYS)),
            _ => (Some("mapped".to_owned()), ChildStatus::Killed(Signal::KILL)),
        }
    }

    /// Verifies: roadmap M12.123. Technique: decision-table. Oracle:
    /// specification.
    ///
    /// A probe that answers each mapping as the rule says passes; one whose
    /// filter let a runnable mapping be made is said by the first such
    /// word, its layers and how it ended; every word is asked under the
    /// program's own layers first.
    #[test]
    fn a_probe_is_held_to_the_kernel_s_answer_for_each_mapping() {
        assert!(refused("own", "unfiltered", probe("none")).is_ok());
        assert_eq!(
            refused("own", "unfiltered", probe("executable")).map_err(|error| error.to_string()),
            Err("executable under own: said Some(\"mapped\"), ended Killed(Signal(9))".to_owned())
        );
        let mut asked = Vec::new();
        let _ = refused("own", "unfiltered", |layers: &str, word: &str| {
            asked.push(format!("{layers} {word}"));
            probe("none")(layers, word)
        });
        assert_eq!(
            asked,
            ["own written", "own executable", "unfiltered executable"]
        );
    }
}
