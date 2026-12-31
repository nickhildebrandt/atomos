// SPDX-License-Identifier: Apache-2.0

//! The pinned corpora handed to the steps that read them (decision 0442;
//! REQ-PDF-247, roadmap M0.608): the tests over the network of a crate
//! whose tests take `atomos-corpora` read the files the tables pin offline
//! -- the public test collections and the PDF engine's corpus -- from the
//! host's store, laid once before the first of their steps
//! ([`crate::corpora`]), each such step in a network of its own. Ported
//! from `ci/legacy.sh`'s `network_steps` and `pdf_corpus_laid`.

use std::path::PathBuf;

use super::{Step, unjudged};
use crate::model::Tier;
use crate::programs::bound::Network;

/// The variable each program of a step that reads the pinned corpora is
/// told the laid store's place in ([`handed`]).
pub const CORPUS: &str = "ATOMOS_CORPORA";

/// Each step of `steps` on the machine's network yet to run whose crate is
/// one of `readers` -- whose tests read the pinned corpora
/// ([`crate::corpora`]) -- handed the store `lay` lays, laid once for
/// them all before the first and only where one runs: each of its
/// programs told the store's place in [`CORPUS`] and run in a network of
/// its own, so that a read past the laid store fails where it is made.
/// Where the store cannot be laid, each such step is refused, saying why
/// and the lay that says more, of the run's `tier`. A step skipped or
/// refused stays so.
pub fn handed(
    steps: &mut [Step],
    readers: &[String],
    tier: Tier,
    lay: &mut dyn FnMut() -> Result<PathBuf, String>,
) {
    let mut laid: Option<Result<PathBuf, String>> = None;
    for step in steps
        .iter_mut()
        .filter(|step| step.network == Network::Machine && unjudged(step))
    {
        let reads = step.programs.iter().any(|program| {
            program
                .package()
                .is_some_and(|package| readers.iter().any(|reader| reader == package))
        });
        if !reads {
            continue;
        }
        match laid.get_or_insert_with(&mut *lay) {
            Ok(store) => {
                let place = store.display().to_string();
                for program in &mut step.programs {
                    program.environment.insert(CORPUS.to_owned(), place.clone());
                }
                step.network = Network::Own;
            }
            Err(why) => {
                step.refused = Some(format!(
                    "{}: the pinned corpora they read could not be laid: {why}; run `cargo \
                     xtask setup corpora --tier {}` and read what it says",
                    step.name,
                    tier.word()
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{CORPUS, handed};
    use crate::model::Tier;
    use crate::programs::bound::Network;
    use crate::test_steps::Step;
    use crate::test_steps::tests::program;

    /// Verifies: REQ-PDF-247. Technique: equivalence partitioning -- a step
    /// over the network of a crate that reads the pinned corpora and one of
    /// a crate that does not, the store laid or not; a reader's step skipped
    /// for a host out of reach. Oracle: the suite's definition (CONTRIBUTING
    /// §5d rule 33; review corpuslaid 6) -- the corpus is laid once, and
    /// only for a reader's step that runs, which alone is told its place and
    /// runs in a network of its own; where it cannot be laid, the reader's
    /// step is refused by name, never run on the machine's network without
    /// its corpus.
    #[test]
    fn the_corpus_is_laid_once_for_the_steps_that_read_it() {
        let over_network = |package: &str| {
            Step::of(
                format!("{package}'s tests over the network"),
                "they ran no test",
                Network::Machine,
                vec![program(package, "test/net")],
            )
        };
        let readers = ["reads".to_owned(), "also".to_owned()];
        let mut steps = vec![
            Step::of(
                "L1-L2 tests".to_owned(),
                "",
                Network::Own,
                vec![program("reads", "lib/reads")],
            ),
            over_network("reads"),
            over_network("plain"),
            over_network("also"),
        ];
        let mut lays = 0;
        handed(&mut steps, &readers, Tier::Release, &mut || {
            lays += 1;
            Ok(Path::new("/store").to_owned())
        });
        assert_eq!(lays, 1, "laid once for both readers");
        let given: Vec<(Network, Option<&str>)> = steps
            .iter()
            .map(|step| {
                (
                    step.network,
                    step.programs[0].environment.get(CORPUS).map(String::as_str),
                )
            })
            .collect();
        assert_eq!(
            given,
            [
                (Network::Own, None),
                (Network::Own, Some("/store")),
                (Network::Machine, None),
                (Network::Own, Some("/store")),
            ]
        );
        let mut skipped = vec![over_network("reads")];
        skipped[0].skipped = Some("reads's tests over the network: two is not reachable".into());
        let mut lays = 0;
        handed(&mut skipped, &readers, Tier::Release, &mut || {
            lays += 1;
            Err("unused".to_owned())
        });
        assert_eq!(lays, 0, "no lay where no reader's step runs");
        assert_eq!(skipped[0].network, Network::Machine);
        let mut unlaid = vec![over_network("reads"), over_network("plain")];
        handed(&mut unlaid, &readers, Tier::Feature, &mut || {
            Err("the lay ended with 1".to_owned())
        });
        assert_eq!(
            unlaid[0].refused.as_deref(),
            Some(
                "reads's tests over the network: the pinned corpora they read could not be laid: \
                 the lay ended with 1; run `cargo xtask setup corpora --tier feature` and read \
                 what it says"
            )
        );
        assert_eq!(unlaid[1].refused, None);
        assert_eq!(unlaid[1].network, Network::Machine);
    }
}
