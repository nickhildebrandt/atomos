// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-shell`: `js/ui/search.js`; ported to Rust without a screen, every provider
//! kept by its name and its path.
//!
//! The overview's search over its providers (decision 0262, point 6): what
//! each search provider is asked as the person types, which answers are
//! taken, and where each provider's section stands -- the state a view
//! keeps beside its list of sections, every provider kept by its name and
//! its path ([`Provider`]), so that one app's two providers, Files'
//! results and its commands (decision 0262 as amended on 2026-12-26), are
//! two sections.
//!
//! A text typed begins a query ([`Search::begin`]). Each provider is asked
//! its question ([`Search::question`]): within its last results where the
//! terms narrow its last terms, as gnome-shell's `_isSubSearch` decides,
//! else afresh. Its answer is taken only while its query is the one shown
//! ([`Search::answered`]) -- a provider's own work cannot be cancelled over
//! the bus, so an answer to a text typed over is passed over as it comes --
//! and its section goes to its provider's place among those shown
//! ([`Search::place`]). Return opens the default result: the first app
//! found, else the first result of the first section shown
//! ([`Search::default_result`]).
//!
//! ```
//! use atomos_shell_model::provided::{Kind, Provider};
//! use atomos_shell_model::search::{DefaultResult, Question, Search};
//!
//! let files = Provider::of(Kind::Search, "de.ts13.atomos.Files", "/de/ts13/atomos/Files");
//! let mut search = Search::default();
//! let query = search.begin("rep");
//! assert_eq!(search.question(&files, &query), Question::Initial { terms: vec!["rep".to_owned()] });
//! let shown = search.answered(&query, &files, vec!["file:///home/ada/report.odt".to_owned()]);
//! assert_eq!(shown.map(|shown| shown.len()), Some(1));
//! assert_eq!(search.place(&query, &files, std::slice::from_ref(&files)), Some(0));
//! assert_eq!(search.default_result(false), Some(DefaultResult::First(files.clone())));
//! let narrower = search.begin("repo");
//! assert_eq!(
//!     search.question(&files, &narrower),
//!     Question::Within {
//!         results: vec!["file:///home/ada/report.odt".to_owned()],
//!         terms: vec!["repo".to_owned()],
//!     }
//! );
//! ```

use std::collections::BTreeMap;

use crate::provided::{self, Provider, SHOWN};

/// The overview's search: the query shown, what each provider answered
/// last, and the providers whose sections are shown, in the order shown.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Search {
    /// The query shown, by its number: an answer of another is passed
    /// over.
    generation: u64,
    /// What each provider was asked last, and answered.
    asked: BTreeMap<Provider, Asked>,
    /// The providers whose sections are shown, in the order shown.
    shown: Vec<Provider>,
}

/// What a provider was asked last, and answered.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    /// The terms.
    terms: Vec<String>,
    /// The identifiers it answered, as the shell keeps them
    /// ([`provided::results`]).
    results: Vec<String>,
}

/// The search of one text: its terms, and its number among the texts
/// searched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// Its number.
    generation: u64,
    /// The terms of its text ([`provided::terms`]).
    terms: Vec<String>,
}

impl Query {
    /// The terms of its text: none for a text of white space alone, which
    /// asks no provider.
    #[must_use]
    pub fn terms(&self) -> &[String] {
        &self.terms
    }
}

/// What a provider is asked for a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    /// `GetInitialResultSet`: the results of the terms.
    Initial {
        /// The terms.
        terms: Vec<String>,
    },
    /// `GetSubsearchResultSet`: the results of the terms among those the
    /// provider answered last.
    Within {
        /// What it answered last.
        results: Vec<String>,
        /// The terms.
        terms: Vec<String>,
    },
}

impl Search {
    /// Begins the search of `text`: the sections shown go, and what the
    /// providers answered last is forgotten where the text holds no term.
    pub fn begin(&mut self, text: &str) -> Query {
        self.generation = self.generation.wrapping_add(1);
        self.shown.clear();
        let terms = provided::terms(text);
        if terms.is_empty() {
            self.asked.clear();
        }
        Query {
            generation: self.generation,
            terms,
        }
    }

    /// Whether `query` is the one shown.
    #[must_use]
    pub fn is_current(&self, query: &Query) -> bool {
        query.generation == self.generation
    }

    /// What `provider` is asked for `query`: within what it answered last
    /// where the terms narrow the terms it answered
    /// ([`provided::narrows`]), else the terms afresh.
    #[must_use]
    pub fn question(&self, provider: &Provider, query: &Query) -> Question {
        match self.asked.get(provider) {
            Some(asked) if provided::narrows(&asked.terms, &query.terms) => Question::Within {
                results: asked.results.clone(),
                terms: query.terms.clone(),
            },
            _ => Question::Initial {
                terms: query.terms.clone(),
            },
        }
    }

    /// `identifiers`, `provider`'s answer to `query`: kept as what it
    /// answered last, bounded ([`provided::results`]), and the first
    /// [`SHOWN`] of them, which its section describes -- none where
    /// `query` is no longer shown, and its answer is passed over.
    pub fn answered(
        &mut self,
        query: &Query,
        provider: &Provider,
        identifiers: Vec<String>,
    ) -> Option<Vec<String>> {
        if !self.is_current(query) {
            return None;
        }
        let results = provided::results(identifiers);
        let shown = results.iter().take(SHOWN).cloned().collect();
        self.asked.insert(
            provider.clone(),
            Asked {
                terms: query.terms.clone(),
                results,
            },
        );
        Some(shown)
    }

    /// The place among the sections shown of `provider`'s section of
    /// `query`, as `order` ranks the providers -- after those before it in
    /// `order`, a provider `order` does not hold before every one -- and the
    /// section counted as shown there; none where `query` is no longer
    /// shown.
    pub fn place(
        &mut self,
        query: &Query,
        provider: &Provider,
        order: &[Provider],
    ) -> Option<usize> {
        if !self.is_current(query) {
            return None;
        }
        let rank = |provider: &Provider| order.iter().position(|ranked| ranked == provider);
        let at = self
            .shown
            .iter()
            .take_while(|shown| rank(shown) < rank(provider))
            .count();
        self.shown.insert(at, provider.clone());
        Some(at)
    }

    /// The provider of the section shown at `index`.
    #[must_use]
    pub fn shown(&self, index: usize) -> Option<&Provider> {
        self.shown.get(index)
    }

    /// The default result, the one Return opens and the overview marks,
    /// `apps_found` whether the search found an app: the apps' first,
    /// else the first result of the first section shown -- of whatever
    /// provider --, none where nothing is shown (gnome-shell's
    /// `SearchResultsView._maybeSetInitialSelection` and `activateDefault`,
    /// `js/ui/search.js`, 51.2).
    #[must_use]
    pub fn default_result(&self, apps_found: bool) -> Option<DefaultResult> {
        if apps_found {
            return Some(DefaultResult::App);
        }
        self.shown.first().cloned().map(DefaultResult::First)
    }
}

/// The result Return opens in the overview's search ([`Search::default_result`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefaultResult {
    /// The first app found.
    App,
    /// The first result of this provider's section, the first shown.
    First(Provider),
}

#[cfg(test)]
mod tests {
    use super::{DefaultResult, Question, Search};
    use crate::provided::{Kind, Provider, RESULT_ID_BYTES, RESULTS, SHOWN};

    fn files() -> Provider {
        Provider::of(
            Kind::Search,
            "de.ts13.atomos.Files",
            "/de/ts13/atomos/Files",
        )
    }

    fn commands() -> Provider {
        Provider::of(
            Kind::Commands,
            "de.ts13.atomos.Files",
            "/de/ts13/atomos/Files",
        )
    }

    fn weather() -> Provider {
        Provider::of(
            Kind::Search,
            "de.ts13.atomos.Weather",
            "/de/ts13/atomos/Weather",
        )
    }

    fn identifiers(count: usize) -> Vec<String> {
        (0..count).map(|index| format!("r{index}")).collect()
    }

    /// Verifies: R21.6. Technique: state transition (asked, narrowed,
    /// widened, emptied). Oracle: specification (decision 0262 point 6,
    /// gnome-shell's `_isSubSearch`).
    #[test]
    fn a_narrower_text_is_asked_within_the_last_results_of_its_own_provider() {
        let mut search = Search::default();
        let query = search.begin("re");
        assert_eq!(
            search.question(&files(), &query),
            Question::Initial {
                terms: vec!["re".to_owned()]
            }
        );
        assert_eq!(
            search.answered(&query, &files(), identifiers(2)),
            Some(identifiers(2))
        );
        let narrower = search.begin("rep");
        assert_eq!(
            search.question(&files(), &narrower),
            Question::Within {
                results: identifiers(2),
                terms: vec!["rep".to_owned()]
            }
        );
        // The commands of the same app are a provider of their own: never
        // asked within the results of its search.
        assert_eq!(
            search.question(&commands(), &narrower),
            Question::Initial {
                terms: vec!["rep".to_owned()]
            }
        );
        // A text that is no narrowing asks afresh.
        let other = search.begin("rap");
        assert_eq!(
            search.question(&files(), &other),
            Question::Initial {
                terms: vec!["rap".to_owned()]
            }
        );
        // A text of no term asks nobody, and forgets what was answered.
        let empty = search.begin("  ");
        assert_eq!(empty.terms(), [] as [String; 0]);
        let again = search.begin("rep");
        assert_eq!(
            search.question(&files(), &again),
            Question::Initial {
                terms: vec!["rep".to_owned()]
            }
        );
    }

    /// Verifies: R21.6. Technique: state transition (an answer of the
    /// query shown, and of one typed over). Oracle: specification
    /// (decision 0262 point 6: answers to a query typed over are dropped).
    #[test]
    fn an_answer_to_a_text_typed_over_is_passed_over_and_kept_nowhere() {
        let mut search = Search::default();
        let first = search.begin("re");
        let second = search.begin("rep");
        assert!(!search.is_current(&first));
        assert!(search.is_current(&second));
        assert_eq!(search.answered(&first, &files(), identifiers(1)), None);
        assert_eq!(search.place(&first, &files(), &[files()]), None);
        assert_eq!(search.shown(0), None);
        // Nothing of the passed-over answer is asked within.
        let third = search.begin("repo");
        assert_eq!(
            search.question(&files(), &third),
            Question::Initial {
                terms: vec!["repo".to_owned()]
            }
        );
    }

    /// Verifies: R21.6. Technique: boundary values (none, the shown
    /// count, the read count, an empty and a long identifier). Oracle:
    /// specification (`provided::results`, `SHOWN`).
    #[test]
    fn an_answer_is_kept_within_its_bounds_and_its_first_five_are_shown() {
        let mut search = Search::default();
        let query = search.begin("a");
        assert_eq!(
            search.answered(&query, &files(), Vec::new()),
            Some(Vec::new())
        );
        let mut many = identifiers(RESULTS + 3);
        many.insert(1, String::new());
        many.insert(2, "x".repeat(RESULT_ID_BYTES + 1));
        let shown = search.answered(&query, &weather(), many);
        assert_eq!(shown, Some(identifiers(SHOWN)));
        let narrower = search.begin("ab");
        assert_eq!(
            search.question(&weather(), &narrower),
            Question::Within {
                results: identifiers(RESULTS),
                terms: vec!["ab".to_owned()]
            }
        );
    }

    /// Verifies: R21.6. Technique: scenario (sections answering in any
    /// order). Oracle: specification (decision 0262 point 6: each section
    /// shown as it answers, in its provider's place).
    #[test]
    fn a_section_answering_last_takes_its_provider_s_place() {
        let order = [commands(), files(), weather()];
        let mut search = Search::default();
        let query = search.begin("a");
        assert_eq!(search.place(&query, &weather(), &order), Some(0));
        assert_eq!(search.place(&query, &commands(), &order), Some(0));
        assert_eq!(search.place(&query, &files(), &order), Some(1));
        let shown: Vec<Option<&Provider>> = (0..4).map(|index| search.shown(index)).collect();
        assert_eq!(
            shown,
            [Some(&commands()), Some(&files()), Some(&weather()), None]
        );
        // A provider the order does not hold goes before every one.
        let stranger = Provider::of(
            Kind::Search,
            "org.example.Stranger",
            "/org/example/Stranger",
        );
        assert_eq!(search.place(&query, &stranger, &order), Some(0));
        // A new text shows nothing until its providers answer.
        search.begin("b");
        assert_eq!(search.shown(0), None);
    }

    /// Verifies: R21.7, M22.786. Technique: equivalence partitioning (an app found
    /// or none, by the sections shown: none, one, several, and a new text
    /// begun). Oracle: specification (docs/desktop/rules.md, "Return opens
    /// what is marked first, of whatever kind"; gnome-shell's
    /// `_maybeSetInitialSelection`).
    #[test]
    fn return_opens_the_first_app_else_the_first_result_of_the_first_section_shown() {
        let order = [commands(), files(), weather()];
        let mut search = Search::default();
        let query = search.begin("no");
        // Nothing shown: an app found is the default, else nothing is.
        assert_eq!(search.default_result(true), Some(DefaultResult::App));
        assert_eq!(search.default_result(false), None);
        // A provider's section alone.
        assert_eq!(search.place(&query, &weather(), &order), Some(0));
        assert_eq!(
            search.default_result(false),
            Some(DefaultResult::First(weather()))
        );
        assert_eq!(search.default_result(true), Some(DefaultResult::App));
        // A section answering later that goes first takes the default.
        assert_eq!(search.place(&query, &files(), &order), Some(0));
        assert_eq!(
            search.default_result(false),
            Some(DefaultResult::First(files()))
        );
        // A new text shows nothing until its providers answer.
        search.begin("nor");
        assert_eq!(search.default_result(false), None);
    }

    /// The providers the property draws from: the first three in the order
    /// it ranks them by, the fourth not in it.
    fn drawn(index: usize) -> Provider {
        Provider::of(
            Kind::Search,
            &format!("org.example.App{index}"),
            &format!("/org/example/App{index}"),
        )
    }

    /// A step of the search the property takes.
    #[derive(Debug, Clone)]
    enum Step {
        /// A new text typed.
        Begin,
        /// The provider [`drawn`] by its number answers the text shown, or,
        /// `stale`, one typed over.
        Placed { provider: usize, stale: bool },
    }

    fn step() -> impl proptest::strategy::Strategy<Value = Step> {
        use proptest::prelude::{Just, Strategy, any, prop_oneof};
        prop_oneof![
            Just(Step::Begin),
            (0usize..4, any::<bool>())
                .prop_map(|(provider, stale)| Step::Placed { provider, stale }),
        ]
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R21.7, M22.786. Technique: property (random sequences
        /// of texts and answers). Oracle: a reference model of the
        /// sections shown.
        ///
        /// Whatever order texts are typed and providers answer in, the
        /// default result where no app was found is the first result of
        /// the first section shown -- the section of the provider ranked
        /// first among those that answered the text shown, one the order
        /// does not hold before every one, the last to answer first among
        /// equals --, none where none answered it; where an app was found,
        /// the app.
        #[test]
        fn the_default_is_the_first_result_of_the_first_section_shown(
            steps in proptest::collection::vec(step(), 0..24),
        ) {
            let order = [drawn(0), drawn(1), drawn(2)];
            let rank = |index: usize| order.iter().position(|ranked| *ranked == drawn(index));
            let mut search = Search::default();
            let mut stale = search.begin("");
            let mut query = search.begin("a");
            // The providers that answered the text shown, the last last.
            let mut answered: Vec<usize> = Vec::new();
            for step in steps {
                match step {
                    Step::Begin => {
                        stale = query;
                        query = search.begin("a");
                        answered.clear();
                    }
                    Step::Placed { provider, stale: true } => {
                        proptest::prop_assert_eq!(
                            search.place(&stale, &drawn(provider), &order),
                            None
                        );
                    }
                    Step::Placed { provider, stale: false } => {
                        search.place(&query, &drawn(provider), &order);
                        answered.push(provider);
                    }
                }
                let first = answered
                    .iter()
                    .enumerate()
                    .min_by_key(|(at, provider)| (rank(**provider), std::cmp::Reverse(*at)))
                    .map(|(_, provider)| DefaultResult::First(drawn(*provider)));
                proptest::prop_assert_eq!(search.default_result(false), first);
                proptest::prop_assert_eq!(search.default_result(true), Some(DefaultResult::App));
            }
        }
    }
}
