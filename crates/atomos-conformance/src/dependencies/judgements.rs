// SPDX-License-Identifier: Apache-2.0

//! The judgements of `ci/dependencies.tsv`: for each direct dependency,
//! what a person decided of it -- the version judged, the decision records
//! that decide it, the four fields of a decision's paragraph (what it does,
//! why this one, the alternative, what dropping it costs), its maintainers'
//! health, the pain it gives and what to do.
//!
//! The list is read by the lists' reader ([`atomos_tsv::list`]), its
//! header held to the columns read here: a row out of its declaration's
//! form is C-LISTS-1's finding and no row here. What only this list asks
//! of a row -- a pain of one to five, a recommendation of the four, the
//! records it cites -- is read here.

use std::collections::BTreeSet;
use std::fmt;

use atomos_roadmap::is_id as is_row;
use atomos_tsv::list;

/// The list.
pub(super) const LIST: &str = "ci/dependencies.tsv";

/// The list's columns, the ones this module reads, as its header declares
/// them: read by the lists' reader, for a judgement no record in force
/// decides yet is a debt and carries a debt's columns (C-LISTS-1).
const COLUMNS: [&str; 10] = [
    "crate",
    "judged",
    "decision",
    "what",
    "alternative",
    "cost",
    "health",
    "pain",
    "recommendation",
    "why",
];

/// The list's declaration of its columns, [`COLUMNS`] as its header line
/// writes them: what a list that declares others is told to write.
pub(super) const DECLARED: &str = "# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy";

/// Whether the list `text` declares the columns this module reads.
pub(super) fn declares(text: &str) -> bool {
    list::declaration(text, &COLUMNS).is_ok()
}

/// The crate each row of the list `text` names, by its first column -- a
/// row out of its declaration's form too, which C-LISTS-1 says: a crate
/// whose row is malformed has a row, and the malformed row is the one
/// cause.
pub(super) fn named(text: &str) -> BTreeSet<&str> {
    lines(text)
        .filter_map(|line| line.split('\t').next())
        .collect()
}

/// The lines of the list `text` that are rows, in their form or out of it:
/// neither empty nor a comment.
pub(super) fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// What to do with a dependency: the four a judgement may say. To remove
/// one is no recommendation: a dependency judged removable is removed in
/// the change that judges it so, never left standing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Recommendation {
    /// Keep it as it is.
    Keep,
    /// Keep it, and look at it again: its health or its pain asks so.
    Watch,
    /// Move it to a newer version, by the roadmap's row named.
    Update(String),
    /// Replace it -- by code of atomos's own or by another crate -- by the
    /// roadmap's row named.
    Replace(String),
}

impl fmt::Display for Recommendation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keep => formatter.write_str("keep"),
            Self::Watch => formatter.write_str("watch"),
            Self::Update(row) => write!(formatter, "update ({row})"),
            Self::Replace(row) => write!(formatter, "replace ({row})"),
        }
    }
}

atomos_error::error! {
    /// Why a recommendation does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum Unrecommended {
        /// A dependency judged to go, left standing.
        #[error(
            "is judged `remove` and still stands: a dependency judged removable is removed in the \
             change that judges it so (roadmap M3.101)"
        )]
        Remove,
        /// A word of no recommendation.
        #[error(
            "recommends `{0}`: write keep, watch, update M<milestone>.<item> or replace \
             M<milestone>.<item>, the row that carries the work"
        )]
        Unknown(String),
    }
}

impl Recommendation {
    /// The recommendation written `text`.
    ///
    /// # Errors
    ///
    /// `remove`, or a text of none of the four.
    pub(super) fn read(text: &str) -> Result<Self, Unrecommended> {
        let (word, row) = text.split_once(' ').unwrap_or((text, ""));
        match (word, row) {
            ("keep", "") => Ok(Self::Keep),
            ("watch", "") => Ok(Self::Watch),
            ("update", row) if is_row(row) => Ok(Self::Update(row.to_owned())),
            ("replace", row) if is_row(row) => Ok(Self::Replace(row.to_owned())),
            ("remove", _) => Err(Unrecommended::Remove),
            _ => Err(Unrecommended::Unknown(text.to_owned())),
        }
    }

    /// The roadmap's row that carries the work, where one does.
    pub(super) fn row(&self) -> Option<&str> {
        match self {
            Self::Keep | Self::Watch => None,
            Self::Update(row) | Self::Replace(row) => Some(row),
        }
    }
}

/// A judgement of one dependency, as its row writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Judgement {
    /// Its line in the list, from one.
    pub(super) line: usize,
    /// The dependency, by its package's name.
    pub(super) name: String,
    /// The compatibility key of the version judged: `1`, `0.22`, `0.0.5`.
    pub(super) judged: String,
    /// The decision records that decide it, by their numbers.
    pub(super) decisions: Vec<String>,
    /// What atomos uses it for.
    pub(super) what: String,
    /// What was weighed instead, or would replace it.
    pub(super) alternative: String,
    /// What dropping it would cost.
    pub(super) cost: String,
    /// Its maintainers' health, as read, with when.
    pub(super) health: String,
    /// The pain it gives, as written: one to five where it reads.
    pub(super) pain: String,
    /// What to do, as written.
    pub(super) recommendation: String,
    /// Why this one rather than the alternative.
    pub(super) why: String,
    /// Whether the row is a debt -- its last day and the roadmap row that
    /// ends it, which C-LISTS-1 holds -- for a judgement no record in force
    /// decides yet.
    pub(super) debt: bool,
    /// The owner's grant the row cites, as written: `Q-<n>`.
    pub(super) granted: Option<String>,
}

impl Judgement {
    /// Its pain, where it is one to five.
    pub(super) fn pain(&self) -> Option<u8> {
        self.pain
            .parse::<u8>()
            .ok()
            .filter(|pain| (1..=5).contains(pain))
    }
}

/// The judgements of the list `text`, in its order: each row of its form,
/// where the list declares the columns this module reads; none where it
/// declares others, which [`declares`] says.
pub(super) fn read(text: &str) -> Vec<Judgement> {
    let Ok(declaration) = list::declaration(text, &COLUMNS) else {
        return Vec::new();
    };
    list::rows(text, &declaration)
        .0
        .into_iter()
        .filter_map(|row| {
            let named: Vec<&str> = row.named().collect();
            let [
                name,
                judged,
                decisions,
                what,
                alternative,
                cost,
                health,
                pain,
                recommendation,
            ] = <[&str; 9]>::try_from(named.as_slice()).ok()?;
            Some(Judgement {
                line: row.line,
                name: name.to_owned(),
                judged: judged.to_owned(),
                decisions: decisions
                    .split(',')
                    .map(|number| number.trim().to_owned())
                    .collect(),
                what: what.to_owned(),
                alternative: alternative.to_owned(),
                cost: cost.to_owned(),
                health: health.to_owned(),
                pain: pain.to_owned(),
                recommendation: recommendation.to_owned(),
                why: row.why.clone(),
                debt: row.until.is_some() && row.ended_by.is_some(),
                granted: row.granted.clone(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{COLUMNS, DECLARED, Recommendation, Unrecommended, declares, named, read};

    /// Verifies: REQ-DEP-20. Technique: partition (each of the four,
    /// `remove`, a word of none, a row of no roadmap's form). Oracle:
    /// specification -- the four recommendations M3.101's tables admit.
    #[test]
    fn a_recommendation_is_one_of_four_and_never_a_standing_removal() {
        assert_eq!(Recommendation::read("keep"), Ok(Recommendation::Keep));
        assert_eq!(Recommendation::read("watch"), Ok(Recommendation::Watch));
        assert_eq!(
            Recommendation::read("update M3.104"),
            Ok(Recommendation::Update("M3.104".to_owned()))
        );
        assert_eq!(
            Recommendation::read("replace M12.26"),
            Ok(Recommendation::Replace("M12.26".to_owned()))
        );
        assert_eq!(Recommendation::read("remove"), Err(Unrecommended::Remove));
        assert_eq!(
            Recommendation::read("remove M3.102"),
            Err(Unrecommended::Remove)
        );
        assert_eq!(
            Recommendation::read("replace soon"),
            Err(Unrecommended::Unknown("replace soon".to_owned()))
        );
        assert_eq!(
            Recommendation::read("keep it"),
            Err(Unrecommended::Unknown("keep it".to_owned()))
        );
        assert_eq!(Recommendation::Keep.row(), None);
        assert_eq!(
            Recommendation::Replace("M1.2".to_owned()).to_string(),
            "replace (M1.2)"
        );
        assert_eq!(
            Recommendation::Update("M1.3".to_owned()).to_string(),
            "update (M1.3)"
        );
        assert_eq!(Recommendation::Watch.to_string(), "watch");
        assert_eq!(Recommendation::Keep.to_string(), "keep");
    }

    /// Verifies: REQ-DEP-20. Technique: boundary (pain 0, 1, 5, 6, a
    /// word; two records cited). Oracle: specification -- the pain scale of
    /// one to five and the list's columns.
    #[test]
    fn a_row_reads_into_its_ten_columns_and_its_pain_into_one_to_five() {
        let text = "# kind: data\n# columns:\tcrate\tjudged\tdecision\twhat\talternative\tcost\thealth\tpain\trecommendation\twhy\n\
                    a\t1\t0001, 0002\tdoes a\tb\tnone\tone owner\t5\tkeep\tthe best\n\
                    b\t0.2\t0003\tdoes b\tc\tnone\tone owner\t0\tkeep\tthe best\n\
                    c\t0.2\t0003\tdoes c\tc\tnone\tone owner\t6\tkeep\tthe best\n\
                    d\t0.2\t0003\tdoes d\tc\tnone\tone owner\tsome\tkeep\tthe best\n\
                    e\t0.2\t0003\tdoes e\tc\tnone\tone owner\t1\tkeep\tthe best\n";
        let read = read(text);
        assert_eq!(read.len(), 5);
        assert_eq!(read[0].name, "a");
        assert_eq!(read[0].line, 3);
        assert_eq!(read[0].decisions, ["0001", "0002"]);
        assert_eq!(read[0].why, "the best");
        assert_eq!(read[0].health, "one owner");
        let pains: Vec<Option<u8>> = read.iter().map(super::Judgement::pain).collect();
        assert_eq!(pains, [Some(5), None, None, None, Some(1)]);
    }

    /// Verifies: REQ-DEP-20. Technique: partition (the declaration as
    /// read, a column renamed, none; a row in form, a row of two columns,
    /// a comment, an empty line). Oracle: specification -- the list's
    /// declaration, and a row named by its first column whatever its form.
    #[test]
    fn the_list_declares_its_columns_and_names_every_row_by_its_first() {
        let rows = "a\t1\t0001\tdoes a\tb\tnone\tone owner\t1\tkeep\tthe best\n\nb\t0.2\n# c\n";
        assert!(declares(&format!("# kind: data\n{DECLARED}\n{rows}")));
        assert!(!declares(&format!(
            "# kind: data\n{}\n{rows}",
            DECLARED.replace("pain", "burden")
        )));
        assert!(!declares(rows));
        assert_eq!(named(rows).into_iter().collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(DECLARED, format!("# columns:\t{}", COLUMNS.join("\t")));
    }

    /// Verifies: REQ-CI-6087. Technique: partition (the columns read, a
    /// column renamed; a row of its form, a debt, a row of two columns).
    /// Oracle: specification -- a list is read by the columns its header
    /// declares, held to the ones its reader reads (CONTRIBUTING §10), and
    /// a debt is its last day and the roadmap row that ends it.
    #[test]
    fn the_judgements_are_read_by_the_columns_the_list_declares_and_no_other() {
        let rows = "a\t1\t0001\tdoes a\tb\tnone\tone owner\t1\tkeep\tthe best\n\
                    b\t1\t0001\tdoes b\tb\tnone\tone owner\t1\tkeep\tuntil: 2027-01-31\t\
                    row: M0.8\tthe best\nc\t0.2\n";
        let read = read(&format!("# kind: data\n{DECLARED}\n{rows}"));
        let judged: Vec<(&str, usize, bool)> = read
            .iter()
            .map(|judgement| (judgement.name.as_str(), judgement.line, judgement.debt))
            .collect();
        assert_eq!(judged, [("a", 3, false), ("b", 4, true)]);
        assert_eq!(
            super::read(&format!(
                "# kind: data\n{}\n{rows}",
                DECLARED.replace("pain", "burden")
            )),
            []
        );
    }
}
