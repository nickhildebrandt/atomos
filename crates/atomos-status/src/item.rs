// SPDX-License-Identifier: Apache-2.0

//! One item of a status: its identifier, its reading judged, its details,
//! and what depends on it.

use atomos_catalogue::status::{Category, Verdict};

use crate::reading::Judged;
use crate::table::{ItemId, SERVICES_DEPENDENCIES};
use crate::value::Detail;

/// Who may see a value: the caller's tier, from the status socket's peer
/// credentials, never from anything the caller says. There are two on a
/// machine (Q-392): a project's administrator reads a machine as root -- by
/// `run0` at it, or through the attested report (M17.17) -- never through a
/// local account. Every verdict is anyone's; a value has a tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// Any account of the machine: a person at the desktop, a service.
    Anyone,
    /// Root: `run0 atomos status`, or the attested report.
    Root,
}

impl Tier {
    /// The word the pages and the JSON say it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Anyone => "anyone",
            Self::Root => "root",
        }
    }
}

/// What depends on an item, as a caller is told it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dependents<'a> {
    /// Every one, by its identifier: for a caller of the tier of what
    /// depends on what -- the row `services.dependencies`, root's.
    Named(&'a [ItemId]),
    /// How many, for a caller below that tier who sees the item.
    Counted(usize),
}

/// One item: what it is, how it stands, and what a caller of each tier
/// sees of it. Its category and the tier of its value are its row's in the
/// table ([`crate::table`]), never a caller's choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    id: ItemId,
    judged: Judged,
    details: Vec<Detail>,
    dependents: Vec<ItemId>,
    /// Read back from a tier's view (`crate::wire::read`): how many of its
    /// details were for a tier above the view's, and how many things depend
    /// on it where the view only counted them. Nought for an item the agent
    /// made, which holds them all.
    told: Told,
}

/// What a tier's view only counted of an item: its details above the
/// tier, and what depends on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Told {
    /// Details for a tier above the view's.
    pub(crate) details_withheld: usize,
    /// What depends on the item, counted.
    pub(crate) dependents_counted: usize,
}

impl Item {
    /// An item, with no details and nothing depending on it.
    #[must_use]
    pub fn new(id: ItemId, judged: Judged) -> Self {
        Self {
            id,
            judged,
            details: Vec::new(),
            dependents: Vec::new(),
            told: Told::default(),
        }
    }

    /// The item with what a tier's view only counted of it.
    pub(crate) fn with_told(mut self, told: Told) -> Self {
        self.told = told;
        self
    }

    /// The item with its details, in the order a person reads them.
    #[must_use]
    pub fn with_details(mut self, details: Vec<Detail>) -> Self {
        self.details = details;
        self
    }

    /// The item with what stops when it fails.
    #[must_use]
    pub fn with_dependents(mut self, dependents: Vec<ItemId>) -> Self {
        self.dependents = dependents;
        self
    }

    /// Its identifier.
    #[must_use]
    pub fn id(&self) -> &ItemId {
        &self.id
    }

    /// Its category.
    #[must_use]
    pub fn category(&self) -> Category {
        self.id.spec().category
    }

    /// The least tier that sees its value.
    #[must_use]
    pub fn tier(&self) -> Tier {
        self.id.spec().tier
    }

    /// Its reading, judged.
    #[must_use]
    pub fn judged(&self) -> &Judged {
        &self.judged
    }

    /// Its verdict, anyone's: none for what the machine cannot know.
    #[must_use]
    pub fn verdict(&self) -> Option<Verdict> {
        self.judged.verdict()
    }

    /// Whether a caller of a tier sees its value.
    #[must_use]
    pub fn seen_by(&self, tier: Tier) -> bool {
        tier >= self.tier()
    }

    /// Its details a caller of a tier sees, and how many it does not;
    /// none where the caller does not see the item: of an item whose value
    /// is above them, even how much more there is is not theirs.
    #[must_use]
    pub fn details_for(&self, tier: Tier) -> Option<(Vec<&Detail>, usize)> {
        if !self.seen_by(tier) {
            return None;
        }
        let seen: Vec<&Detail> = self
            .details
            .iter()
            .filter(|detail| tier >= detail.tier)
            .collect();
        // What a view read back says is withheld beside them, saturated:
        // a count past any a machine holds reads back as no view made it.
        let withheld = (self.details.len() - seen.len()).saturating_add(self.told.details_withheld);
        Some((seen, withheld))
    }

    /// What depends on it, as a caller of a tier is told it: by name to the
    /// tier of the dependency model's row, counted to a caller below it who
    /// sees the item, and nothing to one who does not.
    #[must_use]
    pub fn dependents_for(&self, tier: Tier) -> Option<Dependents<'_>> {
        if !self.seen_by(tier) {
            None
        } else if tier >= SERVICES_DEPENDENCIES.tier {
            Some(Dependents::Named(&self.dependents))
        } else {
            Some(Dependents::Counted(
                self.dependents
                    .len()
                    .saturating_add(self.told.dependents_counted),
            ))
        }
    }

    /// Whether a caller of a tier is kept from any of its values: the item's
    /// own, one of its details, or what depends on it.
    #[must_use]
    pub fn withholds_from(&self, tier: Tier) -> bool {
        let Some((_, details)) = self.details_for(tier) else {
            return true;
        };
        details > 0
            || matches!(self.dependents_for(tier), Some(Dependents::Counted(count)) if count > 0)
    }
}
