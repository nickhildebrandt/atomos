// SPDX-License-Identifier: Apache-2.0

//! The tree a hub receives its backups below (the owner's
//! D-20261225-0413-3; the coordinator's decision 5 of 2026-12-30 13:55 on
//! madeonce): [`RECEIVED`] and each machine's part of it, every dataset
//! the project names, made once, apart, as the hub's pool is imported.

use super::{Holding, RECEIVED, Source};

impl Holding {
    /// The datasets its backups are received below, each before those
    /// below it: [`RECEIVED`], and of each machine it pulls its part
    /// ([`Holding::machine_tree`]). Made once, apart -- never mounted,
    /// written by a receive alone --, as the hub's pool is imported, by
    /// what gives a pool its datasets as its record says -- never anew,
    /// empty, where the record says they were made (the owner's
    /// D-20261225-0413-3).
    #[must_use]
    pub fn tree(&self) -> Vec<String> {
        let mut tree = vec![format!("{}/{RECEIVED}", self.pool)];
        for source in &self.sources {
            tree.extend(self.machine_tree(source));
        }
        tree
    }

    /// The part of [`Holding::tree`] the machine `source` is received
    /// below, each before those below it: its own dataset, one of each of
    /// its pools, and the parent of each dataset its backup takes, whose
    /// generations are received below it -- every one the project names,
    /// so that none is made by a pull, anew, where the hub lost it (the
    /// coordinator's decision 5 of 2026-12-30 13:55 on madeonce: the
    /// datasets come from the project).
    #[must_use]
    pub fn machine_tree(&self, source: &Source) -> Vec<String> {
        let machine = format!("{}/{RECEIVED}/{}", self.pool, source.name);
        let mut tree = vec![machine.clone()];
        tree.extend(source.pools.iter().map(|pool| format!("{machine}/{pool}")));
        // Each a child of its pool's: a backup takes no dataset further
        // down (the backup module refuses a list that names one).
        tree.extend(
            source
                .datasets
                .iter()
                .map(|dataset| format!("{machine}/{dataset}")),
        );
        tree
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Holding, Source};
    use crate::error::Location;

    /// Verifies: D-20261225-0413-3. Technique: equivalence partitioning --
    /// a hub with no machine, and one with two machines of one and two
    /// pools. Oracle: specification -- `RECEIVED`'s doc, the tree a
    /// generation is received below, each dataset before those below it,
    /// so that what makes them in order never makes a child first.
    #[test]
    fn a_hub_s_tree_names_each_place_a_backup_is_received_below_each_before_its_children() {
        let source = |name: &str, pools: &[&str], datasets: &[&str]| Source {
            name: name.to_owned(),
            account: format!("atomos-receive-{name}"),
            address: "192.0.2.7".to_owned(),
            network: "lan".to_owned(),
            pools: pools.iter().map(|pool| (*pool).to_owned()).collect(),
            datasets: datasets.iter().map(|one| (*one).to_owned()).collect(),
            host_key: None,
            key: None,
        };
        let mut holding = Holding {
            pool: "vault".to_owned(),
            at: Location { line: 1, column: 1 },
            sources: Vec::new(),
        };
        assert_eq!(holding.tree(), ["vault/atomos-backups"]);
        holding.sources = vec![
            source("office", &["data"], &["data/atomos-journal"]),
            source("laptop", &["data", "tank"], &["data/srv", "tank/media"]),
        ];
        assert_eq!(
            holding.tree(),
            [
                "vault/atomos-backups",
                "vault/atomos-backups/office",
                "vault/atomos-backups/office/data",
                "vault/atomos-backups/office/data/atomos-journal",
                "vault/atomos-backups/laptop",
                "vault/atomos-backups/laptop/data",
                "vault/atomos-backups/laptop/tank",
                "vault/atomos-backups/laptop/data/srv",
                "vault/atomos-backups/laptop/tank/media",
            ]
        );
        // A machine's part, as its pull and the delegation read it.
        assert_eq!(
            holding.machine_tree(&holding.sources[0]),
            [
                "vault/atomos-backups/office",
                "vault/atomos-backups/office/data",
                "vault/atomos-backups/office/data/atomos-journal",
            ]
        );
        let tree = holding.tree();
        for (at, dataset) in tree.iter().enumerate() {
            if let Some((parent, _)) = dataset.rsplit_once('/') {
                assert!(
                    parent == "vault" || tree[..at].iter().any(|one| one == parent),
                    "{dataset} before its parent"
                );
            }
        }
    }
}
