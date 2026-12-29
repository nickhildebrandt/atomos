// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/settings-keys.h`,
//! `src/org.gnome.gnome-system-monitor.gschema.xml.in`; ported to Rust, the keys the port
//! reads, the window's size the compositor's.
//!
//! The System Monitor's settings: the schema's identifier and keys
//! (`data/de.ts13.atomos.SystemMonitor.gschema.xml`, ported from GNOME
//! System Monitor's `src/org.gnome.gnome-system-monitor.gschema.xml.in`).
//!
//! The page shown and whose processes are listed, which the window binds;
//! the preferences (`crate::preferences`), each bound to its row; the
//! graphs' colours, bound to their legends' colour buttons; and the two
//! tables' columns, each table's in a child schema of its own
//! ([`PROCESSES`], [`FILE_SYSTEMS`]) under the same keys ([`table`]). The
//! window's size and whether it is maximised are the compositor's to keep,
//! not the app's (decision 0361). The schema's comment names where
//! a key departs from upstream's, and why. A setting the backend refuses
//! to write -- a key the system's administrator locked -- keeps its value
//! and is said in the journal ([`kept`]).

use atomos_journal::message::desktop::APP_SETTING_NOT_WRITTEN;
use atomos_journal::{Journal, Priority};

/// The schema's identifier: the application's.
pub const SCHEMA: atomos_namespace::ReverseDomainName = atomos_namespace::name!("SystemMonitor");

/// The child schema of the processes' table.
pub const PROCESSES: &str = "processes";

/// The child schema of the file systems' table.
pub const FILE_SYSTEMS: &str = "file-systems";

/// The keys of the schema.
pub mod keys {
    /// The page shown: `resources`, `processes` or `disks`.
    pub const CURRENT_TAB: &str = "current-tab";
    /// Whose processes the Processes page shows: `all`, `user` or `active`.
    pub const SHOW_WHOSE_PROCESSES: &str = "show-whose-processes";
    /// Whether the processes are listed as a tree.
    pub const SHOW_DEPENDENCIES: &str = "show-dependencies";
    /// Whether a process's processor share is divided by the processors'
    /// count.
    pub const SOLARIS_MODE: &str = "solaris-mode";
    /// Whether the processes' memory is written in binary units.
    pub const PROCESS_MEMORY_IN_IEC: &str = "process-memory-in-iec";
    /// Whether the processes' interval follows the monitor's own load.
    pub const SMOOTH_REFRESH: &str = "smooth-refresh";
    /// Whether ending or force stopping processes asks first.
    pub const KILL_DIALOG: &str = "kill-dialog";
    /// The processes' interval, in milliseconds.
    pub const UPDATE_INTERVAL: &str = "update-interval";
    /// The graphs' interval, in milliseconds.
    pub const GRAPH_UPDATE_INTERVAL: &str = "graph-update-interval";
    /// The file systems' interval, in milliseconds.
    pub const DISKS_INTERVAL: &str = "disks-interval";
    /// The points each graph holds.
    pub const GRAPH_DATA_POINTS: &str = "graph-data-points";
    /// Whether every file system is listed, the kernel's own too.
    pub const SHOW_ALL_FS: &str = "show-all-fs";
    /// Whether the graphs are drawn as smooth curves.
    pub const CPU_SMOOTH_GRAPH: &str = "cpu-smooth-graph";
    /// Whether the processors' graph stacks their shares.
    pub const CPU_STACKED_AREA_CHART: &str = "cpu-stacked-area-chart";
    /// Whether memory and swap are written in binary units.
    pub const RESOURCES_MEMORY_IN_IEC: &str = "resources-memory-in-iec";
    /// Whether the memory graph's scale is logarithmic.
    pub const LOGARITHMIC_SCALE: &str = "logarithmic-scale";
    /// Whether the network's speeds are written in bits.
    pub const NETWORK_IN_BITS: &str = "network-in-bits";
    /// Whether the network's totals are written in bits.
    pub const NETWORK_TOTAL_IN_BITS: &str = "network-total-in-bits";
    /// The processors' colours, in their order.
    pub const CPU_COLOURS: &str = "cpu-colours";
    /// The memory's colour.
    pub const MEMORY_COLOUR: &str = "memory-colour";
    /// The swap's colour.
    pub const SWAP_COLOUR: &str = "swap-colour";
    /// The colour of what the network received.
    pub const RECEIVED_COLOUR: &str = "received-colour";
    /// The colour of what the network sent.
    pub const SENT_COLOUR: &str = "sent-colour";
    /// The colour of what the disks read.
    pub const READ_COLOUR: &str = "read-colour";
    /// The colour of what the disks wrote.
    pub const WRITTEN_COLOUR: &str = "written-colour";
}

/// The keys of a table's child schema, [`PROCESSES`]'s and
/// [`FILE_SYSTEMS`]' alike.
pub mod table {
    /// The columns shown, in their order, by the model's words.
    pub const COLUMNS: &str = "columns";
    /// The widths of the columns a person resized, by their words.
    pub const COLUMN_WIDTHS: &str = "column-widths";
    /// The column sorted by, by its word.
    pub const SORT_COLUMN: &str = "sort-column";
    /// Whether it is sorted from the largest value down.
    pub const SORT_DESCENDING: &str = "sort-descending";
}

/// Says in `journal` a setting that could not be written: a key the
/// system's administrator locked, which keeps its value.
pub fn kept(result: Result<(), glib::BoolError>, journal: &mut dyn Journal) {
    if let Err(error) = result {
        journal.say(
            Priority::Warning,
            &APP_SETTING_NOT_WRITTEN,
            format_args!("a setting is not kept: {}", atomos_error::said(&error)),
        );
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::message::desktop::APP_SETTING_NOT_WRITTEN;
    use atomos_journal::{Priority, Recording};

    use super::kept;

    /// Requirement: a setting the backend refuses is said, a written one
    /// is not. Technique: partition of the write's outcome. Oracle: the
    /// journal's entries by their message.
    #[test]
    fn a_setting_not_kept_is_said() {
        let mut journal = Recording::default();
        kept(Ok(()), &mut journal);
        assert_eq!(journal.said(), Vec::<&str>::new(), "a setting written");
        kept(
            Err(glib::BoolError::new(
                "the key is locked",
                file!(),
                "kept",
                line!(),
            )),
            &mut journal,
        );
        assert_eq!(journal.said(), [APP_SETTING_NOT_WRITTEN.name]);
        assert_eq!(journal.entries[0].priority, Priority::Warning);
        assert!(
            journal.entries[0].text.ends_with("the key is locked"),
            "{}",
            journal.entries[0].text
        );
    }
}
