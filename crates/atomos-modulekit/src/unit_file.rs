// SPDX-License-Identifier: Apache-2.0

//! systemd's unit files and drop-ins read as systemd reads them
//! (systemd.syntax(7)): the one reader of their assignments, for the
//! engine's reading of an image's units, the presets' `[Install]` and the
//! drop-ins the modules write over a package's unit.
//!
//! A line that ends in a backslash is continued on the next; a comment, a
//! line that starts with `#` or `;`, is dropped before lines are joined, so
//! one inside a continued line is no part of it and never continues it; a
//! blank line is no assignment; a key and its value are each trimmed, so
//! `Key = value` is `Key=value`; a section runs from its `[Name]` to the
//! next.

/// The targets the boot's assessment waits for (decision 0061):
/// `systemd-boot-check-no-failures` runs after `multi-user.target` and
/// `graphical.target`, `boot-complete.target` is the assessment's own, and
/// `default.target` is the name the boot starts the first two by, whose
/// wants systemd gives the one it names (systemd.special(7)). No unit any
/// of them waits for may wait for the network (the brief trialnetwork):
/// the unit module refuses the direct form, the audit of a finished image
/// the chain.
pub const THE_BOOT_S: [&str; 4] = [
    "multi-user.target",
    "graphical.target",
    "boot-complete.target",
    "default.target",
];

/// The target a unit is ordered after to start once the network is up
/// (systemd.special(7)).
pub const NETWORK_ONLINE: &str = "network-online.target";

/// The assignments of the sections named `section` of the unit file or
/// drop-in `text`, in order: each key and its value, an empty value too --
/// which takes back what a list held before it.
#[must_use]
pub fn assignments(text: &str, section: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut inside = false;
    let mut pending = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(start) = line.strip_suffix('\\') {
            pending.push_str(start);
            pending.push(' ');
            continue;
        }
        pending.push_str(line);
        let whole = std::mem::take(&mut pending);
        let whole = whole.trim();
        if whole.is_empty() {
            continue;
        }
        if whole.starts_with('[') {
            // Read, never written: the section's name, between its brackets.
            inside = whole
                .strip_prefix('[')
                .and_then(|name| name.strip_suffix(']'))
                == Some(section);
            continue;
        }
        if inside && let Some((key, value)) = whole.split_once('=') {
            out.push((key.trim().to_owned(), value.trim().to_owned()));
        }
    }
    out
}

/// The value of the last assignment of `key` in the sections named
/// `section` of `text`, as [`assignments`] reads them: none where nothing
/// assigns it.
#[must_use]
pub fn last(text: &str, section: &str, key: &str) -> Option<String> {
    assignments(text, section)
        .into_iter()
        .rev()
        .find_map(|(assigned, value)| (assigned == key).then_some(value))
}

#[cfg(test)]
mod tests {
    use super::{assignments, last};

    /// Verifies: REQ-BOOT-215. Technique: syntax. Oracle: systemd.syntax(7).
    #[test]
    fn a_unit_file_s_assignments_are_read_as_systemd_reads_them() {
        // Spaces about the equals sign, a line continued -- a comment in
        // it dropped --, a blank line, a comment, another section's
        // assignment left out and an emptied value kept.
        let text = "[Unit]\nDescription=a\n\n[Service]\n# StateDirectory=commented\n\
                    StateDirectory = atomos-scand\nExecStart=/usr/bin/a \\\n; dropped\n  --flag\n\
                    ; StateDirectory=also\nReadWritePaths=\n[Install]\nWantedBy=multi-user.target\n";
        assert_eq!(
            assignments(text, "Service"),
            [
                ("StateDirectory".to_owned(), "atomos-scand".to_owned()),
                ("ExecStart".to_owned(), "/usr/bin/a  --flag".to_owned()),
                ("ReadWritePaths".to_owned(), String::new()),
            ]
        );
        assert_eq!(
            assignments(text, "Install"),
            [("WantedBy".to_owned(), "multi-user.target".to_owned())]
        );
        assert_eq!(
            last(text, "Service", "StateDirectory").as_deref(),
            Some("atomos-scand")
        );
        assert_eq!(last(text, "Unit", "StateDirectory"), None);
        let twice = "[Service]\nStateDirectory=a\nStateDirectory=\n";
        assert_eq!(
            last(twice, "Service", "StateDirectory").as_deref(),
            Some("")
        );
    }
}
