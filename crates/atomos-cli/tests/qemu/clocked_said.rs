// SPDX-License-Identifier: Apache-2.0

//! What a machine of [`super`]'s tests said, read: on its console, the
//! instances of the search feed systemd started and what each is, and the
//! time service's lines; in its daemon's transcript, the claims held; and
//! the boot entry the firmware says systemd-boot started.

use std::path::Path;

use atomos_testkit_machines::qemu::Transcript;

use super::{ON_THE_CONSOLE, as_root, reported, tail};

/// What systemd says as it starts a unit, on the console.
pub(super) const STARTED: &str = "systemd[1]: Started ";

/// The instances of the search feed the console in `said` says systemd
/// started, each once.
pub(super) fn the_feed_s_instances(said: &str) -> Vec<&str> {
    let mut instances: Vec<&str> = said
        .lines()
        .filter_map(|line| {
            let at = line.find(&format!("{STARTED}atomos-search-feed@"))?;
            let rest = &line[at + STARTED.len()..];
            let end = rest.find(".service")?;
            Some(&rest[..end + ".service".len()])
        })
        .collect();
    instances.sort_unstable();
    instances.dedup();
    instances
}

/// What an instance of the search feed is, as the machine says it once the
/// version is marked good ([`fed`]).
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Fed {
    /// Still serving its connection, which the person's search service
    /// holds for the whole session -- or in its end, past what this test
    /// reads.
    Serving,
    /// Ended successfully.
    Ended,
}

/// The one ask, as root, of what each of `instances` is: a line each of
/// its name, systemd's `LoadState`, `ActiveState` and `Result`, and how
/// many times the boot's journal says it was deactivated successfully --
/// which alone tells of one already collected.
pub(super) fn the_feed_asked(instances: &[&str]) -> String {
    format!(
        "for unit in {}; do echo \"$unit $(systemctl show -P LoadState $unit) \
         $(systemctl show -P ActiveState $unit) $(systemctl show -P Result $unit) \
         $(journalctl -b -q -o cat -u $unit | grep -c 'Deactivated successfully')\"; done",
        instances.join(" ")
    )
}

/// Judges one line of [`the_feed_asked`]: serving, or ended successfully
/// -- by its unit's result while loaded, by its journal once collected --,
/// or the line itself when it is neither, a failed instance's among them.
pub(super) fn fed(line: &str) -> Result<Fed, String> {
    let words: Vec<&str> = line.split_whitespace().collect();
    match words.as_slice() {
        [_, "loaded", "active" | "deactivating", "success", _] => Ok(Fed::Serving),
        [_, "loaded", "inactive", "success", _] => Ok(Fed::Ended),
        [_, "not-found", "inactive", _, deactivated]
            if deactivated.parse::<u32>().is_ok_and(|times| times > 0) =>
        {
            Ok(Fed::Ended)
        }
        _ => Err(line.to_owned()),
    }
}

/// The time service's lines in what a machine said on its console, each
/// after [`ON_THE_CONSOLE`]: the words alone, which are all a console
/// carries of an entry.
pub(super) fn the_time_service_s(said: &str) -> String {
    said.lines()
        .filter(|line| line.contains(ON_THE_CONSOLE))
        .collect::<Vec<_>>()
        .join("\n")
}

/// That each claim of `claims` was answered held in what a machine's daemon
/// `said`, as its transcript holds it.
pub(super) fn each_held(said: &impl AsRef<Transcript>, claims: &[&str]) {
    let said = said.as_ref();
    for claim in claims {
        assert!(
            reported(said)
                .iter()
                .any(|line| line.starts_with(&format!("TESTD ok {claim} "))),
            "{claim} was not held:\n{}",
            tail(said)
        );
    }
}

/// The entry systemd-boot started this boot from, as it told the
/// firmware's variable (`LoaderEntrySelected`: four bytes of attributes,
/// then the name in UTF-16), asked as root through `port` by the key
/// `root`: in lower case, as systemd-boot may give it. Read through a
/// pipe, as efivarfs lets no reader seek.
pub(super) fn the_entry_started(port: u16, root: &Path) -> String {
    as_root(
        port,
        root,
        &format!(
            "cat /sys/firmware/efi/efivars/{} | tail -c +5 | tr -d '\\000'",
            atomos_uefi_variables::Variable::LOADER_ENTRY_SELECTED
        ),
    )
    .trim()
    .to_ascii_lowercase()
}
