// SPDX-License-Identifier: Apache-2.0

//! What a hub holds made once and kept (roadmap M19.73, the owner's
//! D-20261225-0413-3; madeonce, items 2 and 3), on real ZFS and a real sshd
//! at both ends -- the backed-up site's hub, `keeper`, and the machine it
//! pulls, `files` ([`Site`]), root reaching both. A machine that lost the
//! chain its backups go on by is pulled into a new generation beside the
//! earlier one, which the hub keeps whole -- said, and held by a ZFS hold of
//! its own -- until a person lets it age out; and a machine's part of the
//! hub's tree, destroyed, is said and never made anew, its pull held.

use atomos_backup_endpoint_interface::RECEIVED;
use atomos_config::schema::backup::{
    BROKEN_CHAIN, ENDPOINT_UNIT, KEPT_WHOLE, RECEIVED_AT, THIN_UNIT, pull_unit,
};
use atomos_testkit::qemu::Workspace;

use super::restored::{DATASET, FILES, Site};

/// The hub's pool, which holds the backups, as the backed-up project's
/// `keeper` names it.
const HUB_POOL: &str = "backups";

/// The unit of the hub that fails while a break of `files`' chain stands
/// that no person decided (the coordinator's decision 6 (b) of 2026-12-30):
/// started after each pull, the pull's own exit kept truthful.
fn undecided_unit() -> String {
    atomos_config::schema::backup::undecided_unit("files")
}

/// How far back the test dates what the hub received of the earlier
/// generation: past the project's `retention.backups`, 90 days.
const PAST_KEEPING_DAYS: u64 = 100;

/// Where the hub receives `files`' dataset [`DATASET`]: below it, each
/// generation.
fn parent() -> String {
    format!("{HUB_POOL}/{RECEIVED}/{FILES}/{}", DATASET.0)
}

/// The generations the hub holds of [`DATASET`], in the order it received
/// them (`createtxg`).
fn generations(site: &Site) -> Vec<String> {
    let parent = parent();
    site.hub_root(&format!(
        "zfs list -H -o name -t filesystem -s createtxg -d 1 {parent}"
    ))
    .lines()
    .filter(|line| *line != parent)
    .map(str::to_owned)
    .collect()
}

/// The snapshots of `generation`, in the order the hub received them.
fn snapshots(site: &Site, generation: &str) -> Vec<String> {
    site.hub_root(&format!(
        "zfs list -H -o name -t snapshot -s createtxg -d 1 {generation}"
    ))
    .lines()
    .map(str::to_owned)
    .collect()
}

/// The thinning started by its unit until it says it thinned -- it thins
/// nothing, and says so not, while the hub's time service trusts no time --
/// for a minute at most: what it said of that run.
fn thinned(site: &Site) -> String {
    let said = site.hub_root(&format!(
        "for _ in $(seq 30); do cursor=$(journalctl -n 0 --show-cursor --quiet | sed -n \
         's/^-- cursor: //p'); systemctl start {THIN_UNIT}; for _ in $(seq 5); do \
         said=$(journalctl -q --no-pager -o cat --after-cursor=\"$cursor\" \
         _SYSTEMD_UNIT={THIN_UNIT}); case $said in *'is thinned to'*) break 2 ;; esac; sleep \
         1; done; done; printf '%s\\n' \"$said\""
    ));
    assert!(
        said.contains("is thinned to"),
        "the thinning never thinned, the hub trusting no time:\n{said}"
    );
    said
}

/// How [`undecided_unit`] stands once its start after the last pull ended,
/// awaited for a minute at most -- `failed`, or what else -- and what it
/// said at the error level in this boot.
fn undecided(site: &Site) -> (String, String) {
    let unit = undecided_unit();
    let said = site.hub_root(&format!(
        "for _ in $(seq 60); do case $(systemctl show -P ActiveState {unit}) in \
         activating|active) sleep 1 ;; *) break ;; esac; done; systemctl show -P ActiveState \
         {unit}; journalctl -b -q --no-pager -o cat -p err \
         _SYSTEMD_UNIT={unit}"
    ));
    let mut lines = said.lines();
    let state = lines.next().unwrap_or_default().to_owned();
    (state, lines.collect::<Vec<_>>().join("\n"))
}

/// Roadmap M19.73, the owner's D-20261225-0413-3 (madeonce, item 2), the
/// brief's QEMU test (2). Technique: state transition -- one generation, a
/// break, kept whole past keeping, released, thinned -- on real ZFS and sshd.
/// Oracle: the owner's rule and the coordinator's note of 2026-12-27 13:35;
/// Q-454 (the hub thins ciphertext alone, by `zfs destroy`, copies kept
/// under holds). Verifies: D-20261225-0413-3.
///
/// `files`, backed up and pulled twice, loses every snapshot and bookmark of
/// [`DATASET`] -- destroyed by root -- takes a snapshot anew and is pulled:
/// the hub receives a second generation beside the first, the pull ends
/// well, and the unit of the undecided break fails, said at the error level
/// naming the hold [`BROKEN_CHAIN`], which the earlier generation's newest
/// carries. Its snapshots dated past keeping, the thinning keeps it whole,
/// said; the hold released by root -- no person's act to let it age out
/// exists yet -- the thinning destroys it, and the unit of the undecided
/// break ends well. The breaker, the pull without its hold, leaves the break
/// held by nothing: the unit ends well and the thinning destroys the
/// earlier generation at once, which fails this.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn keeps_an_earlier_generation_whole_until_its_break_is_decided(workspace: &Workspace) {
    let (mut site, _) = Site::backed_up_reaching(workspace, true);
    site.changed();
    site.pulled();
    let before = generations(&site);
    let [earlier] = before.as_slice() else {
        panic!("not one generation before the break: {before:?}")
    };
    let kept = snapshots(&site, earlier);
    assert!(kept.len() >= 2, "pulled twice, {earlier} holds {kept:?}");
    let newest = kept.last().expect("a snapshot").clone();

    // The machine loses the chain: every snapshot and bookmark of the
    // dataset destroyed by root, as a pool that lost its history keeps none.
    let dataset = DATASET.0;
    site.root(&format!(
        "zfs list -H -t snapshot,bookmark -o name -d 1 {dataset} | while read -r one; do zfs \
         destroy \"$one\" || exit 1; done && test -z \"$(zfs list -H -t snapshot,bookmark -o \
         name -d 1 {dataset})\""
    ));
    site.snapshotted();
    site.pulled();

    // A new generation beside the earlier, which is whole and held; the
    // pull's exit truthful, the break's own unit failed.
    let after = generations(&site);
    assert_eq!(after.len(), 2, "{after:?}");
    assert_eq!(&after[0], earlier, "{after:?}");
    assert_eq!(snapshots(&site, earlier), kept);
    let pull = pull_unit(FILES);
    assert_eq!(
        site.hub_root(&format!("systemctl show -P Result {pull}"))
            .trim(),
        "success"
    );
    let held = site.hub_root(&format!("zfs holds -H {newest}"));
    assert!(
        held.lines()
            .any(|line| line.split('\t').nth(1) == Some(BROKEN_CHAIN)),
        "{newest} is not held as {BROKEN_CHAIN}: {held}"
    );
    let (state, said) = undecided(&site);
    assert_eq!(state, "failed", "{said}");
    assert!(
        said.contains(BROKEN_CHAIN) && said.contains(&newest),
        "the undecided break is not said at the error level naming its hold:\n{said}"
    );

    // Past keeping, and kept whole: said, nothing of it destroyed.
    site.hub_root(&format!(
        "old=$(( $(date +%s) - {PAST_KEEPING_DAYS} * 86400 )); for one in $(zfs list -H -o name \
         -t snapshot -d 1 {earlier}); do zfs set {RECEIVED_AT}=$old \"$one\"; done"
    ));
    let said = thinned(&site);
    assert!(
        said.contains(&format!("{earlier} {KEPT_WHOLE}")),
        "the thinning did not say it keeps {earlier} whole:\n{said}"
    );
    assert_eq!(snapshots(&site, earlier), kept, "{said}");

    // The hold released by root: the next thinning destroys the earlier
    // generation, and the break's unit ends well.
    site.hub_root(&format!("zfs release {BROKEN_CHAIN} {newest}"));
    let said = thinned(&site);
    assert_eq!(generations(&site), after[1..], "{said}");
    let unit = undecided_unit();
    site.hub_root(&format!(
        "systemctl reset-failed {unit} && systemctl start {unit}"
    ));
    assert_eq!(
        site.hub_root(&format!("systemctl show -P Result {unit}"))
            .trim(),
        "success"
    );
}

/// Roadmap M19.73, the owner's D-20261225-0413-3 (madeonce, item 3), the
/// brief's QEMU test (3). Technique: state transition -- made by the
/// import, destroyed, the hub started again -- on real ZFS. Oracle: the
/// owner's rule ("never created empty") and the coordinator's note of
/// 2026-12-27 13:35. Verifies: D-20261225-0413-3.
///
/// `files`, backed up and pulled, its part of the hub's tree destroyed
/// whole by root on the hub -- every hold let go first -- and the hub
/// started again: its pull of `files` fails, said at the error level as a
/// part of the tree that is not there and not made anew; the tree stays
/// absent, nothing made in its place; and the rest of the hub runs -- its
/// endpoint, its target. The breaker, the old making of the tree at every
/// start, makes it anew, empty, and fails this.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn holds_the_pull_of_a_machine_whose_tree_its_hub_lost(workspace: &Workspace) {
    let (mut site, _) = Site::backed_up_reaching(workspace, true);
    let tree = format!("{HUB_POOL}/{RECEIVED}/{FILES}");
    site.hub_root(&format!(
        "zfs list -H -o name -t snapshot -r {tree} | while read -r one; do zfs holds -H \"$one\" \
         | while read -r _ tag _; do zfs release \"$tag\" \"$one\"; done; done; zfs destroy -r \
         {tree} && sync"
    ));
    site.keeper_restarted("tree-lost", (None, false));

    let pull = pull_unit(FILES);
    let (_, said) = site.hub_root_ended(&format!(
        "if systemctl start {pull}; then echo pull=ended-well; else echo pull=failed; fi; for _ \
         in $(seq 30); do journalctl -b -q --no-pager -o cat -p err _SYSTEMD_UNIT={pull} | grep \
         -qF 'is not there' && break; sleep 1; done; if zfs list -H -o name {tree} >/dev/null \
         2>&1; then echo tree=there; else echo tree=absent; fi; echo \"endpoint=$(systemctl \
         is-active {ENDPOINT_UNIT})\"; echo \"target=$(systemctl is-active multi-user.target)\"; \
         journalctl -b -q --no-pager -o cat -p err _SYSTEMD_UNIT={pull}"
    ));
    let value = |name: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("no {name} said:\n{said}"))
            .to_owned()
    };
    assert_eq!(value("tree"), "absent", "the tree was made anew:\n{said}");
    assert_eq!(value("pull"), "failed", "{said}");
    assert!(
        said.lines()
            .any(|line| line.contains(&tree) && line.contains("is not there")),
        "the pull did not say the tree lost at the error level:\n{said}"
    );
    assert_eq!(value("endpoint"), "active", "{said}");
    assert_eq!(value("target"), "active", "{said}");
}
