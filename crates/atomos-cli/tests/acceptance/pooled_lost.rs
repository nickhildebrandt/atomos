// SPDX-License-Identifier: Apache-2.0

//! A machine whose pool lost a dataset (the owner's D-20261225-0413-3,
//! roadmap M19.68, REQ-ZFS-20): the dataset its pool's record says was
//! made, and is gone, is said and held, never made again, empty; every
//! dataset is made once, at the first start an image names it, and recorded.

use std::path::Path;

use atomos_testkit::qemu::Machine;
use atomos_testkit::timeout::Timeout;

use super::booted::{every_claim_it_makes_about_itself, tail};
use super::building::refitted;
use super::kept::vault_secret;
use super::pooled::{as_root, booted_on_its_pool, pooled_started_as};
use super::vm::root_logs_in;

/// The claims a start of the pooled machine whose pool lost `data/srv`
/// fails, and no other: what is mounted at `/srv` is not the dataset, which
/// is not there, so neither its encryption nor its owner can be read.
const LOST_SRV: [(&str, &str); 4] = [
    (
        "storage:mounted/srv",
        "the pool lost data/srv, which is never made again, empty",
    ),
    (
        "storage:dataset/srv",
        "the pool lost data/srv, which is never made again, empty",
    ),
    (
        "storage:encrypted/data",
        "the pool lost data/srv, whose encryption is read with the pool's other datasets'",
    ),
    (
        "storage:owned/srv",
        "the pool lost data/srv, which is never made again, empty",
    ),
];

/// What the machine reached through `port` as root by `root`'s key says of
/// the dataset `data/srv` its pool lost, as an administrator and the
/// machine's own checks read it: the catalogue's `dataset-missing` at the
/// error level, said by the stream of the pool's unit without root, whose
/// program ends by itself (decision 0256 as amended 2026-12-26), its name
/// before its text, the pool and the dataset named in it; the import's fact of
/// it, which systemd's assertion reads; ZFS's list of the pool's datasets
/// without it; its mount held and never failed, so that systemd's check of
/// a boot's assessment, which counts the failed units, passes; and a service
/// that keeps its state at `/srv` -- a database's, a unit of the moment that
/// marks that it ran -- not started. `Ok`, or what is not so. The predicate
/// the breaker, the dataset made again empty by hand, must not pass.
fn lost_and_held(port: u16, root: &Path) -> Result<(), String> {
    let said = as_root(
        port,
        root,
        &format!(
            "journalctl -b -o cat PRIORITY=3 _SYSTEMD_UNIT=atomos-pool-lost-data.service; \
             echo HELD; cat {}; \
             echo LISTED; zfs list -H -o name -r data; \
             echo MOUNT; systemctl show -p ActiveState -p Result srv.mount; \
             /usr/lib/systemd/systemd-boot-check-no-failures; echo CHECKED $?; \
             echo STARTED; \
             systemd-run --wait --quiet --unit=atomos-test-keeper -p RequiresMountsFor=/srv \
             /usr/bin/touch /run/atomos-test-keeper-ran; \
             if [ -e /run/atomos-test-keeper-ran ]; then echo KEEPER STARTED; \
             else echo KEEPER HELD; fi; \
             rm -f /run/atomos-test-keeper-ran; \
             systemctl reset-failed atomos-test-keeper.service 2>/dev/null; \
             findmnt --noheadings --output SOURCE --mountpoint /srv || true",
            atomos_pools_model::datasets::held::path("data/srv"),
        ),
    );
    let (journal, rest) = said.split_once("HELD\n").unwrap_or((&said, ""));
    let (fact, rest) = rest.split_once("LISTED\n").unwrap_or((rest, ""));
    let (listed, rest) = rest.split_once("MOUNT\n").unwrap_or((rest, ""));
    let (mount, started) = rest.split_once("STARTED\n").unwrap_or((rest, ""));
    let entry = format!(
        "[{}] {}",
        atomos_journal::message::pools::DATASET_MISSING.name,
        atomos_pools_model::datasets::missing("data", "data/srv")
    );
    let mut wrong = Vec::new();
    if journal.lines().filter(|line| *line == entry).count() != 1 {
        wrong.push(format!(
            "the pool's unit said no one dataset-missing of data/srv by its stream: {entry:?}"
        ));
    }
    if fact != "lost\n" {
        wrong.push("the import laid no fact that data/srv is lost".to_owned());
    }
    if listed.lines().any(|line| line == "data/srv") {
        wrong.push("ZFS lists data/srv".to_owned());
    }
    let shown = |line: &str| mount.lines().any(|shown| shown == line);
    if !(shown("ActiveState=inactive") && shown("Result=success")) {
        wrong.push("the mount at /srv is not held, or it failed".to_owned());
    }
    if !shown("CHECKED 0") {
        wrong.push("systemd's check of the boot's assessment counts a failed unit".to_owned());
    }
    if !started.contains("KEEPER HELD") || started.contains("data/srv") {
        wrong.push("a service that keeps its state at /srv started on it".to_owned());
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(format!("{}:\n{said}", wrong.join("; ")))
    }
}

/// Whether systemd's check of a boot's assessment, on the machine reached
/// through `port` as root by `root`'s key, still fails for a mount of
/// atomos's that fails for any other reason than its act's fact: the
/// mount at `/srv` started with the fact set aside, its dataset not there,
/// which fails it; the failed mount then let go and the fact put back.
fn a_failed_mount_fails_the_check(port: u16, root: &Path) -> bool {
    let fact = atomos_pools_model::datasets::held::path("data/srv");
    as_root(
        port,
        root,
        &format!(
            "mv {fact} {fact}.aside; systemctl start srv.mount; \
             systemctl is-failed srv.mount; \
             /usr/lib/systemd/systemd-boot-check-no-failures; echo CHECKED $?; \
             systemctl reset-failed srv.mount; mv {fact}.aside {fact}"
        ),
    )
    .lines()
    .any(|line| line == "CHECKED 1")
}

/// Roadmap M19.68, the owner's D-20261225-0413-3 (REQ-ZFS-20): the pooled
/// machine built in `at`. Its first start creates the pool with its record
/// of its datasets and makes each dataset its image names, said by the
/// import on the console and recorded made. Its dataset `data/srv` destroyed
/// while it runs and the machine then stopped, the next start does not make it
/// again: the pool's unit without root says `dataset-missing` at the error
/// level, the pool and the dataset in its fields, ZFS lists no `data/srv`,
/// its mount is held and never failed -- systemd's check of the boot's
/// assessment passes -- a service that keeps its state at `/srv` is not
/// started, and every other claim the machine makes holds -- the rest of it
/// starts, root logs in. The breakers: the dataset made again empty and
/// nothing held, as every start did before, passes none of that, and the
/// mount failed for another reason -- its fact set aside -- fails systemd's
/// check. Nothing is made at the
/// start after the first: each dataset made once, the record as the first
/// start left it. And a second image that names a dataset the pool never
/// had makes it once ([`a_second_image_makes_its_new_dataset_once`]).
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn holds_what_needs_a_dataset_its_pool_lost(at: &Path) {
    let (mut machine, port, root, said) = booted_on_its_pool(at);
    let vault = format!(
        "data/{}",
        atomos_config::schema::vault::DEVICE_VAULT_DATASET
    );
    // The record the creation began and the first start's acts wrote: each
    // dataset of the pool made, the device vault's and data/srv among them.
    let record = as_root(port, root.as_path(), "zfs get -H -o value atomos:made data")
        .trim()
        .to_owned();
    let entries: Vec<&str> = record.split(' ').collect();
    assert!(
        entries.first() == Some(&"data=made")
            && entries.iter().all(|entry| entry.ends_with("=made"))
            && entries.contains(&format!("{vault}=made").as_str())
            && entries.contains(&"data/srv=made"),
        "the pool's record is not each dataset made: {record}"
    );
    // Said as the import made it, on the console: at the first start, the
    // one the test's stand-in for atomos Setup seals the vault in and ends
    // by starting the machine again, whose journal this boot does not hold.
    assert!(
        said.contains(
            "[dataset-making] making data/srv: the image names it, and the pool never had it"
        ),
        "the first start did not say it made data/srv:\n{}",
        tail(&said)
    );
    as_root(
        port,
        &root,
        "systemctl stop srv.mount && zfs destroy data/srv",
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("the machine did not power off: {why}"));
    drop(machine);
    let again = at.join("after-the-loss");
    std::fs::create_dir_all(&again).expect("a directory for the start after the loss");
    let own = vault_secret(at, "machines/pooled/passphrase");
    let (machine, port) = pooled_started_as(at, &again, &own, (None, &[]));
    let said = machine.until(&["TESTD summary"], Timeout::Boot.duration());
    every_claim_it_makes_about_itself(&said, &LOST_SRV, 20);
    root_logs_in(&machine, port, &root);
    if let Err(why) = lost_and_held(port, &root) {
        panic!("the dataset the pool lost was not said and held: {why}");
    }
    // Every other failed mount still fails the boot's assessment.
    assert!(
        a_failed_mount_fails_the_check(port, &root),
        "a mount that failed for another reason passed systemd's check of the boot's assessment"
    );
    // The breaker: what every start did before, by hand -- the dataset made
    // again, empty, and nothing held, as no act laid a fact then.
    let fact = atomos_pools_model::datasets::held::path("data/srv");
    as_root(
        port,
        &root,
        &format!("zfs create -o mountpoint=legacy data/srv && mv {fact} {fact}.aside"),
    );
    let broken = lost_and_held(port, &root);
    as_root(
        port,
        &root,
        &format!("systemctl stop srv.mount; zfs destroy data/srv; mv {fact}.aside {fact}"),
    );
    assert!(
        broken.is_err(),
        "the dataset made again empty passed as said and held"
    );
    // Made once: the start after makes nothing, the record as it was.
    let after = as_root(
        port,
        &root,
        "journalctl -b -o cat -u atomos-pool-import-data.service; \
         zfs get -H -o value atomos:made data",
    );
    assert!(
        !after.contains("[dataset-making] making ")
            && after.lines().last() == Some(record.as_str()),
        "the start after made a dataset, or changed the record:\n{after}"
    );
    a_second_image_makes_its_new_dataset_once(at, (machine, port), (root.as_path(), own.as_str()));
}

/// The pooled machine built in `at`, running as `started`, root's key and
/// its passphrase `keys`, given a second image that names a dataset its pool
/// never had, `data/added` -- the import's argument vector one dataset
/// longer, as an image built from a configuration that adds it carries it,
/// marked as one that holds people's files; the making's line and the
/// record name it without the mark --, and started from the same disk twice: the first start of the image
/// makes it, says so and records it made; the start after makes nothing,
/// the record as the first left it.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
fn a_second_image_makes_its_new_dataset_once(
    at: &Path,
    (mut machine, port): (Machine, u16),
    (root, own): (&Path, &str),
) {
    let unit = "/etc/systemd/system/atomos-pool-import-data.service";
    let import = as_root(port, root, &format!("sed -n 's/^ExecStart=//p' {unit}"));
    let import = import.trim();
    // `data/srv` holds people's files: the import's word for it is marked
    // (`atomos_pools_model::datasets::PEOPLE_S`), one of its words exactly.
    assert!(
        import.split(' ').any(|word| word == "+data/srv"),
        "the import names the pool's datasets: {import}"
    );
    let laid = [atomos_test_image::fitting::Laid::file(
        &format!("{unit}.d/atomos-test-second-image.conf"),
        0o644,
        format!("[Service]\nExecStart=\nExecStart={import} +data/added\n").into_bytes(),
    )
    .expect("a drop-in's place")];
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("the machine did not power off: {why}"));
    drop(machine);
    refitted(at, &at.join("pooled.atomos.yaml"), &laid);
    let making =
        "[dataset-making] making data/added: the image names it, and the pool never had it";
    let mut recorded = None;
    for (start, makes) in [("second-image", 1), ("second-image-again", 0)] {
        let workspace = at.join(start);
        std::fs::create_dir_all(&workspace).expect("a directory for the start");
        let (mut machine, port) = pooled_started_as(at, &workspace, own, (None, &[]));
        let said = machine.until(&["TESTD summary"], Timeout::Boot.duration());
        every_claim_it_makes_about_itself(&said, &LOST_SRV, 20);
        root_logs_in(&machine, port, root);
        let read = as_root(
            port,
            root,
            "journalctl -b -o cat -u atomos-pool-import-data.service; \
             echo LISTED; zfs list -H -o name data/added; \
             echo RECORDED; zfs get -H -o value atomos:made data",
        );
        let (journal, rest) = read.split_once("LISTED\n").unwrap_or((&read, ""));
        let (listed, record) = rest.split_once("RECORDED\n").unwrap_or((rest, ""));
        assert_eq!(
            journal.lines().filter(|line| *line == making).count(),
            makes,
            "{start}: the import did not make data/added as often as asked:\n{read}"
        );
        assert_eq!(
            listed, "data/added\n",
            "{start}: ZFS lists no data/added:\n{read}"
        );
        assert!(
            record
                .trim()
                .split(' ')
                .any(|entry| entry == "data/added=made"),
            "{start}: the record has no data/added made:\n{read}"
        );
        // The start after leaves the record as the first left it.
        assert_eq!(
            recorded.get_or_insert_with(|| record.to_owned()).as_str(),
            record,
            "{start}: the record changed"
        );
        machine
            .power_off(Timeout::Boot.duration())
            .unwrap_or_else(|why| panic!("the machine did not power off: {why}"));
    }
}
