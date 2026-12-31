// SPDX-License-Identifier: Apache-2.0

//! ZFS's event daemon under the burst of events a failing disk sends: what
//! it holds at most is within the memory its manifest bounds it to
//! (`ZED_MEMORY_MIB`), it says every event it reads, and it runs after.

use atomos_config::schema::storage::ZED_MEMORY_MIB;
use atomos_qemu::machine;
use atomos_testkit::qemu::{Machine, booted_from, card, credential, described, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{it_handed_over, tail};
use crate::acceptance::building::{
    built_answering, enrolled_firmware, its_raw_disk, setup_credential, signing_keys, started_from,
};
use crate::acceptance::kept::{kept_in_its_project, machine_own, with_ssh_forwarded};
use crate::acceptance::login::logged_in_as;
use crate::acceptance::vaulted::PASSPHRASE;

/// What starts the line this test prints of what zed held.
const READ: &str = "READ zed burst";

/// The burst, run by root on the machine: a file of the pool's dataset whose
/// every block read from the disk fails its checksum (`zinject -t data`),
/// read by one scrub after the other for a minute -- ZFS says at most twenty
/// such events a second of a disk (`zfs_checksum_events_per_second`), as a
/// failing disk's are said -- and zed given the time to hear the last. Its
/// bound lifted while it runs, so that what it holds at most is what the
/// burst asks of it, not what the bound let it have; set again after. Then
/// one line: zed's control group's peak and its kills by the kernel, the
/// checksum events zed said in the journal, and whether it runs and how often
/// systemd started it again.
const BURST: &str = "set -e
unit=zfs-zed.service
group=/sys/fs/cgroup$(systemctl show --value --property=ControlGroup $unit)
systemctl set-property --runtime $unit MemoryMax=infinity
dd if=/dev/urandom of=/srv/home/burst bs=1M count=32 status=none
zpool sync data
zinject -t data -e checksum -f 100 /srv/home/burst >/dev/null
end=$(( $(date +%s) + 60 ))
while [ \"$(date +%s)\" -lt \"$end\" ]; do zpool scrub -w data || sleep 1; done
zinject -c all >/dev/null
sleep 15
said=$(journalctl --boot --output=cat --identifier=zed | grep -c ' class=checksum' || true)
echo \"peak=$(cat $group/memory.peak) oom=$(sed -n 's/^oom_kill //p' $group/memory.events) \
said=$said active=$(systemctl is-active $unit) \
restarts=$(systemctl show --value --property=NRestarts $unit)\"
systemctl set-property --runtime $unit MemoryMax=${ZED_MEMORY_MIB}M";

#[test]
fn zed_holds_a_failing_disk_s_burst_of_events_within_its_memory_bound() {
    // Requirement: roadmap M4.318 -- zed's memory bound, 64 MiB, holds what
    // it holds at most when a disk fails, not only at its start (5.6 MB,
    // `requirements::ZED`). Technique: a measurement under load, on the
    // machine that keeps its pool (the fixture `kept`). Oracle: the cgroup's
    // own `memory.peak` against the bound its manifest says.
    let at = workspace();
    let configuration = kept_in_its_project(&at, |fixture| fixture);
    signing_keys(&at.join("keys"));
    built_answering(
        &at,
        &configuration.display().to_string(),
        (true, None),
        &[PASSPHRASE],
    );
    let (vault, own) = machine_own(&at, "kept");
    its_raw_disk(&at);
    let workspace = at.join("burst");
    std::fs::create_dir_all(&workspace).expect("a directory for the machine");
    let (mut machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), &at),
            &workspace,
            &machine::Machine {
                memory: atomos_qemu::machine::mebibytes(2048),
                disks: vec![booted_from(&started_from(&at))],
                cards: vec![card("52:54:00:00:04:03", Some(0x10), network)],
                credentials: vec![
                    credential("atomos.vault", &own),
                    setup_credential(&at, &vault, &own),
                ],
                ..described(&workspace)
            },
        )
    });
    let said = machine
        .until(
            &["TESTD summary", "Reached target multi-user.target"],
            Timeout::Boot.duration(),
        )
        .plain();
    it_handed_over(&said);
    let script = BURST.replace("${ZED_MEMORY_MIB}", &ZED_MEMORY_MIB.to_string());
    let (ran, read) = logged_in_as("root", port, &at.join("keys/ssh-root"), &script);
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    assert!(ran, "the burst did not run: {read}\n{}", tail(&said));
    let line = read
        .lines()
        .find(|line| line.starts_with("peak="))
        .unwrap_or_else(|| panic!("no line of what zed held: {read}"));
    println!("{READ}: {line}");
    let number = |name: &str| -> u64 {
        line.split(' ')
            .find_map(|part| part.strip_prefix(&format!("{name}=")))
            .and_then(|value| value.parse().ok())
            .unwrap_or_else(|| panic!("no {name} in: {line}"))
    };
    let bound = u64::from(ZED_MEMORY_MIB) * 1024 * 1024;
    assert!(
        number("peak") <= bound,
        "zed held more than its bound of {bound} bytes under the burst: {line}"
    );
    assert_eq!(number("oom"), 0, "the kernel killed in zed's unit: {line}");
    assert_eq!(number("restarts"), 0, "zed was started again: {line}");
    assert!(line.contains(" active=active "), "zed ended: {line}");
    // A burst, not an event: a scrub a second at least, each said.
    assert!(
        number("said") >= 60,
        "zed said too few of the disk's events to be a burst: {line}"
    );
}
