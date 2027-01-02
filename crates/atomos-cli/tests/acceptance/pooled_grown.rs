// SPDX-License-Identifier: Apache-2.0

//! What a pool atomos makes is created with, held on a running machine
//! (roadmap M19.20, M19.24; 04-poolproperties): the pool grown once its
//! member is replaced by a larger one, a partition named as atomos names a
//! member, on a disk of its own (`autoexpand`), its breaker the same
//! replacement with the property off; the pool atomos's own unit made
//! enabling the features of the set the two-slot rule names alone, none a
//! slot before of an older series would not read; a property of a dataset
//! set by hand said and left at the next start, never set back
//! (D-20261223-0423-2); and, on demand, the names the pinned OpenZFS gives
//! its properties and the intent log's replay of writes raced over one
//! block (OpenZFS #20475).

use std::os::unix::fs::FileExt as _;
use std::path::Path;

use atomos_config::schema::storage::{COMPATIBILITY, member};
use atomos_image::gpt::{self, Guid, Kind, Partition, Table};
use atomos_image::sector::Size;
use atomos_qemu::machine::{Bus, Disk};
use atomos_testkit::qemu::{beside, serial_number};

use super::pooled::{as_root, started_on_its_pool_beside};
use super::slots::{FIRST, SECTOR};

/// The pool's own member: a partition of [`crate`]'s pooled machine's
/// `capacity`, 2 GiB.
const MEMBER_BYTES: u64 = 2 << 30;

/// The larger disks the member is replaced by, each one partition of the
/// whole disk named as atomos names the pool's next member: the first
/// with `autoexpand` off, the second with it on.
const LARGER: [(&str, u64, u32); 2] =
    [("ATOMOS-GROW-0", 4 << 30, 2), ("ATOMOS-GROW-1", 6 << 30, 3)];

/// The series a slot before of an older OpenZFS carries: OpenZFS's series
/// before the pinned one, whose file every image ships among OpenZFS's
/// feature sets. The slot before's own import of a pool the slot after
/// made is 47-trialstate's, which carries an image of each series; here
/// the pool is held by what such a slot reads -- the features enabled.
const OLDER_SERIES: &str = "openzfs-2.3";

/// A disk of `bytes` beside the machine built in `at`, named `name` there,
/// its serial `serial`, at `n`.
fn larger(at: &Path, (serial, bytes): (&str, u64), n: usize) -> Disk {
    let file = at.join(format!("{serial}.img"));
    std::fs::File::create(&file)
        .and_then(|made| made.set_len(bytes))
        .unwrap_or_else(|why| panic!("{}: {why}", file.display()));
    Disk {
        serial: Some(serial_number(serial)),
        ..beside(&file, Bus::Virtio, n)
    }
}

/// A disk of `bytes` beside the machine built in `at`, its serial
/// `serial`, at `n`, holding one partition of all of it, a pool's member
/// named as atomos names the pool `data`'s `number`th
/// ([`member`]; Q-370).
fn partitioned(at: &Path, (serial, bytes, number): (&str, u64, u32), n: usize) -> Disk {
    let disk = larger(at, (serial, bytes), n);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(at.join(format!("{serial}.img")))
        .expect("the disk laid");
    let sectors = bytes / SECTOR;
    let mut guid = *b"grown member    ";
    guid[13] = b'0' + u8::try_from(number).expect("a small number");
    let table = gpt::write(&Table {
        guid: Guid::from_bytes(*b"a larger disk   "),
        sector: Size::Bytes512,
        sectors,
        partitions: vec![Partition {
            kind: Kind::PoolMember,
            guid: Guid::from_bytes(guid),
            first: FIRST,
            sectors: sectors - FIRST - 33,
            name: member("data", number),
        }],
    })
    .expect("a table");
    file.write_all_at(&table.front, 0).expect("written");
    file.write_all_at(&table.back, (sectors - 33) * SECTOR)
        .expect("written");
    disk
}

/// Root's script that replaces the pool `data`'s one member by the
/// partition named `name`, found by the name the kernel reads of its
/// table, with `autoexpand` set to `autoexpand` first, waits for its
/// resilver, and says the pool's size in bytes once it stops moving
/// within 30 seconds: `size <bytes>`.
fn replaced(name: &str, autoexpand: &str) -> String {
    format!(
        "set -u; zpool set autoexpand={autoexpand} data || exit 1; \
         udevadm settle; \
         found=$(grep -lx 'PARTNAME={name}' /sys/class/block/*/uevent) || exit 1; \
         partition=/dev/$(basename \"$(dirname \"$found\")\"); \
         member=$(zpool list -vHgP data | awk '$1 ~ /^[0-9]+$/ {{g = $1}} END {{print g}}'); \
         zpool replace data \"$member\" \"$partition\" || exit 1; \
         timeout 300 zpool wait -t replace,resilver data || exit 1; \
         last=; for i in $(seq 30); do now=$(zpool list -Hp -o size data); \
         [ \"$now\" = \"$last\" ] && [ $i -gt 5 ] && break; last=$now; sleep 1; done; \
         echo \"size $now expandsize $(zpool list -Hp -o expandsize data)\""
    )
}

/// The pool's size in bytes as `said`'s `size` line says it.
fn size_of(said: &str) -> u64 {
    said.lines()
        .find_map(|line| line.strip_prefix("size "))
        .and_then(|rest| rest.split(' ').next())
        .and_then(|bytes| bytes.parse().ok())
        .unwrap_or_else(|| panic!("no size said:\n{said}"))
}

/// Roadmap M19.20 on a running machine: the pool `data` atomos created
/// says `autoexpand=on`, and its member replaced with it on by a larger
/// one -- a partition of all of a larger disk, named as atomos names a
/// member, the form atomos lays a member out in -- it grows to that
/// partition's size within its last gibibyte; the same replacement with
/// it off leaves it its member's size (zpoolprops(7) `autoexpand`) -- the
/// breaker, run first. A member's own partition grown in place is not
/// grown by ZFS: that waits for the partition's growth (roadmap M19.23).
pub(crate) fn grows_once_its_member_is_replaced_by_a_larger_disk(at: &Path) {
    let disks: Vec<Disk> = LARGER
        .iter()
        .enumerate()
        .map(|(n, disk)| partitioned(at, *disk, n))
        .collect();
    let (machine, port, root, _) = started_on_its_pool_beside(at, None, &disks);
    let created = as_root(port, &root, "zpool get -H -o value autoexpand data");
    assert_eq!(created.trim(), "on", "atomos created the pool so");
    let [(_, off_bytes, off_number), (_, on_bytes, on_number)] = LARGER;
    let off = replaced(&member("data", off_number), "off");
    let kept = size_of(&as_root(port, &root, &off));
    assert!(
        kept < MEMBER_BYTES,
        "with autoexpand off the pool grew to {kept} bytes on a disk of {off_bytes}"
    );
    let on = replaced(&member("data", on_number), "on");
    let grown = size_of(&as_root(port, &root, &on));
    assert!(
        grown > on_bytes - (1 << 30) && grown <= on_bytes,
        "with autoexpand on the pool is {grown} bytes on a disk of {on_bytes}"
    );
    drop(machine);
}

/// Roadmap M19.24's two-slot rule on a running machine, on the pool
/// `data` atomos's own unit created at the machine's first start: it
/// names the set the rule gives where no other slot's image is known --
/// the image's own, [`COMPATIBILITY`] (`atomos_zfs_model::compatibility::
/// created`, whose own tests hold the choice between two series) -- and
/// enables that set's features alone, none of a series after it, so that
/// every slot of its series reads each feature it finds. Broken by the
/// set of a slot before of an older series, [`OLDER_SERIES`], which does
/// not name every feature the pool enabled: a pool made under the newer
/// set, the two slots' older not taken, is one such a slot could not read.
pub(crate) fn keeps_to_the_older_slot_s_feature_set(at: &Path) {
    let (machine, port, root, _) = started_on_its_pool_beside(at, None, &[]);
    assert_ne!(
        OLDER_SERIES, COMPATIBILITY,
        "a series before the carried one"
    );
    let said = as_root(
        port,
        &root,
        &format!(
            "echo \"compatibility $(zpool get -H -o value compatibility data)\"; \
             zpool get -H -o property,value all data | while read -r property value; do \
             case $property in feature@*) [ \"$value\" = disabled ] || \
             echo \"pool ${{property#feature@}}\";; esac; done; \
             sed -n '/^[a-z]/s/^/set /p' /usr/share/zfs/compatibility.d/{COMPATIBILITY}; \
             sed -n '/^[a-z]/s/^/older /p' /usr/share/zfs/compatibility.d/{OLDER_SERIES}"
        ),
    );
    let named = |kind: &str| {
        said.lines()
            .filter_map(|line| line.strip_prefix(kind))
            .map(str::to_owned)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let (enabled, set, older) = (named("pool "), named("set "), named("older "));
    assert!(
        said.lines()
            .any(|line| line == format!("compatibility {COMPATIBILITY}")),
        "atomos's unit did not create the pool under {COMPATIBILITY}:\n{said}"
    );
    assert!(
        !set.is_empty() && !older.is_empty(),
        "the sets are not on the machine:\n{said}"
    );
    assert!(
        enabled.is_subset(&set) && !enabled.is_empty(),
        "the pool enables what {COMPATIBILITY} does not name: {:?}\n{said}",
        enabled.difference(&set).collect::<Vec<_>>()
    );
    assert!(
        !enabled.is_subset(&older),
        "the breaker: {OLDER_SERIES} names every feature the pool enabled:\n{said}"
    );
    drop(machine);
}

/// D-20261223-0423-2 on a running machine: the pool `data`'s dataset
/// `data/srv`, whose profile atomos gave it at its first start, its
/// `recordsize` set by hand to another value, is left so by the import
/// that runs again -- never set back -- and the import says it, the
/// dataset, the value found and the one atomos gives; and the check the
/// claims run of a dataset's profile (`atomos-pools profile`, which
/// `storage:profile` asks, and `storage:properties` judges alike) fails
/// on it. Broken by the property as atomos gives it: nothing said, and the
/// check passes.
pub(crate) fn leaves_a_property_set_by_hand_and_says_it(at: &Path) {
    let (machine, port, root, _) = started_on_its_pool_beside(at, None, &[]);
    // The import run again, and what the boot's journal says of the
    // dataset's record size within ten seconds -- journald takes an entry
    // a moment after the unit ended --: nothing before a person sets it.
    let again = "systemctl restart atomos-pool-import-data.service; \
                 for i in $(seq 10); do \
                 journalctl --boot --quiet --output=cat | grep -F 'data/srv has recordsize' \
                 && break; sleep 1; done; \
                 echo \"now $(zfs get -H -o value recordsize data/srv)\"; \
                 /usr/lib/atomos/atomos-pools profile data/srv recordsize=128K > /dev/null 2>&1; \
                 echo \"judged $?\"";
    let kept = as_root(port, &root, again);
    assert!(
        kept.lines().any(|line| line == "now 128K")
            && !kept.contains("has recordsize")
            && kept.lines().any(|line| line == "judged 0"),
        "the breaker: the profile as given is said departed, or its check fails:\n{kept}"
    );
    let left = as_root(
        port,
        &root,
        &format!("zfs set recordsize=64K data/srv && {again}"),
    );
    assert!(
        left.lines().any(|line| line == "now 64K"),
        "the property set by hand was set back:\n{left}"
    );
    assert!(
        left.lines()
            .any(|line| line.starts_with("judged ") && line != "judged 0"),
        "the check the claims run passed on the property set by hand:\n{left}"
    );
    assert!(
        left.contains("the dataset data/srv has recordsize 65536, not 131072 as atomos gave it"),
        "the import did not say the property it left:\n{left}"
    );
    drop(machine);
}

/// The disk the raced writes are made on.
const RACED_SERIAL: &str = "ATOMOS-RACED-0";

/// The length of each raced write: a line of nine bytes 3555 times, within
/// the sizes OpenZFS 2.4.5 logs as a copy of the data (`WR_NEED_COPY`,
/// 7681 to 32767 bytes written with `O_DSYNC`: `module/zfs/zfs_log.c` and
/// `zil.c`'s `zil_write_state`), without a log device.
const RACED_BYTES: u32 = 31_995;

/// Root's script of one round of OpenZFS #20475 under `logbias=bias`: a
/// file of two records of 128 KiB on its own dataset, the pool frozen
/// (`zpool freeze`: nothing synced but the intent log, as the ZFS test
/// suite's `slog_replay_fs` tests make a crash), two writers each writing
/// the file's first [`RACED_BYTES`] again and again with `O_DSYNC`, each
/// write one number of its own repeated, for 15 seconds; then the pool
/// exported and imported again, its log replayed, and the region read:
/// `MEASURED raced <bias> <round> lines <n> ...`, `n` the distinct lines it
/// holds -- one where the last write logged is whole, more where the
/// replay left a mix of two.
fn raced(bias: &str, round: u32) -> String {
    format!(
        "set -u; zfs create -o recordsize=128K -o logbias={bias} -o mountpoint=/run/raced \
         raced/f || exit 1; \
         dd if=/dev/urandom of=/run/raced/f bs=128K count=2 status=none && sync || exit 1; \
         rm -f /run/raced-stop; zpool freeze raced || exit 1; \
         w() {{ i=0; while [ ! -e /run/raced-stop ]; do i=$((i + 1)); \
         yes \"$(printf '%s%07d' \"$1\" \"$i\")\" | head -c {RACED_BYTES} > /run/raced-$1; \
         dd if=/run/raced-$1 of=/run/raced/f bs={RACED_BYTES} count=1 conv=notrunc \
         oflag=dsync status=none || break; done; echo \"$i\" > /run/raced-count-$1; }}; \
         w a & w b & sleep 15; touch /run/raced-stop; wait; \
         zpool export raced || exit 1; \
         zpool import -f -d /dev/disk/by-id raced || exit 1; \
         echo \"MEASURED raced {bias} {round} lines $(head -c {RACED_BYTES} /run/raced/f | \
         sort -u | wc -l) first $(head -n 1 /run/raced/f) writes $(cat /run/raced-count-a) \
         $(cat /run/raced-count-b)\"; zfs destroy raced/f || exit 1"
    )
}

/// The names the pinned OpenZFS gives its properties, as its own tools
/// list them of a pool and of a dataset made now, and OpenZFS #20475's
/// rounds under `logbias=latency` and `throughput`: printed as
/// `MEASURED`, read into the fixture and the measurement by hand
/// (roadmap M19.20; the coordinator, 2027-01-01 02:48).
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn openzfs_read_and_raced(at: &Path) {
    let disk = larger(at, (RACED_SERIAL, 4 << 30), 0);
    let (machine, port, root, _) = started_on_its_pool_beside(at, None, &[disk]);
    println!(
        "{}",
        as_root(
            port,
            &root,
            &format!(
                "set -u; zpool create -o cachefile=none -o ashift=12 -O mountpoint=none \
                 raced /dev/disk/by-id/virtio-{RACED_SERIAL} || exit 1; \
                 echo \"MEASURED version $(zfs version | tr '\\n' ' ')\"; \
                 zpool get -H -o property all raced | grep -v '^feature@' | \
                 sed 's/^/MEASURED pool /'; \
                 zfs get -H -o property all raced | sed 's/^/MEASURED dataset /'"
            )
        )
    );
    for bias in ["latency", "throughput"] {
        for round in 1..=6 {
            println!("{}", as_root(port, &root, &raced(bias, round)));
        }
    }
    drop(machine);
}
