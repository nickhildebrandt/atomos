// SPDX-License-Identifier: Apache-2.0

//! A pool in each state its role meets (roadmap M19.20, decision 0054 as
//! amended 2026-12-29): the properties its root carries and its headroom
//! (Q-509), held by its claim `storage:properties`; a person's own mount
//! of a dataset, where a set-user-ID program and a device node have no
//! effect; a pool full of what snapshots hold, given room by the one
//! command its warning names. And, measured on demand (measurement 0529),
//! what `failmode` does when a member is gone under load, what a dataset
//! whose names are normalised refuses and costs, and what a process
//! without privileges reads through `/dev/zfs`.

use std::path::Path;

use atomos_qemu::machine::{Bus, Disk};
use atomos_testkit::qemu::{beside, plain, serial_number};

use super::booted::{reported, tail};
use super::login::logged_in_as;
use super::pooled::{as_root, booted_on_its_pool, started_on_its_pool_beside};

/// Root's script that mounts two datasets of the pool `data` as a person
/// would, by `zfs mount`: one with the root's `setuid` and `devices`, which
/// it inherits, and one with both on -- the control, where both take
/// effect. In each a copy of `id` with its set-user-ID bit, run by
/// `nobody`, and a device node of the kernel's `null`, written to: each
/// said as `<what> <dataset> <outcome>`, the mount's options beside.
const OWN_MOUNTS: &str = "set -u; \
    for kind in inherited allowed; do \
    d=data/atomos-measured-$kind; at=/run/atomos-measured-$kind; \
    if [ $kind = allowed ]; then o='-o setuid=on -o devices=on'; else o=''; fi; \
    zfs create -o canmount=noauto -o mountpoint=$at $o $d || exit 1; \
    zfs mount $d || exit 1; chmod 755 $at; \
    echo \"MOUNTED $kind $(zfs get -H -o value setuid,devices $d | tr '\\n' ' ')$(findmnt -n -o OPTIONS $at)\"; \
    cp /usr/bin/id $at/id && chmod 4755 $at/id; \
    echo \"SETUID $kind $(setpriv --reuid=65534 --regid=65534 --clear-groups $at/id -u 2>&1)\"; \
    mknod $at/null c 1 3 && chmod 666 $at/null; \
    if (echo written > $at/null) 2>/dev/null; then echo \"DEVICE $kind written\"; \
    else echo \"DEVICE $kind refused\"; fi; \
    zfs destroy -f $d || exit 1; done";

/// Root's script that fills the pool `data` with what snapshots hold, in a
/// dataset of its own: written in 64 MiB files while more than 128 MiB
/// are left, then in single mebibytes, a snapshot after each, until
/// nothing more is taken -- a full pool takes no snapshot either --; then
/// every file deleted, which frees no more than the last mebibyte, which
/// no snapshot holds. Then whether 8 MiB
/// are written, before and after the command the warning `pool-full`
/// names -- the pool's room watch run between, and what it said of that
/// command, read once journald has written what it was handed before
/// (`journalctl --sync`), as it reads a unit's output after the unit has
/// ended; the dataset destroyed and the headroom given back as it was.
/// Each said on a line of its own.
const FILLED_WITH_SNAPSHOTS: &str = "set -u; \
    d=data/atomos-measured-full; at=/run/atomos-measured-full; h=data/atomos-headroom; \
    kept=$(zfs get -H -p -o value refreservation $h) || exit 1; \
    echo \"HEADROOM $kept\"; \
    zfs create -o mountpoint=$at $d || exit 1; \
    i=0; while [ \"$(zfs get -H -p -o value available $d)\" -gt 134217728 ] \
    && dd if=/dev/urandom of=$at/f$i bs=1M count=64 conv=fsync status=none 2>/dev/null \
    && zfs snapshot $d@s$i; do i=$((i+1)); done; \
    while dd if=/dev/urandom of=$at/f$i bs=1M count=1 conv=fsync status=none 2>/dev/null \
    && zfs snapshot $d@s$i 2>/dev/null; do i=$((i+1)); done; \
    rm -f $at/f*; zpool sync data; \
    echo \"FULL after $i files, available $(zfs get -H -p -o value available $d)\"; \
    if dd if=/dev/urandom of=$at/before bs=1M count=8 conv=fsync status=none 2>/dev/null; \
    then echo 'BEFORE written'; else echo 'BEFORE refused'; fi; \
    rm -f $at/before; \
    systemctl start atomos-pool-room-data.service; \
    journalctl --sync; \
    journalctl -q -o cat -u atomos-pool-room-data.service | \
    grep -F 'zfs set refreservation=none data/atomos-headroom' | sed 's/^/WARNED /'; \
    zfs set refreservation=none $h || exit 1; \
    echo \"RELEASED available $(zfs get -H -p -o value available $d)\"; \
    if dd if=/dev/urandom of=$at/after bs=1M count=8 conv=fsync status=none 2>/dev/null; \
    then echo 'AFTER written'; else echo 'AFTER refused'; fi; \
    zfs destroy -r $d || exit 1; zfs set refreservation=$kept $h || exit 1; \
    echo \"GIVEN BACK $(zfs get -H -p -o value refreservation $h)\"";

/// The pooled machine built in `at`: every claim it makes about itself
/// held -- `storage:properties/data` among them, its root's properties,
/// its `failmode` and its headroom as its role and its disks say --; its
/// declared dataset made with names in form D and its journal's without; a
/// person's own `zfs mount` of a dataset that inherits the root's
/// `setuid=off` and `devices=off` gives a set-user-ID program no other
/// user and refuses a device node, where a dataset with both on does
/// either; and its pool, full of what snapshots hold, takes no write after
/// every file is deleted, its room watch names `zfs set
/// refreservation=none data/atomos-headroom`, and it takes one after that
/// command, the headroom given back after.
///
/// # Panics
///
/// Where any of that is not so, naming what was found.
pub(crate) fn a_full_pool_takes_writes_again_by_the_command_its_warning_names(at: &Path) {
    let (machine, port, root, said) = booted_on_its_pool(at);
    assert!(
        reported(&said)
            .iter()
            .any(|line| line.starts_with("TESTD ok storage:properties/data ")),
        "storage:properties/data was not answered:\n{}",
        tail(&said)
    );
    // The declared dataset holds people's files: made with names in form
    // D, UTF-8 alone; the journal's holds programs' data, made as ZFS makes
    // one (the owner's D-20261224-0145, -0146), each read back as ZFS
    // shows it.
    let names = as_root(
        port,
        &root,
        "zfs get -H -o name,property,value normalization,utf8only data/srv \
         data/atomos-journal",
    );
    for line in [
        "data/srv\tnormalization\tformD",
        "data/srv\tutf8only\ton",
        "data/atomos-journal\tnormalization\tnone",
        "data/atomos-journal\tutf8only\toff",
    ] {
        assert!(
            names.lines().any(|said| said == line),
            "the datasets were not made as what they hold asks, {line:?}:\n{names}"
        );
    }
    let mounted = as_root(port, &root, OWN_MOUNTS);
    for line in [
        "SETUID inherited 65534",
        "DEVICE inherited refused",
        "SETUID allowed 0",
        "DEVICE allowed written",
    ] {
        assert!(
            mounted.lines().any(|said| said == line),
            "a person's own mount did not say {line:?}:\n{mounted}"
        );
    }
    let filled = as_root(port, &root, FILLED_WITH_SNAPSHOTS);
    let kept = filled
        .lines()
        .find_map(|line| line.strip_prefix("HEADROOM "))
        .unwrap_or_else(|| panic!("the headroom was not read:\n{filled}"));
    assert_ne!(kept, "0", "the pool keeps no headroom:\n{filled}");
    // The snapshots its backup sent first, the release last, and the
    // command that gives the headroom back with its bytes.
    let back = format!("`zfs set refreservation={kept} data/atomos-headroom`");
    assert!(
        filled.lines().any(|line| {
            line.starts_with("WARNED ")
                && matches!(
                    (line.find("destroy the oldest snapshots"), line.find("refreservation=none")),
                    (Some(first), Some(last)) if first < last
                )
                && line.contains(&back)
        }),
        "the room watch did not name the snapshots first, the headroom's release last and \
         {back}:\n{filled}"
    );
    for line in ["BEFORE refused", "AFTER written"] {
        assert!(
            filled.lines().any(|said| said == line),
            "the full pool did not say {line:?}:\n{filled}"
        );
    }
    assert!(
        filled
            .lines()
            .any(|line| line == format!("GIVEN BACK {kept}")),
        "the headroom was not given back:\n{filled}"
    );
    drop(machine);
}

/// The pools [`pool_states_measured`] makes beside the machine's own, each
/// on a disk of its own: each its `failmode`.
const MODES: [&str; 2] = ["wait", "continue"];

/// The size of each disk of [`MODES`]: 1 GiB, sparse on the host.
const MODE_DISK_BYTES: u64 = 1 << 30;

/// The disk the pool of `failmode` is made on, by the serial the machine
/// names it by.
fn mode_serial(failmode: &str) -> String {
    format!("ATOMOS-FM-{}", failmode.to_ascii_uppercase())
}

/// Root's script that says how the machine's pool and its root read --
/// `failmode`, the root's properties as `zfs get` shows them, the
/// headroom -- and what a process of `nobody`'s reads through `/dev/zfs`:
/// its mode, the rule that gives it, and each question asked, its end and
/// its first lines.
const READ: &str = "echo \"MEASURED failmode $(zpool get -H -o value failmode data)\"; \
    zfs get -H -o property,value,source compression,atime,xattr,acltype,setuid,devices,\
mountpoint,canmount,normalization,utf8only data | sed 's/^/MEASURED root /'; \
    zfs get -H -p -o name,property,value refreservation,used,available,mounted,canmount \
data/atomos-headroom data | sed 's/^/MEASURED headroom /'; \
    echo \"MEASURED record $(zfs get -H -o value atomos:made data)\"; \
    echo \"MEASURED /dev/zfs $(stat -c '%a %U %G' /dev/zfs)\"; \
    grep -h zfs /usr/lib/udev/rules.d/*.rules | sed 's/^/MEASURED rule /'; \
    for ask in 'zpool list -H' 'zpool status data' 'zpool get -H all data' 'zpool history data' \
    'zpool events' 'zfs list -H -o name,used -t all' 'zfs get -H -o property,value all data' \
    'zfs get -H -o value atomos:made data' 'zfs get -H -o value keylocation,keystatus data/srv' \
    'zfs list -t snapshot -H'; do \
    out=$(setpriv --reuid=65534 --regid=65534 --clear-groups -- sh -c \"$ask\" 2>&1); \
    echo \"MEASURED nobody asks '$ask': ended $?, $(printf '%s\\n' \"$out\" | wc -l) lines\"; \
    printf '%s\\n' \"$out\" | head -n 4 | sed 's/^/MEASURED nobody read /'; done";

/// Root's script that measures names on two datasets of the pool `data`:
/// one made with `normalization=formD` and `utf8only=on`, one without.
/// In each: a name that is no UTF-8; a name in its composed and its
/// decomposed form, how many files they make and the bytes `ls` reads
/// back; an archive of the plain one's names unpacked into it; a stream of
/// the other received below it, with and without the normalisation asked
/// of it; git and the container runtimes, where the machine has them; and
/// what 100,000 names cost, made, listed and each looked up, in
/// nanoseconds, and how many are found by their other form. Both destroyed after.
const NAMES: &str = "set -u; composed=$(printf 'caf\\303\\251'); decomposed=$(printf 'cafe\\314\\201'); \
    for kind in normalized plain; do d=data/atomos-measured-$kind; at=/run/atomos-measured-$kind; \
    if [ $kind = normalized ]; then o='-o normalization=formD -o utf8only=on'; else o=''; fi; \
    zfs create -o mountpoint=$at $o $d || exit 1; \
    echo \"MEASURED names $kind $(zfs get -H -o value normalization,utf8only,casesensitivity $d | tr '\\n' ' ')\"; \
    err=$(touch \"$at/$(printf 'bad\\377name')\" 2>&1); echo \"MEASURED names $kind no-utf8 ended $? $err\"; \
    touch \"$at/$composed\" \"$at/$decomposed\"; \
    echo \"MEASURED names $kind forms $(ls $at | grep -c caf) files: $(ls $at | grep caf | od -An -tx1 | tr -s ' \\n' ' ')\"; \
    done; \
    tar -C /run/atomos-measured-plain -cf /run/atomos-measured-names.tar . ; \
    mkdir /run/atomos-measured-normalized/unpacked; \
    err=$(tar -C /run/atomos-measured-normalized/unpacked -xf /run/atomos-measured-names.tar 2>&1); \
    echo \"MEASURED names unpacked ended $? $(echo $err | tr '\\n' ' ')\"; \
    rm /run/atomos-measured-names.tar; \
    for kind in normalized plain; do zfs snapshot data/atomos-measured-$kind@sent || exit 1; done; \
    err=$(zfs send data/atomos-measured-plain@sent | zfs receive data/atomos-measured-normalized/received 2>&1); \
    echo \"MEASURED names plain received below normalized ended $? $(zfs get -H -o value normalization data/atomos-measured-normalized/received 2>&1) $err\"; \
    err=$(zfs send data/atomos-measured-plain@sent | zfs receive -o normalization=formD -o utf8only=on data/atomos-measured-normalized/asked 2>&1); \
    echo \"MEASURED names plain received asked to normalise ended $? $(echo $err | tr '\\n' ' ')\"; \
    err=$(zfs send data/atomos-measured-normalized@sent | zfs receive data/atomos-measured-plain/received 2>&1); \
    echo \"MEASURED names normalized received below plain ended $? $(zfs get -H -o value normalization data/atomos-measured-plain/received 2>&1) $err\"; \
    for program in git podman crun containerd k3s; do \
    echo \"MEASURED names program $program $(command -v $program || echo absent)\"; done; \
    for kind in normalized plain; do many=/run/atomos-measured-$kind/many; mkdir $many; cd $many; \
    start=$(date +%s%N); seq -f \"name-%06g-$composed\" 100000 | xargs touch; zpool sync data; made=$(date +%s%N); \
    count=$(ls -f | wc -l); listed=$(date +%s%N); \
    seq -f \"name-%06g-$composed\" 100000 | xargs stat -c %i | wc -l > /run/atomos-measured-found; found=$(date +%s%N); \
    other=$(seq -f \"name-%06g-$decomposed\" 100000 | xargs stat -c %i 2>/dev/null | wc -l); \
    echo \"MEASURED names many $kind made $((made - start)) listed $((listed - made)) $count looked-up $((found - listed)) found $(cat /run/atomos-measured-found) by-other-form $other\"; \
    cd /; done; rm /run/atomos-measured-found; \
    for kind in normalized plain; do zfs destroy -r data/atomos-measured-$kind || exit 1; done";

/// Root's script that measures `failmode=<mode>` on a pool of its own, on
/// the disk of [`mode_serial`]: a writer started on it, the disk's virtio
/// device unbound under it, what the writer, a reader and `zpool status`
/// do in the next 20 and 10 seconds -- each in a unit of its own, since a
/// call into a suspended pool may never end --; the device bound again,
/// `zpool clear` asked, and what each does after. The pool destroyed
/// where it can be, each unit stopped.
fn detached(mode: &str) -> String {
    let serial = mode_serial(mode);
    format!(
        "set -u; pool=atomos-measured-{mode}; at=/run/$pool; disk=/dev/disk/by-id/virtio-{serial}; \
         zpool create -o failmode={mode} -O mountpoint=$at $pool $disk || exit 1; \
         systemd-run -q --unit=$pool-writer sh -c \"while dd if=/dev/urandom of=$at/f bs=1M count=16 conv=fsync status=none; do :; done; echo writer ended \\$?\"; \
         sleep 3; device=$(basename $(readlink -f /sys/class/block/$(basename $(readlink -f $disk))/device)); \
         echo $device > /sys/bus/virtio/drivers/virtio_blk/unbind; gone=$(date +%s); \
         systemd-run -q --unit=$pool-reader sh -c \"ls -l $at; echo reader ended \\$?\"; \
         systemd-run -q --unit=$pool-status sh -c \"zpool status $pool; echo status ended \\$?\"; \
         sleep 20; \
         for unit in writer reader status; do \
         echo \"MEASURED failmode {mode} detached $unit $(systemctl show -P ActiveState $pool-$unit.service)\"; \
         journalctl -q -o cat -u $pool-$unit.service | tail -n 12 | sed \"s/^/MEASURED failmode {mode} detached $unit said /\"; done; \
         journalctl -q -k -o cat --since=@$gone | grep -i -e zfs -e zio -e suspend -e virtio | tail -n 8 | sed 's/^/MEASURED failmode {mode} kernel /'; \
         echo $device > /sys/bus/virtio/drivers/virtio_blk/bind; sleep 5; \
         systemd-run -q --unit=$pool-clear sh -c \"zpool clear $pool; echo clear ended \\$?; zpool status -x $pool\"; \
         sleep 20; \
         for unit in writer reader status clear; do \
         echo \"MEASURED failmode {mode} back $unit $(systemctl show -P ActiveState $pool-$unit.service)\"; \
         journalctl -q -o cat -u $pool-$unit.service | tail -n 4 | sed \"s/^/MEASURED failmode {mode} back $unit said /\"; done; \
         systemctl stop $pool-writer.service; \
         systemd-run -q --unit=$pool-destroy sh -c \"zpool destroy -f $pool; echo destroy ended \\$?\"; sleep 10; \
         echo \"MEASURED failmode {mode} destroyed $(systemctl show -P ActiveState $pool-destroy.service)\""
    )
}

/// Root's script that makes every write to the member of the machine's
/// own pool `data` fail, by `zinject`, under `failmode=<mode>`, a writer
/// started at `/srv`; a unit of the system's, started by systemd's timer
/// at 90 seconds, clears the fault and the pool. Ends 20 seconds on,
/// what the pool says then said, which the next login measures.
fn state_failed(mode: &str) -> String {
    format!(
        "set -u; zpool set failmode={mode} data || exit 1; \
         vdev=$(zpool status -P data | awk '$1 ~ /^\\/dev\\// {{print $1; exit}}'); \
         echo \"MEASURED state {mode} member $vdev\"; \
         systemd-run -q --on-active=90 --unit=atomos-measured-cleared-{mode} sh -c 'zinject -c all; zpool clear data; zpool set failmode=wait data'; \
         zinject -d $vdev -e io -T write -f 100 data; \
         systemd-run -q --unit=atomos-measured-state-writer-{mode} sh -c 'dd if=/dev/urandom of=/srv/atomos-measured-{mode} bs=1M count=64 conv=fsync status=none; echo writer ended $?; rm -f /srv/atomos-measured-{mode}'; \
         echo \"MEASURED state {mode} injected at $(date +%s)\"; sleep 20; \
         zpool status -x data | sed 's/^/MEASURED state {mode} twenty seconds on /'"
    )
}

/// Root's script, run after [`state_failed`] has cleared: what the
/// writer, the pool and the kernel said.
fn state_after(mode: &str) -> String {
    format!(
        "echo \"MEASURED state {mode} cleared $(systemctl show -P ActiveState atomos-measured-cleared-{mode}.service) writer $(systemctl show -P ActiveState atomos-measured-state-writer-{mode}.service)\"; \
         journalctl -q -o cat -u atomos-measured-state-writer-{mode}.service | tail -n 4 | sed 's/^/MEASURED state {mode} writer said /'; \
         zpool status -x data | sed 's/^/MEASURED state {mode} pool /'; \
         echo \"MEASURED state {mode} failmode $(zpool get -H -o value failmode data)\"; \
         journalctl -q -k -o cat -b | grep -i -e suspend -e 'zio pool' | tail -n 6 | sed 's/^/MEASURED state {mode} kernel /'"
    )
}

/// What of the machine's console [`pool_states_measured`] says after each
/// round on its own pool: OpenZFS's suspension and its I/O errors, a task
/// blocked, the kernel's out-of-memory killer, a stop or a restart.
const CONSOLE_KEPT: [&str; 7] = [
    "suspended",
    "zio pool=data",
    "blocked for more than",
    "Out of memory",
    "reboot",
    "Power down",
    "sshd",
];

/// Measurement 0529: on the pooled machine built in `at`, two disks of
/// [`MODE_DISK_BYTES`] beside its own: how its pool reads ([`READ`]),
/// what names a normalised dataset refuses and what they cost
/// ([`NAMES`]), what each `failmode` does with a pool whose one member is
/// gone under a writer ([`detached`]), and what the machine's own pool
/// does, and whether root logs in, while every write to its member fails
/// ([`state_failed`]): each login's time said beside. Every line
/// `MEASURED ...`.
///
/// # Panics
///
/// Where the machine does not boot, or root's script does not run.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn pool_states_measured(at: &Path) {
    let disks: Vec<Disk> = MODES
        .iter()
        .enumerate()
        .map(|(n, mode)| {
            let file = at.join(format!("measured-{mode}.img"));
            std::fs::File::create(&file)
                .and_then(|made| made.set_len(MODE_DISK_BYTES))
                .unwrap_or_else(|why| panic!("{}: {why}", file.display()));
            Disk {
                serial: Some(serial_number(&mode_serial(mode))),
                ..beside(&file, Bus::Virtio, n)
            }
        })
        .collect();
    let (machine, port, root, said) = started_on_its_pool_beside(at, None, &disks);
    for line in reported(&said)
        .iter()
        .filter(|line| line.contains("storage:"))
    {
        println!("MEASURED claim {line}");
    }
    println!("{}", as_root(port, &root, READ));
    println!("{}", as_root(port, &root, NAMES));
    for mode in MODES {
        println!("{}", as_root(port, &root, &detached(mode)));
    }
    for mode in MODES {
        println!("{}", as_root(port, &root, &state_failed(mode)));
        let began = std::time::Instant::now();
        let (ran, during) = logged_in_as("root", port, &root, "date +%s; zpool status -x data");
        println!(
            "MEASURED state {mode} login during ran {ran} after {} ms: {}",
            began.elapsed().as_millis(),
            during.replace('\n', " | ")
        );
        let (ran, after) = logged_in_as(
            "root",
            port,
            &root,
            &format!(
                "while systemctl -q is-active atomos-measured-cleared-{mode}.timer; do sleep 1; done; \
                 sleep 5; {}",
                state_after(mode)
            ),
        );
        println!("MEASURED state {mode} after ran {ran}\n{after}");
        for line in plain(&machine.said())
            .lines()
            .filter(|line| CONSOLE_KEPT.iter().any(|kept| line.contains(kept)))
        {
            println!("MEASURED state {mode} console {line}");
        }
    }
    drop(machine);
}

/// The serial of the disk [`data_pool_failing_writes_measured`] makes its
/// pool of data on.
const DATA_SERIAL: &str = "ATOMOS-FM-DATA";

/// Root's script that makes a pool of data on the disk of [`DATA_SERIAL`],
/// `failmode=wait`, a writer of 64 MiB at a time on it, and every write to
/// its member failed by `zinject`, a unit of systemd's timer clearing the
/// fault and the pool 240 seconds on. A sampler, a unit of its own, says
/// every five seconds for five minutes what holds the machine's memory --
/// `/proc/meminfo`'s figures, the ARC's size and dirty data, the three
/// largest caches of the kernel's slab and of OpenZFS's own -- and the
/// pool's state, each line to the console as well (`/dev/kmsg`), so that
/// what is said outlives a machine that ends; ten seconds into the
/// fault, the allocations of 64, 96 and 128 bytes from the kernel's
/// caches -- OpenZFS's own among them -- for two seconds, counted by their
/// callers' stacks in the kernel's own histogram (its event trigger), the
/// most frequent first; OpenZFS's fault-management counters each sample,
/// and the tunables that bound its queue of events, read before the fault.
/// Ends at once.
const DATA_FAILING: &str = "set -u
echo on > /proc/sys/kernel/printk_devkmsg
pool=atomos-measured-data
at=/run/$pool
zpool create -o failmode=wait -O mountpoint=$at $pool /dev/disk/by-id/virtio-ATOMOS-FM-DATA || exit 1
cat > /run/atomos-measured-sample <<'SAMPLE'
for i in $(seq 60); do
  memory=$(awk '/^(MemAvailable|Dirty|Writeback|Slab|SUnreclaim|AnonPages|Percpu):/ {printf \"%s %s \", $1, $2}' /proc/meminfo)
  arc=$(awk '$1 == \"size\" || $1 == \"anon_size\" || $1 == \"memory_free_bytes\" {printf \"%s %s \", $1, $3}' /proc/spl/kstat/zfs/arcstats)
  slab=$(awk 'NR > 2 {print $1, $3 * $4}' /proc/slabinfo | sort -k2 -n -r | head -n 3 | tr '\\n' ' ')
  spl=$(awk 'NR > 2 {print $1, $3}' /proc/spl/kmem/slab | sort -k2 -n -r | head -n 3 | tr '\\n' ' ')
  fm=$(awk 'NR > 2 {printf \"%s %s \", $1, $3}' /proc/spl/kstat/zfs/fm)
  line=\"atomos-measured sample $i $(date +%s) $memory arc $arc slab $slab spl $spl fm $fm pool $(zpool list -H -o health atomos-measured-data)\"
  echo \"$line\"
  echo \"$line\" > /dev/kmsg
  if [ \"$i\" = 1 ]; then
    echo \"atomos-measured tunables $(cd /sys/module/zfs/parameters && grep . zfs_zevent_len_max zfs_zevent_retain_max zfs_zevent_retain_expire_secs | tr '\\n' ' ')\" > /dev/kmsg
  fi
  if [ \"$i\" = 3 ]; then
    t=/sys/kernel/tracing
    [ -d $t/events ] || mount -t tracefs tracefs $t
    echo 64 > $t/buffer_size_kb
    k=$t/events/kmem/kmem_cache_alloc
    echo 'hist:keys=common_stacktrace:vals=hitcount:sort=hitcount.descending:size=512 if bytes_alloc == 64 || bytes_alloc == 96 || bytes_alloc == 128' > $k/trigger
    echo 1 > $k/enable; sleep 2; echo 0 > $k/enable
    grep -v '^#' $k/hist | head -n 240 | while IFS= read -r said; do
      echo \"atomos-measured cached $said\" > /dev/kmsg
    done
  fi
  sleep 5
done
SAMPLE
systemd-run -q --unit=atomos-measured-sampler sh /run/atomos-measured-sample
systemd-run -q --on-active=240 --unit=atomos-measured-cleared sh -c 'zinject -c all; zpool clear atomos-measured-data'
systemd-run -q --unit=atomos-measured-writer sh -c \"while dd if=/dev/urandom of=$at/f bs=1M count=64 conv=fsync status=none; do :; done; echo writer ended \\$?\"
sleep 5
zinject -d /dev/disk/by-id/virtio-ATOMOS-FM-DATA-part1 -e io -T write -f 100 $pool
echo \"MEASURED data injected at $(date +%s)\"
";

/// What of the console [`data_pool_failing_writes_measured`] says: the
/// sampler's lines, OpenZFS's, the kernel's out-of-memory killer and hung
/// tasks, a panic, and a new boot.
const DATA_CONSOLE: [&str; 9] = [
    "atomos-measured",
    "suspended",
    "Out of memory",
    "blocked for more than",
    "Kernel panic",
    "panic",
    "watchdog",
    "reboot:",
    "secureboot: Secure boot enabled",
];

/// Measurement 0529, the pool of data: on the pooled machine built in
/// `at`, a disk of [`MODE_DISK_BYTES`] beside its own, a pool of data on
/// it whose every write fails under a writer ([`DATA_FAILING`]), the
/// kernel's allocations of 64, 96 and 128 bytes traced for a second each
/// with their stacks, the functions most on them said; five
/// minutes on, whether root logs in, what the pool and the writer said,
/// and what the console said. Every line `MEASURED ...`.
///
/// # Panics
///
/// Where the machine does not boot, or root's first script does not run.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn data_pool_failing_writes_measured(at: &Path) {
    let file = at.join("measured-data.img");
    std::fs::File::create(&file)
        .and_then(|made| made.set_len(MODE_DISK_BYTES))
        .unwrap_or_else(|why| panic!("{}: {why}", file.display()));
    let disk = Disk {
        serial: Some(serial_number(DATA_SERIAL)),
        ..beside(&file, Bus::Virtio, 0)
    };
    let (machine, port, root, _) = started_on_its_pool_beside(at, None, &[disk]);
    println!("{}", as_root(port, &root, DATA_FAILING));
    let (ran, after) = logged_in_as(
        "root",
        port,
        &root,
        "while systemctl -q is-active atomos-measured-sampler.service; do sleep 5; done; \
         zpool status -x atomos-measured-data; journalctl -q -o cat -u atomos-measured-writer.service \
         | tail -n 4; cat /proc/sys/kernel/panic /proc/sys/kernel/hung_task_panic \
         /proc/sys/vm/panic_on_oom /sys/module/zfs/parameters/zfs_dirty_data_max \
         /sys/module/zfs/parameters/zfs_deadman_failmode",
    );
    println!("MEASURED data after ran {ran}\n{after}");
    for line in plain(&machine.said())
        .lines()
        .filter(|line| DATA_CONSOLE.iter().any(|kept| line.contains(kept)))
    {
        println!("MEASURED data console {line}");
    }
    drop(machine);
}

/// Measurement 0529, `/dev/zfs` narrowed: the pooled machine built in
/// `at`, its device root's alone by the image's own rule
/// (`storage:zfs_device`; at first, 2026-12-29, `0660` by a rule laid for
/// the measurement, before the image had its own), started; the node's
/// mode, every claim that did not hold, every unit that failed, and what
/// the journal says of `/dev/zfs` refused. Every line `MEASURED ...`.
///
/// # Panics
///
/// Where the machine does not boot, or root's script does not run.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn dev_zfs_narrowed_measured(at: &Path) {
    let own = super::pooled::pooled_built(at);
    let workspace = at.join("narrowed");
    std::fs::create_dir_all(&workspace).expect("a directory for the start");
    let (machine, port) = super::pooled::pooled_started_as(at, &workspace, &own, (None, &[]));
    let said = machine
        .until(
            &["TESTD summary"],
            atomos_testkit::timeout::Timeout::Boot.duration(),
        )
        .plain();
    for line in reported(&said)
        .iter()
        .filter(|line| !line.starts_with("TESTD ok "))
    {
        println!("MEASURED narrowed claim {line}");
    }
    let root = at.join("keys/ssh-root");
    super::vm::root_logs_in(&machine, port, &root);
    println!(
        "{}",
        as_root(
            port,
            &root,
            "echo \"MEASURED narrowed /dev/zfs $(stat -c '%a %U %G' /dev/zfs)\"; \
             systemctl --failed --plain --no-legend | sed 's/^/MEASURED narrowed failed /'; \
             journalctl -b -q -o cat | grep -i -e '/dev/zfs' -e 'permission denied' \
             | sort | uniq -c | sort -n -r | head -n 20 | sed 's/^/MEASURED narrowed said /'"
        )
    );
    drop(machine);
}

/// attack-r35's act, its first half (attack-r35-1, roadmap M19.76): root's
/// script that grants everybody `snapshot` and `send` on every dataset of
/// the pool `data` below its root, as whoever holds the disk could without
/// any key -- the grants lie outside a dataset's encryption.
const GRANTED_TO_EVERYBODY: &str = "set -eu; \
    for d in $(zfs list -H -o name -r data | tail -n +2); do zfs allow -e snapshot,send \"$d\"; done";

/// Its second half, at the start after: udev started again, which gives
/// every static node its owner and mode anew; ZFS's device as `stat` says
/// it then; each grant still standing, as `zfs allow` lists it; the device
/// opened by `nobody`; and `nobody`'s snapshot of each dataset, and whether
/// one was made -- each said as a line of its own.
const ASKED_BY_NOBODY: &str = "set -u; \
    systemctl restart systemd-udevd.service && udevadm settle; echo \"RESTARTED $?\"; \
    echo \"DEVICE $(stat -c '%F %U:%G %a' /dev/zfs)\"; \
    nobody() { setpriv --reuid=65534 --regid=65534 --clear-groups -- \"$@\"; }; \
    said=$(nobody sh -c ': <>/dev/zfs' 2>&1); echo \"OPENED $? $said\"; \
    for d in $(zfs list -H -o name -r data | tail -n +2); do \
    zfs allow \"$d\" | grep -q -E '^[[:space:]]+everyone (send,snapshot|snapshot,send)$' \
    && echo \"GRANTED $d\"; \
    said=$(nobody zfs snapshot \"$d@nobody\" 2>&1); echo \"SNAPSHOT $d $? $said\"; \
    echo \"MADE $d $(zfs list -H -t snapshot -o name \"$d\" | grep -c '@nobody$')\"; done";

/// attack-r35's act on the machine reached through `port` by `root`'s key,
/// its first half: every dataset of `data` below its root granted to
/// everybody, to be asked by [`nobody_opens_zfs_s_device`] at the next
/// start.
///
/// # Panics
///
/// Where root's script does not run.
pub(crate) fn everybody_granted_snapshot_and_send(port: u16, root: &Path) {
    as_root(port, root, GRANTED_TO_EVERYBODY);
}

/// attack-r35's act, its second half, at the start after
/// [`everybody_granted_snapshot_and_send`]: ZFS's device is root's alone,
/// `0600`, after udev started again too; each dataset's grant to
/// everybody still stands, so what refuses `nobody` is the device and
/// nothing else -- its open refused, `Permission denied` (`EACCES`), and
/// its `zfs snapshot` of each dataset with it, none made.
///
/// # Panics
///
/// Where any of that is otherwise.
pub(crate) fn nobody_opens_zfs_s_device(port: u16, root: &Path) {
    let said = as_root(port, root, ASKED_BY_NOBODY);
    assert!(
        said.lines().any(|line| line == "RESTARTED 0"),
        "udev did not start again:\n{said}"
    );
    assert!(
        said.lines()
            .any(|line| line == "DEVICE character special file root:root 600"),
        "ZFS's device is not root's alone:\n{said}"
    );
    assert!(
        said.lines().any(|line| line.starts_with("OPENED ")
            && !line.starts_with("OPENED 0 ")
            && line.ends_with("Permission denied")),
        "nobody's open of the device was not refused:\n{said}"
    );
    let datasets: Vec<&str> = said
        .lines()
        .filter_map(|line| line.strip_prefix("MADE "))
        .collect();
    assert!(datasets.len() >= 3, "too few datasets asked:\n{said}");
    for made in datasets {
        let (dataset, count) = made.rsplit_once(' ').unwrap_or((made, ""));
        assert_eq!(count, "0", "nobody made a snapshot of {dataset}:\n{said}");
        assert!(
            said.lines()
                .any(|line| line == format!("GRANTED {dataset}")),
            "{dataset}'s grant to everybody does not stand:\n{said}"
        );
        assert!(
            said.lines().any(|line| line
                .strip_prefix(&format!("SNAPSHOT {dataset} "))
                .is_some_and(|rest| !rest.starts_with("0 ") && rest.contains("Permission denied"))),
            "nobody's snapshot of {dataset} was not refused at the device:\n{said}"
        );
    }
}
