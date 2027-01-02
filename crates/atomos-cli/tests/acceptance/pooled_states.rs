// SPDX-License-Identifier: Apache-2.0

//! A pool in each state its role meets (roadmap M19.20, decision 0054 as
//! amended 2026-12-29): the properties its root carries and its headroom
//! (Q-509), held by its claim `storage:properties`; a person's own mount
//! of a dataset, where a set-user-ID program and a device node have no
//! effect; a pool full of what snapshots hold, given room by the one
//! command its warning names. And, measured and taken again in stage 3's
//! measurements stage (measurement 0529), what `failmode` does when a
//! member is gone under load, what a dataset whose names are normalised
//! refuses and costs, what a process without privileges reads through
//! `/dev/zfs`, what a pool of data whose every write fails does to its
//! machine, and what a `/dev/zfs` of root's alone breaks.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_qemu::machine::{Bus, Disk};
use atomos_qemu::monitor::Failing;
use atomos_testkit::qemu::{beside, plain, serial_number};
use atomos_testkit::timeout::Timeout;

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
/// command; the dataset destroyed and the headroom given back as it was.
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

/// The serial of the disk [`failing_beneath_a_pool_of_data`] makes its
/// pool of data on.
const DATA_SERIAL: &str = "ATOMOS-FM-DATA";

/// Root's script that makes a pool of data, `atomos-measured-data`, on
/// the disk of [`DATA_SERIAL`], `failmode=wait`, and starts a writer of 64
/// MiB at a time on it, each written with `fsync`, over and over; and a
/// sampler, a unit of its own, that says every five seconds, until it is
/// stopped, what holds the machine's memory -- `/proc/meminfo`'s figures,
/// the ARC's size and dirty data, the three largest caches of the
/// kernel's slab and of OpenZFS's own, OpenZFS's fault-management
/// counters, the tasks the machine has -- and the pool's last transaction
/// group and its state, to the console (`/dev/kmsg`), so that what is said
/// outlives a machine that ends. Says the machine's boot and its memory,
/// and OpenZFS's tunables of its queue of events. Ends five seconds after
/// the writer began.
const DATA_FAILING: &str = r#"set -u
echo on > /proc/sys/kernel/printk_devkmsg
pool=atomos-measured-data
at=/run/$pool
zpool create -o failmode=wait -O mountpoint=$at $pool /dev/disk/by-id/virtio-ATOMOS-FM-DATA || exit 1
cat > /run/atomos-measured-sample <<'SAMPLE'
i=0
while :; do
  i=$((i+1))
  memory=$(awk '/^(MemAvailable|Dirty|Writeback|Slab|SUnreclaim|AnonPages|Percpu):/ {printf "%s %s ", $1, $2}' /proc/meminfo)
  arc=$(awk '$1 == "size" || $1 == "anon_size" {printf "%s %s ", $1, $3}' /proc/spl/kstat/zfs/arcstats)
  slab=$(awk 'NR > 2 {print $1, $3 * $4}' /proc/slabinfo | sort -k2 -n -r | head -n 3 | tr '\n' ' ')
  spl=$(awk 'NR > 2 {print $1, $3}' /proc/spl/kmem/slab | sort -k2 -n -r | head -n 3 | tr '\n' ' ')
  fm=$(awk 'NR > 2 {printf "%s %s ", $1, $3}' /proc/spl/kstat/zfs/fm)
  echo "atomos-measured sample $i $(date +%s) $memory arc $arc slab $slab spl $spl fm $fm tasks $(cut -d ' ' -f 4 /proc/loadavg) txg $(tail -n 1 /proc/spl/kstat/zfs/atomos-measured-data/txgs | cut -d ' ' -f 1) pool $(timeout -k 1 5 zpool list -H -o health atomos-measured-data)" > /dev/kmsg
  sleep 5
done
SAMPLE
systemd-run -q --unit=atomos-measured-sampler sh /run/atomos-measured-sample
systemd-run -q --unit=atomos-measured-writer sh -c "while dd if=/dev/urandom of=$at/f bs=1M count=64 conv=fsync status=none; do :; done; echo writer ended \$?"
sleep 5
echo "MEASURED data boot $(cat /proc/sys/kernel/random/boot_id)"
echo "MEASURED data memory $(awk '/^MemTotal:/ {print $2}' /proc/meminfo) kB"
echo "MEASURED data tunables $(cd /sys/module/zfs/parameters && grep . zfs_zevent_len_max zfs_zevent_retain_max zfs_zevent_retain_expire_secs | tr '\n' ' ')"
"#;

/// Root's script that counts, for two seconds, the allocations of 64,
/// 96 and 128 bytes from the kernel's caches and from `kmalloc` -- where
/// [`DATA_FAILING`]'s growth was, OpenZFS's own caches merged into them --
/// by their callers' stacks, and the frees of each, each free matched to
/// its allocation by its address and counted by the allocation's stack:
/// the kernel's histograms with a variable kept per address and a
/// synthetic event of the stack it held (Documentation/trace/histogram.rst,
/// "stacktrace" variables, Linux 6.5 and later). Each histogram counts
/// from its attaching -- whether its event is enabled or not -- for two
/// seconds and while it is read, and the script's own allocations, the
/// tracer's maps among them, are left out. (Attached paused and counted
/// between `cont` and `pause`, they counted next to nothing and could not
/// be taken away after: measurement 0529.) Says each histogram's hits, entries and drops -- a map of
/// addresses full (131,072) drops what it cannot hold, said as `Dropped`
/// -- and the forty stacks most allocated, each with its allocations and
/// its frees, `HELD` before each: what was allocated and not freed within
/// the two seconds is what grows. Every trigger taken away after, in the
/// reverse order, each free's before the allocation's whose variable it
/// reads.
const PINNED: &str = r#"set -u
t=/sys/kernel/tracing
[ -d $t/events ] || mount -t tracefs tracefs $t
cd $t
echo 's:atomos_freed unsigned long[] stack' >> dynamic_events
sizes="(bytes_alloc == 64 || bytes_alloc == 96 || bytes_alloc == 128) && common_pid != $$"
triggers() {
  for pair in kmem_cache_alloc:kmem_cache_free kmalloc:kfree; do
    a=${pair%%:*}; f=${pair##*:}
    printf '%s\n' "events/kmem/$a/trigger;hist:keys=ptr:st=common_stacktrace:size=131072$1 if $sizes" \
      "events/kmem/$a/trigger;hist:keys=common_stacktrace:vals=hitcount:sort=hitcount.descending:size=4096$1 if $sizes" \
      "events/kmem/$f/trigger;hist:keys=ptr:s=\$st:size=131072$1:onmatch(kmem.$a).trace(atomos_freed,\$s)"
  done
  printf '%s\n' "events/synthetic/atomos_freed/trigger;hist:keys=stack.stacktrace:vals=hitcount:sort=hitcount.descending:size=4096$1"
}
told() { while IFS=';' read -r file spec; do echo "$1$spec" >> "$file"; done; }
triggers '' | told ''
sleep 2
flat() { awk '/^\{/ {k=""; on=1; next} on && /^\}/ {sub(/.*hitcount: */, ""); print $1 "\t" k; on=0; next} on {gsub(/^[ \t]+|[ \t]+$/, ""); sub(/\+0x[0-9a-f]+\/0x[0-9a-f]+/, ""); k = k (k == "" ? "" : "<") $0}' "$@"; }
flat events/kmem/kmem_cache_alloc/hist events/kmem/kmalloc/hist > /run/atomos-measured-allocated
flat events/synthetic/atomos_freed/hist > /run/atomos-measured-freed
grep -h -E 'Hits|Entries|Dropped' events/kmem/*/hist events/synthetic/atomos_freed/hist | sed 's/^/MEASURED pinned counts /'
awk -F '\t' 'NR == FNR {freed[$2] += $1; next} {allocated[$2] += $1} END {for (k in allocated) printf "%d\t%d\t%s\n", allocated[k], (k in freed ? freed[k] : 0), k}' /run/atomos-measured-freed /run/atomos-measured-allocated | sort -n -r | head -n 40 | sed 's/^/MEASURED pinned HELD /'
triggers '' | tac | told '!'
echo '-:atomos_freed' >> dynamic_events
rm /run/atomos-measured-allocated /run/atomos-measured-freed
"#;

/// Root's script, once the disk is given back: the pool cleared, as an
/// administrator clears it, in a unit of its own -- a call into a
/// suspended pool may never end -- waited for until the unit ends, its
/// output piped back, a minute at most; the pool's resilver, which the
/// clearing starts, waited for by OpenZFS's own `zpool wait`, a minute at
/// most; a scrub of every block, waited for by `zpool scrub -w`, two
/// minutes at most; then what the pool and the writer said. The clearing
/// starts its resilver later, on a thread of OpenZFS's, so the wait may
/// find none and the scrub be refused, the resilver running, or give way
/// to it (measurement 0529): then the resilver, begun by then, is waited for and
/// the scrub asked once more.
const GIVEN_BACK: &str = "timeout -k 1 60 systemd-run -q --wait --pipe \
     --unit=atomos-measured-cleared-$(date +%s) \
     sh -c 'zpool clear atomos-measured-data; echo clear ended $?' | sed 's/^/MEASURED data cleared /'; \
     for attempt in 1 2; do \
     timeout -k 1 60 zpool wait -t resilver atomos-measured-data; \
     timeout -k 1 120 zpool scrub -w atomos-measured-data \
     && zpool status atomos-measured-data | grep -q 'scan: scrub repaired' && break; \
     done; \
     zpool status atomos-measured-data | sed 's/^/MEASURED data pool /'; \
     journalctl -q -o cat -u atomos-measured-writer.service | tail -n 4 | sed 's/^/MEASURED data writer /'";

/// How long, in seconds, each round of [`failing_beneath_a_pool_of_data`]
/// holds the disk's writes failing: four minutes, in which the growth
/// measured with OpenZFS's own injector filled two gigabytes in four runs
/// of five (measurement 0529).
const FAILING_SECONDS: u64 = 240;

/// The rounds of [`failing_beneath_a_pool_of_data`] that the claim and the
/// measurement ask, in turn: every write failing; about one in three; and
/// a disk gone bad at fixed places ([`BAD_SECTORS`]), whose probe passes.
const ROUNDS: [Failing; 3] = [Failing::Every, Failing::OneIn(3), BAD_SECTORS];

/// The bad places of the pool of data's disk in the third of [`ROUNDS`]:
/// 64 sectors 15 MiB apart from 16 MiB on, up to 961 MiB -- within the
/// room the pool has on its disk of [`MODE_DISK_BYTES`], past its two front
/// labels and its boot block (the first 4 MiB of the partition OpenZFS
/// lays from 1 MiB on) and short of its two back labels (the last 512 KiB
/// of that partition, which ends before the 8 MiB OpenZFS keeps at the
/// disk's end) -- so that OpenZFS's probe, which writes to its labels
/// alone, passes, and every 64 MiB the writer's blocks are laid on crosses
/// some four of them.
const BAD_SECTORS: Failing = Failing::Sectors {
    first: 16 * 2048,
    apart: 15 * 2048,
    count: 64,
};

/// How long, in seconds, [`failing_beneath_a_pool_of_data`] samples after
/// the last round: what the machine holds once its disk is whole again.
const SETTLED_SECONDS: u64 = 90;

/// Root's script that starts a timer of the machine's own: `seconds` on,
/// the console says `atomos-measured <what> over <seconds since the
/// epoch>`, the event the test waits for -- its unit described apart, so
/// that the journal's line of its start, on the console as well, never
/// says it. Says when it was started.
fn machine_timer(what: &str, seconds: u64) -> String {
    format!(
        "systemd-run -q --on-active={seconds} --unit=atomos-measured-{what} \
         --description=atomos-measured-{what} sh -c 'echo \"atomos-measured {what} over $(date +%s)\" > /dev/kmsg'; date +%s"
    )
}

/// One sample of [`DATA_FAILING`]'s sampler, read from the console.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sample {
    /// When, in seconds since the epoch on the machine's clock.
    pub(crate) at: u64,
    /// `/proc/meminfo`'s `MemAvailable`, in KiB.
    pub(crate) available: u64,
    /// `/proc/meminfo`'s `SUnreclaim`, in KiB.
    pub(crate) unreclaimable: u64,
    /// The pool's last transaction group, where it was read.
    pub(crate) txg: Option<u64>,
    /// The pool's health, as `zpool list` says it -- its capitals alone, as
    /// another line of the console may follow it on the same line -- or
    /// nothing, where `zpool list` said nothing within its bound.
    pub(crate) pool: String,
}

/// The samples the console `console` holds, in the order said: each line
/// `atomos-measured sample <n> <seconds> ... MemAvailable: <KiB> ...
/// SUnreclaim: <KiB> ... txg <n> pool <health>`; a line cut short before
/// its memory is passed over.
pub(crate) fn memory_samples(console: &str) -> Vec<Sample> {
    console
        .lines()
        .filter_map(|line| {
            let (_, said) = line.split_once("atomos-measured sample ")?;
            let words: Vec<&str> = said.split_whitespace().collect();
            let after = |name: &str| {
                words
                    .iter()
                    .position(|word| *word == name)
                    .and_then(|at| words.get(at + 1))
            };
            Some(Sample {
                at: words.get(1)?.parse().ok()?,
                available: after("MemAvailable:")?.parse().ok()?,
                unreclaimable: after("SUnreclaim:")?.parse().ok()?,
                txg: after("txg").and_then(|txg| txg.parse().ok()),
                pool: after("pool").map_or_default(|health| {
                    health
                        .chars()
                        .take_while(char::is_ascii_uppercase)
                        .collect()
                }),
            })
        })
        .collect()
}

/// What [`failing_beneath_a_pool_of_data`] saw.
#[derive(Debug)]
pub(crate) struct Failed {
    /// The machine's boot as it began, and as it ended.
    pub(crate) boots: (String, String),
    /// Its memory, `MemTotal`, in KiB.
    pub(crate) memory: u64,
    /// Each round's moments on the machine's clock, in seconds since the
    /// epoch: its timer started, just before its writes failed, and its
    /// end, just before the disk was given back.
    pub(crate) rounds: Vec<(u64, u64)>,
    /// What [`GIVEN_BACK`] said after each round.
    pub(crate) cleared: Vec<String>,
    /// What its console said, plain.
    pub(crate) console: String,
    /// What root's scripts said, each in turn.
    pub(crate) said: Vec<String>,
}

/// The seconds since the epoch at the start of `said`, before whatever
/// else the console set on the same line.
fn leading_seconds(said: &str) -> Option<u64> {
    let digits = said.trim_start();
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    digits.get(..end)?.parse().ok()
}

/// The first line of root's script `script` on the machine through `port`,
/// as seconds since the epoch.
fn said_seconds(port: u16, root: &Path, script: &str) -> u64 {
    let said = as_root(port, root, script);
    said.lines()
        .find_map(|line| line.trim().parse().ok())
        .unwrap_or_else(|| panic!("no moment was said:\n{said}"))
}

/// The pooled machine built in `at`, a disk of [`MODE_DISK_BYTES`] beside
/// its own and a pool of data on it ([`DATA_FAILING`]), under a writer;
/// then, for each of `rounds`, the disk's writes failing as it says, from
/// outside the machine -- QEMU's `blkdebug` beneath the disk, nothing in
/// the machine injected -- for [`FAILING_SECONDS`] on the machine's own
/// timer, [`PINNED`] run ten seconds in where `pinned`, and the disk given
/// back and the pool cleared ([`GIVEN_BACK`]); sampled [`SETTLED_SECONDS`]
/// after the last. What was seen, the machine stopped.
///
/// # Panics
///
/// Where the machine does not boot, root's first script does not run or
/// says no boot or memory, QEMU does not take the act, a timer's end is
/// not said with its moment within [`Timeout::Scenario`], or root cannot
/// log in to clear the pool or at the end.
pub(crate) fn failing_beneath_a_pool_of_data(
    at: &Path,
    rounds: &[Failing],
    pinned: bool,
) -> Failed {
    let file = at.join("measured-data.img");
    std::fs::File::create(&file)
        .and_then(|made| made.set_len(MODE_DISK_BYTES))
        .unwrap_or_else(|why| panic!("{}: {why}", file.display()));
    let disk = Disk {
        serial: Some(serial_number(DATA_SERIAL)),
        ..beside(&file, Bus::Virtio, 0)
    };
    let (machine, port, root, _) = started_on_its_pool_beside(at, None, &[disk]);
    // The machine's own disk is its first; the pool's beside it, its second.
    let member = 1;
    let begun = as_root(port, &root, DATA_FAILING);
    let said_after = |what: &str| {
        begun
            .lines()
            .find_map(|line| line.strip_prefix(what))
            .map_or_else(|| panic!("{what} was not said:\n{begun}"), str::to_owned)
    };
    let boot = said_after("MEASURED data boot ");
    let memory: u64 = said_after("MEASURED data memory ")
        .trim_end_matches(" kB")
        .parse()
        .unwrap_or_else(|why| panic!("the machine's memory: {why}\n{begun}"));
    let patience = Timeout::Scenario.duration();
    let mut said = vec![begun.clone()];
    let mut moments = Vec::new();
    let mut cleared = Vec::new();
    for (round, failing) in rounds.iter().enumerate() {
        let what = format!("round-{round}");
        let from = said_seconds(port, &root, &machine_timer(&what, FAILING_SECONDS));
        machine
            .writes_failing(member, Some(*failing))
            .unwrap_or_else(|why| panic!("the disk's writes failing: {why}"));
        if pinned {
            said.push(logged_in_as("root", port, &root, &format!("sleep 10; {PINNED}")).1);
        }
        let over = format!("atomos-measured {what} over ");
        let ended = machine.until(&[&over], patience).plain();
        let to = ended
            .console()
            .lines()
            .find_map(|line| line.split_once(&over))
            .and_then(|(_, moment)| leading_seconds(moment))
            .unwrap_or_else(|| panic!("{over} said no moment:\n{}", ended.console()));
        machine
            .writes_failing(member, None)
            .unwrap_or_else(|why| panic!("the disk given back: {why}"));
        cleared.push(as_root(port, &root, GIVEN_BACK));
        moments.push((from, to));
    }
    said_seconds(port, &root, &machine_timer("settled", SETTLED_SECONDS));
    drop(machine.until(&["atomos-measured settled over "], patience));
    let ended = as_root(
        port,
        &root,
        "systemctl stop atomos-measured-sampler.service atomos-measured-writer.service; \
         cat /proc/sys/kernel/random/boot_id",
    );
    let last = ended.lines().next().unwrap_or_default().trim().to_owned();
    said.push(ended);
    let console = plain(&machine.said());
    drop(machine);
    Failed {
        boots: (boot, last),
        memory,
        rounds: moments,
        cleared,
        console,
        said,
    }
}

/// The least share of its memory a machine keeps available while a
/// disk of its pool fails its writes: a quarter of `MemTotal`. Before the
/// fault the pooled machine has some four fifths of it available; the
/// growth measured with OpenZFS's own injector, 5 to 17 MB a second, took
/// a machine of 2 GiB below a quarter within two minutes (measurement
/// 0529).
const AVAILABLE_FLOOR_PER_TOTAL: u64 = 4;

/// What the kernel's unreclaimable slab may hold more, in KiB, once the
/// disk is given back and the pool cleared, than before its writes
/// failed: 64 MiB, less than a twentieth of what the growth measured with
/// OpenZFS's own injector held after the fault cleared (1.45 GB,
/// measurement 0529).
const UNRECLAIMABLE_KEPT_KIB: u64 = 64 * 1024;

/// The longest a machine of [`failing_beneath_a_pool_of_data`] may go
/// unsampled while its disk fails, in seconds: three of the sampler's
/// rounds of five seconds, each with `zpool list` bounded at six.
const SAMPLED_WITHIN: u64 = 33;

/// Whether `sampled` holds a sample after `last` and one at most
/// [`SAMPLED_WITHIN`] after `first`, before `last` and after each other
/// from `first` to `last`.
fn sampled_throughout(sampled: &[Sample], (first, last): (u64, u64)) -> bool {
    let within: Vec<u64> = sampled
        .iter()
        .map(|sample| sample.at)
        .filter(|moment| (first..=last).contains(moment))
        .collect();
    sampled.iter().any(|sample| sample.at > last)
        && within.windows(2).all(|pair| {
            pair.first()
                .zip(pair.last())
                .is_some_and(|(earlier, later)| apart_within(*earlier, *later))
        })
        && within.first().is_some_and(|at| apart_within(first, *at))
        && within.last().is_some_and(|at| apart_within(*at, last))
}

/// Whether `later` is at most [`SAMPLED_WITHIN`] after `earlier`: not where
/// it is before it, the machine's clock set back between two lines.
fn apart_within(earlier: u64, later: u64) -> bool {
    later
        .checked_sub(earlier)
        .is_some_and(|apart| apart <= SAMPLED_WITHIN)
}

/// Verifies: Q-499. Technique: boundary. Oracle: specification.
#[test]
fn a_machine_sampled_throughout_has_no_gap_too_long_and_no_clock_set_back() {
    // Samples at most SAMPLED_WITHIN apart from the round's start to its
    // end, and one after it; a clock set back between two samples is no
    // sampling throughout, said as such, not an overflow. The inputs: each
    // gap at 33 s and 34 s, no sample after, a step back. Decided by: the
    // rule, by hand.
    let at = |at| Sample {
        at,
        available: 1,
        unreclaimable: 1,
        txg: None,
        pool: String::new(),
    };
    let sampled = |moments: &[u64]| moments.iter().copied().map(at).collect::<Vec<_>>();
    assert!(sampled_throughout(
        &sampled(&[100, 133, 166, 199, 200]),
        (100, 199)
    ));
    assert!(sampled_throughout(
        &sampled(&[133, 166, 199, 200]),
        (100, 199)
    ));
    assert!(!sampled_throughout(
        &sampled(&[134, 166, 199, 200]),
        (100, 199)
    ));
    assert!(!sampled_throughout(
        &sampled(&[100, 134, 166, 199, 200]),
        (100, 199)
    ));
    assert!(!sampled_throughout(
        &sampled(&[100, 133, 165, 200]),
        (100, 199)
    ));
    assert!(!sampled_throughout(
        &sampled(&[100, 133, 166, 199]),
        (100, 199)
    ));
    assert!(!sampled_throughout(
        &sampled(&[100, 133, 120, 150, 170, 199, 200]),
        (100, 199)
    ));
}

/// The least times one place of the disk fails a write in the third of
/// [`ROUNDS`] for the claim to hold its blocks written again without end:
/// a hundred, where the measurement counted 1,874 and the claim 2,462 at
/// one place in four minutes, and a block failed once and written
/// elsewhere fails once.
const SENT_AGAIN_LEAST: usize = 100;

/// The most times one place of the pool of data's disk failed a write,
/// by the kernel's line for each (`zio pool=atomos-measured-data ...
/// error=5 type=2 offset=<place>`, OpenZFS's, which the kernel may
/// rate-limit; `zed`'s reports of them are far fewer, 34 against 2,462
/// in one run), in what `console` said after its line holding `from` and
/// before its next holding `to`.
fn most_failed_at_one_place(console: &str, from: &str, to: &str) -> usize {
    let mut failed: BTreeMap<&str, usize> = BTreeMap::new();
    for line in console
        .lines()
        .skip_while(|line| !line.contains(from))
        .skip(1)
        .take_while(|line| !line.contains(to))
        .filter(|line| {
            line.contains("zio pool=atomos-measured-data ") && line.contains(" error=5 type=2 ")
        })
    {
        if let Some(place) = line
            .split_whitespace()
            .find_map(|word| word.strip_prefix("offset="))
        {
            *failed.entry(place).or_default() += 1;
        }
    }
    failed.into_values().max().unwrap_or_default()
}

/// Verifies: Q-499. Technique: partition. Oracle: specification.
#[test]
fn the_place_failing_most_is_counted_between_its_markers_alone() {
    // The places of the kernel's lines of failed writes between two
    // markers counted, the most a place failed said; lines before the
    // first marker, after the second, of another pool, of a read, or with
    // no place pass uncounted; none is nought. The inputs: example, as the
    // kernel says them on the console. Decided by: the lines by hand.
    let zio = |pool: &str, kind: &str, place: &str| {
        format!(
            "[  562.5] zio pool={pool} vdev=/dev/disk/by-id/virtio-ATOMOS-FM-DATA-part1 \
             error=5 type={kind} {place} size=131072 flags=3178625"
        )
    };
    let data = "atomos-measured-data";
    let console = [
        zio(data, "2", "offset=4096"),
        "[  576.1] atomos-measured round-1 over 1798707117".to_owned(),
        zio(data, "2", "offset=880803840"),
        zio(data, "2", "offset=4096"),
        zio(data, "2", "offset=880803840"),
        zio("elsewhere", "2", "offset=4096"),
        zio(data, "1", "offset=4096"),
        zio(data, "2", "offset=880803840"),
        zio(data, "2", "size=1"),
        "[  818.2] atomos-measured round-2 over 1798707359".to_owned(),
        zio(data, "2", "offset=4096"),
        zio(data, "2", "offset=4096"),
        zio(data, "2", "offset=4096"),
    ]
    .join("\n");
    let round = |from, to| most_failed_at_one_place(&console, from, to);
    assert_eq!(round("round-1 over", "round-2 over"), 3);
    assert_eq!(round("round-2 over", "round-3 over"), 3);
    assert_eq!(round("round-0 over", "round-1 over"), 0);
    assert_eq!(
        most_failed_at_one_place("", "round-1 over", "round-2 over"),
        0
    );
}

/// The samples `sampled`, a line each, to be said with a claim that fails.
fn samples_listed(sampled: &[Sample]) -> String {
    sampled
        .iter()
        .map(|sample| format!("{sample:?}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Holds that the fault reached the pool in each of [`ROUNDS`], by what
/// `failed` saw and `sampled` holds: every write failing, it was
/// suspended; about one in three failing, it was suspended too, the probe's
/// three writes failing together; its bad sectors failing, it was online
/// in every sample -- never degraded nor suspended, the probe passing --
/// and a block laid on one was written there again, at least
/// [`SENT_AGAIN_LEAST`] times.
///
/// # Panics
///
/// Where it did not, naming what was sampled or said.
fn reached_each_round(failed: &Failed, sampled: &[Sample]) {
    assert_eq!(failed.rounds.len(), ROUNDS.len());
    let within = |(from, to): (u64, u64)| move |sample: &&Sample| (from..=to).contains(&sample.at);
    for round in failed.rounds.iter().take(2) {
        assert!(
            sampled
                .iter()
                .filter(within(*round))
                .any(|sample| sample.pool == "SUSPENDED"),
            "the pool was not suspended between {round:?}:\n{}",
            samples_listed(sampled)
        );
    }
    let bad_sectors: Vec<&Sample> = failed
        .rounds
        .last()
        .map_or_default(|round| sampled.iter().filter(within(*round)).collect());
    assert!(
        !bad_sectors.is_empty() && bad_sectors.iter().all(|sample| sample.pool == "ONLINE"),
        "the pool was not online in every sample while its disk failed at its bad sectors \
         alone:\n{}",
        samples_listed(sampled)
    );
    let sent_again = most_failed_at_one_place(
        &failed.console,
        "atomos-measured round-1 over",
        "atomos-measured round-2 over",
    );
    assert!(
        sent_again >= SENT_AGAIN_LEAST,
        "no place of the disk failed a write {SENT_AGAIN_LEAST} times while it failed at its bad \
         sectors alone, the most {sent_again}:\n{}",
        failed.console
    );
}

/// What a claim of three rounds saw where each reached its pool as it
/// should: rounds of 100 s from 1000 on, two samples each -- the first two
/// rounds `SUSPENDED`, the third `ONLINE` -- and the kernel's line of a
/// write failed at one place [`SENT_AGAIN_LEAST`] times in the third.
fn seen_reaching_each_round() -> (Failed, Vec<Sample>) {
    let sample = |at, pool: &str| Sample {
        at,
        available: 1,
        unreclaimable: 1,
        txg: None,
        pool: pool.to_owned(),
    };
    let failed_write = "[  562.5] zio pool=atomos-measured-data vdev=part1 error=5 type=2 \
                        offset=880803840 size=131072";
    let console = std::iter::once("atomos-measured round-1 over 1200")
        .chain(std::iter::repeat_n(failed_write, SENT_AGAIN_LEAST))
        .chain(std::iter::once("atomos-measured round-2 over 1300"))
        .collect::<Vec<_>>()
        .join("\n");
    let failed = Failed {
        boots: (String::new(), String::new()),
        memory: 1,
        rounds: vec![(1000, 1100), (1100, 1200), (1200, 1300)],
        cleared: Vec::new(),
        console,
        said: Vec::new(),
    };
    let sampled = vec![
        sample(1010, "ONLINE"),
        sample(1050, "SUSPENDED"),
        sample(1110, "ONLINE"),
        sample(1150, "SUSPENDED"),
        sample(1210, "ONLINE"),
        sample(1250, "ONLINE"),
    ];
    (failed, sampled)
}

/// Verifies: Q-499. Technique: partition. Oracle: specification.
#[test]
fn each_round_reached_its_pool_as_it_should_holds() {
    // The rounds as the claim's runs measured them hold: suspended, then
    // suspended, then online in every sample with a block failing again at
    // one place. Decided by: the rule, by hand.
    let (failed, sampled) = seen_reaching_each_round();
    reached_each_round(&failed, &sampled);
}

/// Verifies: Q-499. Technique: partition. Oracle: specification.
#[test]
#[should_panic(expected = "the pool was not suspended between (1100, 1200)")]
fn a_share_of_failing_writes_that_only_degrades_its_pool_fails_the_claim() {
    // About one write in three that leaves the pool degraded, not
    // suspended -- the probe's writes no longer failing together -- is
    // not what the pages say the claim holds.
    let (failed, mut sampled) = seen_reaching_each_round();
    sampled[3].pool = "DEGRADED".to_owned();
    reached_each_round(&failed, &sampled);
}

/// Verifies: Q-499. Technique: partition. Oracle: specification.
#[test]
#[should_panic(expected = "the pool was not online in every sample")]
fn bad_sectors_that_degrade_their_pool_fail_the_claim() {
    // A pool degraded while its disk fails at its bad sectors alone is not
    // the online pool the pages say the claim holds.
    let (failed, mut sampled) = seen_reaching_each_round();
    sampled[5].pool = "DEGRADED".to_owned();
    reached_each_round(&failed, &sampled);
}

/// Verifies: Q-499. Technique: boundary. Oracle: specification.
#[test]
#[should_panic(expected = "the pool was not online in every sample")]
fn a_sample_with_no_health_in_the_bad_sectors_round_fails_the_claim() {
    // A sample whose `zpool list` said nothing within its bound is no
    // sample of an online pool.
    let (failed, mut sampled) = seen_reaching_each_round();
    sampled[4].pool = String::new();
    reached_each_round(&failed, &sampled);
}

/// Verifies: Q-499. Technique: boundary. Oracle: specification.
#[test]
#[should_panic(expected = "the pool was not online in every sample")]
fn a_bad_sectors_round_with_no_sample_fails_the_claim() {
    // A round of bad sectors that nothing sampled -- its window empty, the
    // sampler stopped once the round before was cleared -- shows no online
    // pool, and every sample of none is not one.
    let (failed, mut sampled) = seen_reaching_each_round();
    sampled.truncate(4);
    reached_each_round(&failed, &sampled);
}

/// Holds that each time `failed`'s disk was given back, its pool was
/// cleared, online, and a scrub found every block whole. OpenZFS logs each
/// failed write as a data error before it sends the write again
/// (`zio_done`), so the error log, and `zpool status -x` with it, is no
/// measure of the data here; the scrub, which reads every block, is.
///
/// # Panics
///
/// Where it was not, naming what [`GIVEN_BACK`] said.
fn given_back_whole(failed: &Failed) {
    assert_eq!(failed.cleared.len(), failed.rounds.len());
    for cleared in &failed.cleared {
        let pool: Vec<&str> = cleared
            .lines()
            .filter_map(|said| said.strip_prefix("MEASURED data pool "))
            .map(str::trim)
            .collect();
        assert!(
            cleared
                .lines()
                .any(|said| said == "MEASURED data cleared clear ended 0"),
            "the pool given back was not cleared:\n{cleared}"
        );
        assert!(
            pool.contains(&"state: ONLINE"),
            "the pool given back is not online:\n{cleared}"
        );
        assert!(
            pool.iter()
                .any(|said| said.starts_with("scan: scrub repaired 0B in ")
                    && said.contains(" with 0 errors on ")),
            "the pool given back was not scrubbed whole:\n{cleared}"
        );
    }
}

/// Q-499 on a pooled machine (roadmap M19.71): a disk of its pool of data
/// that fails every write, then about one write in three, then the writes
/// that touch its bad sectors ([`ROUNDS`]), each for four minutes, from
/// outside the machine as hardware fails
/// ([`failing_beneath_a_pool_of_data`]), never takes the machine down.
/// The fault reached the pool -- every write failing, the pool suspended,
/// so that its `failmode` holds its writers; one in three, the pool
/// suspended too; its bad sectors, the pool online in every sample,
/// OpenZFS's probe of the disk passing, and a block laid on one written there again
/// at least [`SENT_AGAIN_LEAST`] times ([`reached_each_round`]) -- and the
/// machine was sampled throughout, never more than
/// [`SAMPLED_WITHIN`] apart; in every sample `MemAvailable` at least a
/// quarter of its memory ([`AVAILABLE_FLOOR_PER_TOTAL`]); the kernel's
/// out-of-memory killer never called; the boot it began in the boot it
/// ends in; each time its disk is given back, its pool cleared, online,
/// and every block of it whole by a scrub; and once whole, its pool online
/// and writing -- its transaction groups moving on -- and its
/// unreclaimable slab within [`UNRECLAIMABLE_KEPT_KIB`] of what it held
/// before.
///
/// Verifies: Q-499. Technique: fault injection (the emulated disk's write
/// errors, every write, a share and fixed places), boundary (the probe
/// failing, the pool suspended; the probe passing, its blocks written
/// again without end),
/// state transition (online, suspended, cleared). Oracle: specification: Q-499's "failure is
/// local", decision 0054's `failmode` by role, and the bounds above.
///
/// # Panics
///
/// Where any of that is not so, naming what was sampled; as
/// [`failing_beneath_a_pool_of_data`].
pub(crate) fn a_disk_that_fails_its_writes_never_takes_its_machine_down(at: &Path) {
    let failed = failing_beneath_a_pool_of_data(at, &ROUNDS, false);
    let sampled = memory_samples(&failed.console);
    let said = || samples_listed(&sampled);
    let (Some((first, _)), Some((_, last))) = (failed.rounds.first(), failed.rounds.last()) else {
        panic!("no round was measured: {:?}", failed.rounds);
    };
    reached_each_round(&failed, &sampled);
    // Sampled throughout: before the first round, through each, and after.
    let before = sampled.iter().rfind(|sample| sample.at < *first);
    assert!(
        before.is_some() && sampled_throughout(&sampled, (*first, *last)),
        "the machine was not sampled every {SAMPLED_WITHIN} s from before its first round to \
         after its last:\n{}",
        said()
    );
    let floor = failed.memory / AVAILABLE_FLOOR_PER_TOTAL;
    let lowest = sampled.iter().map(|sample| sample.available).min();
    assert!(
        lowest.is_some_and(|lowest| lowest >= floor),
        "MemAvailable fell below a quarter of {} KiB, {floor} KiB:\n{}",
        failed.memory,
        said()
    );
    for killed in ["invoked oom-killer", "Out of memory"] {
        assert!(
            !failed.console.contains(killed),
            "the out-of-memory killer was called ({killed}):\n{}",
            failed.console
        );
    }
    assert_eq!(
        failed.boots.0, failed.boots.1,
        "the machine started anew:\n{}",
        failed.console
    );
    given_back_whole(&failed);
    // Whole again: its pool online and writing.
    let last_failing = sampled.iter().rfind(|sample| sample.at <= *last);
    let settled = sampled.last();
    assert!(
        settled.is_some_and(|settled| settled.pool == "ONLINE")
            && last_failing
                .and_then(|sample| sample.txg)
                .zip(settled.and_then(|sample| sample.txg))
                .is_some_and(|(failing, settled)| settled > failing),
        "the pool was not online and writing once its disk was whole:\n{}",
        said()
    );
    let kept = before.map(|sample| sample.unreclaimable + UNRECLAIMABLE_KEPT_KIB);
    assert!(
        kept.zip(settled.map(|sample| sample.unreclaimable))
            .is_some_and(|(kept, settled)| settled <= kept),
        "SUnreclaim stayed above {kept:?} KiB once the disk was whole:\n{}",
        said()
    );
}

/// What of the console [`data_pool_failing_writes_measured`] says: the
/// sampler's and the timers' lines, OpenZFS's suspensions and its failed
/// writes (`zio pool=...`), the kernel's out-of-memory killer and hung
/// tasks, a panic, and a new boot.
const DATA_CONSOLE: [&str; 10] = [
    "atomos-measured",
    "suspended",
    "zio pool=atomos-measured-data",
    "Out of memory",
    "blocked for more than",
    "Kernel panic",
    "panic",
    "watchdog",
    "reboot:",
    "secureboot: Secure boot enabled",
];

/// Measurement 0529, the pool of data: on the pooled machine built in
/// `at`, its pool of data under a writer, every write of its disk failed
/// from outside the machine for four minutes ([`failing_beneath_a_pool_of_data`]),
/// what was held pinned ten seconds in ([`PINNED`]); then about one write in
/// three; then the writes that touch its bad sectors ([`ROUNDS`]). What root's scripts said, the moments of each round and what
/// the console said. Every line `MEASURED ...`.
///
/// # Panics
///
/// As [`failing_beneath_a_pool_of_data`].
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn data_pool_failing_writes_measured(at: &Path) {
    let failed = failing_beneath_a_pool_of_data(at, &ROUNDS, true);
    for said in failed.said.iter().chain(&failed.cleared) {
        println!("{said}");
    }
    println!(
        "MEASURED data boots {} {} memory {} kB rounds {:?}",
        failed.boots.0, failed.boots.1, failed.memory, failed.rounds
    );
    for line in failed
        .console
        .lines()
        .filter(|line| DATA_CONSOLE.iter().any(|kept| line.contains(kept)))
    {
        println!("MEASURED data console {line}");
    }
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
