// SPDX-License-Identifier: Apache-2.0

//! The profiles per what a dataset holds, measured on demand (roadmap
//! M19.20, M19.7 and M5.18, M19.28; 04-poolproperties' item 4): on the
//! pooled machine in its loaded shape, a pool of its own on a disk beside
//! the machine's, each workload run on datasets that differ in one property
//! alone -- PostgreSQL's `pgbench` at records of 16K, 32K, 64K and 128K, a
//! virtual machine's disk image and objects of 8 MiB under `fio`, the
//! journal's own files and the image's programs copied onto each
//! compression and record -- and a RAIDZ2 with one member made slow by
//! `zinject`, read with `autosit` off and on. Each figure printed as
//! `MEASURED`, read into the measurement by hand.
//!
//! PostgreSQL and `fio` are the build host's own, handed to the machine
//! as a tar archive with each library the machine lacks, which its loader
//! names (`ld.so --list`): the image carries neither, and a measurement
//! only runs them.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_qemu::machine::{Bus, Disk};
use atomos_testkit::qemu::{beside, serial_number};

use super::booted::reported;
use super::login::handed_as;
use super::pooled::{as_root, started_loaded_on_its_pool_beside};

/// The disk the measured pool is made on: 24 GiB, sparse on the host.
const MEASURED_BYTES: u64 = 24 << 30;

/// The serial the machine names the measured pool's disk by.
const MEASURED_SERIAL: &str = "ATOMOS-PM-0";

/// The RAIDZ2's members: six disks of 2 GiB, sparse on the host -- a
/// RAIDZ's members are judged for latency from five (`LAT_CHILDREN_MIN`,
/// OpenZFS 2.4.5 `module/zfs/vdev_raidz.c:3058`).
const RAIDZ_MEMBERS: usize = 6;

/// The size of each of [`RAIDZ_MEMBERS`].
const RAIDZ_BYTES: u64 = 2 << 30;

/// The serial of the RAIDZ2's `n`th member.
fn raidz_serial(n: usize) -> String {
    format!("ATOMOS-PM-R{n}")
}

/// The PostgreSQL release handed to the machine: the build host's
/// PostgreSQL Global Development Group packages (build-vms.md).
const POSTGRESQL: &str = "18";

/// The record sizes PostgreSQL is measured at: OpenZFS's documentation's
/// values (Workload Tuning, PostgreSQL) and the research's 16K.
const DATABASE_RECORDS: [&str; 4] = ["16K", "32K", "64K", "128K"];

/// The record sizes a virtual machine's disk image is measured at.
const IMAGE_RECORDS: [&str; 3] = ["16K", "64K", "128K"];

/// The record sizes objects written whole are measured at.
const OBJECT_RECORDS: [&str; 2] = ["128K", "1M"];

/// Each compression and record the journal's files and the image's
/// programs are copied onto.
const COPIED: [(&str, &str); 6] = [
    ("lz4", "16K"),
    ("lz4", "128K"),
    ("zstd", "16K"),
    ("zstd", "128K"),
    ("lz4", "1M"),
    ("zstd", "1M"),
];

/// Root's script that makes the measured pool, as every pool atomos makes
/// is, bar its members' block shift read of the disk, and keeps the ARC to
/// a gibibyte, so that a database of 1.5 GiB is not held whole in memory.
fn measured_pool() -> String {
    format!(
        "set -u; zpool create -f -o ashift=12 -o cachefile=none -O compression=lz4 \
         -O atime=off -O xattr=sa -O dnodesize=auto -O mountpoint=none pm \
         /dev/disk/by-id/virtio-{MEASURED_SERIAL} || exit 1; \
         echo {} > /sys/module/zfs/parameters/zfs_arc_max; \
         echo \"MEASURED setup $(zfs version | tr '\\n' ' ') arc_max \
         $(cat /sys/module/zfs/parameters/zfs_arc_max) processors $(nproc) \
         memory $(awk '/MemTotal/ {{print $2}}' /proc/meminfo)\"",
        1_u64 << 30
    )
}

/// The shell function every measuring script begins with: `written` says
/// the sectors the measured pool's disk has been written, of its counters
/// in sysfs.
const WRITTEN: &str = "written() { d=$(basename \"$(readlink -f \
    /dev/disk/by-id/virtio-ATOMOS-PM-0)\"); awk '{print $7}' /sys/block/$d/stat; }; ";

/// Root's script that measures PostgreSQL on records of `record`, in the
/// pass `pass`: its data and its write-ahead log each on a dataset of
/// their own of that record, `pgbench`'s TPC-B-like load at scale 100 by
/// eight clients for 120 seconds after a warming of 30, the server's
/// defaults but for its socket, `full_page_writes` on (roadmap M19.7);
/// the transactions a second, the sectors written a transaction, each
/// dataset's ratio and room. As `nobody`, which PostgreSQL asks for.
fn database(record: &str, pass: u32, bias: &str) -> String {
    let at = format!("/run/pm/pg-{record}");
    let bin = format!("/usr/lib/postgresql/{POSTGRESQL}/bin");
    format!(
        "set -u; export LD_LIBRARY_PATH={HANDED_LIBRARIES}; {WRITTEN}\
         zfs create -o recordsize={record} -o logbias={bias} -o mountpoint={at} pm/pg-{record} \
         || exit 1; \
         zfs create -o recordsize={record} pm/pg-{record}/wal || exit 1; \
         mkdir -p /run/pm/sock && chown 65534:65534 {at} {at}/wal /run/pm/sock || exit 1; \
         as() {{ setpriv --reuid=65534 --regid=65534 --clear-groups -- env HOME=/run/pm \
         LD_LIBRARY_PATH={HANDED_LIBRARIES} \
         TZ=UTC \"$@\"; }}; \
         as {bin}/initdb --no-sync -A trust -U postgres -E UTF8 --locale=C -D {at}/data \
         --waldir {at}/wal/pg > /run/pm/initdb.log 2>&1 || {{ tail -n 20 /run/pm/initdb.log; \
         exit 1; }}; \
         as {bin}/pg_ctl -D {at}/data -l /run/pm/sock/pg.log -w -o \"-k /run/pm/sock \
         -c listen_addresses= -c full_page_writes=on -c max_wal_size=2GB\" start \
         > /dev/null || {{ tail -n 20 /run/pm/sock/pg.log; exit 1; }}; \
         bench() {{ as {bin}/pgbench -h /run/pm/sock -U postgres \"$@\" postgres; }}; \
         bench -i -q -s 100 > /run/pm/init.log 2>&1 || {{ tail -n 20 /run/pm/init.log; exit 1; }}; \
         as {bin}/psql -h /run/pm/sock -U postgres -qAtc checkpoint postgres; \
         bench -c 8 -j 8 -T 30 > /dev/null 2>&1; \
         before=$(written); \
         bench -c 8 -j 8 -T 120 > /run/pm/run.log 2>&1 || {{ tail -n 20 /run/pm/run.log; exit 1; }}; \
         after=$(written); \
         tps=$(sed -n 's/^tps = \\([0-9.]*\\).*/\\1/p' /run/pm/run.log | head -n 1); \
         done=$(sed -n 's/^number of transactions actually processed: \\([0-9]*\\).*/\\1/p' \
         /run/pm/run.log); \
         echo \"MEASURED database {record} {bias} pass {pass} tps $tps transactions $done sectors \
         $((after - before)) $(grep -h 'latency average' /run/pm/run.log)\"; \
         zfs get -H -p -o name,property,value compressratio,used,logicalused,written \
         pm/pg-{record} pm/pg-{record}/wal | sed 's/^/MEASURED database {record} {bias} pass {pass} /'; \
         as {bin}/pg_ctl -D {at}/data -w stop > /dev/null; \
         zfs destroy -r pm/pg-{record}"
    )
}

/// Root's script that measures a virtual machine's disk image on records
/// of `record`: an image of 4 GiB laid out with data that compresses by
/// half, then read and written at random, 70 reads in a hundred, in blocks
/// of 4 KiB and of 64 KiB by four writers, each flushing every 32 writes
/// as a guest's flush reaches the image, 60 seconds each; `fio`'s terse
/// line of each, the sectors written, and the dataset's ratio and room.
fn image_load(record: &str, bias: &str) -> String {
    let at = format!("/run/pm/vm-{record}");
    let file = format!("{at}/disk.raw");
    let laid = format!(
        "set -u; export LD_LIBRARY_PATH={HANDED_LIBRARIES}; {WRITTEN}\
         zfs create -o recordsize={record} -o logbias={bias} -o mountpoint={at} pm/vm-{record} \
         || exit 1; \
         fio --name=lay --filename={file} --size=4G --rw=write --bs=1M --ioengine=psync \
         --refill_buffers --buffer_compress_percentage=50 --end_fsync=1 --minimal > /dev/null \
         || exit 1; "
    );
    let loads = ["4k", "64k"]
        .iter()
        .fold(String::new(), |mut loads, block| {
            let _ = write!(
                loads,
                "before=$(written); \
                 fio --name=vm --filename={file} --size=4G --rw=randrw --rwmixread=70 \
                 --bs={block} --ioengine=psync --numjobs=4 --fsync=32 --runtime=60 --time_based \
                 --refill_buffers --buffer_compress_percentage=50 --group_reporting --minimal \
                 > /run/pm/fio.log 2>&1 || {{ tail -n 20 /run/pm/fio.log; exit 1; }}; \
                 echo \"MEASURED image {record} {bias} {block} sectors $(( $(written) - before )) \
                 fio $(tail -n 1 /run/pm/fio.log)\"; "
            );
            loads
        });
    format!(
        "{laid}{loads}zfs get -H -p -o name,property,value compressratio,used,logicalused \
         pm/vm-{record} | sed 's/^/MEASURED image {record} {bias} /'; zfs destroy -r pm/vm-{record}"
    )
}

/// Root's script that measures objects of 8 MiB written whole on records
/// of `record`, as an object store keeps them: 256 of them, data that
/// does not compress, each flushed as it is closed; then read back once
/// the ARC has let them go (the pool exported and imported); `fio`'s terse
/// line of each, the sectors written, and the dataset's room.
fn objects(record: &str) -> String {
    let at = format!("/run/pm/obj-{record}");
    format!(
        "set -u; export LD_LIBRARY_PATH={HANDED_LIBRARIES}; {WRITTEN}\
         zfs create -o recordsize={record} -o mountpoint={at} pm/obj-{record} || exit 1; \
         before=$(written); \
         fio --name=put --directory={at} --nrfiles=256 --filesize=8M --rw=write --bs=1M \
         --ioengine=psync --fsync_on_close=1 --refill_buffers --minimal > /run/pm/put.log 2>&1 \
         || {{ tail -n 20 /run/pm/put.log; exit 1; }}; \
         echo \"MEASURED objects {record} put sectors $(( $(written) - before )) \
         fio $(tail -n 1 /run/pm/put.log)\"; \
         zpool export pm && zpool import -o cachefile=none -d /dev/disk/by-id pm || exit 1; \
         fio --name=put --directory={at} --nrfiles=256 --filesize=8M --rw=read --bs=1M \
         --ioengine=psync --minimal > /run/pm/get.log 2>&1 || {{ tail -n 20 /run/pm/get.log; \
         exit 1; }}; \
         echo \"MEASURED objects {record} get fio $(tail -n 1 /run/pm/get.log)\"; \
         zfs get -H -p -o name,property,value used,logicalused,compressratio pm/obj-{record} \
         | sed 's/^/MEASURED objects {record} /'; zfs destroy -r pm/obj-{record}"
    )
}

/// Root's script that copies what `what` names -- the journal's files as
/// journald left them on the machine's pool, or the image's programs and
/// libraries as a tar stream -- onto a dataset of `compression` and
/// `record`: the time it took, the bytes written and the dataset's ratio
/// and room.
fn copied_onto(what: &str, (compression, record): (&str, &str)) -> String {
    let source = match what {
        "journal" => "cat /var/log/journal/*/*.journal* > \"$at/copy\"",
        _ => "tar -cf \"$at/copy\" /usr/lib /usr/bin /usr/share 2>/dev/null; true",
    };
    let name = format!("pm/{what}-{compression}-{}", record.to_ascii_lowercase());
    format!(
        "set -u; at=/run/pm/{what}; \
         zfs create -o compression={compression} -o recordsize={record} -o mountpoint=$at \
         {name} || exit 1; began=$(date +%s%N); {source}; zpool sync pm; \
         took=$(( ($(date +%s%N) - began) / 1000000 )); \
         echo \"MEASURED copied {what} {compression} {record} ms $took bytes \
         $(stat -c %s \"$at/copy\")\"; \
         zfs get -H -p -o name,property,value compressratio,used,logicalused {name} \
         | sed 's/^/MEASURED copied {what} {compression} {record} /'; zfs destroy -r {name}"
    )
}

/// Root's script that makes a RAIDZ2 of the disks of [`RAIDZ_MEMBERS`],
/// writes ten files of 24 MiB that do not compress, and reads them, four
/// at once, with nothing of them cached (`primarycache=metadata`) while its
/// first member answers each read 200 ms late (`zinject -D -T read`), with
/// `autosit` `sitting` on the RAIDZ2's vdev, judged each second and a
/// sit-out of 30 seconds, as OpenZFS's own suite asks it
/// (`tests/functional/events/slow_vdev_sit_out.ksh`): the seconds the reads
/// took, each member's `sit_out` as `zpool get` says it during and after
/// them, and the pool's events by class.
fn sat_out(sitting: &str) -> String {
    let members: Vec<String> = (0..RAIDZ_MEMBERS)
        .map(|n| format!("/dev/disk/by-id/virtio-{}", raidz_serial(n)))
        .collect();
    let first = &members[0];
    format!(
        "set -u; p=/sys/module/zfs/parameters; \
         echo 30 > $p/vdev_read_sit_out_secs; echo 1000 > $p/vdev_raidz_outlier_check_interval_ms; \
         zpool create -f -o ashift=12 -o cachefile=none -O compression=off \
         -O primarycache=metadata -O mountpoint=/run/pr pr raidz2 {} || exit 1; \
         for i in 0 1 2 3 4 5 6 7 8 9; do dd if=/dev/urandom of=/run/pr/f$i bs=1M count=24 \
         status=none || exit 1; done; zpool sync pr; \
         zpool set autosit={sitting} pr raidz2-0 || exit 1; \
         zpool events -c > /dev/null; \
         zinject -d {first} -D 200:1 -T read pr > /dev/null || exit 1; \
         began=$(date +%s%N); \
         for round in 1; do for i in 0 1 2 3 4 5 6 7 8 9; do \
         dd if=/run/pr/f$i of=/dev/null bs=128k status=none & \
         [ $((i % 4)) = 3 ] && wait; done; wait; \
         zpool get -H -o name,value sit_out pr all-vdevs 2>&1 | tr '\\t\\n' ': ' \
         | sed 's/^/MEASURED autosit {sitting} during /'; echo; done; \
         took=$(( ($(date +%s%N) - began) / 1000000 )); \
         echo \"MEASURED autosit {sitting} read ms $took\"; \
         zpool events pr 2>&1 | awk 'NR > 1 {{print $NF}}' | sort | uniq -c \
         | sed 's/^/MEASURED autosit {sitting} events /'; \
         zinject -c all > /dev/null; zpool destroy -f pr; \
         echo 600 > $p/vdev_read_sit_out_secs",
        members.join(" ")
    )
}

/// The files of `directory`, below it at any depth, each as the tar
/// archive of [`tools`] names it -- its path on this host, without the
/// leading `/` -- its link's target where it is a symbolic link, else its
/// bytes and permission bits.
fn walked(directory: &Path, into: &mut Vec<ToolFile>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let mut entries: Vec<PathBuf> = entries.filter_map(|one| Some(one.ok()?.path())).collect();
    entries.sort();
    for path in entries {
        let Ok(kind) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if kind.is_dir() {
            walked(&path, into);
        } else {
            into.push(member(&path));
        }
    }
}

/// A member of the tools' archive: its name, and its link's target or its
/// bytes and permission bits.
struct ToolFile {
    /// Its path, without the leading `/`.
    name: String,
    /// What it is.
    kind: Kind,
}

/// What a member of the tools' archive is.
enum Kind {
    /// A symbolic link, to its target.
    Link(String),
    /// A file: its bytes and permission bits.
    File(Vec<u8>, u32),
}

/// The file or link at `path` as a [`ToolFile`].
fn member(path: &Path) -> ToolFile {
    use std::os::unix::fs::PermissionsExt as _;
    let name = path
        .to_str()
        .expect("a path of the host's packages is UTF-8")
        .trim_start_matches('/')
        .to_owned();
    let kind = if let Ok(target) = std::fs::read_link(path) {
        Kind::Link(target.to_string_lossy().into_owned())
    } else {
        let mode =
            std::fs::metadata(path).map_or(0o644, |found| found.permissions().mode() & 0o7777);
        Kind::File(
            std::fs::read(path).unwrap_or_else(|why| panic!("{}: {why}", path.display())),
            mode,
        )
    };
    ToolFile { name, kind }
}

/// `members` as a tar archive, written by atomos's own writer: pax, for
/// the long names of PostgreSQL's files.
fn archived(members: &[ToolFile]) -> Vec<u8> {
    let mut writer = atomos_archive::tar::Writer::new(Vec::new(), atomos_archive::tar::Format::Pax);
    for one in members {
        match &one.kind {
            Kind::Link(target) => {
                let header =
                    atomos_archive::tar::Header::symlink(one.name.as_bytes(), target.as_bytes());
                writer
                    .put(&header, &mut std::io::empty())
                    .expect("a link written");
            }
            Kind::File(bytes, mode) => {
                let size = u64::try_from(bytes.len()).expect("a member's size");
                let header = atomos_archive::tar::Header {
                    mode: *mode,
                    ..atomos_archive::tar::Header::file(one.name.as_bytes(), size)
                };
                writer
                    .put(&header, &mut bytes.as_slice())
                    .expect("a member written");
            }
        }
    }
    writer.finish().expect("the archive's end written")
}

/// Where the handed programs' libraries lie on the machine, beside its own:
/// each program is run with it as `LD_LIBRARY_PATH`.
const HANDED_LIBRARIES: &str = "/run/pm/lib";

/// The C library's own objects, which the machine has of its own and a
/// program must take from it.
const C_LIBRARY: [&str; 8] = [
    "libc.so.",
    "ld-linux-",
    "libm.so.",
    "libpthread.so.",
    "libdl.so.",
    "librt.so.",
    "libresolv.so.",
    "linux-vdso.so.",
];

/// The libraries `programs` load on this host, as its loader resolves
/// them (`ldd`), but the C library's own: each its name and its path here.
fn libraries(programs: &[PathBuf]) -> Vec<(String, PathBuf)> {
    let mut found: Vec<(String, PathBuf)> = Vec::new();
    for program in programs {
        let Ok(listed) = atomos_testkit::run::command("ldd").arg(program).output() else {
            continue;
        };
        for line in String::from_utf8_lossy(&listed.stdout).lines() {
            let Some((name, rest)) = line.trim().split_once(" => ") else {
                continue;
            };
            let Some(path) = rest.split(' ').next().filter(|path| path.starts_with('/')) else {
                continue;
            };
            if C_LIBRARY.iter().any(|own| name.starts_with(own))
                || found.iter().any(|(known, _)| known == name)
            {
                continue;
            }
            found.push((name.to_owned(), PathBuf::from(path)));
        }
    }
    found
}

/// PostgreSQL and `fio` of this host handed to the machine reached
/// through `port` as root by `root`'s key, at the paths they have here,
/// and each library they load here but the C library's own in
/// [`HANDED_LIBRARIES`]: how many bytes were handed. Then each asked its
/// version there, which a library still lacking fails.
///
/// # Panics
///
/// Where the archive is not unpacked, or a handed program does not run.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn tools(port: u16, root: &Path) -> usize {
    let mut members = Vec::new();
    for directory in [
        format!("/usr/lib/postgresql/{POSTGRESQL}"),
        format!("/usr/share/postgresql/{POSTGRESQL}"),
        "/usr/share/zoneinfo/Etc".to_owned(),
    ] {
        walked(Path::new(&directory), &mut members);
    }
    members.push(member(Path::new("/usr/bin/fio")));
    let programs: Vec<PathBuf> = members
        .iter()
        .filter(|one| matches!(one.kind, Kind::File(..)))
        .map(|one| PathBuf::from(format!("/{}", one.name)))
        .filter(|path| {
            path.starts_with("/usr/bin")
                || path.extension().is_some_and(|extension| extension == "so")
                || path.parent().is_some_and(|parent| parent.ends_with("bin"))
        })
        .collect();
    for (name, path) in libraries(&programs) {
        let bytes = std::fs::read(&path).unwrap_or_else(|why| panic!("{}: {why}", path.display()));
        members.push(ToolFile {
            name: format!("{}/{name}", HANDED_LIBRARIES.trim_start_matches('/')),
            kind: Kind::File(bytes, 0o755),
        });
    }
    let archive = archived(&members);
    let (ran, said) = handed_as("root", port, root, "tar -x -C / -f -", &archive);
    assert!(ran, "the tools were not unpacked:\n{said}");
    let versions = as_root(
        port,
        root,
        &format!(
            "export LD_LIBRARY_PATH={HANDED_LIBRARIES}; fio --version && \
             /usr/lib/postgresql/{POSTGRESQL}/bin/postgres --version && \
             /usr/lib/postgresql/{POSTGRESQL}/bin/pgbench --version"
        ),
    );
    println!("MEASURED tools {}", versions.replace('\n', " "));
    archive.len()
}

/// The measurement: the pooled machine built in `at`, in its loaded shape,
/// with the measured pool's disk and the RAIDZ2's six beside its own.
///
/// # Panics
///
/// Where the machine does not boot, a tool is not handed, or a script does
/// not run.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn profiles_measured(at: &Path) {
    let sized = |name: &str, bytes: u64| {
        let file = at.join(name);
        std::fs::File::create(&file)
            .and_then(|made| made.set_len(bytes))
            .unwrap_or_else(|why| panic!("{}: {why}", file.display()));
        file
    };
    let mut disks = vec![Disk {
        serial: Some(serial_number(MEASURED_SERIAL)),
        ..beside(&sized("measured.img", MEASURED_BYTES), Bus::Virtio, 0)
    }];
    disks.extend((0..RAIDZ_MEMBERS).map(|n| Disk {
        serial: Some(serial_number(&raidz_serial(n))),
        ..beside(
            &sized(&format!("raidz-{n}.img"), RAIDZ_BYTES),
            Bus::Virtio,
            n + 1,
        )
    }));
    let (machine, port, root, said) = started_loaded_on_its_pool_beside(at, &disks);
    for line in reported(&said)
        .iter()
        .filter(|line| line.contains("storage:"))
    {
        println!("MEASURED claim {line}");
    }
    println!("MEASURED handed bytes {}", tools(port, &root));
    println!("{}", as_root(port, &root, &measured_pool()));
    for what in ["journal", "programs"] {
        for variant in COPIED {
            println!("{}", as_root(port, &root, &copied_onto(what, variant)));
        }
    }
    for record in OBJECT_RECORDS {
        println!("{}", as_root(port, &root, &objects(record)));
    }
    for record in IMAGE_RECORDS {
        println!("{}", as_root(port, &root, &image_load(record, "latency")));
    }
    // Forward and back, so that a drift of the host over the run shows.
    for (pass, record) in DATABASE_RECORDS
        .iter()
        .map(|record| (1, record))
        .chain(DATABASE_RECORDS.iter().rev().map(|record| (2, record)))
    {
        println!(
            "{}",
            as_root(port, &root, &database(record, pass, "latency"))
        );
    }
    // What `logbias=throughput` costs a database and an image (OpenZFS
    // #20475's way round; the coordinator, 2027-01-01): each at the record
    // its row takes.
    println!(
        "{}",
        as_root(port, &root, &database("32K", 3, "throughput"))
    );
    println!("{}", as_root(port, &root, &image_load("64K", "throughput")));
    // Last: a member answering late slows every read it is asked for.
    for sitting in ["off", "on"] {
        println!("{}", as_root(port, &root, &sat_out(sitting)));
    }
    drop(machine);
}
