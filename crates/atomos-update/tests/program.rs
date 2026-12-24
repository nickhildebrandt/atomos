// SPDX-License-Identifier: Apache-2.0

//! The program, each of its parts as its unit starts it: on a machine in the
//! test's directory, the writer asking a fetcher behind a socket, which
//! fetches over HTTPS from a project's update address on the loopback --
//! the whole way, with what each part says and the status it exits with.
//! And the program itself, started as its units start it on a machine that
//! is no slot's: each says so, and exits as its unit expects.

mod common;

use std::ffi::OsString;
use std::io::{BufReader, Read as _};
use std::os::unix::net::UnixListener;

use atomos_image::disk;
use atomos_testkit::timeout::Timeout;
use atomos_update::program::{Context, run_with};
use atomos_update::source::Handed;

use common::published::{Published, identity};
use common::{Closed, Left, Machine, NEWER, RUNNING, Update, running_manifest, today};

/// The machine with its update address at `published`, and the context a
/// run on it has: an agent that trusts `identity`'s certificate alone.
fn context(machine: &Machine, published: &Published, identity: &str) -> Context {
    machine.write(
        atomos_update::settings::FILE,
        format!("project office\nmachine gw\nfrom {}\n", published.url()),
    );
    let agent = atomos_https::agent_trusting_only(
        ureq::Agent::config_builder()
            .https_only(true)
            .timeout_global(Some(Timeout::Answer.duration())),
        identity,
    )
    .expect("the certificate trusted");
    Context {
        root: machine.root().to_path_buf(),
        agent,
        today: today(),
        idle: Timeout::Answer.duration(),
        credentials: None,
        clocks: common::clocks(false),
    }
}

/// The run's context on `machine`, which asks nothing of a source: the
/// kernel not saying the clock is set.
fn on_its_own(machine: &Machine) -> Context {
    Context {
        root: machine.root().to_path_buf(),
        agent: atomos_update::fetch::agent(),
        today: today(),
        idle: Timeout::Answer.duration(),
        credentials: None,
        clocks: common::clocks(false),
    }
}

/// `context`, the kernel saying the clock is set where `set`.
fn clocked(context: &Context, set: bool) -> Context {
    Context {
        clocks: common::clocks(set),
        ..context.clone()
    }
}

/// The program's run with `arguments` in `context`: its status, and what
/// it said on its standard output.
fn answered(context: &Context, arguments: &[&str]) -> (u8, String) {
    let arguments: Vec<OsString> = std::iter::once("atomos-update")
        .chain(arguments.iter().copied())
        .map(OsString::from)
        .collect();
    let mut output = Vec::new();
    let status = run_with(arguments, context, &mut &b""[..], &mut output);
    (status, String::from_utf8(output).expect("text"))
}

/// The program's run with `arguments` in `context`.
fn ran(context: &Context, arguments: &[&str]) -> u8 {
    let arguments: Vec<OsString> = std::iter::once("atomos-update")
        .chain(arguments.iter().copied())
        .map(OsString::from)
        .collect();
    run_with(arguments, context, &mut &b""[..], &mut Vec::new())
}

/// The fetcher behind the machine's socket, as systemd starts it for each
/// connection: `fetch`, the connection its standard input and output.
fn fetcher_behind_the_socket(context: Context) -> std::thread::JoinHandle<()> {
    let socket = context.root.join(atomos_update::source::SOCKET);
    std::fs::create_dir_all(socket.parent().expect("its directory")).expect("made");
    // Bound by its path, as systemd binds it: the machine's root is a
    // shallow directory (`Machine::on`), whose path an address
    // holds wherever the checkout lies.
    let listener = UnixListener::bind(&socket).expect("bound");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                return;
            };
            let mut input = BufReader::new(stream.try_clone().expect("its reading half"));
            let mut output = stream;
            run_with(
                ["atomos-update", "fetch"].map(OsString::from),
                &context,
                &mut input,
                &mut output,
            );
        }
    })
}

#[test]
fn the_writer_writes_what_the_fetcher_fetched_over_https_and_says_so() {
    let identity = identity();
    let machine = Machine::new(None);
    let update = Update::of(NEWER, &machine.key);
    for (name, bytes) in update.served(&machine.key) {
        machine.write(&format!("published/gw/{name}"), bytes);
    }
    let published = Published::start(&machine.path("published"), &identity);
    let context = context(&machine, &published, &identity);
    let _fetcher = fetcher_behind_the_socket(context.clone());
    // A UKI of a version no slot holds that the ESP will not let go of: said,
    // and left.
    machine.write("efi/EFI/Linux/atomos_20261001T0800Z.efi/kept", b"");
    assert_eq!(ran(&context, &["newer"]), 0, "a newer version");
    // A minimum ahead of the clock, said at the highest priority: a newer
    // version all the same, held to the version that runs alone.
    let in_force = atomos_image::floor::count(
        atomos_update::floor::day_of(RUNNING)
            .expect("a day")
            .number(),
    );
    machine.floor_count(atomos_image::floor::count(today().days_later(30).number()));
    assert_eq!(ran(&context, &["newer"]), 0, "ahead");
    machine.floor_count(in_force);
    // No manifest beside the UKI that runs, the minimum anchored: the
    // manifest taken away -- said at the highest priority, and a newer
    // version all the same, held to the minimum alone, as no version is
    // believed to run (review 3, major 2). At the minimum's first count --
    // the manifest taken away before the first boot was marked good -- said,
    // and a newer version all the same,
    // held to the name it was started under and the minimum (decision
    // 0078).
    let kept = machine.path(&format!("efi/{}", disk::boot_manifest(RUNNING)));
    let manifest = std::fs::read(&kept).expect("kept");
    std::fs::remove_file(&kept).expect("taken away");
    assert_eq!(ran(&context, &["newer"]), 0, "anchored, unproven");
    machine.floor_count(1);
    assert_eq!(ran(&context, &["newer"]), 0, "unanchored, unproven");
    machine.floor_count(in_force);
    std::fs::write(&kept, manifest).expect("kept again");
    // Not while the version that runs is on trial.
    let running = machine.path(&format!("efi/EFI/Linux/atomos_{RUNNING}.efi"));
    let counted = machine.path(&format!("efi/EFI/Linux/atomos_{RUNNING}+2-1.efi"));
    std::fs::rename(&running, &counted).expect("counted");
    assert_eq!(ran(&context, &["newer"]), 1, "on trial");
    std::fs::rename(&counted, &running).expect("blessed");
    // Into the free slot alone.
    assert_eq!(ran(&context, &["write", "a"]), 1, "the running slot");
    assert_eq!(ran(&context, &["write", "c"]), 1, "no slot");
    // Asked for once a newer version, once with the minimum ahead, and
    // twice with the version that runs unproven, anchored or not.
    assert_eq!(published.fetched("gw/manifest"), 4);
    assert_eq!(ran(&context, &["write", "b"]), 0, "written");
    assert_eq!(published.fetched(&format!("gw/{NEWER}.root.raw")), 1);
    let (system, _) = machine.slot_b();
    assert_eq!(system[..update.system.len()], update.system[..]);
    // Written, and the version before started again over it: neither
    // written again nor the machine started again.
    assert_eq!(ran(&context, &["newer"]), 1, "passed over");
    // Its last step cut short by a power cut -- the version that runs not
    // ranked below -- finished at the next pass, nothing fetched again.
    let ranked = machine.path(&format!("efi/EFI/Linux/atomos_{RUNNING}+1.efi"));
    std::fs::rename(&ranked, &running).expect("the ranking undone");
    assert_eq!(ran(&context, &["newer"]), 0, "not ranked");
    assert_eq!(ran(&context, &["write", "b"]), 0, "ranked");
    assert!(ranked.is_file());
    assert_eq!(published.fetched(&format!("gw/{NEWER}.root.raw")), 1);
    // Started once, and the machine back on the version before: the same.
    let placed = machine.path(&format!("efi/EFI/Linux/atomos_{NEWER}+3-0.efi"));
    let tried = machine.path(&format!("efi/EFI/Linux/atomos_{NEWER}+2-1.efi"));
    std::fs::rename(&placed, &tried).expect("tried");
    assert_eq!(ran(&context, &["newer"]), 1, "gone back from");
    std::fs::rename(&tried, &placed).expect("untried");
    // Once it runs -- its system the one verified -- marked good, there is
    // nothing newer, and nothing to write.
    machine.write("etc/os-release", format!("IMAGE_VERSION={NEWER}\n"));
    machine.booted(&update.manifest.root_hash);
    std::fs::rename(
        machine.path(&format!("efi/EFI/Linux/atomos_{NEWER}+3-0.efi")),
        machine.path(&format!("efi/EFI/Linux/atomos_{NEWER}.efi")),
    )
    .expect("blessed");
    assert_eq!(ran(&context, &["newer"]), 1, "it runs");
    assert_eq!(ran(&context, &["write", "b"]), 1, "nothing to write");
    // A newer one that did not start is not tried again.
    machine.write("etc/os-release", format!("IMAGE_VERSION={RUNNING}\n"));
    machine.booted(&common::RUNNING_ROOT);
    machine.write(&format!("efi/EFI/Linux/atomos_{NEWER}+0-3.efi"), b"MZ");
    assert_eq!(ran(&context, &["newer"]), 1, "it did not start");
    // A manifest no administrator signed fails the unit.
    machine.write(
        "published/gw/manifest",
        update
            .manifest
            .signed(&atomos_vault::administrator::PrivateKey::generate().expect("a key"))
            .expect("signed"),
    );
    assert_eq!(ran(&context, &["newer"]), 255, "refused");
    // One past its day is said as a warning: nothing on the machine is
    // wrong, and the unit is not failed for it.
    let mut stale = update.manifest.clone();
    stale.expires = "2026-12-01".parse().expect("a day");
    machine.write(
        "published/gw/manifest",
        stale.signed(&machine.key).expect("signed"),
    );
    assert_eq!(ran(&context, &["newer"]), 1, "expired");
}

#[test]
fn a_version_this_machine_cannot_carry_is_refused_before_anything_is_written() {
    let identity = identity();
    let machine = Machine::new(None);
    let mut update = Update::of(NEWER, &machine.key);
    update.manifest.requirements.minimum.memory = 64 << 30;
    update.manifest.requirements.recommended.memory = 64 << 30;
    for (name, bytes) in update.served(&machine.key) {
        machine.write(&format!("published/gw/{name}"), bytes);
    }
    let published = Published::start(&machine.path("published"), &identity);
    let context = context(&machine, &published, &identity);
    let _fetcher = fetcher_behind_the_socket(context.clone());
    // The machine's four gibibytes are short of the version's 64: refused
    // with an alarm, the unit failed, and the version that runs stays.
    assert_eq!(ran(&context, &["newer"]), 255, "refused");
    assert_eq!(ran(&context, &["write", "b"]), 1, "nothing written");
    assert!(
        !machine
            .path(&format!("efi/{}", disk::boot_image(NEWER)))
            .exists()
    );
    assert_eq!(published.fetched(&format!("gw/{NEWER}.root.raw")), 0);
    // A machine whose hardware was not recorded, or whose record does not
    // read, is held to what the version that runs needs alone: a version
    // that asks no more is written, said at the highest priority -- never
    // refused, which would keep the reader's fault on the machine for good.
    let relative = format!(
        "{}/{}",
        atomos_hardware::inventory::RECORDED.trim_start_matches('/'),
        atomos_hardware::inventory::RECORD
    );
    std::fs::remove_file(machine.path(&relative)).expect("taken away");
    let fits = Update::of(NEWER, &machine.key);
    machine.write(
        "published/gw/manifest",
        fits.manifest.signed(&machine.key).expect("signed"),
    );
    assert_eq!(ran(&context, &["newer"]), 0, "not known, held to what runs");
    machine.write(&relative, "memory x\n");
    assert_eq!(ran(&context, &["newer"]), 0, "no record, held to what runs");
    // The version that asks more, and the machine unread: refused.
    machine.write(
        "published/gw/manifest",
        update.manifest.signed(&machine.key).expect("signed"),
    );
    assert_eq!(ran(&context, &["newer"]), 255, "more than what runs");
    // Recorded without the TPM the version that runs needs as well: a
    // reader's fault, said, and written.
    let mut misread = common::HARDWARE.clone();
    misread
        .capabilities
        .remove(&atomos_hardware::capability::Capability::Tpm2);
    machine.hardware(&misread);
    machine.write(
        "published/gw/manifest",
        fits.manifest.signed(&machine.key).expect("signed"),
    );
    assert_eq!(ran(&context, &["newer"]), 0, "contradicted, and written");
    // Recorded again, it carries the one that fits: written.
    machine.hardware(&common::HARDWARE);
    machine.write(
        "published/gw/manifest",
        fits.manifest.signed(&machine.key).expect("signed"),
    );
    assert_eq!(ran(&context, &["newer"]), 0, "a newer version it carries");
}

/// The kernel's files of a machine of `blocks` memory blocks of 128 MiB,
/// one processor, UEFI with Secure Boot `secure_boot` -- the variable's
/// data byte -- a TPM 2.0, a disk of 32 GiB and a wired port, under the
/// root of `machine`.
fn kernel_of(machine: &Machine, blocks: u32, secure_boot: u8) {
    machine.write("sys/devices/system/cpu/online", "0\n");
    machine.write("sys/devices/system/memory/block_size_bytes", "8000000\n");
    for block in 0..blocks {
        machine.write(
            &format!("sys/devices/system/memory/memory{block}/online"),
            "1\n",
        );
    }
    machine.write("sys/class/tpm/tpm0/tpm_version_major", "2\n");
    machine.write(
        "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        [6, 0, 0, 0, secure_boot],
    );
    machine.write("sys/block/vda/device/vendor", "0x1af4\n");
    machine.write("sys/block/vda/size", "67108864\n");
    machine.write("sys/block/vda/removable", "0\n");
    machine.write("sys/class/net/enp0s2/device/vendor", "0x1af4\n");
    machine.write("sys/class/net/enp0s2/type", "1\n");
}

#[test]
fn the_hardware_is_read_where_it_is_seen_recorded_and_held_to_what_runs() {
    let machine = Machine::new(None);
    let context = on_its_own(&machine);
    // Two gibibytes, and everything else the version that runs needs: held,
    // and recorded -- the processor's capabilities as CPUID answers here.
    kernel_of(&machine, 16, 1);
    let (status, said) = answered(&context, &["hardware"]);
    assert_eq!((status, said.as_str()), (0, ""), "held");
    let recorded = machine.updater().hardware().expect("recorded");
    assert_eq!(
        recorded,
        atomos_hardware::inventory::Inventory {
            memory: 2 << 30,
            cores: 1,
            capabilities: atomos_hardware::cpuid::capabilities()
                .into_iter()
                .chain([
                    atomos_hardware::capability::Capability::Tpm2,
                    atomos_hardware::capability::Capability::Uefi,
                    atomos_hardware::capability::Capability::SecureBoot,
                ])
                .collect(),
            secure_boot: atomos_hardware::sysfs::SecureBoot::On,
            disks: vec![atomos_hardware::inventory::Disk {
                name: "vda".to_owned(),
                bytes: 32 << 30,
            }],
            ports: vec!["enp0s2".to_owned()],
        }
    );
    // Half a gibibyte, short of what the version that runs needs: a
    // reader's fault or a changed machine, the unit failed -- and recorded
    // all the same, for the writer.
    for block in 4..16 {
        std::fs::remove_dir_all(machine.path(&format!("sys/devices/system/memory/memory{block}")))
            .expect("taken away");
    }
    assert_eq!(ran(&context, &["hardware"]), 1, "contradicted");
    assert_eq!(
        machine.updater().hardware().expect("recorded").memory,
        512 << 20
    );
    // Secure Boot turned off: said, the unit failed, recorded.
    kernel_of(&machine, 16, 0);
    assert_eq!(ran(&context, &["hardware"]), 1, "Secure Boot off");
    assert_eq!(
        machine.updater().hardware().expect("recorded").secure_boot,
        atomos_hardware::sysfs::SecureBoot::Off
    );
    // A version nobody proves is compared to nothing.
    kernel_of(&machine, 16, 1);
    let proof = machine.path(&format!("efi/{}", disk::boot_manifest(common::RUNNING)));
    let kept = std::fs::read(&proof).expect("the proof");
    std::fs::remove_file(&proof).expect("taken away");
    assert_eq!(ran(&context, &["hardware"]), 0, "nothing to compare");
    std::fs::write(&proof, kept).expect("put back");
    // What cannot be read is said, and the last record taken away: no
    // record of a machine it no longer is.
    std::fs::remove_file(machine.path("sys/devices/system/cpu/online")).expect("taken away");
    assert_eq!(ran(&context, &["hardware"]), 1, "unread");
    assert!(
        machine.updater().hardware().is_err(),
        "the last record gone"
    );
    machine.write("sys/devices/system/cpu/online", "0\n");
    // A record that cannot be taken away, nor a directory to record in.
    let directory = machine.path(atomos_hardware::inventory::RECORDED.trim_start_matches('/'));
    std::fs::create_dir_all(directory.join(atomos_hardware::inventory::RECORD).join("x"))
        .expect("made");
    assert_eq!(
        ran(&context, &["hardware"]),
        1,
        "a record that is a directory"
    );
    std::fs::remove_dir_all(&directory).expect("gone");
    assert_eq!(ran(&context, &["hardware"]), 1, "nowhere to record it");
    // The machine's own facts unread: nothing compared, the unit failed.
    std::fs::create_dir_all(&directory).expect("made again");
    std::fs::remove_file(machine.path(atomos_update::settings::FILE)).expect("taken away");
    assert_eq!(ran(&context, &["hardware"]), 1, "no settings");
}

#[test]
fn an_address_out_of_reach_or_a_part_not_all_there_yet_is_tried_again() {
    let identity = identity();
    let machine = Machine::new(None);
    let update = Update::of(NEWER, &machine.key);
    let served = update.served(&machine.key);
    for (name, bytes) in &served {
        machine.write(&format!("published/gw/{name}"), bytes);
    }
    let published = Published::start(&machine.path("published"), &identity);
    let context = context(&machine, &published, &identity);
    let _fetcher = fetcher_behind_the_socket(context.clone());
    // The server's copy of the system not all there yet: as many bytes as
    // it has, handed over whole -- the slot cleared, the version not noted.
    let system = format!("{NEWER}.root.raw");
    machine.write(
        &format!("published/gw/{system}"),
        &served[&system][..served[&system].len() / 2],
    );
    assert_eq!(ran(&context, &["write", "b"]), 1, "not all there");
    let (written, _) = machine.slot_b();
    assert!(written.iter().all(|byte| *byte == 0), "the slot cleared");
    // No fault of the version's: it is newer still, tried at the next pass.
    assert_eq!(ran(&context, &["newer"]), 0, "not noted");
    // A part the server does not have: it answers with a line saying so,
    // which is no part, and its hash refuses it. Failed twice, the version
    // waits a day.
    std::fs::remove_file(machine.path(&format!("published/gw/{system}"))).expect("taken away");
    assert_eq!(ran(&context, &["write", "b"]), 1, "not there");
    assert_eq!(ran(&context, &["newer"]), 1, "waiting");
    assert_eq!(ran(&context, &["write", "b"]), 1, "waiting");
    machine.write(&format!("published/gw/{system}"), &served[&system]);
    let tomorrow = Context {
        today: today().days_later(1),
        ..context.clone()
    };
    assert_eq!(ran(&tomorrow, &["newer"]), 0, "tried again");
    assert_eq!(ran(&tomorrow, &["write", "b"]), 0, "written");
    // An address out of reach: a warning, and the unit not failed.
    let gone = published.url();
    drop(published);
    machine.write(
        atomos_update::settings::FILE,
        format!("project office\nmachine gw\nfrom {gone}\n"),
    );
    assert_eq!(ran(&context, &["newer"]), 1, "out of reach");
}

#[test]
fn the_fetcher_fetches_what_it_is_asked_for_and_nothing_else() {
    let identity = identity();
    let machine = Machine::new(None);
    machine.write("published/gw/manifest", b"atomos-update 1\n");
    let published = Published::start(&machine.path("published"), &identity);
    let context = context(&machine, &published, &identity);
    // What it hands on, as the writer reads it: the file, or what reading
    // said of a file not handed over whole.
    let fetch = |asked: &[u8]| {
        let mut output = Vec::new();
        let status = run_with(
            ["atomos-update", "fetch"].map(OsString::from),
            &context,
            &mut &asked[..],
            &mut output,
        );
        let mut read = Vec::new();
        let read = Handed::from(&output[..])
            .read_to_end(&mut read)
            .map(|_| read)
            .map_err(|error| error.kind());
        (status, read)
    };
    let cut = Err(std::io::ErrorKind::UnexpectedEof);
    assert_eq!(fetch(b"manifest\n"), (0, Ok(b"atomos-update 1\n".to_vec())));
    assert_eq!(fetch(b"../../etc/shadow\n"), (1, cut));
    // A part the server does not have: OpenSSL's server answers with a line
    // saying so, which is handed on as it is -- no part, which the writer
    // holds to the manifest's hash. A server's 404 is the fetcher's own
    // test's (`fetch::tests`).
    let (status, handed) = fetch(format!("{NEWER}.efi\n").as_bytes());
    assert_eq!(status, 0);
    let handed = String::from_utf8(handed.expect("handed whole")).expect("text");
    assert!(handed.starts_with("Error opening"), "{handed}");
    machine.write(atomos_update::settings::FILE, "colour blue\n");
    assert_eq!(fetch(b"manifest\n").0, 1);
}

#[test]
fn a_run_asked_for_nothing_it_does_or_on_no_slot_says_so() {
    let machine = Machine::new(None);
    let context = on_its_own(&machine);
    assert_eq!(ran(&context, &["upgrade"]), 2);
    assert_eq!(ran(&context, &[]), 2);
    assert_eq!(ran(&context, &["write"]), 2, "no slot named");
    // No fetcher behind the socket: the writer asks nobody, says so as a
    // warning, and is tried again at the timer's next pass -- the unit not
    // failed for an address that cannot be reached.
    assert_eq!(ran(&context, &["newer"]), 1);
    assert_eq!(ran(&context, &["write", "b"]), 1);
    // Systemd starts the free slot's writer alone: B, as the machine runs
    // from A.
    assert_eq!(ran(&context, &["free", "b"]), 0);
    assert_eq!(ran(&context, &["free", "a"]), 1, "the slot that runs");
    assert_eq!(ran(&context, &["free", "c"]), 1, "no slot");
    // What udev links each device by: each slot's two partitions by where
    // they lie, whatever they hold.
    for (device, link) in [
        ("vda2", "a"),
        ("vda3", "a-verity"),
        ("vda4", "b"),
        ("vda5", "b-verity"),
    ] {
        assert_eq!(
            answered(&context, &["slot-of", device]),
            (0, format!("ATOMOS_SLOT={link}\n")),
            "{device}"
        );
    }
    for other in ["vda", "vda1", "sdb", "../vda", ".", ""] {
        assert_eq!(
            answered(&context, &["slot-of", other]),
            (0, String::new()),
            "{other:?}"
        );
    }
    // Said where udev went away: still 0, as udev expects of what it imports.
    let arguments = ["atomos-update", "slot-of", "vda2"].map(OsString::from);
    assert_eq!(run_with(arguments, &context, &mut &b""[..], &mut Closed), 0);
    // A machine that runs from no slot: no slot is free, and nothing
    // linked.
    std::fs::remove_dir_all(machine.path("sys/class/block/dm-0")).expect("removed");
    assert_eq!(ran(&context, &["free", "b"]), 255);
    assert_eq!(answered(&context, &["slot-of", "vda2"]), (0, String::new()));
}

#[test]
fn the_minimum_is_held_to_the_version_that_runs_and_raised_to_its_day() {
    // Decision 0078: the units read the TPM's counter with tpm2-tools; the
    // program holds what they read to the version that runs, and says the
    // count it is raised to once that version is marked good.
    let machine = Machine::new(None);
    let context = on_its_own(&machine);
    let running_day = atomos_update::floor::day_of(RUNNING).expect("a day");
    let at = atomos_image::floor::count(running_day.number());
    // Counted to the day that runs already: held, and raised to its own.
    assert_eq!(answered(&context, &["floor", "held"]), (0, String::new()));
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, format!("{at}\n"))
    );
    // Counted once, as the TPM leaves a counter first defined: raised to
    // the day that runs.
    machine.floor_count(1);
    assert_eq!(ran(&context, &["floor", "held"]), 0);
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, format!("{at}\n"))
    );
    // A day ahead of the version that runs -- started from the boot menu,
    // or an older UKI put on the ESP: not held, whether the clock's keeper set the
    // clock or not, and raised to none past its own.
    machine.floor_count(at + 1);
    for set in [true, false] {
        assert_eq!(
            ran(&clocked(&context, set), &["floor", "held"]),
            1,
            "set: {set}"
        );
    }
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, format!("{}\n", at + 1))
    );
    // After tomorrow, 2026-12-14: ahead of a clock its keeper set -- held, never
    // a trial failed for it, and raised to nothing, the raise's unit failed.
    // By a clock nobody set, which may be the firmware's set back: below.
    let ahead = atomos_image::floor::count(today().days_later(2).number());
    machine.floor_count(ahead);
    assert_eq!(ran(&context, &["floor", "held"]), 1);
    // Clocks that would not read: the clock taken as not set, said.
    let unread = Context {
        clocks: || Err(atomos_syscall_process::Errno::INVAL),
        ..context.clone()
    };
    assert_eq!(ran(&unread, &["floor", "held"]), 1, "unread clocks");
    let context = clocked(&context, true);
    assert_eq!(ran(&context, &["floor", "held"]), 0);
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    machine.floor_count(at);
    // The version that runs as the manifest beside its UKI proves it
    // (decision 0078). Started under the name of another version, its own
    // manifest renamed with it -- an older UKI renamed newer -- neither held
    // nor raised; with none there and the minimum anchored -- a proven
    // version raised it, and the manifest was taken away -- the same,
    // counted or not; with none there and the minimum at its first count
    // -- the manifest taken away before the first boot was marked good --
    // its name held to the minimum, said,
    // counted or not, and raised to the count it has.
    let renamed = "20261212T0000Z";
    runs_as(&machine, renamed, Some(RUNNING));
    assert_eq!(ran(&context, &["floor", "held"]), 1);
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    runs_as(&machine, renamed, None);
    assert_eq!(ran(&context, &["floor", "held"]), 1, "anchored, unproven");
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    machine.floor_count(1);
    assert_eq!(ran(&context, &["floor", "held"]), 0, "unanchored, unproven");
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, "1\n".to_owned())
    );
    std::fs::rename(
        machine.path(&format!("efi/{}", disk::boot_image(renamed))),
        machine.path(&format!("efi/EFI/Linux/atomos_{renamed}+2-1.efi")),
    )
    .expect("counted");
    assert_eq!(ran(&context, &["floor", "held"]), 0, "on trial, unanchored");
    machine.floor_count(at);
    assert_eq!(ran(&context, &["floor", "held"]), 1, "on trial, anchored");
    // Proven, counted -- the file systemd-boot counts the boot in is the
    // one held to the manifest: held and raised.
    runs_as(&machine, renamed, Some(renamed));
    std::fs::rename(
        machine.path(&format!("efi/{}", disk::boot_image(renamed))),
        machine.path(&format!("efi/EFI/Linux/atomos_{renamed}+2-1.efi")),
    )
    .expect("counted");
    machine.counted_in(Some(&format!("atomos_{renamed}+2-1.efi")));
    assert_eq!(ran(&context, &["floor", "held"]), 0);
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, format!("{}\n", at + 11))
    );
    machine.counted_in(None);
    // A version from after tomorrow is not raised to, though its manifest
    // proves it; one of no day has no manifest that reads.
    let ahead = "20261215T0000Z";
    runs_as(&machine, ahead, Some(ahead));
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    machine.write("etc/os-release", "IMAGE_VERSION=TODAY\n");
    machine.write(
        &format!("efi/{}", disk::boot_manifest("TODAY")),
        b"atomos-update 1\n",
    );
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    assert_eq!(ran(&context, &["floor", "held"]), 1);
    machine.proven_by(&running_manifest(&machine.key));
    machine.write("etc/os-release", format!("IMAGE_VERSION={RUNNING}\n"));
    // The TPM refused the unit that reads it: neither, the cause named.
    let directory = atomos_image::floor::DIRECTORY.trim_start_matches('/');
    let failed = format!("{directory}/{}", atomos_image::floor::FAILED);
    machine.write(&failed, "reached\nERROR: Could not load tcti\n");
    assert_eq!(ran(&context, &["floor", "held"]), 1);
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    std::fs::remove_file(machine.path(&failed)).expect("removed");
    // Nothing read of the TPM: neither.
    std::fs::remove_dir_all(machine.path(directory)).expect("removed");
    assert_eq!(ran(&context, &["floor", "held"]), 1);
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    assert_eq!(ran(&context, &["floor", "lower"]), 2);
    // Where the unit went away before it read the answer.
    machine.floor(1);
    let arguments = ["atomos-update", "floor", "raise"].map(OsString::from);
    assert_eq!(run_with(arguments, &context, &mut &b""[..], &mut Closed), 1);
}

#[test]
fn the_last_version_proven_and_marked_good_holds_beside_the_minimum_and_in_its_place() {
    // Review 3, minor 6, and decision 0094: the version marked good is
    // recorded in the TPM beside the counter, whatever the counter does;
    // the check holds the version that runs to it at every start, and in
    // the minimum's place while it is after tomorrow by a clock its keeper set.
    use atomos_image::floor::DIRECTORY;
    use atomos_image::floor::proven::{NEXT, REPLACE, written};
    let machine = Machine::new(None);
    let context = on_its_own(&machine);
    let at = atomos_image::floor::count(
        atomos_update::floor::day_of(RUNNING)
            .expect("a day")
            .number(),
    );
    let directory = DIRECTORY.trim_start_matches('/');
    let next = machine.path(&format!("{directory}/{NEXT}"));
    let replace = machine.path(&format!("{directory}/{REPLACE}"));
    // What the unit's commands do with what the program left: written into
    // the TPM, and read back.
    let written_by_the_commands = || {
        let bytes = std::fs::read(&next).expect("left to be written");
        std::fs::remove_file(&next).expect("taken");
        let _ = std::fs::remove_file(&replace);
        let count = u64::from_be_bytes(bytes.try_into().expect("eight bytes"));
        machine.proven(Left::Record(count));
    };
    // None at its handle, as at a machine's first start: raised to the day
    // of the version that runs.
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert_eq!(std::fs::read(&next).expect("left"), written(at));
    assert!(!replace.exists());
    written_by_the_commands();
    // The raise records nothing of its own any more: the counter alone.
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, format!("{at}\n"))
    );
    assert!(!next.exists());
    // Of that day already: nothing left to write.
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(!next.exists(), "recorded again");
    // A record of a later day: the version that runs, of an earlier one,
    // fails the check with the minimum in force -- the record ahead of a
    // counter whose raise the TPM refused (the review of 2026-12-16,
    // finding 11) -- and is never recorded lower.
    machine.proven(Left::Record(at + 3));
    assert_eq!(ran(&context, &["floor", "held"]), 1, "below, in force");
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(!next.exists(), "never recorded lower");
    // A record not read, the minimum in force: held to the minimum alone
    // on this start, and said so.
    machine.proven(Left::Failed);
    assert_eq!(ran(&context, &["floor", "held"]), 0, "unread, in force");
    // The minimum ahead of the clock: held to the record in its place.
    machine.proven(Left::Record(at + 3));
    machine.floor_count(atomos_image::floor::count(today().days_later(2).number()));
    let context = clocked(&context, true);
    assert_eq!(ran(&context, &["floor", "held"]), 1, "below, ahead");
    machine.proven(Left::Record(at));
    assert_eq!(ran(&context, &["floor", "held"]), 0);
    // A record not read, of another program's index, or not of its size:
    // never taken for one taken away, never written -- it may hold a later
    // day -- and, the minimum ahead, held to as no record (finding 3).
    for unread in [Left::Failed, Left::Nothing] {
        machine.proven(unread);
        assert_eq!(ran(&context, &["floor", "record"]), 0);
        assert!(!next.exists(), "{unread:?} written");
    }
    machine.proven(Left::Record(at));
    machine.write(
        &format!("{directory}/{}", atomos_image::floor::proven::VALUE),
        [0u8; 7],
    );
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(!next.exists(), "seven bytes written");
    machine.write(
        &format!("{directory}/{}", atomos_image::floor::proven::PUBLIC),
        "0x1a70002:\n  name: 000b00\n  attributes:\n    value: 0x22040004\n  size: 8\n",
    );
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(!next.exists(), "another program's index written");
    // A record that cannot be left for the commands, or one left before
    // that cannot be taken away: said, and the raise goes on.
    machine.proven(Left::Record(0));
    std::fs::create_dir(&next).expect("a directory in its place");
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    machine.proven(Left::Record(at + 3));
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(next.is_dir(), "taken away");
    std::fs::remove_dir(&next).expect("taken away");
    machine.proven(Left::Unbound);
    std::fs::create_dir(&replace).expect("a directory in its place");
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(
        !next.exists(),
        "left to be written without taking it away first"
    );
    std::fs::remove_dir(&replace).expect("taken away");
    // A version of a day after tomorrow -- a build host's clock ahead -- is
    // recorded never: the minimum is raised to no such version.
    machine.proven(Left::Record(0));
    let behind = Context {
        today: atomos_update::floor::day_of(RUNNING)
            .expect("a day")
            .days_later(-2),
        ..context.clone()
    };
    assert_eq!(ran(&behind, &["floor", "record"]), 0);
    assert!(!next.exists(), "a version of the future recorded");
    // A version that nothing proves is recorded never.
    std::fs::remove_file(machine.path(&format!(
        "efi/{}",
        atomos_image::disk::boot_manifest(RUNNING)
    )))
    .expect("the manifest taken away");
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(!next.exists(), "an unproven version recorded");
    // Nothing read of the TPM, the version not known to be proven: said,
    // and nothing recorded.
    std::fs::remove_dir_all(machine.path(directory)).expect("removed");
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(!next.exists(), "recorded unread");
}

#[test]
fn with_the_minimum_ahead_and_no_record_only_an_update_still_taken_passes_and_records_itself() {
    // Decision 0094, the review of 2026-12-16 (finding 2): a record taken
    // away, written under another Secure Boot state or not read locks no
    // update out while the minimum is ahead, and holds a rollback closed.
    use atomos_image::floor::DIRECTORY;
    use atomos_image::floor::proven::{NEXT, REPLACE};
    let machine = Machine::new(None);
    let context = on_its_own(&machine);
    let directory = DIRECTORY.trim_start_matches('/');
    let next = machine.path(&format!("{directory}/{NEXT}"));
    let replace = machine.path(&format!("{directory}/{REPLACE}"));
    let written_by_the_commands = || {
        let bytes = std::fs::read(&next).expect("left to be written");
        std::fs::remove_file(&next).expect("taken");
        let _ = std::fs::remove_file(&replace);
        let count = u64::from_be_bytes(bytes.try_into().expect("eight bytes"));
        machine.proven(Left::Record(count));
    };
    machine.floor_count(atomos_image::floor::count(today().days_later(2).number()));
    let context = clocked(&context, true);
    // With no record, the version that runs passes while the minimum is
    // ahead where an update an administrator signed for this machine, and
    // still taken, proves it (finding 2): the running version's is one,
    // taken to 2026-12-31. A record of none is no record either.
    for lost in [
        Left::Absent,
        Left::Unwritten,
        Left::Record(0),
        Left::Unbound,
        Left::Failed,
        Left::Nothing,
    ] {
        machine.proven(lost);
        assert_eq!(ran(&context, &["floor", "held"]), 0, "{lost:?}");
    }
    // Defined and never written, as by hand: none, written by the raise.
    machine.proven(Left::Unwritten);
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(next.exists() && !replace.exists(), "unwritten not raised");
    std::fs::remove_file(&next).expect("taken");
    // A record not read is never written, whoever asks to raise it.
    let raised = atomos_update::machine::Machine::under(machine.root()).record_next(
        today(),
        atomos_update::floor::Proven::Lost(atomos_update::floor::Lost::Unread),
    );
    assert!(matches!(raised, Ok(false)), "{raised:?}");
    assert!(
        !next.exists() && !replace.exists(),
        "an unread record raised"
    );
    // Past its day, or proven by a build's proof alone: held closed.
    let past = Context {
        today: "2027-01-01".parse().expect("a day"),
        ..context.clone()
    };
    machine.floor_count(atomos_image::floor::count(
        "2027-01-03"
            .parse::<atomos_vault::administrator::Day>()
            .expect("a day")
            .number(),
    ));
    for lost in [
        Left::Absent,
        Left::Unwritten,
        Left::Record(0),
        Left::Unbound,
        Left::Failed,
    ] {
        machine.proven(lost);
        assert_eq!(ran(&past, &["floor", "held"]), 1, "{lost:?} past its day");
    }
    // The proof of a build of an earlier day: held closed, and a record of
    // none -- what the first start of an older version, after the counter
    // and the record were taken away and another counter pumped ahead,
    // finds -- is no record that lets it pass.
    let mut proof = running_manifest(&machine.key);
    proof.purpose = atomos_update::manifest::Purpose::Proof;
    machine.proven_by(&proof);
    for lost in [Left::Absent, Left::Record(0)] {
        machine.proven(lost);
        assert_eq!(ran(&context, &["floor", "held"]), 1, "a build's proof");
    }
    the_proof_of_a_build_on_its_day_records_the_version_installed(&machine, &context);
    machine.proven_by(&running_manifest(&machine.key));
    machine.floor_count(atomos_image::floor::count(today().days_later(2).number()));
    // Taken away: raised once marked good, defined anew by the commands.
    machine.proven(Left::Absent);
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(next.exists() && !replace.exists());
    written_by_the_commands();
    assert_eq!(ran(&context, &["floor", "held"]), 0);
    // Written under another Secure Boot state: raised, and the index taken
    // away first.
    machine.proven(Left::Unbound);
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(next.exists() && replace.exists());
    written_by_the_commands();
    assert!(!replace.exists());
}

/// The rest of the test before, on `machine` judged as `context` says:
/// the proof of the build of the version that runs, as an installation lays
/// it beside its UKI -- signed the day after the version was built, a build
/// spanning midnight -- admits it with no record and the minimum ahead on
/// that day alone, as the first start of a machine installed that day is
/// (decision 0094); the record is then raised to its day. The day after,
/// held closed.
fn the_proof_of_a_build_on_its_day_records_the_version_installed(
    machine: &Machine,
    context: &Context,
) {
    use atomos_image::floor::DIRECTORY;
    use atomos_image::floor::proven::{NEXT, written};
    let day = |day: &str| -> atomos_vault::administrator::Day { day.parse().expect("a day") };
    let mut proof = running_manifest(&machine.key);
    proof.purpose = atomos_update::manifest::Purpose::Proof;
    proof.expires = day("2026-12-02");
    machine.proven_by(&proof);
    machine.floor_count(atomos_image::floor::count(day("2026-12-05").number()));
    let installed = Context {
        today: day("2026-12-02"),
        ..context.clone()
    };
    let next = machine.path(&format!("{}/{NEXT}", DIRECTORY.trim_start_matches('/')));
    for lost in [Left::Absent, Left::Record(0), Left::Unbound] {
        machine.proven(lost);
        assert_eq!(ran(&installed, &["floor", "held"]), 0, "{lost:?} installed");
    }
    machine.proven(Left::Absent);
    assert_eq!(ran(&installed, &["floor", "record"]), 0);
    let at = atomos_update::floor::day_of(RUNNING).expect("a day");
    assert_eq!(
        std::fs::read(&next).expect("left"),
        written(atomos_image::floor::count(at.number()))
    );
    std::fs::remove_file(&next).expect("taken");
    let after = Context {
        today: day("2026-12-03"),
        ..context.clone()
    };
    assert_eq!(ran(&after, &["floor", "held"]), 1, "the day after");
}

#[test]
fn the_machine_is_started_again_on_trial_only_where_a_version_keeps_a_try() {
    let identity = identity();
    let machine = Machine::new(None);
    // Nothing fetched: an address served, and never asked.
    machine.write("published/gw/manifest", b"");
    let published = Published::start(&machine.path("published"), &identity);
    let context = context(&machine, &published, &identity);
    let variable = format!(
        "{}/{}",
        atomos_update::machine::EFIVARS,
        atomos_init::slot::LOADER_BOOT_COUNT_PATH
    );
    let counted_in = |name: &str| {
        let mut bytes = vec![7, 0, 0, 0];
        for unit in format!("\\EFI\\Linux\\{name}").encode_utf16().chain([0]) {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        machine.write(&variable, bytes);
    };
    let linux = |name: &str| machine.path(&format!("efi/EFI/Linux/{name}"));
    // Not counted, or marked since.
    assert_eq!(ran(&context, &["trial"]), 1, "not counted");
    counted_in(&format!("atomos_{NEWER}+2-1.efi"));
    assert_eq!(ran(&context, &["trial"]), 1, "marked");
    // The new version's last try, the one before ranked below it.
    std::fs::rename(
        linux(&format!("atomos_{RUNNING}.efi")),
        linux(&format!("atomos_{RUNNING}+1.efi")),
    )
    .expect("ranked");
    machine.write(&format!("efi/EFI/Linux/atomos_{NEWER}+0-3.efi"), b"MZ");
    counted_in(&format!("atomos_{NEWER}+0-3.efi"));
    assert_eq!(ran(&context, &["trial"]), 0, "the version before next");
    // Its fallback boot, its one try counted: the machine stays.
    std::fs::rename(
        linux(&format!("atomos_{RUNNING}+1.efi")),
        linux(&format!("atomos_{RUNNING}+0-1.efi")),
    )
    .expect("counted");
    counted_in(&format!("atomos_{RUNNING}+0-1.efi"));
    assert_eq!(ran(&context, &["trial"]), 1, "no try left");
    // An ESP that does not list, and a variable that does not read.
    let mode = |mode| {
        std::fs::set_permissions(
            machine.path("efi/EFI/Linux"),
            std::os::unix::fs::PermissionsExt::from_mode(mode),
        )
        .expect("set");
    };
    mode(0o300);
    let unlisted = ran(&context, &["trial"]);
    mode(0o755);
    assert_eq!(unlisted, 255, "unlisted");
    std::fs::remove_file(machine.path(&variable)).expect("taken away");
    std::fs::create_dir_all(machine.path(&variable)).expect("a directory in its place");
    assert_eq!(ran(&context, &["trial"]), 255, "unread");
}

/// The program, started with `arguments` as `name`: its status and what it
/// said on standard error.
fn started(name: &std::path::Path, arguments: &[&str]) -> (Option<i32>, String) {
    let output = atomos_testkit::run::command(name)
        .args(arguments)
        .output()
        .expect("it runs");
    assert!(output.stdout.is_empty(), "{output:?}");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn the_program_on_a_machine_that_is_no_slot_s_says_so_and_exits_as_its_units_expect() {
    let program = std::path::Path::new(env!("CARGO_BIN_EXE_atomos-update"));
    let (status, said) = started(program, &["upgrade"]);
    assert_eq!(status, Some(2));
    assert!(
        said.starts_with("<3>atomos-update: asked [\"upgrade\"]"),
        "{said}"
    );
    let (status, said) = started(program, &["newer"]);
    assert_eq!(status, Some(255));
    assert!(
        said.starts_with("<3>atomos-update: reading /etc/atomos/update"),
        "{said}"
    );
    assert_eq!(started(program, &["write", "b"]).0, Some(1));
    assert_eq!(started(program, &["free", "b"]).0, Some(255));
    // For udev: nothing linked where the machine runs from no slot, and
    // nothing failed.
    let (status, said) = started(program, &["slot-of", "vda"]);
    assert_eq!(status, Some(0));
    assert!(said.starts_with("<6>atomos-update: "), "{said}");
}

/// `machine` running `version`: so named by `atomos-init`, its UKI the one
/// that runs copied under its name -- and beside it the manifest of
/// `signed` for that UKI, where one is given, or none (decision 0078).
fn runs_as(machine: &Machine, version: &str, signed: Option<&str>) {
    machine.write("etc/os-release", format!("IMAGE_VERSION={version}\n"));
    let _ = std::fs::remove_file(machine.path(&format!("efi/{}", disk::boot_manifest(version))));
    machine.write(
        &format!("efi/{}", disk::boot_image(version)),
        common::running_uki(),
    );
    if let Some(signed) = signed {
        let mut manifest = running_manifest(&machine.key);
        signed.clone_into(&mut manifest.version);
        let at = machine.path(&format!("efi/{}", disk::boot_manifest(version)));
        machine.proven_by(&manifest);
        if signed != version {
            std::fs::rename(
                machine.path(&format!("efi/{}", disk::boot_manifest(signed))),
                at,
            )
            .expect("renamed with it");
        }
    }
}

/// The approval of the publish of `version`, `update`, whose manifest's
/// SHA-256 is `statement`, by nick, on a machine running what `running`
/// declares: every act it makes there named, signed with `key`.
fn approval_of(
    running: &atomos_update::manifest::Declared,
    (statement, version, update): ([u8; 32], &str, &Update),
    key: &atomos_vault::administrator::PrivateKey,
) -> String {
    let acts = atomos_update::braked::acts(
        running,
        &atomos_update::braked::Publish {
            statement,
            signer: "nick",
            version,
            declared: &update.manifest.declared,
        },
        &[],
    );
    atomos_brake::approval::Approval {
        project: "office".to_owned(),
        because: "a second administrator".to_owned(),
        statements: vec![atomos_brake::approval::Statement {
            digest: statement,
            actor: "nick".to_owned(),
            acts: acts.iter().map(atomos_brake::approval::Named::of).collect(),
        }],
    }
    .signed(key)
    .expect("signed")
    .text()
}

/// A reading's two calls, `Describe` and `List` with `more`, as
/// `atomos-node` sends them.
fn reading_calls() -> Vec<u8> {
    let mut calls = Vec::new();
    for method in [atomos_metrics::wire::DESCRIBE, atomos_metrics::wire::LIST] {
        let mut call = atomos_varlink::message::Call::new(method, serde_json::Map::new());
        call.more = true;
        calls.extend(call.json());
        calls.push(0);
    }
    calls
}

/// `brake metrics` as its socket's instance runs it on `machine`: a
/// reading's two calls answered over the connection it is handed -- read
/// back by the one reader `atomos-node` reads every provider with -- the
/// clock anchored; a connection that carries what is no call ended with 1.
fn brake_metrics_published(context: &Context) {
    let calls = reading_calls();
    let arguments = ["atomos-update", "brake", "metrics"].map(OsString::from);
    let mut answers = Vec::new();
    assert_eq!(
        run_with(arguments.clone(), context, &mut &calls[..], &mut answers),
        0
    );
    let read = atomos_metrics::record::read(atomos_brake::metrics::INTERFACE, &answers)
        .expect("a reading");
    let anchored = read
        .families
        .iter()
        .find(|family| family.name().as_str() == "io.atomos.Brake.ClockAnchored")
        .expect("the clock's family");
    let atomos_metrics::Points::Gauge(values) = anchored.points() else {
        panic!("a gauge: {anchored:?}");
    };
    assert_eq!(
        values.values().copied().collect::<Vec<_>>(),
        [atomos_metrics::Number::from(true)]
    );
    // A connection that carries what is no call: ended, 1.
    assert_eq!(
        run_with(arguments, context, &mut &b"nothing\0"[..], &mut Vec::new()),
        1
    );
}

/// `brake metrics` where the ledger at `ledger` does not read: a reading
/// answered as an error, `io.systemd.System`, which atomos-node says once
/// -- the ledger left as it is.
fn brake_metrics_refused(context: &Context, ledger: &std::path::Path) {
    let mut answers = Vec::new();
    assert_eq!(
        run_with(
            ["atomos-update", "brake", "metrics"].map(OsString::from),
            context,
            &mut &reading_calls()[..],
            &mut answers
        ),
        0
    );
    let answered = String::from_utf8_lossy(&answers);
    assert!(
        answered.contains(atomos_metrics::serving::SYSTEM),
        "{answered}"
    );
    assert_eq!(std::fs::read(ledger).expect("left"), b"not a ledger\n");
}

#[test]
fn the_velocity_brake_s_verdicts_are_said_and_exit_as_the_writer_s_unit_expects() {
    // Decision 0097: the writer's `newer` passes a publish -- one
    // publication, counted -- and skips the pass for one that wants a
    // consent, every pass until an approval gives it; `brake` shows the
    // ledger, alerts first, `brake metrics` exposes it, `brake anchor` says
    // the count the anchor's units raise the TPM's counter to.
    let identity = identity();
    let machine = Machine::new(None);
    let recovery = atomos_vault::administrator::PrivateKey::generate().expect("a key");
    let running = atomos_update::manifest::Declared {
        recovery: Some(recovery.public().expect("public")),
        ..atomos_update::manifest::Declared::administrators(common::administrators(&machine.key))
    };
    machine.trusts(&running);
    let publish = |update: &Update| {
        for (name, bytes) in update.served(&machine.key) {
            machine.write(&format!("published/gw/{name}"), bytes);
        }
        atomos_cryptography::digest::sha256(
            &std::fs::read(machine.path("published/gw/manifest")).expect("published"),
        )
    };
    let declaring = |version: &str, more: bool| {
        let mut update = Update::of(version, &machine.key);
        update.manifest.declared = running.clone();
        if more {
            let mut added = common::administrators(&recovery);
            added[0].name = "anna".to_owned();
            update.manifest.declared.administrators.extend(added);
        }
        update
    };
    publish(&declaring(NEWER, false));
    let published = Published::start(&machine.path("published"), &identity);
    let context = context(&machine, &published, &identity);
    let _fetcher = fetcher_behind_the_socket(context.clone());
    // One publication: written. No boot nor TPM sensed: said, and counted
    // all the same.
    assert_eq!(ran(&context, &["newer"]), 0, "passed");
    // A second administrator, by the one there is: blocked, every pass;
    // an approval that does not hold said, and releasing nothing.
    let later = "20261213T1300Z";
    let adding = declaring(later, true);
    let statement = publish(&adding);
    assert_eq!(ran(&context, &["newer"]), 1, "blocked");
    let approval = |key| approval_of(&running, (statement, later, &adding), key);
    let named = format!("published/gw/approval.{}", hex::encode(statement));
    machine.write(&named, approval(&machine.key));
    assert_eq!(
        ran(&context, &["newer"]),
        1,
        "blocked before, the recovery key wanted"
    );
    // Shown, alerts first, and exposed -- the boot and the TPM's clock read
    // by the second.
    let (status, shown) = answered(&context, &["brake"]);
    assert_eq!(status, 0);
    assert!(
        shown.contains(&format!("`atomos approve {}`", hex::encode(statement))),
        "{shown}"
    );
    assert!(
        shown.find("ALERT") < shown.find("publications: at most"),
        "{shown}"
    );
    machine.sensed("6f1c2e0a9b4d4c7e8a352d0b9e7f41c6", Some(60_000));
    brake_metrics_published(&context);
    // The anchor never read: nothing to raise; nor where the TPM holds one
    // and the ledger, kept with none read, never asked for one.
    for count in [None, Some(7)] {
        if let Some(count) = count {
            machine.anchor(count);
        }
        let said = answered(&context, &["brake", "anchor"]);
        assert_eq!(said, (0, "none\n".to_owned()));
    }
    // Nowhere to say it: failed.
    let arguments = ["atomos-update", "brake"].map(OsString::from);
    assert_eq!(run_with(arguments, &context, &mut &b""[..], &mut Closed), 1);
    // A ledger that does not read: shown as such and left as it is by a
    // reader; begun anew by the writer, said at the highest priority, and
    // every act held -- released by the recovery key.
    let ledger = machine.path(&format!("efi/{}", atomos_update::esp::LEDGER));
    std::fs::write(&ledger, "not a ledger\n").expect("spoilt");
    assert_eq!(ran(&context, &["brake"]), 1, "unread, shown");
    assert_eq!(std::fs::read(&ledger).expect("left"), b"not a ledger\n");
    brake_metrics_refused(&context, &ledger);
    assert_eq!(ran(&context, &["newer"]), 1, "unsound");
    machine.write(&named, approval(&recovery));
    assert_eq!(ran(&context, &["newer"]), 0, "released");
    // Kept anchored one count above the counter the TPM holds.
    let (status, shown) = answered(&context, &["brake"]);
    assert_eq!(status, 0);
    assert!(shown.contains(", anchored at 8 in the TPM.\n"), "{shown}");
    // Limits the image carries that do not read: nothing shown.
    machine.write(
        atomos_brake::limits::IN_IMAGE.trim_start_matches('/'),
        "nothing\n",
    );
    assert_eq!(ran(&context, &["brake"]), 1, "unread limits");
    std::fs::remove_file(&ledger).expect("taken away");
    std::fs::create_dir(&ledger).expect("a directory in its place");
    assert_eq!(ran(&context, &["brake"]), 1, "unread ledger");
    // Nor judged by the writer: the brake could not judge.
    machine.write(
        atomos_brake::limits::IN_IMAGE.trim_start_matches('/'),
        atomos_brake::limits::Limits::default().text(),
    );
    assert_eq!(
        ran(&context, &["newer"]),
        255,
        "unread ledger, nothing judged"
    );
}
