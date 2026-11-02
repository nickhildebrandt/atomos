// SPDX-License-Identifier: Apache-2.0

//! The acceptance test: an image built by our own encoders, booted.
//!
//! Everything else about the three encoders is proven by reading the bytes
//! back — with a reader written from the format description, and with the
//! reference implementation. [Measurement 0003] is what that turned out to be
//! worth on its own: both readers agreed, and the image could not be mounted
//! by the kernel it was built for, because both of them allocate freely and
//! the one that matters does not.
//!
//! So this is the test that asks the only question that finally counts. Real
//! UEFI firmware loads the PE we assembled; the stub finds our sections; the
//! kernel unpacks our cpio, mounts our squashfs through a loop device and
//! stacks an overlay on it — the arrangement the running system actually uses.
//!
//! ## What it borrows from the host
//!
//! A kernel and its modules, a static `busybox`, OVMF, and systemd's EFI stub.
//! None of them is a *build* dependency — §3 is about what an operator's build
//! reaches for, and this reaches for nothing on that path. They are what a
//! machine needs in order to run this test at all, and the `effect` stage checks
//! for each of them and says which is missing rather than failing here.
//!
//! [Measurement 0003]: ../../../docs/measurements/0003-unprivileged-boot-harness.md

// Behind a feature rather than #[ignore]: an ignored test is one the mechanism
// stage still compiles and the oracle step would then run, and this one needs a
// machine that can boot another machine. The `effect` stage turns it on.
#![cfg(feature = "qemu")]

use std::io::Cursor;
use std::path::{Path, PathBuf};

use atomos_image::initramfs::{Content as Entry, Initramfs};
use atomos_image::squashfs::{
    Attribute, Content, Node, Tree, Zstd as SquashfsZstd, write as write_squashfs,
};
use atomos_image::uki::{self, Payload, Section};
use atomos_testkit::qemu::{Disk, Firmware, Machine, plain, workspace};

/// What the host has to provide.
struct Host {
    kernel: PathBuf,
    release: String,
    modules: PathBuf,
    busybox: PathBuf,
    firmware: PathBuf,
    variables: PathBuf,
    stub: PathBuf,
}

impl Host {
    /// Find it, or say what is missing and which stage checks for it.
    fn find() -> Self {
        // The kernel this machine is running, when it is one we can boot: it
        // is certain to have its modules, and it is the one whose behaviour
        // anyone working here can reason about.
        //
        // Not "the newest under /boot". Sorting release strings puts 6.12.43
        // after 6.12.107, because 4 is a greater character than 1, and the
        // test then boots a kernel nobody expected -- which is how a flake in
        // these tests was traced.
        let running = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|line| line.trim().to_owned())
            .unwrap_or_default();

        let usable = |release: &str| {
            Path::new("/boot")
                .join(format!("vmlinuz-{release}"))
                .is_file()
                && Path::new("/lib/modules")
                    .join(release)
                    .join("kernel")
                    .is_dir()
        };

        let release = if usable(&running) {
            running
        } else {
            let mut candidates: Vec<String> = std::fs::read_dir("/boot")
                .expect("/boot is readable")
                .filter_map(Result::ok)
                .filter_map(|entry| {
                    let name = entry.file_name().into_string().ok()?;
                    let release = name.strip_prefix("vmlinuz-")?.to_owned();
                    usable(&release).then_some(release)
                })
                .collect();
            candidates.sort();
            candidates
                .pop()
                .unwrap_or_else(|| panic!("no kernel under /boot has its modules"))
        };
        let kernel = PathBuf::from(format!("/boot/vmlinuz-{release}"));

        let firmware = PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.fd");
        let variables = PathBuf::from("/usr/share/OVMF/OVMF_VARS_4M.fd");
        let stub = PathBuf::from("/usr/lib/systemd/boot/efi/linuxx64.efi.stub");
        let busybox = PathBuf::from("/usr/bin/busybox");
        for path in [&firmware, &variables, &stub, &busybox] {
            assert!(
                path.exists(),
                "{} is missing; the effect stage checks for it and should have skipped",
                path.display()
            );
        }

        Self {
            modules: PathBuf::from("/lib/modules").join(&release).join("kernel"),
            kernel,
            release,
            busybox,
            firmware,
            variables,
            stub,
        }
    }

    /// The firmware, as the driver wants it.
    fn firmware(&self) -> Firmware {
        Firmware {
            code: self.firmware.clone(),
            variables: self.variables.clone(),
            secure: false,
        }
    }

    fn module(&self, relative: &str) -> Vec<u8> {
        let path = self.modules.join(relative);
        std::fs::read(&path).unwrap_or_else(|_| panic!("{} is readable", path.display()))
    }
}

/// Noise that does not compress, so the block handling is exercised on its own
/// terms rather than on how well a repeated byte squeezes.
fn noise(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| {
            let scrambled = (index as u64).wrapping_mul(2_654_435_761) >> 11;
            u8::try_from(scrambled & 0xFF).unwrap()
        })
        .collect()
}

/// A root filesystem with one of everything the writer can produce.
fn root_filesystem(big: &[u8]) -> Vec<u8> {
    let plain = |mode, data| Node {
        mode,
        uid: 0,
        gid: 0,
        mtime: 0,
        xattrs: Vec::new(),
        content: Content::File(data),
    };

    let mut tree = Tree::new();
    tree.add("etc/hostname", plain(0o644, b"atomos-probe\n"))
        .unwrap();
    tree.add("usr/share/big", plain(0o644, big)).unwrap();
    tree.add("srv/data", Node::directory(0o750)).unwrap();
    tree.add(
        "etc/link",
        Node {
            content: Content::HardLink("etc/hostname".to_owned()),
            ..plain(0o644, b"")
        },
    )
    .unwrap();
    tree.add(
        "etc/symlink",
        Node {
            mode: 0o777,
            content: Content::Symlink(b"hostname".to_vec()),
            ..plain(0o777, b"")
        },
    )
    .unwrap();
    tree.add(
        "etc/marked",
        Node {
            mode: 0o600,
            uid: 1000,
            gid: 1000,
            xattrs: vec![Attribute {
                name: b"user.origin".to_vec(),
                value: b"atomos".to_vec(),
            }],
            ..plain(0o600, b"marked")
        },
    )
    .unwrap();

    let mut buffer = Cursor::new(Vec::new());
    write_squashfs(&tree, &mut buffer, &SquashfsZstd::default()).expect("a writable tree");
    buffer.into_inner()
}

/// What PID 1 does in the guest.
///
/// Deliberately a shell script over `busybox` rather than `atomos-init`: this
/// test is about the three encoders, and using our own init would mean a
/// failure could be either. When `atomos-init` exists it gets its own test.
const GUEST: &str = r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t devtmpfs dev /dev
$B insmod /modules/loop.ko.xz
$B insmod /modules/squashfs.ko.xz
$B insmod /modules/overlay.ko.xz
$B mkdir -p /mnt/lower /mnt/upper /mnt/merged
L=$($B losetup -f)
$B losetup $L /rootfs.squashfs
$B mount -t squashfs -o ro $L /mnt/lower && echo 'PROBE mounted'
echo "PROBE hostname $($B cat /mnt/lower/etc/hostname)"
echo "PROBE symlink $($B readlink /mnt/lower/etc/symlink)"
echo "PROBE links $($B stat -c %h /mnt/lower/etc/hostname)"
echo "PROBE inodes $($B stat -c %i /mnt/lower/etc/hostname) $($B stat -c %i /mnt/lower/etc/link)"
echo "PROBE owner $($B stat -c %u:%g /mnt/lower/etc/marked)"
echo "PROBE mode $($B stat -c %a /mnt/lower/srv/data)"
echo "PROBE size $($B stat -c %s /mnt/lower/usr/share/big)"
$B cmp /mnt/lower/usr/share/big /reference/big && echo "PROBE bytes identical"
$B mount -t tmpfs -o size=80% tmpfs /mnt/upper
$B mkdir -p /mnt/upper/upper /mnt/upper/work
$B mount -t overlay overlay -o lowerdir=/mnt/lower,upperdir=/mnt/upper/upper,workdir=/mnt/upper/work /mnt/merged
echo written > /mnt/merged/etc/newfile && echo "PROBE overlay $($B cat /mnt/lower/etc/hostname)"
$B cmp /mnt/merged/usr/share/big /reference/big && echo "PROBE merged identical"
echo PROBE done
$B poweroff -f
"#;

/// A UKI made the way a build makes one: the archive uncompressed, its last
/// file written in place inside the image, and the image finished around it --
/// so that what these tests boot is the encoding that ships, not a variant of
/// it.
fn uki_of(
    host: &Host,
    archive: &Initramfs,
    last: (&str, u32, &[u8]),
    os_release: &[u8],
    cmdline: &[u8],
) -> Vec<u8> {
    let kernel = std::fs::read(&host.kernel).expect("the kernel is readable");
    let stub = std::fs::read(&host.stub).expect("the stub is readable");
    let (mut image, open) = uki::open(
        &stub,
        &[
            Payload {
                section: Section::OsRelease,
                data: os_release,
            },
            Payload {
                section: Section::Cmdline,
                data: cmdline,
            },
            Payload {
                section: Section::Uname,
                data: host.release.as_bytes(),
            },
            Payload {
                section: Section::Linux,
                data: &kernel,
            },
        ],
        Section::Initrd,
    )
    .expect("a usable stub");
    let (path, mode, contents) = last;
    let inside = archive
        .open(&mut image, path, mode)
        .expect("a writable archive");
    image.extend_from_slice(contents);
    inside.close(&mut image).expect("an archive that ends");
    open.close(image).expect("an image that ends")
}

/// Build the UKI and put it where the firmware will find it.
fn build_image(host: &Host, at: &Path, squashfs: &[u8], reference: &[u8]) {
    let mut fs = Initramfs::new();
    fs.add("init", 0o755, Entry::File(GUEST.as_bytes().to_vec()))
        .unwrap();
    fs.add(
        "bin/busybox",
        0o755,
        Entry::File(std::fs::read(&host.busybox).expect("busybox is readable")),
    )
    .unwrap();
    // The same bytes a second time, so the guest can compare what the kernel
    // reads out of the squashfs against what went in -- without either side
    // having to implement a hash to answer "are these the same bytes".
    fs.add("reference/big", 0o444, Entry::File(reference.to_vec()))
        .unwrap();
    for (name, relative) in [
        ("loop.ko.xz", "drivers/block/loop.ko.xz"),
        ("squashfs.ko.xz", "fs/squashfs/squashfs.ko.xz"),
        ("overlay.ko.xz", "fs/overlayfs/overlay.ko.xz"),
    ] {
        fs.add(
            &format!("modules/{name}"),
            0o644,
            Entry::File(host.module(relative)),
        )
        .unwrap();
    }
    for directory in ["proc", "dev", "mnt", "tmp"] {
        fs.add(directory, 0o755, Entry::Directory).unwrap();
    }
    let image = uki_of(
        host,
        &fs,
        ("rootfs.squashfs", 0o444, squashfs),
        b"ID=atomos\nPRETTY_NAME=\"atomos acceptance probe\"\n",
        b"console=ttyS0 panic=1",
    );

    std::fs::write(at.join("esp/EFI/BOOT/BOOTX64.EFI"), image).expect("a writable ESP");
}

/// Boot it and return everything the guest said on the serial line.
fn boot(host: &Host, at: &Path) -> String {
    let mut machine = Machine::with_memory(&host.firmware(), &at.join("esp"), at, 2048);
    // This guest powers itself off when its script is done, so what is waited
    // for is the machine stopping rather than a line in the log.
    let said = plain(&machine.finished(std::time::Duration::from_secs(120)));
    assert!(
        said.contains("PROBE done"),
        "the guest did not reach the end of its script:\n{said}"
    );
    said
}

/// What the guest reported, keyed by the word after `PROBE`.
fn reported(said: &str) -> std::collections::BTreeMap<&str, &str> {
    said.lines()
        .filter_map(|line| line.trim().strip_prefix("PROBE "))
        .map(|rest| rest.split_once(' ').unwrap_or((rest, "")))
        .collect()
}

#[test]
fn an_image_built_here_boots_on_real_firmware_and_a_real_kernel() {
    let host = Host::find();
    let at = workspace("boot");
    let big = noise(900_000);
    build_image(&host, &at, &root_filesystem(&big), &big);

    let said = boot(&host, &at);
    let probe = reported(&said);

    assert!(
        probe.contains_key("mounted"),
        "the squashfs did not mount:\n{said}"
    );
    assert_eq!(probe["hostname"], "atomos-probe", "{said}");
    assert_eq!(probe["symlink"], "hostname", "{said}");
    assert_eq!(probe["mode"], "750", "a declared directory mode was lost");
    assert_eq!(probe["owner"], "1000:1000", "an owner was lost");
    assert_eq!(probe["size"], "900000");

    // The whole of a file spanning six blocks and a fragment tail, as the
    // kernel reads it rather than as our own reader does.
    assert_eq!(
        probe.get("bytes").copied(),
        Some("identical"),
        "the kernel read different bytes out of the squashfs:\n{said}"
    );

    // A hard link is one inode under two names, which is the only thing that
    // makes it a hard link rather than a copy.
    assert_eq!(probe["links"], "2");
    let (one, other) = probe["inodes"].split_once(' ').expect("two inode numbers");
    assert_eq!(one, other, "the two names are two inodes");

    // The arrangement the running system uses: a tmpfs overlay over the
    // read-only image, writable, with the image underneath unchanged.
    assert_eq!(
        probe["overlay"], "atomos-probe",
        "writing through the overlay changed the layer below it"
    );
    assert_eq!(
        probe.get("merged").copied(),
        Some("identical"),
        "reading through the overlay differed from reading under it:\n{said}"
    );
}

// --- atomos-init ---------------------------------------------------------

/// What the *real* root filesystem runs once `atomos-init` has handed over.
///
/// A shell script rather than systemd: this test is about whether PID 1 got
/// the machine into the right shape, and systemd would answer a much larger
/// question much more slowly.
const REAL_INIT: &str = r#"#!/bin/busybox sh
B=/bin/busybox
echo "PROBE handover $$"
echo "PROBE hostname $($B cat /etc/hostname)"
$B mount | $B grep -q 'on / type overlay' && echo "PROBE root overlay"
echo written > /etc/from-the-overlay && echo "PROBE writable"
$B test -e /proc/self && echo "PROBE proc carried"
$B test -c /dev/null && echo "PROBE dev carried"
$B unshare -U $B true && echo "PROBE namespaces allowed"
$B grep ' /proc proc ' /proc/mounts | $B grep -q 'nosuid,nodev,noexec' && echo "PROBE proc_flags inert"
$B grep ' /sys sysfs ' /proc/mounts | $B grep -q 'nosuid,nodev,noexec' && echo "PROBE sys_flags inert"
$B grep ' /dev devtmpfs ' /proc/mounts | $B grep -q 'nosuid' && echo "PROBE dev_flags nosuid"
echo "PROBE upper $($B df -k / | $B tail -n 1 | $B awk '{print $2}') $($B awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
echo PROBE done
$B poweroff -f
"#;

/// Where `atomos-init` is, built the way it ships: a release build, linked
/// dynamically against Debian's C library (decision 0039).
///
/// Built by the `effect` stage before the tests run, not from inside one. A
/// `cargo build` nested inside a `cargo test` waits on the outer run's lock on
/// the target directory, which turned this into a test that passed most of the
/// time — and a test that fails sometimes is worse than none (§7).
fn built_init() -> PathBuf {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/release/atomos-init");
    assert!(
        path.exists(),
        "{} is not there. The effect stage builds it; running this test by hand needs\n  \
         cargo build -p atomos-init --release",
        path.display()
    );
    path
}

/// The init the way it ships, with what it needs to start: its loader and
/// libraries, the build machine's -- Debian 13's, as an image's are -- where
/// the loader looks for them, as an image's initramfs carries them.
fn add_the_init(fs: &mut Initramfs) {
    let init = std::fs::read(built_init()).expect("the init is readable");
    let program = atomos_image::elf::read(&init).expect("a program");
    fs.add("init", 0o755, Entry::File(init)).unwrap();
    let interpreter = program
        .interpreter
        .expect("a dynamic init names its loader");
    fs.add(
        interpreter.trim_start_matches('/'),
        0o755,
        Entry::File(std::fs::read(&interpreter).expect("the loader is readable")),
    )
    .unwrap();
    let mut wanted = program.needed;
    let mut added = std::collections::BTreeSet::new();
    while let Some(library) = wanted.pop() {
        if !added.insert(library.clone()) {
            continue;
        }
        let bytes = std::fs::read(format!("/usr/lib/x86_64-linux-gnu/{library}"))
            .expect("the library is on the build machine");
        wanted.extend(atomos_image::elf::read(&bytes).expect("a library").needed);
        fs.add(
            &format!("usr/lib/x86_64-linux-gnu/{library}"),
            0o755,
            Entry::File(bytes),
        )
        .unwrap();
    }
    fs.add("lib", 0o777, Entry::Symlink("usr/lib".to_owned()))
        .unwrap();
}

/// A root filesystem with a shell and something to run.
fn root_with_an_init(busybox: &Path) -> Vec<u8> {
    let shell = std::fs::read(busybox).expect("busybox is readable");
    let mut tree = Tree::new();
    let node = |mode, data: &'static [u8]| Node {
        mode,
        uid: 0,
        gid: 0,
        mtime: 0,
        xattrs: Vec::new(),
        content: Content::File(data),
    };
    tree.add(
        "etc/hostname",
        node(
            0o644,
            b"atomos-init-probe
",
        ),
    )
    .unwrap();
    tree.add("sbin/init", node(0o755, REAL_INIT.as_bytes()))
        .unwrap();
    tree.add(
        "bin/busybox",
        Node {
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            content: Content::File(&shell),
        },
    )
    .unwrap();
    for directory in ["proc", "sys", "dev", "run", "tmp"] {
        tree.add(directory, Node::directory(0o755)).unwrap();
    }

    let mut buffer = Cursor::new(Vec::new());
    write_squashfs(&tree, &mut buffer, &SquashfsZstd::default()).expect("a writable tree");
    buffer.into_inner()
}

/// An image whose initramfs holds the init the way it ships and a root
/// filesystem with a shell for an init, on the ESP of a workspace.
fn image_with_the_shipped_init(host: &Host, at: &Path) {
    let mut fs = Initramfs::new();
    add_the_init(&mut fs);
    for (name, relative) in [
        ("loop.ko.xz", "drivers/block/loop.ko.xz"),
        ("squashfs.ko.xz", "fs/squashfs/squashfs.ko.xz"),
        ("overlay.ko.xz", "fs/overlayfs/overlay.ko.xz"),
    ] {
        fs.add(
            &format!("modules/{name}"),
            0o644,
            Entry::File(host.module(relative)),
        )
        .unwrap();
    }
    let image = uki_of(
        host,
        &fs,
        ("rootfs.squashfs", 0o444, &root_with_an_init(&host.busybox)),
        b"ID=atomos
",
        b"console=ttyS0 panic=1 atomos.upper_size=50%",
    );
    std::fs::write(at.join("esp/EFI/BOOT/BOOTX64.EFI"), image).expect("a writable ESP");
}

#[test]
fn atomos_init_brings_up_the_overlay_and_hands_over() {
    let host = Host::find();
    let at = workspace("init");

    image_with_the_shipped_init(&host, &at);

    let said = boot(&host, &at);
    let probe = reported(&said);

    assert_eq!(
        probe.get("handover").copied(),
        Some("1"),
        "the real init is not PID 1; the handover replaced the wrong process:\n{said}"
    );
    assert_eq!(
        probe["hostname"], "atomos-init-probe",
        "the root that was entered is not the one in the image:\n{said}"
    );
    assert!(
        probe.contains_key("root"),
        "the root is not an overlay, so nothing written to it would survive the image:\n{said}"
    );
    assert!(
        probe.contains_key("writable"),
        "the overlay refused a write:\n{said}"
    );
    assert!(
        probe.contains_key("proc"),
        "/proc did not come across:\n{said}"
    );
    assert!(
        probe.contains_key("dev"),
        "/dev did not come across:\n{said}"
    );
    for (flags, what) in [
        ("proc_flags", "/proc without nosuid, nodev and noexec"),
        ("sys_flags", "/sys without nosuid, nodev and noexec"),
        ("dev_flags", "/dev without nosuid"),
    ] {
        assert!(
            probe.contains_key(flags),
            "{what}: systemd keeps what it finds mounted:\n{said}"
        );
    }
    // atomos.upper_size=50% on the command line: the writable layer may grow
    // to half the memory. An overlay reports its upper layer's size, so `df /`
    // is the tmpfs, in kilobytes, beside the memory the kernel counts.
    let (upper, memory) = probe
        .get("upper")
        .and_then(|sizes| sizes.split_once(' '))
        .and_then(|(upper, memory)| Some((upper.parse::<u64>().ok()?, memory.parse::<u64>().ok()?)))
        .unwrap_or_else(|| panic!("the writable layer's size was not reported:\n{said}"));
    assert!(
        (upper * 2).abs_diff(memory) <= memory / 100,
        "atomos.upper_size=50% gave a writable layer of {upper} kB of {memory} kB:\n{said}"
    );
    assert!(
        probe.contains_key("namespaces"),
        "a user namespace was refused: the root was entered as a chroot rather than moved \
         onto /, and the kernel refuses user namespaces to a chrooted process -- every \
         rootless sandbox and PrivateUsers= with them:\n{said}"
    );
}

#[test]
fn a_boot_that_cannot_continue_says_so_and_stops() {
    // The failure path, which is the one nobody exercises until they need it.
    // The image is left out of the initramfs entirely, so PID 1 gets as far as
    // looking for a root filesystem and finds nothing.
    let host = Host::find();
    let at = workspace("failure");
    build_initless_image(&host, &at, "console=ttyS0 panic=1");

    // Waited for the machine to stop, not for the last line of the message: a
    // shell would come after that line, and a read that ended there would
    // make the negative assertion below true for the wrong reason.
    let said = boot_expecting_failure(&host, &at, &["reboot: System halted"]);
    assert_eq!(
        said.matches("cannot start this system").count(),
        1,
        "no message a person could act on, or the same one twice -- the console is the \
         init's standard error as well:\n{said}"
    );
    assert!(
        said.contains("while: putting /rootfs.squashfs behind a loop device")
            || said.contains("while: mounting the root filesystem"),
        "the message does not say what was being attempted:\n{said}"
    );
    assert!(
        said.contains("The machine will stop"),
        "it did not say that it is stopping:\n{said}"
    );
    assert!(
        !said.contains("rescue shell at"),
        "a shell appeared without anybody asking for one:\n{said}"
    );
}

#[test]
fn the_rescue_shell_appears_only_when_it_was_asked_for() {
    // Same broken boot, with atomos.rescue on the command line. The difference
    // has to be visible, because "there is no shell on purpose" is only true
    // if the parameter that opens one does something.
    let host = Host::find();
    let at = workspace("rescue");
    build_initless_image(&host, &at, "console=ttyS0 panic=1 atomos.rescue");

    // Waited for the shell itself, not for init saying it is starting one:
    // init says so before it hands over, and the line was there for years
    // while busybox, started under its own name, printed its help and ended
    // -- which, as PID 1, is a kernel panic. Its prompt ends no line, so it
    // is waited for at the end of what the machine said.
    let machine = Machine::with_memory(&host.firmware(), &at.join("esp"), &at, 1024);
    let said = plain(&machine.until_asked(
        SHELL_PROMPT,
        &["no shell to start", "Kernel panic"],
        std::time::Duration::from_secs(60),
    ));
    assert!(
        said.contains("A rescue shell was asked for"),
        "the message still says the machine will stop:\n{said}"
    );
    let announced = said
        .find("starting the rescue shell at /bin/busybox")
        .unwrap_or_else(|| panic!("the shell that was asked for was not started:\n{said}"));
    assert!(
        said[announced..].contains(SHELL_PROMPT),
        "the shell was started and did not ask for anything:\n{said}"
    );
}

/// What busybox's shell says when it is ready for a command: as root, in its
/// home -- `/`, which is what the kernel gives PID 1 as `HOME`.
const SHELL_PROMPT: &str = "~ # ";

/// An initramfs with our init and a shell, but no root filesystem for it to
/// find.
fn build_initless_image(host: &Host, at: &Path, cmdline: &str) {
    let mut fs = Initramfs::new();
    add_the_init(&mut fs);
    let image = uki_of(
        host,
        &fs,
        (
            "bin/busybox",
            0o755,
            &std::fs::read(&host.busybox).expect("busybox is readable"),
        ),
        b"ID=atomos\n",
        cmdline.as_bytes(),
    );
    std::fs::write(at.join("esp/EFI/BOOT/BOOTX64.EFI"), image).expect("a writable ESP");
}

/// Boot something that is meant to fail, and return what it said.
///
/// Unlike [`boot`], this does not wait for the guest to power itself off — a
/// machine that has stopped, or is sitting at a rescue prompt, never will.
///
/// What it waits for is the caller's business, because "the boot failed" is
/// several lines and which one is last depends on how it failed. Returning on
/// the first of them is a test that reads half a message and asserts something
/// about the half it did not read.
fn boot_expecting_failure(host: &Host, at: &Path, until: &[&str]) -> String {
    let machine = Machine::with_memory(&host.firmware(), &at.join("esp"), at, 1024);
    // Long enough for firmware, kernel and a failing init; short enough that a
    // hang is a failed test rather than a stopped pipeline.
    plain(&machine.until_any(until, std::time::Duration::from_secs(60)))
}

// --- the vm target -------------------------------------------------------

/// What PID 1 does in the guest that booted from a disk.
///
/// It reports what the kernel sees of the disk it was started from: the
/// partitions on it, by number, which is the claim the disk makes. The disk's
/// driver is loaded here like any hardware's; nothing needed it to boot, since
/// the root filesystem is inside the UKI.
const DISK_GUEST: &str = r#"#!/bin/busybox sh
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t devtmpfs dev /dev
$B insmod /modules/virtio_blk.ko.xz
$B sleep 1
echo "PROBE started from the disk"
echo "PROBE partitions $($B ls /sys/block/vda | $B grep -c '^vda[0-9]')"
echo "PROBE esp $($B cat /sys/block/vda/vda1/size)"
echo PROBE done
$B poweroff -f
"#;

#[test]
fn a_vm_disk_boots_through_its_own_partition_table() {
    // The whole chain the vm target produces (Q-070): our GPT, our FAT on the
    // ESP it names, our qcow2 around both -- read by OVMF and QEMU, which are
    // what a hypervisor would run it with. And a data partition behind the ESP,
    // which the kernel has to find where the table put it.
    let host = Host::find();
    let at = workspace("vm-disk");

    let mut fs = Initramfs::new();
    fs.add("init", 0o755, Entry::File(DISK_GUEST.as_bytes().to_vec()))
        .unwrap();
    fs.add(
        "modules/virtio_blk.ko.xz",
        0o644,
        Entry::File(host.module("drivers/block/virtio_blk.ko.xz")),
    )
    .unwrap();
    for directory in ["proc", "sys", "dev"] {
        fs.add(directory, 0o755, Entry::Directory).unwrap();
    }
    let uki = uki_of(
        &host,
        &fs,
        (
            "bin/busybox",
            0o755,
            &std::fs::read(&host.busybox).expect("busybox is readable"),
        ),
        b"ID=atomos\n",
        b"console=ttyS0 panic=1",
    );

    let guid = |last: u8| {
        let mut bytes = [0x33; 16];
        bytes[15] = last;
        atomos_image::gpt::Guid::from_bytes(bytes)
    };
    let disk = at.join("vm.qcow2");
    let mut file = std::fs::File::create(&disk).expect("a writable disk file");
    atomos_image::disk::write(
        &atomos_image::disk::Layout {
            guid: guid(0),
            esp: guid(1),
            uki: &uki,
            beside: &[],
            data: vec![atomos_image::disk::Data {
                name: "data".to_owned(),
                bytes: 256 * 1024 * 1024,
                guid: guid(2),
                filesystem: None,
            }],
            whole: None,
        },
        &mut file,
    )
    .expect("a disk");
    drop(file);

    let mut machine = Machine::boot_disk(&host.firmware(), Disk::of(&disk), &at, 1024);
    let said = plain(&machine.finished(std::time::Duration::from_secs(120)));
    let probe = reported(&said);

    assert!(
        probe.contains_key("started"),
        "the firmware did not start the UKI off the disk's ESP:\n{said}"
    );
    assert_eq!(
        probe["partitions"], "2",
        "the ESP and the data partition:\n{said}"
    );
    // The ESP is exactly the size the table gave it, in sectors: the one its
    // UKI asks for (Q-138).
    assert_eq!(
        probe["esp"],
        (atomos_image::disk::esp_size(uki.len() as u64, 0) / 512).to_string(),
        "{said}"
    );
}
