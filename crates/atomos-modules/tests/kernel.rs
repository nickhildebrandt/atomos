// SPDX-License-Identifier: Apache-2.0

//! What the machine boots, in the image it boots.

mod common;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_engine::plan::{self, Auxiliary};
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
use atomos_modulekit::sandbox::{Refusal, Sandbox};

use common::build;

/// A sandbox that behaves the way installing a kernel on Debian behaves: it
/// leaves a kernel, its modules -- what dpkg unpacked of them, and the
/// `modules.builtin` the package ships -- and, if nothing stopped it, an
/// initramfs its own hook built.
struct KernelPackaging {
    asked: Mutex<Vec<String>>,
    /// Whether the hook that builds an initramfs ran anyway.
    hook_runs: bool,
    /// The files of the module tree dpkg unpacked, by their paths under the
    /// release's directory, with their bytes.
    modules: Vec<(&'static str, Vec<u8>)>,
}

impl KernelPackaging {
    fn new(hook_runs: bool) -> Self {
        Self {
            asked: Mutex::new(Vec::new()),
            hook_runs,
            modules: Vec::new(),
        }
    }

    /// A kernel whose module tree holds `modules`.
    fn with_modules(modules: Vec<(&'static str, Vec<u8>)>) -> Self {
        Self {
            modules,
            ..Self::new(false)
        }
    }
}

/// The release every case's kernel is.
const RELEASE: &str = "6.12.0-amd64";

impl Sandbox for KernelPackaging {
    fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
        Some(&common::sandboxes::Chooses)
    }

    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        let mut asked = self.asked.lock().expect("nothing else holds it");
        // What dpkg was handed, by name, and what it ran with.
        asked.extend(common::sandboxes::handed(commands));
        asked.extend(
            environment
                .iter()
                .map(|(name, value)| format!("{name}={value}")),
        );

        let mut entries = image.entries().clone();
        if common::sandboxes::handed(commands)
            .iter()
            .any(|name| name == "linux-image-amd64")
        {
            entries.insert("boot".to_owned(), Entry::directory(0o755));
            entries.insert(
                "boot/vmlinuz-6.12.0-amd64".to_owned(),
                Entry::file("a kernel", 0o644),
            );
            if self.hook_runs {
                entries.insert(
                    "boot/initrd.img-6.12.0-amd64".to_owned(),
                    Entry::file("thirty-six megabytes", 0o644),
                );
            }
            for (path, bytes) in &self.modules {
                let path = format!("usr/lib/modules/{RELEASE}/{path}");
                let mut parent = path.as_str();
                while let Some((directory, _)) = parent.rsplit_once('/') {
                    entries
                        .entry(directory.to_owned())
                        .or_insert_with(|| Entry::directory(0o755));
                    parent = directory;
                }
                let entry = match bytes.strip_prefix(b"link:") {
                    Some(target) => Entry {
                        content: Content::Symlink(String::from_utf8_lossy(target).into_owned()),
                        mode: 0o777,
                        owner: Owner::ROOT,
                        xattrs: BTreeMap::new(),
                    },
                    None => Entry::file(bytes.clone(), 0o644),
                };
                entries.insert(path, entry);
            }
        }
        image
            .undergo(&[], entries.into_iter().collect())
            .expect("a tree the image can hold");
        Ok(())
    }
}

#[test]
fn every_image_gets_a_kernel_and_the_program_that_starts_it() {
    // No field, and no configuration that can ask for none: a machine that
    // cannot start is not a machine this project builds.
    let sandbox = KernelPackaging::new(false);
    build("", &sandbox);

    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(asked.contains(&"linux-image-amd64".to_owned()), "{asked:?}");
    assert!(asked.contains(&"systemd-boot-efi".to_owned()), "{asked:?}");
}

#[test]
fn no_package_builds_an_initramfs_in_this_image() {
    // The one this system boots is built by atomos and lives inside the UKI.
    // The kernel's own hook reads INITRD and stops.
    let sandbox = KernelPackaging::new(false);
    build("", &sandbox);
    let asked = sandbox.asked.lock().expect("nothing else holds it").clone();
    assert!(asked.contains(&"INITRD=No".to_owned()), "{asked:?}");
}

#[test]
fn an_initramfs_that_appeared_anyway_does_not_ship() {
    // The hook that makes it is a script in somebody else's package. Thirty-six
    // megabytes nothing reads is not something to find out about later.
    let image = build("", &KernelPackaging::new(true));
    assert!(!image.exists("/boot/initrd.img-6.12.0-amd64"));
    assert!(
        image.exists("/boot/vmlinuz-6.12.0-amd64"),
        "and the kernel is still there"
    );
}

#[test]
fn the_step_is_there_whatever_the_configuration_says() {
    for source in ["", "packages:\n  - vim\n"] {
        let config = common::projects::alone(source).expect("the fixture parses");
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        let steps = plan::steps_of(&plan, "kernel");
        assert_eq!(steps.len(), 1, "{source}");
        assert_eq!(
            steps[0].step.summary,
            "Install Linux kernel, microcode and firmware"
        );
    }
}

/// What the kernel step handed dpkg, for a machine `source` of a project
/// whose blocks are `blocks`.
fn asked_of(blocks: &str, source: &str) -> Vec<String> {
    let sandbox = KernelPackaging::new(false);
    common::build_on(blocks, source, &sandbox);
    sandbox.asked.lock().expect("nothing else holds it").clone()
}

/// The microcode and the general firmware, which the project's consent takes
/// on real hardware (Q-521).
const PROPRIETARY: [&str; 4] = [
    "intel-microcode",
    "amd64-microcode",
    "firmware-linux-nonfree",
    "firmware-misc-nonfree",
];

#[test]
fn a_real_machine_of_a_project_that_consents_gets_both_vendors_microcode_and_the_firmware() {
    let asked = asked_of("proprietary: true\n", "");
    for package in PROPRIETARY {
        assert!(asked.contains(&package.to_owned()), "{package}: {asked:?}");
    }
}

#[test]
fn a_virtual_machine_gets_no_microcode_and_no_firmware_blobs() {
    // The kernel loads no microcode under a hypervisor, and virtual hardware
    // needs no firmware (Q-521): neither, whatever the project consents to.
    let asked = asked_of("proprietary: true\n", "target: vm\n");
    assert!(asked.contains(&"linux-image-amd64".to_owned()), "{asked:?}");
    for package in PROPRIETARY {
        assert!(!asked.contains(&package.to_owned()), "{package}: {asked:?}");
    }
}

#[test]
fn a_real_machine_of_a_project_that_takes_nothing_proprietary_gets_the_kernel_alone() {
    let asked = asked_of("proprietary: false\n", "");
    assert!(asked.contains(&"linux-image-amd64".to_owned()), "{asked:?}");
    assert!(asked.contains(&"systemd-boot-efi".to_owned()), "{asked:?}");
    for package in PROPRIETARY {
        assert!(!asked.contains(&package.to_owned()), "{package}: {asked:?}");
    }
    let config = common::on("proprietary: false\n", "");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let steps = plan::steps_of(&plan, "kernel");
    assert_eq!(steps[0].step.summary, "Install Linux kernel");
    assert_eq!(
        steps[0].step.inputs.get("proprietary").map(String::as_str),
        Some("left out")
    );
}

// --- the module tree: nothing blocked, and nothing missing -----------------

/// A kernel module's ELF object as Kbuild writes one, as far as the build
/// reads it: the table of section names and a `.modinfo` holding `entries`,
/// each ended by a zero byte -- and, with `extended`, numbered as an object
/// of more than 65,279 sections is, its count and its names' index in the
/// first section header.
fn object_with(entries: &[&str], extended: bool) -> Vec<u8> {
    let names = b"\0.modinfo\0.shstrtab\0";
    let modinfo: Vec<u8> = entries
        .iter()
        .flat_map(|entry| entry.bytes().chain([0]))
        .collect();
    let mut object = vec![0_u8; 64];
    object[..6].copy_from_slice(b"\x7fELF\x02\x01");
    let names_at = object.len();
    object.extend_from_slice(names);
    let modinfo_at = object.len();
    object.extend_from_slice(&modinfo);
    while !object.len().is_multiple_of(8) {
        object.push(0);
    }
    let headers = object.len();
    let section = |name: u32, kind: u32, at: usize, size: usize, link: u32| {
        let mut header = vec![0_u8; 64];
        header[..4].copy_from_slice(&name.to_le_bytes());
        header[4..8].copy_from_slice(&kind.to_le_bytes());
        header[0x18..0x20].copy_from_slice(&(at as u64).to_le_bytes());
        header[0x20..0x28].copy_from_slice(&(size as u64).to_le_bytes());
        header[0x28..0x2c].copy_from_slice(&link.to_le_bytes());
        header
    };
    // The first section is the empty one; where the numbering is extended,
    // it holds the count and the names' index.
    object.extend(if extended {
        section(0, 0, 0, 3, 2)
    } else {
        section(0, 0, 0, 0, 0)
    });
    object.extend(section(1, 1, modinfo_at, modinfo.len(), 0));
    object.extend(section(10, 3, names_at, names.len(), 0));
    object[0x28..0x30].copy_from_slice(&(headers as u64).to_le_bytes());
    object[0x3a..0x3c].copy_from_slice(&64_u16.to_le_bytes());
    let (count, names_index): (u16, u16) = if extended { (0, 0xffff) } else { (3, 2) };
    object[0x3c..0x3e].copy_from_slice(&count.to_le_bytes());
    object[0x3e..0x40].copy_from_slice(&names_index.to_le_bytes());
    object
}

/// [`object_with`], numbered as nearly every module is.
fn object(entries: &[&str]) -> Vec<u8> {
    object_with(entries, false)
}

/// `bytes` compressed as Kbuild compresses Debian's modules: xz, with a
/// CRC32 check.
fn xz(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write as _;

    let mut encoder = liblzma::write::XzEncoder::new(Vec::new(), 6);
    encoder.write_all(bytes).expect("compressed");
    encoder.finish().expect("compressed")
}

/// The kernel step alone, run against the stand-in image with a kernel whose
/// module tree holds `modules`: the image it left, or why it refused.
fn kernel_with(mut modules: Vec<(&'static str, Vec<u8>)>) -> Result<Rootfs, String> {
    // Every kernel's build writes modules.builtin beside its modules: a
    // case that does not name its own gets one, of a module that stays.
    if !modules.iter().any(|(path, _)| *path == "modules.builtin") {
        modules.push(("modules.builtin", b"kernel/fs/ext4/ext4.ko\n".to_vec()));
    }
    kernel_exactly(modules)
}

/// The kernel step run over a tree that holds `modules` and nothing more.
fn kernel_exactly(modules: Vec<(&'static str, Vec<u8>)>) -> Result<Rootfs, String> {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;

    let sandbox = KernelPackaging::with_modules(modules);
    let config = common::projects::alone("").expect("the fixture parses");
    let module = atomos_modules::kernel::Kernel;
    let steps = module
        .steps(&config, &atomos_modulekit::material::Generated::default())
        .expect("its steps");
    let mut image = common::image();
    module
        .run(
            &steps[0],
            &mut Build {
                image: &mut image,
                sources: &common::nothing_to_read(),
                sandbox: &sandbox,
                written: &atomos_modulekit::written::Written::default(),
            },
        )
        .map(|()| image)
        .map_err(|error| atomos_error::said(&error))
}

#[test]
fn a_module_tree_whose_every_need_is_met_is_left_as_dpkg_unpacked_it() {
    // What a module names in its `depends` is in the tree -- compressed or
    // not -- or built into the kernel, as modules.builtin says; a `-` and a
    // `_` are one character to the kernel.
    let image = kernel_with(vec![
        (
            "kernel/net/bridge/bridge.ko.xz",
            xz(&object(&["name=bridge", "depends=stp,llc,crc-builtin"])),
        ),
        (
            "kernel/net/802/stp.ko.xz",
            xz(&object(&["name=stp", "depends=llc"])),
        ),
        ("kernel/net/llc/llc.ko", object(&["name=llc", "depends="])),
        ("modules.builtin", b"kernel/lib/crc_builtin.ko\n".to_vec()),
        ("modules.order", b"kernel/net/llc/llc.ko\n".to_vec()),
    ])
    .expect("a tree with nothing missing");
    for path in [
        "kernel/net/bridge/bridge.ko.xz",
        "kernel/net/802/stp.ko.xz",
        "kernel/net/llc/llc.ko",
    ] {
        assert!(
            image.exists(&format!("/usr/lib/modules/{RELEASE}/{path}")),
            "{path}"
        );
    }
}

#[test]
fn a_module_that_needs_a_blocked_one_refuses_the_image_naming_both() {
    // dpkg left hfs out, as every image's filters say; a module that stayed
    // and needs it would fail to load on the machine. Found here instead.
    let why = kernel_with(vec![(
        "kernel/fs/hfs_helper/hfs-helper.ko.xz",
        xz(&object(&["name=hfs_helper", "depends=hfs"])),
    )])
    .expect_err("a module that needs one the image does not carry");
    assert!(why.contains("hfs_helper needs hfs"), "{why}");
    assert!(why.contains(RELEASE), "{why}");
    assert!(
        why.contains("atomos_config::expectations::blocklist"),
        "{why}"
    );
}

#[test]
fn a_blocked_module_the_filter_did_not_keep_out_refuses_the_image() {
    // A kernel that names its files another way than the filter matches
    // would ship them silently: found by its name, however it is spelt.
    for path in [
        "kernel/fs/jffs2/jffs2.ko.xz",
        "kernel/drivers/firewire/firewire_core.ko",
    ] {
        let why = kernel_with(vec![(path, xz(&object(&["depends="])))])
            .expect_err("a blocked module in the tree");
        assert!(
            why.contains(&format!(
                "/usr/lib/modules/{RELEASE}/{path} is a module every image blocks"
            )),
            "{why}"
        );
    }
}

#[test]
fn a_kernel_with_a_blocked_module_built_in_refuses_the_image_naming_it() {
    // A module built into the kernel is never loaded, so the kernel's own
    // refusal by name never meets it: a kernel built so is refused, the
    // name found however modules.builtin spells it (technique: equivalence
    // classes of the spelling -- dashes, underscores; a module that stays,
    // built in, as the control).
    for (listed, named) in [
        ("kernel/drivers/firewire/firewire-core.ko", "firewire_core"),
        ("kernel/fs/hfsplus/hfsplus.ko", "hfsplus"),
    ] {
        let why = kernel_with(vec![
            ("kernel/net/llc/llc.ko", object(&["name=llc", "depends="])),
            (
                "modules.builtin",
                format!("kernel/fs/ext4/ext4.ko\n{listed}\n").into_bytes(),
            ),
        ])
        .expect_err("a blocked module built in");
        assert!(
            why.contains(&format!(
                "the kernel for {RELEASE} has {named} built in, a module every image blocks"
            )),
            "{why}"
        );
        assert!(
            why.contains(&format!("usr/lib/modules/{RELEASE}/modules.builtin")),
            "{why}"
        );
    }
    kernel_with(vec![
        ("kernel/net/llc/llc.ko", object(&["name=llc", "depends="])),
        ("modules.builtin", b"kernel/fs/ext4/ext4.ko\n".to_vec()),
    ])
    .expect("a kernel with no blocked module built in");
}

#[test]
fn a_tree_of_modules_without_modules_builtin_refuses_the_image() {
    // Without the file, no module built in could be proven not blocked:
    // refused, naming the file. (A tree of no module needs none: the
    // stand-in kernel's case below.)
    let why = kernel_exactly(vec![(
        "kernel/net/llc/llc.ko",
        object(&["name=llc", "depends="]),
    )])
    .expect_err("a module tree without modules.builtin");
    assert!(
        why.contains(&format!(
            "the kernel's tree holds modules and no /usr/lib/modules/{RELEASE}/modules.builtin"
        )),
        "{why}"
    );
}

#[test]
fn a_module_that_cannot_be_read_refuses_the_image_naming_its_file() {
    for (path, bytes, said) in [
        (
            "kernel/a/broken.ko.xz",
            b"\xfd7zXZ\0 and then no stream at all".to_vec(),
            "could not be decompressed",
        ),
        (
            "kernel/a/text.ko",
            b"not an object".to_vec(),
            "it is not an ELF64 little-endian object",
        ),
        (
            "kernel/a/linked.ko",
            b"link:../b/real.ko".to_vec(),
            "is a module that is no regular file",
        ),
    ] {
        let why = kernel_with(vec![(path, bytes)]).expect_err("an unreadable module");
        assert!(why.contains(path), "{why}");
        assert!(why.contains(said), "{why}");
    }
}

#[test]
fn a_release_with_no_file_is_no_module_tree_and_nothing_is_missing() {
    // The stand-in kernels of every other case: a release's directory with
    // nothing in it, so nothing to read and nothing to refuse.
    kernel_exactly(Vec::new()).expect("no module tree");
}

#[test]
fn a_tree_with_files_and_no_module_the_step_reads_refuses_the_image() {
    // A kernel whose modules all went another way -- or none at all -- would
    // pass every proof of none: refused, saying how many files it held.
    let why = kernel_exactly(vec![
        ("modules.dep", b"".to_vec()),
        ("modules.order", b"kernel/net/llc/llc.ko\n".to_vec()),
    ])
    .expect_err("a tree with no module");
    assert!(why.contains(RELEASE), "{why}");
    assert!(why.contains("holds 2 files and not one module"), "{why}");
    assert!(why.contains(".ko, .ko.xz"), "{why}");
}

#[test]
fn a_module_compressed_another_way_refuses_the_image_naming_its_file() {
    // Debian moving to zstd would leave the module neither proven nor
    // refused -- were it beside one the step reads or alone.
    for modules in [
        vec![("kernel/net/llc/llc.ko.zst", b"(\xb5/\xfd".to_vec())],
        vec![
            ("kernel/net/802/stp.ko.xz", xz(&object(&["depends="]))),
            ("kernel/net/llc/llc.ko.gz", b"\x1f\x8b".to_vec()),
        ],
    ] {
        let path = modules.last().map(|(path, _)| *path).expect("a module");
        let why = kernel_with(modules).expect_err("a compression the step does not read");
        assert!(
            why.contains(&format!(
                "/usr/lib/modules/{RELEASE}/{path} is a module compressed"
            )),
            "{why}"
        );
        assert!(why.contains("could not be proven"), "{why}");
    }
}

// --- what a module says of itself ---------------------------------------------

#[test]
fn a_module_s_name_and_needs_are_read_from_its_modinfo() {
    use atomos_modules::kernel::modinfo;

    let read = modinfo::read(&object(&[
        "license=GPL",
        "depends=stp,llc",
        "name=bridge",
        "vermagic=6.12.0 SMP mod_unload",
        "a line with no equals sign",
    ]))
    .expect("a module");
    assert_eq!(read.name.as_deref(), Some("bridge"));
    assert_eq!(read.depends, ["stp", "llc"]);

    let alone = modinfo::read(&object(&["depends="])).expect("a module of its own");
    assert_eq!(alone, modinfo::Modinfo::default());

    let extended = modinfo::read(&object_with(&["depends=a"], true)).expect("extended numbering");
    assert_eq!(extended.depends, ["a"]);
}

#[test]
fn what_is_no_module_s_object_is_refused_for_what_it_lacks() {
    use atomos_modules::kernel::modinfo::{Error, read};

    let module = object(&["depends=a"]);
    let with = |at: usize, bytes: &[u8]| {
        let mut changed = module.clone();
        changed[at..at + bytes.len()].copy_from_slice(bytes);
        changed
    };
    let headers = usize::try_from(u64::from_le_bytes(
        module[0x28..0x30].try_into().expect("eight bytes"),
    ))
    .expect("an offset");
    for (bytes, wanted) in [
        (b"\x7fELF".to_vec(), "not an ELF64"),
        (with(4, &[1]), "not an ELF64"),
        (with(5, &[2]), "not an ELF64"),
        (with(0x28, &[0; 8]), "no .modinfo"),
        (with(0x3a, &[32, 0]), "no .modinfo"),
        (with(0x28, &[0xff; 8]), "section headers lies beyond"),
        (with(0x3c, &[9, 0]), "section headers lies beyond"),
        // Numbered as extended, and the first header counting none.
        (with(0x3c, &[0, 0]), "no .modinfo"),
        (with(0x3e, &[7, 0]), "section names lies beyond"),
        // The .modinfo section said to be empty space, as `.bss` is.
        (with(headers + 64 + 4, &[8, 0, 0, 0]), "no .modinfo"),
        // Its name not `.modinfo`.
        (with(headers + 64, &[10, 0, 0, 0]), "no .modinfo"),
        // Its bytes beyond the end.
        (
            with(headers + 64 + 0x20, &[0xff; 8]),
            "section .modinfo lies beyond",
        ),
        // Its name's index beyond the names.
        (with(headers + 64, &[0xff, 0xff, 0, 0]), "no .modinfo"),
        (not_text(), "not UTF-8"),
    ] {
        let error: Error = read(&bytes).expect_err(wanted);
        assert!(
            error.to_string().contains(wanted),
            "{} for {wanted}",
            atomos_error::said(&error)
        );
    }
}

/// A module whose `.modinfo` holds an entry that is not UTF-8.
fn not_text() -> Vec<u8> {
    let mut module = object(&["depends=XY"]);
    let at = module
        .windows(2)
        .position(|pair| pair == b"XY")
        .expect("the entry");
    module[at..at + 2].copy_from_slice(&[0xff, 0xfe]);
    module
}

proptest::proptest! {
    #[test]
    fn whatever_the_bytes_the_reader_answers_and_never_with_an_empty_name(
        bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..512),
    ) {
        if let Ok(read) = atomos_modules::kernel::modinfo::read(&bytes) {
            proptest::prop_assert!(bytes.starts_with(b"\x7fELF\x02\x01"));
            proptest::prop_assert!(read.depends.iter().all(|name| !name.is_empty()));
        }
    }

    #[test]
    fn a_module_with_any_byte_changed_is_read_or_refused_and_never_with_an_empty_name(
        at in 0_usize..512,
        byte in proptest::num::u8::ANY,
    ) {
        let mut module = object(&["name=a", "depends=b,c"]);
        let at = at % module.len();
        module[at] = byte;
        if let Ok(read) = atomos_modules::kernel::modinfo::read(&module) {
            proptest::prop_assert!(read.depends.iter().all(|name| !name.is_empty()));
        }
    }
}

#[test]
#[ignore = "an oracle: needs /usr/sbin/modinfo, and the mechanism stage runs it"]
fn every_module_of_the_running_kernel_is_read_as_modinfo_reads_it() {
    // kmod's own reader, over every module the build machine's Debian
    // kernel has: the same `depends`, module by module, as the step reads
    // from the image's.
    use std::io::Read as _;

    let release = String::from_utf8(
        atomos_testkit::run::command("uname")
            .arg("-r")
            .output()
            .expect("uname runs")
            .stdout,
    )
    .expect("text");
    let tree = format!("/lib/modules/{}", release.trim());
    let listed = std::fs::read_to_string(format!("{tree}/modules.dep")).expect("modules.dep");
    let files: Vec<String> = listed
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(file, _)| format!("{tree}/{file}"))
        .collect();
    assert!(files.len() > 1000, "{} modules", files.len());
    for batch in files.chunks(500) {
        let out = atomos_testkit::run::command("/usr/sbin/modinfo")
            .args(["-0", "-F", "depends"])
            .args(batch)
            .output()
            .expect("modinfo runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let theirs: Vec<&[u8]> = out.stdout.split(|byte| *byte == 0).collect();
        for (at, file) in batch.iter().enumerate() {
            let bytes = std::fs::read(file).expect("the module");
            let object = if bytes.starts_with(b"\xfd7zXZ\0") {
                let mut object = Vec::new();
                liblzma::read::XzDecoder::new(&bytes[..])
                    .read_to_end(&mut object)
                    .expect("decompressed");
                object
            } else {
                bytes
            };
            let ours = atomos_modules::kernel::modinfo::read(&object)
                .unwrap_or_else(|error| panic!("{file}: {}", atomos_error::said(&error)));
            let theirs: Vec<&str> = std::str::from_utf8(theirs[at])
                .expect("text")
                .split(',')
                .filter(|name| !name.is_empty())
                .collect();
            assert_eq!(ours.depends, theirs, "{file}");
        }
    }
}
