// SPDX-License-Identifier: Apache-2.0

//! What the machine boots, in the image it boots.

mod common;

use std::collections::BTreeMap;
use std::sync::Mutex;

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::{Check, Xz};
use atomos_engine::plan::{self, Auxiliary};
use atomos_modulekit::rootfs::{Content, Entry, Owner, Rootfs};
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
use atomos_testkit::kernel_module::object;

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

    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        let commands = grant.commands();
        let environment = grant.variables();
        let mut asked = Mutex::lock(&self.asked).expect("nothing else holds it");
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
        let steps = plan::steps_of(&plan, atomos_modules::kernel::ID);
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

/// The microcode and the general firmware, which every real machine's image
/// carries (D-20261229-1147-10).
const REAL_HARDWARE: [&str; 4] = [
    "intel-microcode",
    "amd64-microcode",
    "firmware-linux-nonfree",
    "firmware-misc-nonfree",
];

/// The kernel step of the machine `source`: its summary and what its input
/// says of the machine.
fn kernel_step_summary_and_machine(source: &str) -> (String, Option<String>) {
    let config = common::on("", source);
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    let steps = plan::steps_of(&plan, atomos_modules::kernel::ID);
    (
        steps[0].step.summary.clone(),
        steps[0].step.inputs.get("machine").cloned(),
    )
}

#[test]
fn a_real_machine_gets_both_vendors_microcode_and_the_firmware() {
    let asked = asked_of("", "");
    for package in REAL_HARDWARE {
        assert!(asked.contains(&package.to_owned()), "{package}: {asked:?}");
    }
    assert_eq!(
        kernel_step_summary_and_machine(""),
        (
            "Install Linux kernel, microcode and firmware".to_owned(),
            Some("real".to_owned())
        )
    );
}

#[test]
fn a_virtual_machine_gets_no_microcode_and_no_firmware_blobs() {
    // The kernel loads no microcode under a hypervisor, and virtual hardware
    // needs no firmware.
    let asked = asked_of("", "target: vm\n");
    assert!(asked.contains(&"linux-image-amd64".to_owned()), "{asked:?}");
    assert!(asked.contains(&"systemd-boot-efi".to_owned()), "{asked:?}");
    for package in REAL_HARDWARE {
        assert!(!asked.contains(&package.to_owned()), "{package}: {asked:?}");
    }
    assert_eq!(
        kernel_step_summary_and_machine("target: vm\n"),
        (
            "Install Linux kernel".to_owned(),
            Some("virtual".to_owned())
        )
    );
}

// --- the module tree: nothing blocked, and nothing missing -----------------

/// `bytes` compressed as Kbuild compresses Debian's modules: xz, with a
/// CRC32 check and a dictionary of one mebibyte.
fn xz(bytes: &[u8]) -> Vec<u8> {
    use std::io::Write as _;

    let kbuild = Xz {
        preset: 6,
        check: Check::Crc32,
        dictionary_bytes: Some(1 << 20),
    };
    let mut encoder = Encoder::new(Encoding::Xz(kbuild), Vec::new()).expect("an encoder");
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
    // And every image's kernel carries the congestion control a way out's
    // routes name: a case that does not name it gets it, as Debian's
    // kernel has it.
    if !modules.iter().any(|(path, _)| path.contains("tcp_bbr")) {
        modules.push((BBR, xz(&object(&["name=tcp_bbr", "depends="]))));
    }
    kernel_exactly(modules)
}

/// Where Debian's kernel has BBR's module, `CONFIG_TCP_CONG_BBR=m`.
const BBR: &str = "kernel/net/ipv4/tcp_bbr.ko.xz";

/// Verifies: REQ-NET-811. Technique: partition (the module in the tree,
/// built in, neither). Oracle: specification (the kernel loads a congestion
/// control's module as a route names it, `request_module("tcp_%s")`, and
/// refuses the route whole where it has none; measurement 0397).
#[test]
fn a_kernel_carries_the_congestion_control_a_way_out_names_or_refuses_the_image() {
    // As a module: left as dpkg unpacked it.
    let image = kernel_exactly(vec![
        (BBR, xz(&object(&["name=tcp_bbr", "depends="]))),
        ("modules.builtin", b"kernel/fs/ext4/ext4.ko\n".to_vec()),
    ])
    .expect("a kernel with BBR's module");
    assert!(image.exists(&format!("/usr/lib/modules/{RELEASE}/{BBR}")));
    // Built in, as modules.builtin lists it.
    kernel_exactly(vec![
        ("kernel/net/llc/llc.ko", object(&["name=llc", "depends="])),
        (
            "modules.builtin",
            b"kernel/fs/ext4/ext4.ko\nkernel/net/ipv4/tcp_bbr.ko\n".to_vec(),
        ),
    ])
    .expect("a kernel with BBR built in");
    // Neither: refused, naming the module and the release.
    let why = kernel_exactly(vec![
        ("kernel/net/llc/llc.ko", object(&["name=llc", "depends="])),
        ("modules.builtin", b"kernel/fs/ext4/ext4.ko\n".to_vec()),
    ])
    .expect_err("a kernel without BBR");
    assert!(
        why.contains(&format!(
            "the kernel for {RELEASE} carries no tcp_bbr, the module of the TCP congestion \
             control bbr a network plan names on a way out's default routes"
        )),
        "{why}"
    );
}

/// The kernel step run over a tree that holds `modules` and nothing more.
fn kernel_exactly(modules: Vec<(&'static str, Vec<u8>)>) -> Result<Rootfs, String> {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;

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
fn a_list_of_modules_built_in_that_is_not_depmod_s_refuses_the_image() {
    // Requirement: M15.71 -- modules.builtin read by the one reader, which
    // refuses a line that is no module's place. Technique: boundary, a
    // list whose second line is a directory.
    let why = kernel_with(vec![
        ("kernel/net/llc/llc.ko", object(&["name=llc", "depends="])),
        (
            "modules.builtin",
            b"kernel/lib/crc_builtin.ko
kernel/lib/
"
            .to_vec(),
        ),
    ])
    .expect_err("a list of modules built in that is not depmod's");
    assert!(
        why.contains(&format!(
            "/usr/lib/modules/{RELEASE}/modules.builtin: line 2"
        )),
        "{why}"
    );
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
            "its ELF object cannot be read: it is not an ELF binary",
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

/// Verifies: REQ-SEC-12. Technique: boundary. Oracle: specification.
#[test]
fn a_module_larger_than_a_module_may_be_refuses_the_image_and_is_never_read_cut_short() {
    use std::io::Write as _;

    // The most a module may be once decompressed, 128 MiB: an object padded
    // with zeros after its sections to exactly that is read, one byte more
    // is refused -- an object cut at the bound would have lost what follows.
    let largest = 128 << 20;
    let padded = |length: usize| {
        let mut module = object(&["name=stp", "depends="]);
        module.resize(length, 0);
        // The fastest preset: what is decoded is the same, and a test of
        // two hundred and fifty-six mebibytes need not wait for preset 6.
        let mut encoder =
            Encoder::new(Encoding::Xz(Xz::preset(0)), Vec::new()).expect("an encoder");
        encoder.write_all(&module).expect("compressed");
        encoder.finish().expect("compressed")
    };
    let path = "kernel/net/802/stp.ko.xz";
    kernel_with(vec![(path, padded(largest))]).expect("a module of the largest size");
    let why = kernel_with(vec![(path, padded(largest + 1))]).expect_err("a module past it");
    assert!(why.contains(path), "{why}");
    assert!(
        why.contains("could not be decompressed: the xz stream decodes to more than the 134217728 bytes it may"),
        "{why}"
    );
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
