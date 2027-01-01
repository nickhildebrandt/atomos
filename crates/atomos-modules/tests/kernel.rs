// SPDX-License-Identifier: Apache-2.0

//! What the machine boots, in the image it boots.

mod common;

use std::collections::{BTreeMap, BTreeSet};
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

    fn facility(&self) -> Option<&dyn atomos_modulekit::facility::Facility> {
        Some(&common::sandboxes::StandIn)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        let commands = grant.commands();
        let environment = grant.variables();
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

/// Requirement: every image has the kernel's step, and on a real machine
/// it lays the firmware and the microcode too, and says so (roadmap M24.15;
/// review finding 7: a summary names only what is laid). Technique:
/// equivalence partitioning over the target. Oracle: the step's summary.
#[test]
fn the_step_is_there_whatever_the_configuration_says_and_lays_a_real_machine_s_firmware() {
    for (blocks, source, summary) in [
        (
            "",
            "",
            "Install Linux kernel, lay its devices' firmware and the microcode",
        ),
        (
            "",
            "packages:\n  - vim\n",
            "Install Linux kernel, lay its devices' firmware and the microcode",
        ),
        ("", "target: vm\n", "Install Linux kernel"),
        (
            "",
            "target: vm\nhardware: [amd_graphics]\n",
            "Install Linux kernel",
        ),
    ] {
        let config = common::on(blocks, source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        let steps = plan::steps_of(&plan, atomos_modules::kernel::ID);
        let summaries: Vec<&str> = steps
            .iter()
            .map(|step| step.step.summary.as_str())
            .collect();
        assert_eq!(summaries, [summary], "{blocks}{source}");
    }
}

/// What the kernel step handed dpkg, for a machine `source` of a project
/// whose blocks are `blocks`.
fn asked_of(blocks: &str, source: &str) -> Vec<String> {
    let sandbox = KernelPackaging::new(false);
    common::build_on(blocks, source, &sandbox);
    sandbox.asked.lock().expect("nothing else holds it").clone()
}

/// Debian's microcode and firmware packages, which the kernel step took
/// until it laid both from their projects' own releases (roadmap M24.15;
/// decision 0300).
const DEBIAN_S: [&str; 4] = [
    "intel-microcode",
    "amd64-microcode",
    "firmware-linux-nonfree",
    "firmware-misc-nonfree",
];

/// The kernel step's inputs of what it lays of firmware, for a machine
/// `source` of a project whose blocks are `blocks`: none where it lays
/// none.
fn firmware_of(blocks: &str, source: &str) -> Option<BTreeMap<String, String>> {
    let config = common::on(blocks, source);
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    plan::steps_of(&plan, atomos_modules::kernel::ID)
        .into_iter()
        .map(|step| step.step.inputs.clone())
        .find(|inputs| inputs.contains_key("families"))
}

/// Requirement: a real machine takes every firmware file its drivers ask
/// for and both vendors' microcode, a virtual machine neither
/// (D-20261229-1147-10, Q-466; decision 0118 amended) -- and none of it
/// from Debian's packages (decision 0300). Technique: equivalence
/// partitioning over the target. Oracle: the decisions' words.
#[test]
fn a_real_machine_takes_every_firmware_file_and_a_virtual_one_none() {
    for (blocks, source, said) in [
        ("", "", Some(("proprietary", "taken"))),
        ("", "target: vm\n", None),
        (
            "sites:\n  - name: here\n    timezone: Europe/Vienna\n",
            "target: vm\nhardware: [amd_graphics, wifi]\n",
            None,
        ),
    ] {
        let inputs = firmware_of(blocks, source);
        assert_eq!(
            inputs
                .as_ref()
                .map(|inputs| (inputs["admitted"].as_str(), inputs["microcode"].as_str())),
            said,
            "{blocks}{source}"
        );
        if let Some(inputs) = inputs {
            assert!(
                inputs["families"].starts_with("network storage"),
                "{inputs:?}"
            );
            assert!(inputs["releases"].contains("linux-firmware 20261124 "));
        }
        let asked = asked_of(blocks, source);
        assert!(asked.contains(&"linux-image-amd64".to_owned()), "{asked:?}");
        for package in DEBIAN_S {
            assert!(!asked.contains(&package.to_owned()), "{package}: {asked:?}");
        }
    }
}

/// Requirement: what the firmware step lays is named in its record, the
/// record beside it -- one closure, laid and claimed from the same list
/// (the addendum of archreview-r33). What the step lays and records from
/// the real releases is `kernel::firmware`'s unit tests'. Technique: a
/// build with the stand-in facility, whose releases hold a few files each,
/// on a kernel of no module tree: AMD's microcode by its stanza, and
/// Intel's. Oracle: the stand-in's releases, by hand.
#[test]
fn the_firmware_laid_is_named_in_its_record() {
    let image = common::build_on("", "", &KernelPackaging::new(false));
    let record = image
        .read(atomos_config::expectations::FIRMWARE_RECORD)
        .expect("the record");
    let record = String::from_utf8_lossy(record);
    let laid: BTreeSet<String> = image
        .entries()
        .iter()
        .filter(|(path, entry)| {
            path.starts_with("usr/lib/firmware/") && matches!(entry.content, Content::File(_))
        })
        .map(|(path, _)| format!("/{path}"))
        .collect();
    let recorded: BTreeSet<String> = record
        .lines()
        .map(|line| {
            line.split_once("  ")
                .unwrap_or_else(|| panic!("{line:?} is no sha256sum line"))
                .1
                .to_owned()
        })
        .collect();
    for path in &recorded {
        assert!(image.exists(path), "{path} is recorded and not laid");
    }
    let firmware: BTreeSet<String> = recorded
        .into_iter()
        .filter(|path| path.starts_with("/usr/lib/firmware/"))
        .collect();
    assert_eq!(
        laid,
        BTreeSet::from([
            "/usr/lib/firmware/amd-ucode/microcode_amd.bin".to_owned(),
            "/usr/lib/firmware/intel-ucode/06-8e-09".to_owned(),
        ])
    );
    assert_eq!(firmware, laid, "{record}");
}

/// Requirement: the stand-in facility hands the kernel's release, with its
/// table of the oldest acceptable microcode, for the base line's kernel
/// recipe alone -- as the step takes the table of the recipe that builds
/// the kernel (`kernel::firmware::minimum`) -- and no other recipe's
/// source is answered with it (the review of microcodefloor, finding 3).
/// Technique: equivalence partitioning over the base line's recipes, the
/// kernel's and every other. Oracle: the recipes' own builds.
#[test]
fn the_stand_in_serves_the_kernel_s_table_for_the_kernel_s_source_alone() {
    use atomos_modulekit::facility::Facility as _;
    use atomos_recipe::system::Build;

    let recipes = atomos_base_line::recipes()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let (kernels, others): (Vec<_>, Vec<_>) = recipes
        .iter()
        .partition(|recipe| matches!(recipe.build, Build::Kernel(_)));
    assert_eq!(kernels.len(), 1, "the base line builds one kernel");
    assert!(
        !others.is_empty(),
        "the base line builds more than its kernel"
    );
    let served = |recipe: &atomos_recipe::Recipe| {
        common::sandboxes::StandIn
            .source(&recipe.source, ("tag", &recipe.released))
            .unwrap_or_else(|Refusal(why)| panic!("{why}"))
    };
    assert!(!served(kernels[0]).is_empty(), "the kernel's release");
    for recipe in others {
        assert!(served(recipe).is_empty(), "{} is no kernel", recipe.name);
    }
}

/// A sandbox that installs a kernel as [`KernelPackaging`] does, whose
/// build facility answers nothing and notes the key of each recipe asked
/// of it.
struct Asking {
    packaging: KernelPackaging,
    keys: Mutex<Vec<[u8; 32]>>,
}

impl Sandbox for Asking {
    fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
        self.packaging.packages()
    }

    fn facility(&self) -> Option<&dyn atomos_modulekit::facility::Facility> {
        Some(self)
    }

    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        self.packaging.run(image, grant)
    }
}

impl atomos_modulekit::facility::Facility for Asking {
    fn packages(&self, _: &[String]) -> Result<Vec<atomos_modulekit::facility::Package>, Refusal> {
        Err(Refusal("no index".to_owned()))
    }

    fn kept_environment(
        &self,
        _: (&[String], &[(atomos_modulekit::module::ModuleId, [u8; 32])]),
        _: &atomos_modulekit::facility::Lay<'_>,
    ) -> Result<(Rootfs, atomos_modulekit::facility::Made), atomos_modulekit::module::Error> {
        Err(atomos_modulekit::module::Error::sandboxed(
            atomos_modules::kernel::ID,
            "laying an environment",
            Refusal("none".to_owned()),
        ))
    }

    fn source(
        &self,
        _: &atomos_recipe::source::Source,
        _: (&str, &atomos_recipe::value::Moment),
    ) -> Result<Vec<u8>, Refusal> {
        Err(Refusal("nothing fetched".to_owned()))
    }

    fn recipe(
        &self,
        (_, key): (&str, &[u8; 32]),
        _: &mut dyn FnMut() -> Result<Rootfs, atomos_modulekit::module::Error>,
    ) -> Result<(Rootfs, atomos_modulekit::facility::Made), atomos_modulekit::module::Error> {
        self.keys.lock().expect("the keys").push(*key);
        Err(atomos_modulekit::module::Error::sandboxed(
            atomos_modules::kernel::ID,
            "asking",
            Refusal("noted".to_owned()),
        ))
    }

    fn sign_module(&self, _: &[u8]) -> Result<Vec<u8>, Refusal> {
        Err(Refusal("no key".to_owned()))
    }

    fn environment(&self) -> &dyn Sandbox {
        unreachable!("nothing is built in an environment")
    }
}

/// The recipes the kernel's step of `config` asks the build facility for,
/// by their keys: the firmware releases' manifest where it lays firmware,
/// none where it lays none.
fn recipes_asked(config: &atomos_config::schema::Config) -> Vec<[u8; 32]> {
    use atomos_modulekit::module::Module as _;

    let kernel = atomos_modules::kernel::Kernel;
    let legacy = kernel.legacy().expect("the kernel's step");
    let generated = atomos_modulekit::material::Generated::unknown();
    let asking = Asking {
        packaging: KernelPackaging::new(false),
        keys: Mutex::new(Vec::new()),
    };
    for step in legacy.steps(config, &generated).expect("its step") {
        let before = asking.keys.lock().expect("the keys").len();
        let sources = atomos_modulekit::sources::Sources::new("/nonexistent");
        let written = atomos_modulekit::written::Written::default();
        // The facility answers nothing: what is asked is noted, and the
        // step refused after it.
        let _ = legacy.run(
            &step,
            &mut atomos_modulekit::build::Build {
                image: &mut common::image(),
                sources: &sources,
                sandbox: &asking,
                written: &written,
            },
        );
        // A step that asks for a recipe says it builds from source, so
        // that its build is given the facility and the warming runs it.
        let asked = asking.keys.lock().expect("the keys").len() > before;
        assert!(
            !asked || kernel.builds_from_source(&step),
            "{}: asks for a recipe, and does not say it builds from source",
            step.summary
        );
    }
    asking.keys.into_inner().expect("the keys")
}

/// Requirement: every machine the acceptance tests build -- each pairwise
/// variant, each configuration of the CLI's tests, each machine of the
/// fixture projects -- that lays firmware asks for the one firmware recipe
/// the warming of the recipes makes from the example projects, whose
/// machines lay firmware too; and the kernel's module says it builds from
/// source, so that the warming's `--recipes-only` runs its step. The
/// manifest is kept under the base line's releases and the module's epoch
/// alone, never one machine's device mix, so that no test's store that is
/// served only lacks it (QA's look 176535a262: pairwise v3 asked for a
/// recipe no example's build made; the coordinator's ruling of 2026-12-27,
/// point 6). Technique: scenario -- every configuration there is. Oracle:
/// the keys the kernel's step asks the build facility for.
#[test]
fn every_machine_the_acceptance_tests_build_asks_the_recipe_the_warming_makes() {
    let configurations = common::projects::every_configuration();
    let warmed: BTreeSet<[u8; 32]> = configurations
        .iter()
        .filter(|(from, _)| from.contains("/examples/"))
        .flat_map(|(_, config)| recipes_asked(config))
        .collect();
    assert_eq!(
        warmed.len(),
        1,
        "the example projects' machines lay firmware from one recipe"
    );
    let mut laying = 0;
    for (from, config) in configurations
        .iter()
        .filter(|(from, _)| !from.contains("/examples/"))
    {
        for key in recipes_asked(config) {
            laying += 1;
            assert!(
                warmed.contains(&key),
                "{from} asks for a firmware recipe no example's build makes"
            );
        }
    }
    assert_ne!(laying, 0, "no tested machine lays firmware");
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
        // As depmod writes it beside the modules.
        ("modules.dep", format!("{BBR}:\n").into_bytes()),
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
        ("modules.dep", b"kernel/net/llc/llc.ko:\n".to_vec()),
    ])
    .expect("a kernel with BBR built in");
    // Neither: refused, naming the module and the release.
    let why = kernel_exactly(vec![
        ("kernel/net/llc/llc.ko", object(&["name=llc", "depends="])),
        ("modules.builtin", b"kernel/fs/ext4/ext4.ko\n".to_vec()),
        ("modules.dep", b"kernel/net/llc/llc.ko:\n".to_vec()),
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
        (
            "modules.dep",
            b"kernel/net/bridge/bridge.ko.xz: kernel/net/802/stp.ko.xz kernel/net/llc/llc.ko\n\
              kernel/net/802/stp.ko.xz: kernel/net/llc/llc.ko\n\
              kernel/net/llc/llc.ko:\n"
                .to_vec(),
        ),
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
        ("modules.dep", b"kernel/net/llc/llc.ko:\n".to_vec()),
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
    // The list depmod writes beside every module tree, which the firmware's
    // step reads the families' modules by.
    let listed = || ("modules.dep", format!("{path}:\n").into_bytes());
    kernel_with(vec![(path, padded(largest)), listed()]).expect("a module of the largest size");
    let why =
        kernel_with(vec![(path, padded(largest + 1)), listed()]).expect_err("a module past it");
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
