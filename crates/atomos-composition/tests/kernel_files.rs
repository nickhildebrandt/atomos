// SPDX-License-Identifier: Apache-2.0

//! The kernel's parameters and modules realised (roadmap M3.138), through
//! the build's realisers, a set at a time: an instance's resources of one
//! kind make one file a directory, its header and a line a key in the order
//! of the keys, whatever order and however often they were declared; two
//! spellings of one key are one line; a module's presence and its options
//! are two objects in two directories, a blocked module the command
//! line's; what a line cannot say is refused, naming it; and a resource of
//! these kinds is never realised alone.

use std::collections::BTreeSet;

use atomos_composition::realise::{
    Body, Instance, Nothing, Patch, Realisers, Refusal, SetRealiser,
};
use atomos_composition::resource::{KernelModule, Mode, Setting, Sysctl};
use atomos_composition::{
    KernelDirectory, KernelFiles, Line, ModuleName, Name, NormalPath, Resource, ResourceKind,
    SysctlKey, header,
};
use proptest::prelude::{Strategy, prop, prop_assert_eq, prop_oneof, proptest};
use proptest::test_runner::TestCaseError;

/// A text a validated type takes, or a panic naming why not.
fn valid<T, E: std::error::Error>(read: impl Fn(&str) -> Result<T, E>, text: &str) -> T {
    read(text).unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}

/// The parameter `key` set to `value`.
fn parameter(key: &str, value: &str) -> Resource {
    Resource::Sysctl(Sysctl {
        key: valid(SysctlKey::read, key),
        value: valid(Line::read, value),
    })
}

/// The module `name` with `setting`.
fn module(name: &str, setting: Setting) -> Resource {
    Resource::KernelModule(KernelModule {
        name: valid(ModuleName::read, name),
        setting,
    })
}

/// The options `options`.
fn options(options: &str) -> Setting {
    Setting::Options(valid(Line::read, options))
}

/// The instance `name`, which declares because of a test.
fn instance(name: &str) -> Instance {
    Instance {
        name: valid(Name::read, name),
        reason: valid(Line::read, "a test"),
    }
}

/// The text of the file `patch` holds at `file`, its mode and owner held
/// to a system file's.
fn text(patch: &Patch, file: &str) -> String {
    let entries = patch.entries();
    let entry = entries
        .get(&valid(NormalPath::read, file))
        .unwrap_or_else(|| panic!("no entry at {file}: {entries:?}"));
    assert_eq!(
        (entry.mode, entry.uid, entry.gid),
        (Mode::READ_BY_ALL, 0, 0)
    );
    let Body::File(bytes) = &entry.body else {
        panic!("{file} is no file: {entry:?}");
    };
    String::from_utf8(bytes.clone())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// What the realisers of a build ask of `kind` for the instance `name`
/// declaring `resources`.
fn asked(kind: ResourceKind, name: &str, resources: &[Resource]) -> Result<Patch, Refusal> {
    Realisers::built()
        .realise_set(&instance(name), kind, resources, &mut Nothing)
        .map(|realised| {
            assert_eq!(realised.reads, BTreeSet::new(), "it reads nothing");
            realised.patch
        })
}

/// The realisation of `resources` of `kind` for the instance `name`, or a
/// panic naming why not.
fn realised(kind: ResourceKind, name: &str, resources: &[Resource]) -> Patch {
    asked(kind, name, resources)
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)))
}

/// Why `resources` of `kind` cannot be realised for the instance `name`.
fn unmet(kind: ResourceKind, name: &str, resources: &[Resource]) -> String {
    match asked(kind, name, resources) {
        Err(Refusal::Unmet(why)) => why,
        other => panic!("not refused as unmet: {other:?}"),
    }
}

/// Verifies: REQ-RESOURCE-51. Technique: partition, one directory each.
/// Oracle: specification (sysctl.d(5), modules-load.d(5), modprobe.d(5)).
#[test]
fn each_directory_s_file_holds_its_reader_s_lines_in_the_order_of_their_keys() {
    // Partition: each directory with its lines declared out of order.
    // Oracle: each reader's grammar, and the keys' order.
    let settings = realised(
        ResourceKind::Sysctl,
        "90-atomos",
        &[
            parameter("vm.unprivileged_userfaultfd", "0"),
            parameter("kernel.core_pattern", "|/bin/false"),
            parameter("net.ipv4.tcp_rmem", "4096 131072 6291456"),
        ],
    );
    assert_eq!(settings.entries().len(), 1);
    assert_eq!(
        text(&settings, "/etc/sysctl.d/90-atomos.conf"),
        format!(
            "{}kernel.core_pattern = |/bin/false\n\
             net.ipv4.tcp_rmem = 4096 131072 6291456\n\
             vm.unprivileged_userfaultfd = 0\n",
            header("a test")
        )
    );
    // An instance's modules: those it loads in its file of modules-load.d,
    // the options it gives in its file of modprobe.d, both named after it.
    let modules = realised(
        ResourceKind::KernelModule,
        "atomos-zfs",
        &[
            module("zfs", options("zfs_bclone_enabled=0")),
            module("zfs", Setting::Load),
            module("bonding", options("max_bonds=0")),
            module("nf_conntrack", Setting::Load),
        ],
    );
    assert_eq!(modules.entries().len(), 2);
    assert_eq!(
        text(&modules, "/etc/modules-load.d/atomos-zfs.conf"),
        format!("{}nf_conntrack\nzfs\n", header("a test"))
    );
    assert_eq!(
        text(&modules, "/etc/modprobe.d/atomos-zfs.conf"),
        format!(
            "{}options bonding max_bonds=0\noptions zfs zfs_bclone_enabled=0\n",
            header("a test")
        )
    );
    // Options alone: no file of modules-load.d.
    assert_eq!(
        realised(
            ResourceKind::KernelModule,
            "90-atomos-bonding",
            &[module("bonding", options("max_bonds=0"))]
        )
        .entries()
        .keys()
        .map(ToString::to_string)
        .collect::<Vec<_>>(),
        ["/etc/modprobe.d/90-atomos-bonding.conf"]
    );
    // The header: why, and that a change lasts until the next build.
    assert_eq!(
        header("a test"),
        "# Written by atomos: a test.\n\
         # Changes here are replaced on the next build; change the configuration instead.\n"
    );
}

/// Verifies: REQ-RESOURCE-51. Technique: boundary (no resource). Oracle:
/// specification (an instance that sets nothing has no file).
#[test]
fn an_instance_that_sets_nothing_has_no_file() {
    for kind in [ResourceKind::Sysctl, ResourceKind::KernelModule] {
        assert_eq!(realised(kind, "none", &[]), Patch::new(), "{kind:?}");
    }
}

/// Verifies: REQ-RESOURCE-51. Technique: metamorphic -- two spellings of
/// one key. Oracle: relation (sysctl.d(5) swaps `/` and `.`; the kernel
/// compares a module's `-` and `_` as one).
#[test]
fn two_spellings_of_one_key_are_one_line() {
    let sysctl = |resources: &[Resource]| realised(ResourceKind::Sysctl, "s", resources);
    let dotted = sysctl(&[parameter("net.ipv4.ip_forward", "1")]);
    assert_eq!(sysctl(&[parameter("net/ipv4/ip_forward", "1")]), dotted);
    assert_eq!(
        sysctl(&[
            parameter("net/ipv4/ip_forward", "1"),
            parameter("net.ipv4.ip_forward", "1")
        ]),
        dotted
    );
    // A dot inside a component, an interface's, is held as `/`: one key,
    // never the four-component key its dots would read as.
    assert_eq!(
        text(
            &sysctl(&[parameter("net/ipv4/conf/eth0.10/proxy_arp", "1")]),
            "/etc/sysctl.d/s.conf"
        )
        .lines()
        .last(),
        Some("net.ipv4.conf.eth0/10.proxy_arp = 1")
    );
    let modprobe = |resources: &[Resource]| realised(ResourceKind::KernelModule, "m", resources);
    assert_eq!(
        modprobe(&[module("usb-storage", options("quirks=x"))]),
        modprobe(&[
            module("usb_storage", options("quirks=x")),
            module("usb-storage", options("quirks=x"))
        ])
    );
}

/// Verifies: REQ-RESOURCE-51. Technique: partition over a module's
/// aspects. Oracle: specification (decision 0275 point 2 and the
/// primitivesplan review's D4: whether a module is there -- loaded or
/// blocked, one object, which contradict -- and what it is given -- its
/// options, another object, which no load contradicts; each setting its
/// own claim and its own directory, a blocked one the command line's).
#[test]
fn a_module_s_presence_and_its_options_are_two_objects_and_two_values_of_one_contradict() {
    let identity = |setting| {
        module("bonding", setting)
            .identity()
            .map(|identity| identity.object)
    };
    // Load and block decide whether it is there; options what it is given:
    // load and options are no contradiction, load and block one object.
    assert_ne!(identity(Setting::Load), identity(options("max_bonds=0")));
    assert_eq!(identity(Setting::Load), identity(Setting::Block));
    // Each in its own directory: a load and options of one module, two
    // files, no contradiction.
    for (setting, directory) in [
        (Setting::Load, KernelDirectory::ModulesLoad),
        (options("max_bonds=0"), KernelDirectory::Modprobe),
    ] {
        assert_eq!(
            realised(
                ResourceKind::KernelModule,
                "m",
                &[module("bonding", setting.clone())]
            )
            .entries()
            .keys()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
            [directory.file("m")],
            "{setting:?}"
        );
    }
    // Two different options of one module in one file contradict, both
    // named; the same options twice are one line.
    let (none, one) = (
        module("bonding", options("max_bonds=0")),
        module("bonding", options("max_bonds=1")),
    );
    assert_eq!(
        unmet(
            ResourceKind::KernelModule,
            "m",
            &[none.clone(), one.clone()]
        ),
        format!(
            "/etc/modprobe.d/m.conf holds one value of kmod:bonding#options, and two are \
             declared: {} and {}",
            none.canonical(),
            one.canonical()
        )
    );
    // A parameter's two values alike.
    let why = unmet(
        ResourceKind::Sysctl,
        "s",
        &[
            parameter("kernel.sysrq", "0"),
            parameter("kernel/sysrq", "1"),
        ],
    );
    assert!(why.contains("one value of sysctl:kernel.sysrq"), "{why}");
}

/// Verifies: REQ-RESOURCE-51. Technique: partition, every resource each
/// realiser's files cannot say. Oracle: specification (modprobe.d(5):
/// `blacklist` keeps a module from an alias alone, `install` runs a shell;
/// decision 0275: one realiser a kind).
#[test]
fn what_a_file_s_line_cannot_say_is_refused_naming_it() {
    let blocked = module("cramfs", Setting::Block);
    assert_eq!(
        unmet(
            ResourceKind::KernelModule,
            "m",
            &[module("zfs", Setting::Load), blocked.clone()]
        ),
        format!(
            "{} is no line of m's kmod files: a module is kept from loading however it is \
             asked for by the kernel's command line alone (module_blacklist=)",
            blocked.canonical()
        )
    );
    // A resource of another kind: refused before any realiser is asked,
    // and by each realiser asked for it straight.
    for (files, resource) in [
        (KernelFiles::Sysctl, module("zfs", Setting::Load)),
        (KernelFiles::Modules, parameter("kernel.sysrq", "0")),
        (
            KernelFiles::Sysctl,
            Resource::read("(boot-critical nftables.service)")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        ),
    ] {
        assert_eq!(
            asked(files.kind(), "f", std::slice::from_ref(&resource)),
            Err(Refusal::Mixed {
                kind: files.kind(),
                resource: resource.canonical()
            }),
            "{files:?}"
        );
        let Err(Refusal::Unmet(why)) = files.realise(
            &instance("f"),
            std::slice::from_ref(&resource),
            &mut Nothing,
        ) else {
            panic!("{files:?} took {resource:?}");
        };
        assert!(
            why.ends_with("its kind is another realiser's"),
            "{files:?} {resource:?}: {why}"
        );
    }
}

/// Verifies: REQ-RESOURCE-52. Technique: partition, every directory.
/// Oracle: specification (sysctl.d(5), modules-load.d(5), modprobe.d(5):
/// each reader's search path and its files' suffix; Debian's procps and
/// kmod: the file each links into its directory).
#[test]
fn each_directory_is_its_reader_s_search_path_etc_first() {
    for (directory, path, reader) in [
        (KernelDirectory::Sysctl, "/etc/sysctl.d", "sysctl.d"),
        (
            KernelDirectory::ModulesLoad,
            "/etc/modules-load.d",
            "modules-load.d",
        ),
        (KernelDirectory::Modprobe, "/etc/modprobe.d", "modprobe.d"),
    ] {
        assert_eq!(directory.path(), path);
        assert_eq!(
            directory.file("90-atomos"),
            format!("{path}/90-atomos.conf")
        );
        assert_eq!(
            directory.linked_in(),
            match directory {
                KernelDirectory::Sysctl => &["/etc/sysctl.conf"][..],
                KernelDirectory::ModulesLoad => &["/etc/modules"][..],
                KernelDirectory::Modprobe => &[][..],
            }
        );
        assert_eq!(
            directory
                .searched()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                path.to_owned(),
                format!("/usr/local/lib/{reader}"),
                format!("/usr/lib/{reader}"),
                format!("/lib/{reader}"),
            ]
        );
    }
}

/// Verifies: REQ-RESOURCE-63. Technique: partition over the kinds a build
/// realises a set at a time. Oracle: decision 0275 as amended on
/// 2026-12-28 (registered by kind in `Realisers`, asked by instance, never
/// a resource alone).
#[test]
fn the_kernel_s_settings_are_registered_by_kind_and_realised_by_instance_alone() {
    let realisers = Realisers::built();
    assert_eq!(
        realisers.kinds().collect::<Vec<_>>(),
        KernelFiles::EVERY.map(|files| files.kind())
    );
    for resource in [parameter("kernel.sysrq", "0"), module("zfs", Setting::Load)] {
        assert_eq!(
            realisers.realise(&resource, &mut Nothing),
            Err(Refusal::Alone(resource.kind())),
            "{resource:?}"
        );
    }
    assert_eq!(
        atomos_error::said(&Refusal::Alone(ResourceKind::Sysctl)),
        "a resource of the kind sysctl is realised with every other its instance declares, \
         never alone"
    );
    // A kind no realiser of the build makes, asked by instance.
    let unit = Resource::read("(boot-critical nftables.service)")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        realisers.realise_set(
            &instance("f"),
            unit.kind(),
            std::slice::from_ref(&unit),
            &mut Nothing
        ),
        Err(Refusal::Unrealised(unit.kind()))
    );
}

/// A resource some directory places a line of, of a few keys and values
/// each, so that keys meet.
fn placed() -> impl Strategy<Value = Resource> {
    let key = prop::sample::select(vec![
        "kernel.sysrq",
        "kernel/panic",
        "net.ipv4.conf.*.rp_filter",
        "net/ipv4/conf/eth0.1/proxy_arp",
        "vm.overcommit_memory",
    ]);
    let module_name = prop::sample::select(vec!["zfs", "nf-conntrack", "nf_conntrack", "bonding"]);
    prop_oneof![
        key.prop_map(|key| parameter(key, "1")),
        module_name
            .clone()
            .prop_map(|name| module(name, Setting::Load)),
        module_name.prop_map(|name| module(name, options("a=1"))),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-RESOURCE-51. Technique: property -- determinism,
    /// idempotence and independence of order. Oracle: invariant (a file's
    /// bytes are a function of the set declared).
    #[test]
    fn a_file_is_a_function_of_the_set_declared(
        resources in prop::collection::vec(placed(), 0..12),
        rotation in 0usize..12,
    ) {
        for files in KernelFiles::EVERY {
            let kind = files.kind();
            let ours: Vec<Resource> = resources
                .iter()
                .filter(|resource| resource.kind() == kind)
                .cloned()
                .collect();
            let once = asked(kind, "f", &ours);
            // Realised twice, the same bytes.
            prop_assert_eq!(&asked(kind, "f", &ours), &once);
            // Declared in another order, or each twice, the same bytes.
            let mut turned = ours.clone();
            let mid = rotation.min(turned.len());
            turned.rotate_left(mid);
            turned.reverse();
            prop_assert_eq!(&asked(kind, "f", &turned), &once);
            let doubled: Vec<Resource> = ours.iter().chain(&ours).cloned().collect();
            prop_assert_eq!(&asked(kind, "f", &doubled), &once);
            // A line a distinct object, each file its header and its
            // objects' lines.
            let mut objects: Vec<String> = ours
                .iter()
                .filter_map(|resource| Some(resource.identity()?.object.to_string()))
                .collect();
            objects.sort();
            objects.dedup();
            let lines: usize = once
                .map_err(|refusal| TestCaseError::fail(atomos_error::said(&refusal)))?
                .entries()
                .values()
                .map(|entry| match &entry.body {
                    Body::File(bytes) => String::from_utf8_lossy(bytes).lines().count() - 2,
                    other => panic!("{other:?} is no file"),
                })
                .sum();
            prop_assert_eq!(lines, objects.len());
        }
    }
}
