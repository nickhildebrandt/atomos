// SPDX-License-Identifier: Apache-2.0

//! The tests of a build's assembly, its delivery and its record.

#![cfg(test)]

/// Verifies: REQ-BUILD-711. Technique: partition, a plan that installs
/// or not. Oracle: specification (the stage is one of a plan that
/// installs).
#[test]
fn the_image_s_caches_are_built_only_in_their_stage() {
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sandbox::Refusing;

    let cache = crate::store::Cache::none();
    let (mut digests, mut unstored) = (super::kept::Tree::default(), Vec::new());
    // A plan that installs nothing has no stage: nothing is laid.
    let mut none = Rootfs::new();
    let action = super::caches_built(
        (&Refusing, &cache),
        (&mut none, None, &mut digests),
        (None, &crate::progress::Silent),
        &mut unstored,
    )
    .expect("no stage");
    assert!(none.is_empty() && action.is_none());
    // In its stage, over a tree that holds none of the seven builders,
    // the stamps are laid and no sandbox is asked.
    let mut tree = Rootfs::new();
    let action = super::caches_built(
        (&Refusing, &cache),
        (&mut tree, None, &mut digests),
        (Some(0), &crate::progress::Silent),
        &mut unstored,
    )
    .expect("built");
    assert!(tree.exists("/etc/.updated") && tree.exists("/var/.updated"));
    assert_eq!(
        action.map(|action| action.was),
        Some(crate::manifest::Was::Made)
    );
}

/// A cache of the test's own, in a directory it removes.
fn kept_cache() -> (tempfile::TempDir, crate::store::Cache) {
    let directory = tempfile::Builder::new()
        .prefix("atomos-build-kept-")
        .tempdir()
        .expect("a directory of the test's own");
    let cache = crate::store::Cache::at(directory.path()).expect("a cache");
    (directory, cache)
}

/// The moment the image's caches and its pack are dated with, in tests.
const DATED: i64 = 1_796_774_400;

/// The image's caches of `tree` made or found in `cache`, dated `dated`,
/// the builders run in `building`: what became of them.
fn caches_of(
    cache: &crate::store::Cache,
    tree: &mut atomos_modulekit::rootfs::Rootfs,
    dated: u64,
    building: &crate::image_caches::tests::Building,
) -> crate::manifest::Action {
    let mut unstored = Vec::new();
    let action = super::caches_built(
        (building, cache),
        (tree, Some(dated), &mut super::kept::Tree::default()),
        (Some(0), &crate::progress::Silent),
        &mut unstored,
    )
    .expect("built")
    .expect("in its stage");
    assert!(unstored.is_empty(), "{unstored:?}");
    action
}

/// Verifies: REQ-BUILD-810. Technique: scenario -- the caches of one
/// finished tree made, then asked again over the same tree, then over the
/// tree with each part of their key changed alone: a file's byte, a file
/// added, the date. Oracle: docs/build/image-caches.md (a finished tree
/// already built serves its caches): found, the tree is the one made, byte
/// for byte, and no builder runs; each part moved, they are made again,
/// into the tree a build with no cache makes.
#[test]
fn the_image_s_caches_found_are_the_tree_made_and_no_builder_runs() {
    use crate::image_caches::tests::{Building, finished};
    use crate::manifest::Was;
    let (_directory, cache) = kept_cache();
    let dated = DATED.unsigned_abs();
    let building = Building::default();
    let mut made = finished();
    let first = caches_of(&cache, &mut made, dated, &building);
    assert_eq!((first.was, building.runs()), (Was::Made, 1));
    let mut found = finished();
    let again = caches_of(&cache, &mut found, dated, &building);
    assert_eq!((again.was, building.runs()), (Was::Found, 1));
    assert_eq!((&again.key, &again.output), (&first.key, &first.output));
    assert_eq!(found.entries(), made.entries(), "the tree made");
    let breakers: [(&str, Change, u64); 3] = [
        (
            "a byte of a file",
            |tree| {
                tree.write(
                    "/usr/share/icons/hicolor/index.theme",
                    b"[Icon theme]\n",
                    0o644,
                )
                .expect("written");
            },
            dated,
        ),
        (
            "a file added",
            |tree| {
                tree.write("/etc/motd", b"hello\n", 0o644).expect("written");
            },
            dated,
        ),
        ("the date", |_| {}, dated + 1),
    ];
    for (runs, (what, change, dated)) in (2..).zip(breakers) {
        let mut tree = finished();
        change(&mut tree);
        let action = caches_of(&cache, &mut tree, dated, &building);
        assert_eq!((action.was, building.runs()), (Was::Made, runs), "{what}");
        assert_ne!(action.key, first.key, "{what}");
        // The tree a build with no cache makes.
        let mut cold = finished();
        change(&mut cold);
        caches_of(
            &crate::store::Cache::none(),
            &mut cold,
            dated,
            &Building::default(),
        );
        assert_eq!(
            tree.entries(),
            cold.entries(),
            "{what}: a cold build's tree"
        );
    }
}

/// Verifies: REQ-BUILD-810. Technique: fault injection -- bytes recorded
/// under the caches' key of a tree: a layer the tree cannot take (a path
/// beneath one of its files taken away), and bytes that are no layer.
/// Oracle: the rule of a step's layer restored (`crate::layer::apply`,
/// docs/build/cache.md, "A cache never fails a build"): a layer that reads
/// back whole and fails midway leaves the tree changed part of the way, so
/// the build fails, naming the path, and no builder runs; bytes that do not
/// read as a layer leave the tree as it was, and the caches are made.
#[test]
fn a_found_caches_layer_the_tree_cannot_take_fails_and_one_that_is_none_is_made() {
    use crate::image_caches::tests::{Building, finished};
    let (_directory, cache) = kept_cache();
    let dated = DATED.unsigned_abs();
    // `bytes` kept and recorded as the caches of `tree`.
    let planted = |tree: &atomos_modulekit::rootfs::Rootfs, bytes: &[u8]| {
        let key = super::kept::kept_key(&atomos_composition::key::caches(
            &atomos_composition::key::Caches {
                program: atomos_composition::key::Program {
                    realiser: crate::epoch::CACHES,
                    sandbox: crate::epoch::SANDBOX,
                },
                tree: super::kept::Tree::default().digest(tree),
                source_date: Some(dated),
            },
        ));
        let digest = atomos_cache::content::Digest::of(bytes);
        cache.keep_output_bytes(&digest, bytes).expect("kept");
        cache
            .output_recorded(
                &key,
                &atomos_cache::content::outputs::Output {
                    digest,
                    took: std::time::Duration::ZERO,
                },
            )
            .expect("recorded");
    };
    let building = Building::default();
    let caches = |tree: &mut atomos_modulekit::rootfs::Rootfs| {
        super::caches_built(
            (&building, &cache),
            (tree, Some(dated), &mut super::kept::Tree::default()),
            (Some(0), &crate::progress::Silent),
            &mut Vec::new(),
        )
    };
    let mut tree = finished();
    tree.write("/etc/motd", b"hello\n", 0o644).expect("written");
    planted(
        &tree,
        &crate::layer::encode_paths(
            &atomos_modulekit::rootfs::Rootfs::new(),
            &std::collections::BTreeSet::from(["etc/motd/beneath".to_owned()]),
        ),
    );
    let failed = caches(&mut tree);
    assert!(
        matches!(&failed, Err(super::Error::CachesLaid(why)) if why.starts_with("/etc/motd/beneath: ")),
        "{failed:?}"
    );
    assert_eq!(building.runs(), 0);
    // Bytes that are no layer: the caches are made, into the tree a build
    // with no cache makes.
    let mut tree = finished();
    planted(&tree, b"no layer");
    let made = caches(&mut tree).expect("made").expect("in its stage");
    assert_eq!((made.was, building.runs()), (crate::manifest::Was::Made, 1));
    let mut cold = finished();
    caches_of(
        &crate::store::Cache::none(),
        &mut cold,
        dated,
        &Building::default(),
    );
    assert_eq!(tree.entries(), cold.entries());
}

/// The salt of the machine named `name`'s verity partition.
fn salt_of(name: &str) -> [u8; atomos_image::verity::SALT] {
    super::salt(
        &atomos_config::recommended::alone(&format!("{name}.atomos.yaml"), name, "")
            .expect("it reads"),
    )
}

/// A finished tree that holds the clock's epoch, the one file whose time
/// is the moment its image is dated with.
fn packable() -> atomos_modulekit::rootfs::Rootfs {
    let mut tree = crate::image_caches::tests::finished();
    tree.write(atomos_config::schema::time::CLOCK_EPOCH, b"", 0o644)
        .expect("written");
    tree
}

/// How a tree is packed: the moment it is dated with, the name of the
/// machine whose verity salt it takes, and the compressor's level.
type Packing = (i64, &'static str, i32);

/// A change made to a tree.
type Change = fn(&mut atomos_modulekit::rootfs::Rootfs);

/// A breaker of the pack's key: what it changes, the tree and how it is
/// packed, and whether the tree moved and its files' bytes stayed.
type Breaker = (&'static str, Change, Packing, bool, bool);

/// How the build packs: dated [`DATED`], the salt of `gw`, level 15.
const PACKED: Packing = (DATED, "gw", 15);

/// `tree` packed or found in `cache` as `packing` says.
fn pack_of(
    cache: &crate::store::Cache,
    tree: &atomos_modulekit::rootfs::Rootfs,
    (dated, name, level): Packing,
) -> (crate::packing::Packed, crate::manifest::Was) {
    let mut unstored = Vec::new();
    let (packed, action) = super::kept::pack_kept(
        cache,
        (tree, &mut super::kept::Tree::default()),
        (
            dated,
            salt_of(name),
            &atomos_image::squashfs::Zstd::at(level),
        ),
        &mut unstored,
    )
    .expect("packed");
    assert!(unstored.is_empty(), "{unstored:?}");
    (packed, action.was)
}

/// `change` made to a finished tree, its caches made or found in `cache`
/// by `building`, then packed or found there as `packing` says, as the
/// build does them one after the other: what became of the caches, the
/// pack and what became of it.
fn tree_packed(
    cache: &crate::store::Cache,
    (change, packing): (Change, Packing),
    building: &crate::image_caches::tests::Building,
) -> (
    crate::manifest::Was,
    (crate::packing::Packed, crate::manifest::Was),
) {
    let mut tree = packable();
    change(&mut tree);
    let caches = caches_of(cache, &mut tree, DATED.unsigned_abs(), building);
    (caches.was, pack_of(cache, &tree, packing))
}

/// Verifies: REQ-BUILD-810. Technique: scenario -- one tree's caches made
/// and packed, both again, then with each part of the pack's key changed
/// alone: one byte of a packed file, one mode bit, the date, the salt of a
/// machine of another name, the compressor's level. Oracle:
/// docs/build/cache.md (what is found is what was made, held to its
/// digest): found, the pack is the one made and no block is compressed or
/// served; each part moved, the pack is made again into the pack a build
/// with no cache makes, and only it and what comes after it: the caches
/// are found where the tree is the same; a tree whose files' bytes are the
/// same served the blocks it packed before.
#[test]
fn a_pack_found_is_the_pack_made_and_each_part_of_its_key_misses() {
    use crate::image_caches::tests::Building;
    use crate::manifest::Was;
    let (_directory, cache) = kept_cache();
    let building = Building::default();
    let unchanged: Change = |_| {};
    let (caches, (made, was)) = tree_packed(&cache, (unchanged, PACKED), &building);
    assert_eq!((caches, was), (Was::Made, Was::Made));
    let before = cache.counted().blocks();
    assert!(before.compressed > 0, "{before:?}");
    let (caches, (found, was)) = tree_packed(&cache, (unchanged, PACKED), &building);
    assert_eq!((caches, was), (Was::Found, Was::Found));
    assert!(found == made, "the pack found is not the pack made");
    assert_eq!(cache.counted().blocks(), before, "no block compressed");
    let (dated, name, level) = PACKED;
    // Each breaker: what it changes, the tree and how it is packed, and
    // whether the tree moved (its caches made again) and its files' bytes
    // stayed (their blocks served).
    let breakers: [Breaker; 5] = [
        (
            "one byte of a packed file",
            |tree| {
                tree.write("/usr/sbin/ldconfig", b"a Program", 0o644)
                    .expect("written");
            },
            PACKED,
            true,
            false,
        ),
        (
            "one mode bit",
            |tree| {
                tree.write("/usr/sbin/ldconfig", b"a program", 0o645)
                    .expect("written");
            },
            PACKED,
            true,
            true,
        ),
        ("the date", unchanged, (dated + 1, name, level), false, true),
        ("the salt", unchanged, (dated, "desk", level), false, true),
        (
            "the compressor's level",
            unchanged,
            (dated, name, 3),
            false,
            false,
        ),
    ];
    for (what, change, packing, moved, same_bytes) in breakers {
        let served = cache.counted().blocks().served;
        let (caches, (packed, was)) = tree_packed(&cache, (change, packing), &building);
        let caches_were = if moved { Was::Made } else { Was::Found };
        assert_eq!((caches, was), (caches_were, Was::Made), "{what}");
        assert!(packed != made, "{what}: the pack made before");
        let (_, (cold, _)) = tree_packed(
            &crate::store::Cache::none(),
            (change, packing),
            &Building::default(),
        );
        assert!(
            packed == cold,
            "{what}: not the pack a build with no cache makes"
        );
        // The files' bytes packed before by the same compressor: their
        // blocks are served.
        assert!(
            !same_bytes || cache.counted().blocks().served > served,
            "{what}"
        );
    }
}

/// The key of a UKI's assembly of `kernel`, with `line` its command line,
/// the rest of its ingredients as one machine's.
fn assembly_key(kernel: &[u8], line: &[u8]) -> atomos_composition::key::Key {
    use atomos_cryptography::digest::content;
    atomos_composition::key::assembly(&atomos_composition::key::Assembly {
        assembler: crate::epoch::ASSEMBLY,
        stub: content(b"the stub"),
        kernel: content(kernel),
        initramfs: content(b"the initramfs"),
        sections: vec![
            (".osrel".to_owned(), content(b"IMAGE_ID=gw")),
            (".cmdline".to_owned(), content(line)),
        ],
    })
}

/// Verifies: REQ-BUILD-810. Technique: scenario -- a UKI's assembly laid
/// out, asked again, then with its kernel and then its command line
/// changed alone. Oracle: docs/build/cache.md (what is found is what was
/// made, held to its digest): found, it is the bytes laid out before and
/// nothing is laid out; each ingredient moved, it is laid out again, into
/// the bytes a build with no cache lays out.
#[test]
fn the_uki_s_assembly_of_another_kernel_or_line_is_laid_out_again() {
    use crate::manifest::Was;
    let (_directory, cache) = kept_cache();
    let laid = std::cell::Cell::new(0);
    let lay = |kernel: &[u8], line: &[u8]| {
        laid.set(laid.get() + 1);
        Ok::<_, crate::deliver::Error>([b"the UKI of ".as_slice(), kernel, b" and ", line].concat())
    };
    let assembled = |cache: &crate::store::Cache, (kernel, line): (&[u8], &[u8])| {
        let mut unstored = Vec::new();
        let (bytes, action) = super::kept::assembly_kept(
            cache,
            &assembly_key(kernel, line),
            || lay(kernel, line),
            &mut unstored,
        )
        .expect("laid out");
        assert!(unstored.is_empty(), "{unstored:?}");
        (bytes, action.was)
    };
    let machine: (&[u8], &[u8]) = (b"a kernel", b"root=verity");
    let (made, was) = assembled(&cache, machine);
    assert_eq!((was, laid.get()), (Was::Made, 1));
    let (found, was) = assembled(&cache, machine);
    assert_eq!((was, laid.get()), (Was::Found, 1), "nothing laid out");
    assert_eq!(found, made);
    for (what, moved) in [
        ("the kernel", (b"another kernel".as_slice(), machine.1)),
        ("the command line", (machine.0, b"root=another".as_slice())),
    ] {
        let (bytes, was) = assembled(&cache, moved);
        assert_eq!(was, Was::Made, "{what}");
        let (cold, _) = assembled(&crate::store::Cache::none(), moved);
        assert_eq!(
            bytes, cold,
            "{what}: not what a build with no cache lays out"
        );
        assert_ne!(bytes, made, "{what}");
    }
}

/// Verifies: REQ-BUILD-810. Technique: scenario -- two machines of one
/// image packed at once, each on a thread of its own, into one cache.
/// Oracle: decision 0275 point 6 (no key is built twice at once): one
/// makes it, the other finds it, and the packs are one.
#[test]
fn two_machines_of_one_image_at_once_pack_it_once() {
    use crate::image_caches::tests::finished;
    use crate::manifest::Was;
    let (_directory, cache) = kept_cache();
    let mut packed = std::thread::scope(|scope| {
        let machines: Vec<_> = (0..2)
            .map(|_| scope.spawn(|| pack_of(&cache, &finished(), PACKED)))
            .collect();
        machines
            .into_iter()
            .map(|machine| machine.join().expect("packed"))
            .collect::<Vec<_>>()
    });
    packed.sort_by_key(|(_, was)| *was == Was::Found);
    let was: Vec<Was> = packed.iter().map(|(_, was)| *was).collect();
    assert_eq!(was, [Was::Made, Was::Found]);
    assert!(packed[0].0 == packed[1].0, "the packs are one");
}

#[test]
fn the_verity_partition_is_made_again_byte_for_byte_from_the_system_and_its_line() {
    // Requirement: one rule for slot A's verity partition (setupinstall
    // review, finding 5) -- atomos Setup makes it again from the system
    // the kernel verified and the salt the UKI's line names, and writes
    // what the build wrote. Technique: example, two machines' names, as
    // the salt is the configuration's. Oracle: the writer over the image
    // and the salt `rooted` reads back from the line, as Setup calls it.
    for name in ["gw", "desk"] {
        let config = atomos_config::recommended::alone(&format!("{name}.atomos.yaml"), name, "")
            .expect("it reads");
        let image = vec![3; 5 * atomos_image::verity::BLOCK];
        let written =
            atomos_image::verity::write(&image, super::salt(&config)).expect("whole blocks");
        let (root, salt) = atomos_image::verity::rooted(&written.verity.cmdline())
            .expect("the line names the root and the salt");
        assert_eq!(root, written.verity.root);
        let again = atomos_image::verity::write(&image, salt).expect("whole blocks");
        assert!(
            again.partition == written.partition,
            "{name}: Setup's partition is not the build's"
        );
    }
}

/// Verifies: REQ-BOOT-212. Technique: boundary. Oracle: specification.
#[test]
fn a_workload_whose_units_declare_more_tasks_than_its_bound_is_refused() {
    // A machine of the recommended configuration, its image's least
    // memory what an empty boot image needs: its workload's own units
    // within the bound that machine's `MemTotal` gets build, one task
    // past it is refused, naming the unit and the finding -- as is the
    // higher bound of the installed memory, which the machine never
    // gets; a unit with no ceiling is never counted.
    use atomos_config::requirements::Tasking;
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let least = crate::manifest::needed(&config, b"").minimum.memory;
    let kept = atomos_config::memory::Shares::of(&config).kept();
    let own = atomos_config::requirements::own(&config);
    let total = atomos_config::requirements::mem_total(least);
    let bound = atomos_layer_memory::of(total, kept, own.within(total)).tasks;
    let installed = atomos_layer_memory::of(least, kept, own.within(least)).tasks;
    assert!(installed > bound, "{installed} against {bound}");
    let units = |most: u64| {
        [
            Tasking {
                unit: "a.service".to_owned(),
                most: Some(most),
            },
            Tasking {
                unit: "web.service".to_owned(),
                most: None,
            },
        ]
    };
    super::within_the_workload_s_tasks(&config, "gw.atomos.yaml", &units(bound), b"")
        .expect("within its bound");
    super::within_the_workload_s_tasks(&config, "gw.atomos.yaml", &units(installed), b"")
        .expect_err("beyond the bound the machine gets");
    let refused =
        super::within_the_workload_s_tasks(&config, "gw.atomos.yaml", &units(bound + 1), b"")
            .expect_err("beyond its bound");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("The workload's units declare more tasks than its bound holds")
            && said.contains("a.service"),
        "{said}"
    );
}

/// Verifies: REQ-BOOT-215. Technique: partition. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_unit_whose_ceiling_is_below_its_start_is_refused() {
    // A machine of the recommended configuration: a tree whose unit's
    // start fits builds; at a ceiling of one, the start that also holds
    // the helper for its state directory is refused, naming the unit
    // and the finding.
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    // The unit laid as its package lays it.
    let tree = |ceiling: u32| {
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        rootfs
            .undergo(
                &[],
                vec![(
                    "usr/lib/systemd/system/bluetooth.service".to_owned(),
                    atomos_modulekit::rootfs::Entry::file(
                        format!("[Service]\nStateDirectory=bluetooth\nTasksMax={ceiling}\n"),
                        0o644,
                    ),
                )],
            )
            .expect("a unit's path");
        rootfs
    };
    super::starts_within_their_tasks(&config, "gw.atomos.yaml", &tree(2)).expect("its start fits");
    let refused = super::starts_within_their_tasks(&config, "gw.atomos.yaml", &tree(1))
        .expect_err("below its start");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("A unit's task ceiling is below what its start holds")
            && said.contains("bluetooth.service holds 1 at most and its start 2"),
        "{said}"
    );
}

/// What the build's refusals of packages are tested on, one shape for
/// every such test: an index's rows, installed packages, a plan of one
/// step and what the resolver chooses for it.
pub(in crate::build) mod fixtures {
    use atomos_modulekit::packages::Chosen;
    use atomos_modulekit::step::Step;

    use crate::index::Catalogue;
    use crate::keys::Key;
    use crate::manifest::Package;
    use crate::plan::{Plan, Planned};
    use crate::resolve::Universe;

    /// A row of an index's table: the package at version 1, its source and
    /// what it depends on.
    pub(in crate::build) fn row(name: &str, source: &str, depends: &str) -> String {
        format!(
            "{name}\t1\tamd64\t{:064x}\tpool/x/{name}_1_amd64.deb\t10\t10\t\t{depends}\t\tno\t\
             optional\t{source}\t\t\n",
            name.len()
        )
    }

    /// The package `name` as the finished tree's inventory has it, at the
    /// version [`row`] writes.
    pub(in crate::build) fn package(name: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: None,
            path: None,
            built_from: None,
            source: None,
            built_using: Vec::new(),
            static_built_using: Vec::new(),
        }
    }

    /// A plan of one step, `module`'s, that installs `names`.
    pub(in crate::build) fn plan(module: &'static str, names: &[&str]) -> Plan {
        let module = atomos_modulekit::module::ModuleId::new(module);
        let mut step = Step::new(module, "a step", atomos_modulekit::limit::Limit::minutes(1));
        step.installs = names.iter().map(|name| (*name).to_owned()).collect();
        Plan {
            steps: vec![Planned {
                step,
                module,
                key: Key::root(),
                own: Key::root(),
                installs: true,
            }],
        }
    }

    /// What the steps of `plan` would install from `catalogue`, as the build
    /// asks the resolver once for every refusal.
    pub(in crate::build) fn planned(plan: &Plan, catalogue: &Catalogue) -> Vec<(Chosen, usize)> {
        crate::supply::planned(plan, (catalogue, &Universe::of(catalogue))).expect("read")
    }
}

// Requirement Q-635 Q2: a raced mirror is timed by the release file it
// was raced on, the same each build; the race's verified answer is
// taken, not asked again; a package it tampered with or lost names it;
// a build that passed it over says so and races again at the next.
// Technique: state transitions of one build's reach (chosen, timed,
// passed over, said); oracle: decision 0357 section 3.
#[test]
fn a_raced_mirror_is_timed_by_its_race_s_file_and_said_raced_again_where_passed_over() {
    use crate::mirror::race::{Chosen, How};
    let raced = "http://ftp.fr.debian.org/debian";
    let reach = super::reach::Reach::chosen(Some(Chosen {
        mirrors: crate::mirror::Mirrors::network().raced("debian", raced),
        how: How::Raced {
            candidates: 2,
            took: std::time::Duration::ZERO,
            compared: true,
        },
        on: Some("dists/trixie-updates/InRelease".to_owned()),
        answer: Some(b"verified by the race".to_vec()),
    }));
    let release = format!("{raced}/dists/trixie-updates/InRelease");
    assert_eq!(reach.release.as_deref(), Some(release.as_str()));
    let files = |_: &str| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(Vec::new()) };
    let timed = reach.timed(&files);
    assert_eq!(
        timed(&release).expect("taken"),
        b"verified by the race",
        "the race's answer, not asked again"
    );
    assert!(
        reach.took.lock().expect("its time").is_none(),
        "nothing fetched"
    );
    assert!(timed(&format!("{raced}/dists/trixie/InRelease")).is_ok());
    assert!(
        reach.took.lock().expect("its time").is_none(),
        "another file: untimed"
    );
    assert_eq!(timed(&release).expect("fetched"), b"", "asked once taken");
    assert!(
        reach.took.lock().expect("its time").is_some(),
        "its race's file: timed"
    );
    let passed = reach.mirrors_among(vec![
        atomos_oci::fetch::PassedOver {
            place: format!("{raced}/pool/main/b/busybox/busybox_1_amd64.deb"),
            why: "its SHA-256 is 00, not 11".to_owned(),
        },
        atomos_oci::fetch::PassedOver {
            place: "https://downloads.example/tool.tar.gz".to_owned(),
            why: "answered 404".to_owned(),
        },
    ]);
    assert_eq!(passed.len(), 1, "the mirror's place alone: {passed:?}");
    let cache = crate::store::Cache::none();
    assert_eq!(
        reach.said(&cache, true, &passed),
        Some(format!(
            "{raced}, the first of 2 candidates whose answer held, in 0.00 s; {raced} gave \
             this build no answer it took: the next build races again"
        ))
    );
    assert_eq!(
        reach.said(&cache, false, &passed),
        None,
        "nothing installed"
    );
    assert_eq!(
        reach.behind(&crate::upstream::Asked::Nothing),
        None,
        "a raced mirror is held to Debian's network"
    );
}

/// A release file at `path`, signed at `date` seconds since the epoch.
fn release(path: &str, date: u64) -> crate::upstream::ReleaseFile {
    crate::upstream::ReleaseFile {
        path: path.to_owned(),
        date,
        indexes: Vec::new(),
        snapshot: None,
    }
}

/// Verifies: REQ-PERM-192. Technique: partition -- a sandbox whose
/// programs left nothing, and one whose left two. Oracle: the
/// catalogue's `command-left-a-process`, one finding for each process,
/// saying what the sandbox said.
#[test]
fn each_process_a_program_left_running_is_one_finding() {
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};

    struct Leaving(Vec<String>);
    impl Sandbox for Leaving {
        fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
            Ok(())
        }
        fn left_running(&self) -> Vec<String> {
            self.0.clone()
        }
    }

    assert_eq!(super::left_running(&Leaving(Vec::new())).len(), 0);
    let said = [
        "/usr/bin/dpkg left gpg-agent --daemon running, which ended with it",
        "/usr/bin/dpkg left [kworker] running, which ended with it",
    ];
    let raised = super::left_running(&Leaving(said.map(str::to_owned).to_vec()));
    assert_eq!(
        raised
            .iter()
            .map(|warning| (warning.entry.id, warning.text.as_str()))
            .collect::<Vec<_>>(),
        said.map(|text| ("command-left-a-process", text))
    );
    // A sandbox that runs nothing leaves nothing.
    assert_eq!(
        super::left_running(&atomos_modulekit::sandbox::Refusing).len(),
        0
    );
}

/// Verifies: REQ-PERM-192. Technique: partition -- a build that said
/// another finding and processes its programs left, as
/// many as one run and another may see. Oracle: the record keeps the
/// first alone, so two builds of one configuration that saw a different
/// number of ending processes record alike.
#[test]
fn what_programs_left_running_is_said_and_never_recorded() {
    use atomos_config::warnings::{self, Said, Warning};
    let said = |warning| Said {
        warning,
        because: None,
        lapsed: None,
    };
    let configured = Warning::new(&warnings::WRITE_FINISHED, "a write finished");
    let left = |seen: usize| {
        (0..seen)
            .map(|at| {
                said(Warning::new(
                    &warnings::COMMAND_LEFT_A_PROCESS,
                    format!("/usr/bin/dpkg left cat {at} running, which ended with it"),
                ))
            })
            .collect::<Vec<_>>()
    };
    let one: Vec<Said> = std::iter::once(said(configured.clone()))
        .chain(left(2))
        .collect();
    let other: Vec<Said> = std::iter::once(said(configured)).chain(left(1)).collect();
    let recorded = super::recorded_warnings(&one);
    assert_eq!(
        recorded
            .iter()
            .map(|warning| warning.id)
            .collect::<Vec<_>>(),
        ["write-finished"]
    );
    assert_eq!(recorded, super::recorded_warnings(&other));
}

/// Verifies: REQ-CONFIG-194. Technique: partition -- a held finding, and
/// one of the same kind said without holding the build. Oracle: the
/// coordinator's ruling of 2026-12-28 -- the record says which held nothing,
/// and writes the word for that one alone.
#[test]
fn a_finding_said_without_holding_the_build_is_recorded_so() {
    use atomos_config::warnings::{self, Said, Warning};
    let said = |warning| Said {
        warning,
        because: None,
        lapsed: None,
    };
    let recorded = super::recorded_warnings(&[
        said(Warning::held(
            &warnings::UNBUILT_TPM_STAGING,
            "vault: unlock: tpm",
            "held",
        )),
        said(Warning::said_alone(
            &warnings::UNBUILT_TPM_STAGING,
            "said alone",
        )),
    ]);
    assert_eq!(
        recorded
            .iter()
            .map(|warning| warning.said_alone)
            .collect::<Vec<_>>(),
        [false, true]
    );
    let written = atomos_json::to_string(&recorded).expect("written");
    assert_eq!(
        written.matches("\"said_alone\":true").count(),
        1,
        "{written}"
    );
    assert!(!written.contains("\"said_alone\":false"), "{written}");
}

#[test]
fn the_version_is_the_newest_moment_of_the_inputs_the_lock_holds() {
    // Q-325, amended 2026-12-23: the newest date among the release
    // files of the archive's state -- the security suite's here, signed
    // after the release's own -- to the minute; the same for every build
    // of that state, whenever it runs.
    let releases = vec![
        release("debian/dists/trixie/InRelease", 1_796_000_000),
        release(
            "debian-security/dists/trixie-security/InRelease",
            1_796_774_459,
        ),
    ];
    for upstream in [
        super::Asked::Answered {
            source: "the archive".to_owned(),
            state: [1; 32],
            releases: releases.clone(),
        },
        super::Asked::Recorded {
            source: "the record".to_owned(),
            state: [1; 32],
            releases: releases.clone(),
        },
        super::Asked::Remembered {
            source: "the archive".to_owned(),
            state: [1; 32],
            releases: releases.clone(),
            since: std::time::UNIX_EPOCH,
            why: "offline".to_owned(),
        },
    ] {
        // 1_796_774_459 s is 2026-12-09 00:00:59 UTC: its minute.
        assert_eq!(
            super::versioned(None, &upstream).expect("a version"),
            "20261209t0000z"
        );
        // A version asked for is the version, whatever the inputs.
        assert_eq!(
            super::versioned(Some("20261214t0517z"), &upstream).expect("asked"),
            "20261214t0517z"
        );
    }
}

#[test]
fn an_image_whose_inputs_have_no_moment_and_no_version_asked_is_refused() {
    for upstream in [
        super::Asked::Nothing,
        super::Asked::Unknown {
            source: "the archive".to_owned(),
            why: "offline".to_owned(),
        },
    ] {
        let refused = super::versioned(None, &upstream).expect_err("no version");
        assert!(
            matches!(refused, super::Error::Unversioned),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(
            super::versioned(Some("20261214t0517z"), &upstream).expect("asked"),
            "20261214t0517z"
        );
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_root_is_stamped_with_its_version_and_what_it_declares_or_said_refused() {
    let mut config =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("a configuration");
    config.published = Some(atomos_config::schema::update::Published {
        project: "office".to_owned(),
        at: atomos_config::error::Location { line: 1, column: 1 },
        administrators: Vec::new(),
        brake: atomos_brake::limits::Limits::default(),
        entries: atomos_brake::kept::Kept::default(),
    });
    let declared = config.declaration().expect("published").release_line();
    let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
    rootfs
        .write("/usr/lib/os-release", b"ID=debian\n", 0o644)
        .expect("written");
    let stamped = super::stamped(
        &config,
        (Some("20261214t0517z"), &super::Asked::Nothing),
        &mut rootfs,
    )
    .expect("stamped");
    assert_eq!(stamped, "20261214t0517z");
    // A version asked for in another spelling: refused, and the root
    // keeps the version stamped before.
    let refused = super::stamped(
        &config,
        (Some("20261214T0517Z"), &super::Asked::Nothing),
        &mut rootfs,
    )
    .expect_err("no version");
    assert!(
        matches!(&refused, super::Error::Misversioned(asked) if asked == "20261214T0517Z")
            && refused.to_string().contains("20261209t0130z"),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(
        String::from_utf8_lossy(rootfs.read("/usr/lib/os-release").expect("there")),
        format!("ID=debian\nIMAGE_VERSION=20261214t0517z\n{declared}\n")
    );
    // No moment and none asked: refused before the root is touched.
    let refused = super::stamped(&config, (None, &super::Asked::Nothing), &mut rootfs)
        .expect_err("no version");
    assert!(
        matches!(refused, super::Error::Unversioned),
        "{}",
        atomos_error::said(&refused)
    );
    // A root that cannot take the file: said, the build stopped.
    // A file where `/usr/lib` is, as no module could write one: laid as
    // a package would lay it.
    let mut blocked = atomos_modulekit::rootfs::Rootfs::new();
    blocked
        .undergo(
            &[],
            vec![(
                "usr/lib".to_owned(),
                atomos_modulekit::rootfs::Entry::file(b"a file".to_vec(), 0o644),
            )],
        )
        .expect("written");
    let refused = super::stamped(
        &config,
        (Some("20261214t0517z"), &super::Asked::Nothing),
        &mut blocked,
    )
    .expect_err("refused");
    assert!(
        matches!(refused, super::Error::Stated(_)),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn the_signer_s_certificate_is_laid_in_the_root_or_the_build_stops_saying_so() {
    // Roadmap M8.51: the root names the certificate of the key the UKI is
    // signed with, where the running system reads it. Technique:
    // partition -- a root that takes it, one that cannot, a signer that
    // holds no db key. Oracle: the signer's own certificate.
    let keys = atomos_build_signer::Keys::of_a_test_run().expect("a test run's keys");
    let signer = crate::signing::Signing::new(keys.on_a_thread().expect("a signer"));
    let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
    super::signers_laid(&mut rootfs, &signer).expect("laid");
    assert_eq!(
        rootfs
            .read(atomos_image::admission::SIGNERS)
            .expect("there"),
        signer.db().expect("its certificate").pem().as_bytes()
    );
    // A signer that holds no db key: the build stops, saying what it said.
    let keyless = atomos_build_signer::Keys::new(
        Err("no db key in the keys directory".to_owned()),
        Err("no PCR policy key".to_owned()),
    );
    let keyless = crate::signing::Signing::new(keyless.on_a_thread().expect("a signer"));
    let refused = super::signers_laid(&mut atomos_modulekit::rootfs::Rootfs::new(), &keyless)
        .expect_err("refused");
    assert!(
        matches!(
            &refused,
            super::Error::Signing(crate::signing::Error::Refused { why, .. })
                if why == "no db key in the keys directory"
        ),
        "{}",
        atomos_error::said(&refused)
    );
    // A file where `/usr/lib` is, as no module could write one: laid as
    // a package would lay it.
    let mut blocked = atomos_modulekit::rootfs::Rootfs::new();
    blocked
        .undergo(
            &[],
            vec![(
                "usr/lib".to_owned(),
                atomos_modulekit::rootfs::Entry::file(b"a file".to_vec(), 0o644),
            )],
        )
        .expect("written");
    let refused = super::signers_laid(&mut blocked, &signer).expect_err("refused");
    assert!(
        matches!(refused, super::Error::Signers(_)),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Verifies: REQ-RESOURCE-74, REQ-RESOURCE-77. Technique: state transition
/// -- a build whose run took a file of atomos's over, its configuration
/// unanswering, then answering it. Oracle: specification (CD-F1 (a): a
/// stand-down of atomos's component is held until acknowledged; CD-F4 (a):
/// the acknowledgement binds the digest of the facts; decision 0276,
/// Consequences: the record keeps the conflict) -- through the build's own
/// warnings ([`super::warned`]) and record ([`super::the_record`]): held,
/// then answered, and the record keeps the conflict and the finding with
/// the digest its acknowledgement binds.
#[test]
fn a_take_over_the_run_saw_holds_the_build_until_acknowledged_and_is_recorded() {
    use atomos_catalogue::Known;
    use atomos_config::warnings;
    use atomos_modulekit::registry::{Derived, Registry};
    use atomos_modulekit::rootfs::Rootfs;

    let report = crate::run::Report {
        taken_over: vec![atomos_config::conflicts::TakenOver {
            path: atomos_objects::NormalPath::read("/etc/issue")
                .unwrap_or_else(|refused| panic!("{}", refused.why)),
            writer: "identity".to_owned(),
            by: None,
        }],
        ..crate::run::Report::default()
    };
    let registry = Registry::new(Vec::new(), |_| Derived::new([1; 32], false)).expect("registers");
    let plan = crate::plan::Plan { steps: Vec::new() };
    let reach = super::reach::Reach::chosen(None);
    let upstream = crate::upstream::Asked::Nothing;
    let said_of = |config: &atomos_config::schema::Config| {
        let warned = super::warned(
            (&config.clone().into(), &registry),
            (&upstream, &[], &reach),
            (None, None, Vec::new()),
            None,
            (&plan, &report, &Rootfs::new()),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        warnings::said(config, warned, Some(Known::Tree))
    };
    let unanswered =
        atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let raised = said_of(&unanswered);
    let held: Vec<&warnings::Said> = raised.iter().filter(|said| warnings::stops(said)).collect();
    assert_eq!(held.len(), 1, "{raised:?}");
    assert_eq!(
        (held[0].warning.id(), held[0].warning.subject.as_deref()),
        ("conflict-displacement", Some("path:/etc/issue"))
    );
    let digest = held[0]
        .warning
        .digest()
        .unwrap_or_else(|| panic!("a held finding has facts"));
    let answered = atomos_config::recommended::alone(
        "gw.atomos.yaml",
        "gw",
        &format!(
            "acknowledge:\n  - warning: conflict-displacement\n    subject: path:/etc/issue\n    \
             digest: {digest}\n    because: the login banner is the organisation's own\n"
        ),
    )
    .expect("it reads");
    let said = said_of(&answered);
    assert!(said.iter().all(|said| !warnings::stops(said)), "{said:?}");
    // What the record keeps of them: the conflict, and the finding with
    // the digest its acknowledgement binds -- the two parts of the record
    // ([`super::the_record`]) that hold them.
    let conflicts = atomos_config::conflicts::recorded(&answered, &report.taken_over);
    let recorded = super::recorded_warnings(&said);
    let kept: Vec<(&str, &str, &str)> = conflicts
        .conflicts
        .iter()
        .map(|conflict| {
            (
                conflict.outcome,
                conflict.finding,
                conflict.subject.as_str(),
            )
        })
        .collect();
    assert_eq!(
        kept,
        vec![("displacement", "conflict-displacement", "path:/etc/issue")]
    );
    let finding = recorded
        .iter()
        .find(|warning| warning.id == "conflict-displacement")
        .unwrap_or_else(|| panic!("the finding is recorded: {recorded:?}"));
    assert_eq!(finding.subject.as_deref(), Some("path:/etc/issue"));
    assert_eq!(finding.digest.as_deref(), Some(digest.as_str()));
}

#[test]
fn the_log_says_how_many_steps_ran_how_many_came_from_the_cache_and_how_long() {
    use std::time::Duration;

    let report = crate::run::Report {
        ran: vec!["one".to_owned(), "two".to_owned()],
        reused: vec!["three".to_owned()],
        ..crate::run::Report::default()
    };
    assert_eq!(
        super::steps_said(&report, Duration::from_millis(1500)),
        "the steps: 2 ran, 1 from the cache, in 1.5s"
    );
}

/// Requirement: the accounts check reads the base from the report of the
/// step that laid it, and a build no step of which laid one is refused,
/// never taken for one laid from Debian (the review of recipeaccounts,
/// finding 3). Technique: equivalence classes, a base noted and none.
/// Oracle: the note itself; the refusal said.
#[test]
fn the_accounts_are_held_to_the_base_the_step_that_laid_it_noted() {
    use atomos_modulekit::base::Laid;

    let report = crate::run::Report {
        base: Some(Laid::Debian),
        ..crate::run::Report::default()
    };
    assert_eq!(super::based(&report).ok(), Some(&Laid::Debian));
    let none = crate::run::Report::default();
    let unbased = super::based(&none).map_err(|error| atomos_error::said(&error));
    assert_eq!(
        unbased,
        Err(
            "no step of the build laid the image's base, so nothing says which accounts and \
             groups it fixes: the `apt` module's root step lays one from Debian's packages"
                .to_owned()
        )
    );
}

mod allowances {
    //! What each step that installs may take besides its limit, the
    //! root's packages counted on the first (Q-375).

    use std::sync::Mutex;
    use std::time::Duration;

    use atomos_modulekit::limit::Limit;
    use atomos_modulekit::module::ModuleId;
    use atomos_modulekit::step::Step;

    use crate::index::Catalogue;
    use crate::keys::Key;
    use crate::plan::{Plan, Planned};
    use crate::progress::Progress;

    /// Whoever watches, keeping what each stage was allowed.
    #[derive(Default)]
    struct Allowing(Mutex<Vec<(usize, Duration)>>);

    impl Progress for Allowing {
        fn allows(&self, stage: usize, more: Duration) {
            self.0
                .lock()
                .expect("held by nobody else")
                .push((stage, more));
        }
    }

    /// A step of `module`, which installs `names`, and whose module can.
    fn planned(module: &'static str, installs: bool, names: &[&str]) -> Planned {
        let id = ModuleId::new(module);
        Planned {
            step: Step::new(id, module, Limit::minutes(2)).installs(names.to_vec()),
            module: id,
            key: Key::root(),
            own: Key::root(),
            installs,
        }
    }

    #[test]
    fn the_root_s_packages_are_allowed_on_the_first_step_that_installs() {
        // The root's zlib1g and base-files, and vim: 3 MiB, 2 MiB and 1
        // MiB unpacked.
        let catalogue = Catalogue::of(
            "zlib1g\t1:1.3-2\tamd64\taa\tpool/z.deb\t1000\t3072\t\t\t\tno\t\t\t\t\n\
             base-files\t13.8\tamd64\tbb\tpool/b.deb\t1000\t2048\t\t\t\tno\t\t\t\t\n\
             vim\t2:9.1\tamd64\tcc\tpool/v.deb\t1000\t1024\t\t\t\tno\t\t\t\t\n",
            "http://archive/debian",
            Some(crate::index::Component::Main),
        )
        .expect("a kept table");
        let root = ["zlib1g".to_owned(), "base-files".to_owned()];

        let plan = Plan {
            steps: vec![
                planned("hostname", false, &[]),
                planned("apt", true, &[]),
                planned("packages", true, &["vim"]),
            ],
        };
        let progress = Allowing::default();
        super::super::allowed(&plan, (&catalogue, &root), &progress, 10).expect("read");
        let unpacking = |installed| {
            crate::watchdog::allowance(crate::index::Weight {
                packages: 1,
                installed,
            })
        };
        assert_eq!(
            progress.0.into_inner().expect("held by nobody else"),
            [(11, unpacking(5 << 10)), (12, unpacking(1 << 10))],
            "the root what it unpacks, and the install its own; nothing for a step that \
             installs nothing"
        );
    }

    /// Verifies: Q-308. Technique: boundary (the machine, a byte each side), partition (installs, not; the root's, a step's own). Oracle: specification (dpkg-gencontrol(1)'s Installed-Size, the sum of memory and swap).
    /// A room per step, worked out as the timeouts are, the memory and
    /// swap it needs checked: a step's room grows by a page and a file
    /// for each kibibyte its packages unpack to, the root's on the first
    /// that installs; a step without one stays without; and the largest
    /// room of the steps that run is held to the machine.
    #[test]
    fn a_step_s_room_grows_by_what_it_installs_and_the_largest_that_runs_fits_the_machine() {
        use atomos_modulekit::room::Room;

        use crate::sandbox::room::Machine;

        // The root's zlib1g and base-files unpack to 100 KiB and 50, vim
        // to 1,000.
        let catalogue = Catalogue::of(
            "zlib1g\t1:1.3-2\tamd64\taa\tpool/z.deb\t1\t100\t\t\t\tno\t\t\t\t\n\
             base-files\t13.8\tamd64\tbb\tpool/b.deb\t1\t50\t\t\t\tno\t\t\t\t\n\
             vim\t2:9.1\tamd64\tcc\tpool/v.deb\t1\t1000\t\t\t\tno\t\t\t\t\n",
            "http://archive/debian",
            Some(crate::index::Component::Main),
        )
        .expect("a kept table");
        let laying = ["zlib1g".to_owned(), "base-files".to_owned()];
        let room = Room::mebibytes(8, 16);
        let roomed = |module, names: &[&str]| {
            let mut planned = planned(module, true, names);
            planned.step = planned.step.bounded(room);
            planned
        };
        let mut plan = Plan {
            steps: vec![
                planned("hostname", false, &[]),
                roomed("apt", &[]),
                roomed("packages", &["vim"]),
            ],
        };
        let weights =
            super::super::allowed(&plan, (&catalogue, &laying), &crate::progress::Silent, 0)
                .expect("read");
        super::super::grown(&mut plan, &weights);
        let page = u64::try_from(atomos_syscall_process::memory::page_size().expect("a page size"))
            .expect("a page size");
        let rooms: Vec<Option<Room>> = plan.steps.iter().map(|planned| planned.step.room).collect();
        let (laid, vim) = (room.and((150 * page, 150)), room.and((1000 * page, 1000)));
        assert_eq!(rooms, [None, Some(laid), Some(vim)]);

        let machine = |bytes| Machine {
            memory: bytes / 2,
            swap: bytes - bytes / 2,
        };
        assert_eq!(
            super::super::held_by(machine(vim.bytes()), &plan, 0).ok(),
            Some(())
        );
        let short =
            super::super::held_by(machine(vim.bytes() - 1), &plan, 0).expect_err("a byte short");
        assert!(
            atomos_error::said(&short).contains("which this machine cannot hold"),
            "{}",
            atomos_error::said(&short)
        );
        assert_eq!(
            super::super::held_by(machine(laid.bytes()), &plan, 2)
                .err()
                .map(|error| atomos_error::said(&error).contains(&vim.to_string())),
            Some(true),
            "the step that runs, and is the largest, is named"
        );
        assert_eq!(
            super::super::held_by(machine(0), &plan, 3).ok(),
            Some(()),
            "a plan whose every step is kept runs nothing, and needs no room"
        );
    }
}

mod programs {
    //! The programs of atomos's own the configuration's modules run, each
    //! laid where the table of programs places it, with its module's
    //! mode -- and the build handed one when, and only when, a module
    //! runs it.

    use atomos_config::schema::Config;
    use atomos_modulekit::module::{Module, Runs};
    use atomos_modulekit::registry::Registry;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_programs::POOLS;

    use crate::build::{Error, deliver, programs_laid};

    const POOLED: &str = "pools:\n  - name: data\n    disks: 1\n    \
                          datasets:\n      - name: srv\n        \
                          path: /srv\n";

    /// A module that runs `atomos-pools` for a machine with a pool, root's
    /// alone, and does nothing else.
    const ROOT_S_ALONE: &[Runs] = &[Runs {
        program: &POOLS,
        mode: 0o700,
    }];

    /// `atomos-pools` as an undumpable program would be, run by a module
    /// that gives it the mode every person may run: the one the
    /// compositor's is, should a module ever run it.
    const UNDUMPABLE: atomos_programs::Program = atomos_programs::Program {
        undumpable: true,
        ..POOLS
    };

    /// The module with what it runs: [`ROOT_S_ALONE`], or one of its own.
    struct Pooling(&'static [Runs]);

    impl Module for Pooling {
        fn id(&self) -> atomos_modulekit::module::ModuleId {
            atomos_modulekit::module::ModuleId::new("pooling")
        }

        fn programs(&self) -> &'static [Runs] {
            self.0
        }

        fn runs(&self, config: &Config, _: &atomos_programs::Program) -> bool {
            config.is_persistent()
        }
    }

    /// A program that needs nothing to start, as far as anything asks: a
    /// program for x86-64 linked statically, as the one writer of a
    /// test's ELF files makes one.
    fn program() -> Vec<u8> {
        atomos_testkit::elf::Builder::new()
            .statically_linked()
            .bytes()
    }

    /// The machine `gw` of `source`, with the programs `handed` laid into
    /// `rootfs`.
    fn laid(source: &str, handed: &[(&str, &[u8])], rootfs: Rootfs) -> Result<Rootfs, Error> {
        laid_by(ROOT_S_ALONE, source, handed, rootfs)
    }

    /// [`laid`], by a module that runs `runs`.
    fn laid_by(
        runs: &'static [Runs],
        source: &str,
        handed: &[(&str, &[u8])],
        mut rootfs: Rootfs,
    ) -> Result<Rootfs, Error> {
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", source).expect("it reads");
        let registry = Registry::new(vec![Box::new(Pooling(runs))], |_| {
            atomos_modulekit::registry::Derived::new([1; 32], false)
        })
        .expect("one module");
        let handed: deliver::Programs = handed
            .iter()
            .map(|(name, bytes)| ((*name).to_owned(), bytes.to_vec()))
            .collect();
        programs_laid(&config, &registry, &mut rootfs, &handed).map(|()| rootfs)
    }

    #[test]
    fn a_program_a_module_runs_is_laid_where_the_table_places_it_with_its_mode() {
        // Requirement: every program a module runs is in the image at
        // its role's path, with its module's mode. Technique: a module
        // that runs atomos-pools for a machine with a pool. Oracle: the
        // table's path and the module's mode.
        let program = program();
        let rootfs = laid(POOLED, &[(POOLS.name, &program)], Rootfs::new()).expect("laid");
        assert_eq!(rootfs.read(POOLS.path), Some(&program[..]));
        assert_eq!(
            rootfs
                .entries()
                .get(&POOLS.path[1..])
                .map(|entry| entry.mode),
            Some(0o700)
        );
        // A machine without a pool, handed nothing: nothing to lay.
        assert_eq!(
            laid("", &[], Rootfs::new()).expect("laid").entries().len(),
            0
        );
    }

    #[test]
    fn an_undumpable_program_a_module_runs_is_laid_unreadable_to_those_who_run_it() {
        // Requirement: an undumpable program is laid executable and not
        // readable by those who run it, whichever writer lays it
        // (decision 0365): a module's mode cannot give back the bits the
        // program's own withholds. Technique: equivalence classes -- an
        // undumpable program its module gives 0755; a dumpable one at
        // root's alone, 0700, which the program's mode leaves as it is.
        // Oracle: the mode laid, owned by root.
        const EVERYONE_S: &[Runs] = &[Runs {
            program: &UNDUMPABLE,
            mode: 0o755,
        }];
        let program = program();
        let rootfs =
            laid_by(EVERYONE_S, POOLED, &[(POOLS.name, &program)], Rootfs::new()).expect("laid");
        assert_eq!(
            rootfs
                .entries()
                .get(&POOLS.path[1..])
                .map(|entry| (entry.mode, entry.owner)),
            Some((0o711, atomos_modulekit::rootfs::Owner::ROOT))
        );
        let rootfs = laid(POOLED, &[(POOLS.name, &program)], Rootfs::new()).expect("laid");
        assert_eq!(
            rootfs
                .entries()
                .get(&POOLS.path[1..])
                .map(|entry| entry.mode),
            Some(0o700)
        );
    }

    #[test]
    fn a_build_handed_the_wrong_programs_is_refused_naming_the_program() {
        // Requirement: the build is handed exactly the programs the
        // modules run. Technique: equivalence classes -- one missing,
        // one more. Oracle: the error and what it says.
        let missing = laid(POOLED, &[], Rootfs::new()).expect_err("none handed");
        assert!(
            matches!(&missing, Error::Program(name, true) if name == POOLS.name),
            "{missing:?}"
        );
        assert_eq!(
            missing.to_string(),
            "the configuration runs atomos-pools, and the build was handed none"
        );
        let more = laid("", &[(POOLS.name, &program())], Rootfs::new()).expect_err("one more");
        assert!(
            matches!(&more, Error::Program(name, false) if name == POOLS.name),
            "{more:?}"
        );
        assert_eq!(
            more.to_string(),
            "the configuration runs no atomos-pools, and the build was handed one"
        );
    }

    #[test]
    fn a_program_the_image_cannot_take_is_refused_before_the_machine_starts() {
        // Requirement: a program the image cannot run, or cannot hold
        // where it goes, stops the build. Technique: bytes that are no
        // program; a directory in the program's place. Oracle: the error.
        assert!(matches!(
            laid(POOLED, &[(POOLS.name, b"no program")], Rootfs::new()),
            Err(Error::Deliver(_))
        ));
        let mut occupied = Rootfs::new();
        occupied
            .directory(POOLS.path, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("a directory");
        let refused = laid(POOLED, &[(POOLS.name, &program())], occupied).expect_err("occupied");
        assert!(matches!(refused, Error::ProgramLaid(_, _)), "{refused:?}");
        assert!(
            refused
                .to_string()
                .starts_with("putting atomos-pools into the image: "),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// A component of the Management Plane of the test's own: a service
    /// its crate declares the plane's.
    const PLANE_PART: atomos_programs::Program = atomos_programs::Program {
        name: "atomos-plane-part",
        package: "atomos-plane-part",
        role: atomos_programs::Role::Service,
        path: "/usr/lib/atomos/atomos-plane-part",
        identifier: None,
        data: &[],
        desktop: false,
        set: None,
        needs: &[],
        recommends: &[],
        command: None,
        packages: &[],
        opens: &[],
        reach: atomos_programs::Reach::Carried,
        preview: None,
        plane: true,
        profile: "release",
        undumpable: false,
        opens_beneath: false,
        session: None,
        acts: &[],
        changes: &[],
    };

    /// A module that runs [`PLANE_PART`] on every machine: the breaker
    /// of a plane's module, which runs it on the plane's machine alone.
    struct Planing;

    impl Module for Planing {
        fn id(&self) -> atomos_modulekit::module::ModuleId {
            atomos_modulekit::module::ModuleId::new("planing")
        }

        fn programs(&self) -> &'static [Runs] {
            &[Runs {
                program: &PLANE_PART,
                mode: 0o755,
            }]
        }

        fn runs(&self, _: &Config, _: &atomos_programs::Program) -> bool {
            true
        }
    }

    /// Verifies: REQ-PLANE-29.
    ///
    /// Requirement: a component of the Management Plane is laid on the
    /// plane's machine alone -- a consumer of a managed project, and a
    /// machine of an image project, which has no plane, are refused it,
    /// the build stopped before anything is packed (Q-511, roadmap
    /// M9.61, `plane:consumers-lean`). Technique: equivalence
    /// partitioning over what the machine is to the plane, each of
    /// `atomos_config::project::plane::Management`'s three values; the
    /// breaker the row names, a plane program added to a consumer.
    /// Oracle: Q-511 and project-core §4.4 -- a consumer carries no
    /// plane binary.
    #[test]
    fn a_plane_program_is_laid_on_the_plane_s_machine_alone() {
        use atomos_config::project::plane::{Management, Unmanaged};
        let registry = Registry::new(vec![Box::new(Planing)], |_| {
            atomos_modulekit::registry::Derived::new([1; 32], false)
        })
        .expect("one module");
        let handed: deliver::Programs = [(PLANE_PART.name.to_owned(), program())]
            .into_iter()
            .collect();
        let mut config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        for (management, machine) in [
            (
                Management::Consumer {
                    plane: "router".to_owned(),
                },
                "a consumer of the plane another machine runs",
            ),
            (
                Management::Image(Unmanaged::Alone),
                "a machine of an image project, which has no plane",
            ),
        ] {
            config.management = management;
            let mut rootfs = Rootfs::new();
            let refused = programs_laid(&config, &registry, &mut rootfs, &handed)
                .expect_err("not the plane's machine");
            let named = matches!(
                refused,
                Error::PlaneProgram("atomos-plane-part", said) if said == machine
            );
            assert!(named, "{refused:?}");
            assert_eq!(
                refused.to_string(),
                format!(
                    "plane:consumers-lean: atomos-plane-part is a component of the atomos \
                     Management Plane, which the plane's machine alone carries, and this \
                     machine is {machine}"
                )
            );
            assert_eq!(rootfs.entries().len(), 0, "nothing laid");
        }
        config.management = Management::Plane {
            perimeter: None,
            builds: None,
        };
        let mut rootfs = Rootfs::new();
        programs_laid(&config, &registry, &mut rootfs, &handed).expect("the plane's machine");
        assert_eq!(rootfs.read(PLANE_PART.path), Some(&program()[..]));
    }
}

mod vault {
    //! The vault, put into an image whose vault opens at boot, root's
    //! alone.

    use atomos_modulekit::rootfs::Rootfs;

    use crate::build::{Error, VAULT, fit_the_vault};

    #[test]
    fn the_vault_is_root_s_alone_and_refused_for_a_machine_without_one() {
        // A vault that opens for a PPPoE password.
        let config = atomos_config::recommended::on(
            "networks:\n  - name: wan\n    internet: exposed\n",
            "target: vm\nnetworks:\n  - network: wan\n    pppoe:\n      username: u\n      \
             password: vault:isp\nvault:\n  unlock: passphrase\n",
        )
        .expect("the machine assembles");
        let mut rootfs = Rootfs::new();
        fit_the_vault(&config, &mut rootfs, "the vault").expect("fitted");
        assert_eq!(rootfs.read(VAULT), Some(&b"the vault"[..]));
        assert_eq!(
            rootfs.entries().get(&VAULT[1..]).map(|entry| entry.mode),
            Some(0o600)
        );
        let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        assert!(matches!(
            fit_the_vault(&bare, &mut Rootfs::new(), "the vault"),
            Err(Error::Vaulting(false))
        ));
        let mut occupied = Rootfs::new();
        occupied
            .directory(VAULT, 0o700, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("a directory");
        assert!(matches!(
            fit_the_vault(&config, &mut occupied, "the vault"),
            Err(Error::Vault(_))
        ));
    }
}

mod unchecked {
    //! What a build says when a package step came from the cache unchecked.

    use atomos_modulekit::module::ModuleId;
    use atomos_modulekit::step::Step;

    use crate::build::unchecked;
    use crate::keys::Key;
    use crate::miss::{Miss, Outcome};
    use crate::plan::{Plan, Planned};
    use crate::run::Report;
    use crate::upstream::Asked;

    fn plan(installs: &[bool]) -> Plan {
        Plan {
            steps: installs
                .iter()
                .map(|installs| Planned {
                    step: Step::new(
                        ModuleId::new("m"),
                        "a step",
                        atomos_modulekit::limit::Limit::minutes(1),
                    ),
                    module: ModuleId::new("m"),
                    key: Key::root(),
                    own: Key::root(),
                    installs: *installs,
                })
                .collect(),
        }
    }

    fn report(from_cache: &[bool]) -> Report {
        Report {
            outcomes: from_cache
                .iter()
                .map(|&cached| {
                    if cached {
                        Outcome::FromTheCache
                    } else {
                        Outcome::Ran(Miss::Absent)
                    }
                })
                .collect(),
            costs: from_cache
                .iter()
                .map(|&cached| (!cached).then(crate::accounting::Cost::default))
                .collect(),
            ..Report::default()
        }
    }

    #[test]
    fn a_package_step_from_the_cache_that_nothing_checked_is_said() {
        let said = unchecked(
            &plan(&[false, true]),
            &report(&[true, true]),
            &Asked::Nothing,
        )
        .expect("said");
        assert_eq!(said.id(), "packages-not-checked");
        let said = said.text;
        assert!(said.contains("not checked"), "{said}");
        assert!(said.contains("--fresh"), "what to do about it: {said}");
    }

    #[test]
    fn nothing_is_said_when_nothing_was_served_unchecked() {
        // The package step ran: apt asked the archive itself.
        assert_eq!(
            unchecked(
                &plan(&[false, true]),
                &report(&[true, false]),
                &Asked::Nothing
            ),
            None
        );
        // Nothing installs.
        assert_eq!(
            unchecked(&plan(&[false]), &report(&[true]), &Asked::Nothing),
            None
        );
        // The archive was asked, and its answer is what the step was kept under.
        let answered = Asked::Answered {
            source: "the archive".to_owned(),
            state: [1; 32],
            releases: Vec::new(),
        };
        assert_eq!(unchecked(&plan(&[true]), &report(&[true]), &answered), None);
    }
}

mod told {
    //! What a build says about the finished tree.

    use crate::build::about_the_tree;
    use crate::manifest::Package;

    fn package(name: &str, sha256: Option<&str>) -> Package {
        Package {
            name: name.to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: sha256.map(str::to_owned),
            path: None,
            built_from: None,
            source: None,
            built_using: Vec::new(),
            static_built_using: Vec::new(),
        }
    }

    #[test]
    fn a_package_without_its_checksum_is_said_when_the_indexes_were_read() {
        let packages = [package("vim", Some("ab")), package("superseded", None)];
        let told = about_the_tree(&packages, TODAY, true);
        assert_eq!(told.len(), 1, "{told:?}");
        assert_eq!(told[0].id(), "packages-without-checksum");
        assert!(
            told[0].text.contains(
                "1 installed package is not in the archive's current indexes and is recorded \
                 without a checksum: superseded"
            ),
            "{}",
            told[0].text
        );
        assert!(told[0].text.ends_with(": superseded"), "{}", told[0].text);
        assert_eq!(about_the_tree(&packages, TODAY, false), Vec::new());
    }

    /// A day this atomos's Debian has years of support left on.
    const TODAY: i64 = 1_793_577_600;

    /// Requirement: the exposure of a systemd before 263 -- a unit
    /// under `ProtectSystem=strict` can write `/run` -- is said once
    /// for the image, for the one cause (the coordinator's ruling of
    /// 2026-12-25 on systemdrecipe's review, decision 1). Technique:
    /// boundary values of the version -- Debian's 257, 262, 263, a
    /// later one, an epoch-less word that is no number, no systemd.
    /// Oracle: v263's release notes.
    #[test]
    fn a_systemd_before_263_is_said_once_as_the_walls_it_leaves_open() {
        let with = |version: &str| {
            let mut systemd = package("systemd", Some("ab"));
            systemd.version = version.to_owned();
            about_the_tree(&[systemd, package("vim", Some("cd"))], TODAY, true)
        };
        for version in ["257.13-1~deb13u1", "262"] {
            let told = with(version);
            assert_eq!(told.len(), 1, "{told:?}");
            assert_eq!(told[0].id(), "systemd-walls-open");
            assert!(
                told[0]
                    .text
                    .starts_with(&format!("the image's systemd is {version}: before 263")),
                "{}",
                told[0].text
            );
        }
        for version in ["263", "264.1-1", "unknown"] {
            assert_eq!(with(version), Vec::new(), "{version}");
        }
        assert_eq!(
            about_the_tree(&[package("vim", Some("cd"))], TODAY, true),
            Vec::new()
        );
    }

    #[test]
    fn the_end_of_the_debian_s_support_is_said_from_half_a_year_before() {
        assert_eq!(about_the_tree(&[], TODAY, true), Vec::new());
        let told = about_the_tree(
            &[],
            atomos_config::debian::ENDS.at - 10 * 24 * 60 * 60,
            true,
        );
        assert_eq!(told.len(), 1, "{told:?}");
        assert_eq!(told[0].id(), "debian-support-ending");
        assert!(told[0].text.contains("in 10 days"), "{}", told[0].text);
    }

    #[test]
    fn an_image_of_another_debian_is_refused_naming_both() {
        let refused = crate::build::Error::Debian("14.1".to_owned()).to_string();
        assert!(
            refused.contains("Debian 14.1") && refused.contains("Debian 13 (trixie)"),
            "{refused}"
        );
        let none = crate::build::Error::Debian(String::new()).to_string();
        assert!(
            none.contains("no Debian release /etc/debian_version names"),
            "{none}"
        );
    }

    /// Requirement: decision 0044 (one Debian), read where base-files
    /// says it, since the system's own os-release names atomos (M24.56).
    /// Technique: equivalence classes of the file -- this release, a
    /// point release, another release, testing's codename, none. Oracle:
    /// Debian's `debian_version` form.
    #[test]
    fn the_debian_an_image_is_is_what_base_files_says_and_not_its_os_release() {
        use atomos_modulekit::rootfs::Rootfs;
        let image = |said: Option<&str>| {
            let mut rootfs = Rootfs::new();
            // What the system says it is, which is not what the
            // packages are.
            rootfs
                .write(
                    "/usr/lib/os-release",
                    b"NAME=\"atomos\"\nID=atomos\n",
                    0o644,
                )
                .expect("written");
            if let Some(said) = said {
                rootfs
                    .write("/etc/debian_version", said.as_bytes(), 0o644)
                    .expect("written");
            }
            rootfs
        };
        for this in ["13.8\n", "13.0\n", "13\n"] {
            assert_eq!(
                crate::build::debian(&image(Some(this))).expect("this atomos's"),
                "trixie",
                "{this:?}"
            );
        }
        for (another, named) in [("14.1\n", "14.1"), ("forky/sid\n", "forky/sid")] {
            assert!(
                matches!(crate::build::debian(&image(Some(another))), Err(crate::build::Error::Debian(release)) if release == named),
                "{another:?}"
            );
        }
        assert!(
            matches!(crate::build::debian(&image(None)), Err(crate::build::Error::Debian(release)) if release.is_empty())
        );
    }
}

/// Verifies: REQ-PERM-279. Technique: partition -- a person's own file
/// at a line, and a unit, each held about itself. Oracle: the
/// catalogue's entry and the subject an acknowledgement names.
#[test]
fn a_person_s_own_repair_is_held_about_its_file_or_unit() {
    let held = super::set_again(crate::tmpfiles::set_again::SetAgain {
        file: "/etc/tmpfiles.d/releases.conf".to_owned(),
        through: None,
        line: Some(2),
        said: "CreateDirectory on /srv/releases".to_owned(),
        place: "/srv".to_owned(),
        at: false,
        what: "the dataset data/srv".to_owned(),
    });
    assert_eq!(held.entry.id, "state-set-again-at-start");
    assert_eq!(
        held.subject.as_deref(),
        Some("/etc/tmpfiles.d/releases.conf")
    );
    assert!(
        held.text.starts_with(
            "/etc/tmpfiles.d/releases.conf, at line 2, sets the state of /srv, the dataset \
             data/srv, again at every start: CreateDirectory on /srv/releases."
        ),
        "{}",
        held.text
    );
    let unit = super::set_again(crate::tmpfiles::set_again::SetAgain {
        file: "/etc/systemd/system/releases.service".to_owned(),
        through: None,
        line: None,
        said: "/usr/bin/chown -R www-data /srv".to_owned(),
        place: "/srv".to_owned(),
        at: false,
        what: "the dataset data/srv".to_owned(),
    });
    assert!(
        unit.text
            .starts_with("/etc/systemd/system/releases.service sets the state of /srv,"),
        "{}",
        unit.text
    );
    assert_ne!(held.digest(), unit.digest());
}

/// Verifies: REQ-BOOT-229 -- every image's emergency and rescue mode run
/// `atomos-init` (D-20261226-1715, the brief emergencywords). Technique:
/// partition, a root it is laid into, an init the image cannot run, a place
/// held. Oracle: the one table of programs and the program's own constants.
#[test]
fn every_image_carries_atomos_init_in_its_root_root_s_alone_to_run() {
    use atomos_modulekit::rootfs::{Content, Owner, Rootfs};

    // The build's names are the program's own: the place it is laid at,
    // the words the declared consoles run it with, and the units of the
    // two modes they are laid over.
    let path = atomos_programs::INIT.path;
    assert_eq!(path, atomos_init::boot::IN_THE_ROOT);
    for mode in atomos_init::emergency::Mode::ALL {
        let runs = match mode {
            atomos_init::emergency::Mode::Emergency => atomos_config::expectations::EMERGENCY_RUNS,
            atomos_init::emergency::Mode::Rescue => atomos_config::expectations::RESCUE_RUNS,
        };
        assert_eq!(runs, [path, mode.word()]);
    }
    assert_eq!(
        atomos_config::schema::desktop::RESCUE_UNITS,
        atomos_init::slot::RESCUE_UNITS
    );
    // And the desktop's: the word that puts the consoles back on the
    // screen, and its unit.
    assert_eq!(
        atomos_config::schema::desktop::CONSOLES_WORD,
        atomos_init::boot::CONSOLES_ONTO_THE_SCREEN
    );
    assert_eq!(
        atomos_config::schema::desktop::CONSOLES_UNIT,
        atomos_init::boot::CONSOLES_UNIT
    );
    let init = crate::desktop::tests::program();
    let mut rootfs = Rootfs::new();
    super::init_written(&mut rootfs, &init).expect("written");
    let entry = rootfs.entries().get(&path[1..]).cloned().expect("laid");
    assert_eq!(entry.mode, 0o700);
    assert_eq!(rootfs.read(path), Some(init.as_slice()));
    assert_eq!(
        rootfs
            .entries()
            .values()
            .filter(|entry| matches!(entry.content, Content::File(_)))
            .count(),
        1
    );
    // An init the image cannot run is refused before the machine starts.
    let refused = super::init_written(&mut Rootfs::new(), b"no program").expect_err("unrunnable");
    assert!(matches!(refused, super::Error::Deliver(_)), "{refused:?}");
    // Its place held by something else is said.
    let mut rootfs = Rootfs::new();
    rootfs
        .directory(path, 0o755, Owner::ROOT)
        .expect("a directory");
    let refused = super::init_written(&mut rootfs, &init).expect_err("occupied");
    assert!(
        matches!(refused, super::Error::ProgramLaid("atomos-init", _)),
        "{refused:?}"
    );
}

/// Verifies: REQ-BUILD-741. Technique: state-transition. Oracle: specification.
///
/// A machine at its image's first action after another machine of the run
/// failed before it said anything: the verdict is not started, and the build
/// says it by its place after the steps and what it would have done.
#[test]
fn an_image_s_action_after_another_machine_failed_is_said_not_started() {
    let run = crate::actions::Run::new(
        2,
        crate::actions::Budget {
            cores: 2,
            memory_bytes: u64::MAX,
        },
    );
    let seat = run.seat(0);
    // The other machine failed before it said its actions.
    drop(run.seat(1));
    let expected = crate::actions::Expectations::default();
    let after = crate::build::AFTER.map(|(phase, _)| (None, expected.of_phase(phase)));
    seat.said(crate::actions::Said {
        actions: after.to_vec(),
        tree_bytes: 0,
        packed: Some(crate::build::PACKED),
        beside: Vec::new(),
    });
    let beside = crate::run::Beside {
        seat: &seat,
        expected: &expected,
    };
    let stopped = crate::build::image_action(Some(beside), 0, crate::build::VERDICT);
    let Err(crate::build::Error::Run(stopped)) = stopped else {
        panic!("started after a failure");
    };
    assert!(
        matches!(&*stopped, crate::run::Error::Stopped { position: 1, total: 3, summary } if summary == "make the tree ready and judge it"),
        "{}",
        atomos_error::said(&*stopped)
    );
}

/// Verifies: REQ-BUILD-787. Technique: a planted fault -- a kept table
/// whose required package's `Depends` does not read. Oracle: the root the
/// build lays is refused, naming the table, where any other refusal of the
/// resolver's is left to the step that lays it.
#[test]
fn a_root_whose_kept_relationships_do_not_read_refuses_the_build() {
    let catalogue = crate::index::Catalogue::of(
        "base\t1\tamd64\t00\tbase.deb\t1\t1\t\tb (>= )\t\tyes\trequired\t\t\t\n",
        "http://archive/debian",
        Some(crate::index::Component::Main),
    )
    .expect("a kept table");
    let refused = super::root_names(crate::resolve::Universe::of(&catalogue));
    let table = |unread: &crate::index::Unread| unread.table == "http://archive/debian";
    assert!(
        matches!(&refused, Err(super::Error::Unread(unread)) if table(unread)),
        "{refused:?}"
    );
    // A root the resolver cannot lay otherwise -- a dependency no index
    // names -- is the step's to refuse.
    let catalogue = crate::index::Catalogue::of(
        "base\t1\tamd64\t00\tbase.deb\t1\t1\t\tnowhere\t\tyes\trequired\t\t\t\n",
        "http://archive/debian",
        Some(crate::index::Component::Main),
    )
    .expect("a kept table");
    let left = super::root_names(crate::resolve::Universe::of(&catalogue));
    assert!(matches!(&left, Ok(names) if names.is_empty()), "{left:?}");
}

/// Verifies: REQ-CONTAINER-5. Technique: state-transition. Oracle:
/// specification -- the container images beside the steps after another
/// machine of the run failed before it said anything: not packed, and said
/// by what they would have been.
#[test]
fn container_images_after_another_machine_failed_are_said_not_packed() {
    const SERVICE: atomos_modulekit::module::Packs = atomos_modulekit::module::Packs {
        name: "service",
        program: &atomos_programs::POOLS,
        arguments: &[],
        user: std::num::NonZeroU32::new(65_532).expect("not nought"),
        group: 65_532,
    };
    let base = atomos_oci::image::Layer::of(&[]).expect("an empty base");
    let programs =
        crate::deliver::Programs::from([(SERVICE.program.name.to_owned(), b"pools".to_vec())]);
    let asked = crate::containers::asked(vec![SERVICE], &programs, Some(&base))
        .expect("asked")
        .expect("an image asked");
    let run = crate::actions::Run::new(
        2,
        crate::actions::Budget {
            cores: 2,
            memory_bytes: u64::MAX,
        },
    );
    let seat = run.seat(0);
    drop(run.seat(1));
    let expected = crate::actions::Expectations::default();
    seat.said(crate::actions::Said {
        beside: vec![(
            Some(atomos_hexadecimal::encode(asked.key())),
            crate::actions::UNKNOWN,
        )],
        ..crate::actions::Said::default()
    });
    let beside = crate::run::Beside {
        seat: &seat,
        expected: &expected,
    };
    let stopped = crate::build::packed_beside(&asked, &crate::store::Cache::none(), Some(beside));
    let Err(crate::build::Error::Run(stopped)) = stopped else {
        panic!("packed after a failure");
    };
    assert!(
        matches!(&*stopped, crate::run::Error::Stopped { position: 1, total: 1, summary } if summary == "packing the container images"),
        "{}",
        atomos_error::said(&*stopped)
    );
}

/// Verifies: REQ-CONTAINER-5. Technique: decision table, the steps and
/// the images each done, failed or stopped. Oracle: specification -- a
/// step's own failure is said first, then the images', and a stop only
/// where nothing failed of itself.
#[test]
fn of_the_steps_and_the_images_the_failure_said_is_the_first_of_its_own() {
    use crate::build::{Error, first_failure};

    let stopped = || crate::run::Error::Stopped {
        position: 1,
        total: 1,
        summary: "a step".to_owned(),
    };
    let failed = || crate::run::Error::Unknown {
        position: 1,
        total: 1,
        module: atomos_modulekit::module::ModuleId::new("gone"),
    };
    let unbased = || {
        Err(Error::Containers(crate::containers::Error::Unbased {
            image: "a",
        }))
    };
    let said = |outcome: Result<_, Error>| match outcome {
        Ok((_, None)) => "done",
        Err(Error::Run(error)) if matches!(*error, crate::run::Error::Stopped { .. }) => "stopped",
        Err(Error::Run(_)) => "step",
        Err(Error::Containers(_)) => "images",
        _ => "other",
    };
    let report = || Ok(crate::run::Report::default());
    assert_eq!(said(first_failure(report(), Ok(None))), "done");
    assert_eq!(said(first_failure(report(), unbased())), "images");
    assert_eq!(said(first_failure(Err(failed()), unbased())), "step");
    assert_eq!(said(first_failure(Err(stopped()), unbased())), "images");
    assert_eq!(said(first_failure(Err(stopped()), Ok(None))), "stopped");
}

/// Verifies: REQ-CONTAINER-5. Technique: fault injection, the work beside
/// the steps panicking. Oracle: Rust's threads -- a panic is never lost:
/// the steps end, and the panic is passed on as it was raised.
#[test]
fn a_panic_beside_the_steps_is_passed_on_once_they_end() {
    let mut ended = false;
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        super::alongside(Some(|| -> u8 { panic!("beside") }), || ended = true)
    }));
    let panic = caught.expect_err("the panic passed on");
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"beside"));
    assert!(ended);
    assert_eq!(
        super::alongside(Some(|| 2), || 1),
        (1, Some(2)),
        "the steps' and the work's"
    );
}

mod kept {
    //! The epochs a build's record keeps of what its steps were kept
    //! under: the code's that runs a step, then each module's a step is
    //! of (REQ-ENGINE-11).

    use atomos_modulekit::limit::Limit;
    use atomos_modulekit::module::{Module, ModuleId};
    use atomos_modulekit::registry::{Derived, Part, Registry};
    use atomos_modulekit::step::Step;

    use crate::keys::Key;
    use crate::manifest::{Epoch, STEP_RUNNER};
    use crate::plan::{Plan, Planned};

    /// A module of `name`, which does nothing.
    struct Named(&'static str);

    impl Module for Named {
        fn id(&self) -> ModuleId {
            ModuleId::new(self.0)
        }
    }

    static CODE_A: Part = ("code", [0xa1; 32]);
    static CRATE_A: Part = ("crate atomos-init", [0xa2; 32]);
    static PARTS_A: [&Part; 2] = [&CODE_A, &CRATE_A];
    static CODE_B: Part = ("code", [0xb1; 32]);
    static PARTS_B: [&Part; 1] = [&CODE_B];

    /// A step of `module`.
    fn planned(module: &'static str) -> Planned {
        let id = ModuleId::new(module);
        Planned {
            step: Step::new(id, module, Limit::minutes(1)),
            module: id,
            key: Key::root(),
            own: Key::root(),
            installs: false,
        }
    }

    /// Verifies: REQ-ENGINE-11. Technique: example-based over a plan of two
    /// modules the registry works out, the second's steps first and twice,
    /// a module the plan takes no step of, and a step of one the registry
    /// has not. Oracle: the requirement -- the code's that runs a step
    /// first, then each module's once, in the order of its first step,
    /// with the parts the registry worked out; none of a module no step is
    /// of or that nothing worked out.
    #[test]
    fn a_record_keeps_the_runner_s_epoch_then_each_module_s_once_by_its_first_step() {
        let registry = Registry::new(
            vec![
                Box::new(Named("a")),
                Box::new(Named("b")),
                Box::new(Named("idle")),
            ],
            |id| match id.word() {
                "a" => Derived::new([0xaa; 32], false).of_parts(&PARTS_A),
                "b" => Derived::new([0xbb; 32], false).of_parts(&PARTS_B),
                _ => Derived::new([0xcc; 32], false),
            },
        )
        .expect("three modules");
        let plan = Plan {
            steps: vec![
                planned("b"),
                planned("a"),
                planned("b"),
                planned("unworked"),
            ],
        };
        assert_eq!(
            super::super::kept_under(&plan, &registry),
            [
                Epoch::of(STEP_RUNNER, &crate::epoch::STEPS, crate::epoch::STEPS_PARTS),
                Epoch::of("b", &[0xbb; 32], PARTS_B.iter().copied()),
                Epoch::of("a", &[0xaa; 32], PARTS_A.iter().copied()),
            ]
        );
    }
}
