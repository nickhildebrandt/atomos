// SPDX-License-Identifier: Apache-2.0

//! The declared actions' executor (decision 0275 points 3, 6 and 7; roadmap
//! M15.79, its first part): a module that declares its resources is one
//! action of the plan, ordered beside the legacy steps by its derived
//! footprint, and the run realises each resource by its kind's realiser and
//! lays it -- the module's code never writes the tree.

mod common;

use atomos_composition::Resource;
use atomos_composition::resource::{
    Content, Directory, Download, File, Mode, Owner, Reviewed, Value,
};
use atomos_engine::download::{self, Fetching};
use atomos_engine::lock::{Lock, Locking, Mode as Locked};
use atomos_engine::plan::{self, Auxiliary, Plan};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::build::Build;
use atomos_modulekit::declare::{Declarations, Input};
use atomos_modulekit::download::{Downloads, Laid, Pin, Wanted};
use atomos_modulekit::effects::Place;
use atomos_modulekit::limit::Limit;
use atomos_modulekit::module::{Error as ModuleError, Legacy, Module, ModuleId};
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::{Owner as TreeOwner, Rootfs};
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
use atomos_modulekit::sources::Sources;
use atomos_modulekit::step::Step;
use atomos_objects::{HttpsUrl, Line, Name, NormalPath};

/// The declaring module's name.
const FACES: ModuleId = ModuleId::new("faces");

/// The legacy module's name.
const PROGRAMS: ModuleId = ModuleId::new("programs");

/// The face's bytes, as its publisher serves them.
const FACE: &[u8] = b"a face of the test's own";

/// The configuration's file the declaring module writes.
const ORDER: &str = "/etc/fonts/conf.d/56-test-faces.conf";

/// The face's place in the tree.
const FACE_PATH: &str = "/usr/share/fonts/test/Test.ttf";

/// A name of the vocabulary.
fn vocabulary_name(text: &str) -> Name {
    Name::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A path of the vocabulary.
fn path(text: &str) -> NormalPath {
    NormalPath::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A mode of the vocabulary.
fn mode(bits: u16) -> Mode {
    Mode::new(bits).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Root's ownership.
fn root() -> Owner {
    Owner {
        user: vocabulary_name("root"),
        group: vocabulary_name("root"),
    }
}

/// What the declaring module declares, in the order it declares it: the
/// face's directory, the face from its download, the order of the faces as
/// lines, and the download.
fn face_resources() -> Vec<Resource> {
    vec![
        Resource::Directory(Directory {
            path: path("/usr/share/fonts/test"),
            mode: mode(0o755),
            owner: root(),
            exclusive: true,
        }),
        Resource::File(File {
            path: path(FACE_PATH),
            content: Content::Download(vocabulary_name("test-face")),
            mode: mode(0o644),
            owner: root(),
            replaces: false,
        }),
        Resource::File(File {
            path: path(ORDER),
            content: Content::Lines(vec![Value::text(
                Line::read("<fontconfig/>")
                    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            )]),
            mode: mode(0o644),
            owner: root(),
            replaces: false,
        }),
        Resource::Download(Download {
            name: vocabulary_name("test-face"),
            url: HttpsUrl::read("https://example.org/Test.ttf")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            reviewed: Reviewed::Unreviewed,
        }),
    ]
}

/// A module that declares [`face_resources`] -- in reverse where `reversed`,
/// the face's download reviewed as `reviewed` says -- and `besides`, and
/// plans a legacy step where `legacy`.
struct Faces {
    reversed: bool,
    reviewed: Reviewed,
    besides: Vec<Resource>,
    /// The path its one legacy step writes, where it plans one.
    legacy: Option<&'static str>,
}

impl Faces {
    fn new() -> Self {
        Self {
            reversed: false,
            reviewed: Reviewed::Unreviewed,
            besides: Vec::new(),
            legacy: None,
        }
    }
}

impl Module for Faces {
    fn id(&self) -> ModuleId {
        FACES
    }

    fn declare(&self, _: &Input<'_>, out: &mut Declarations) -> Result<(), ModuleError> {
        let mut resources = face_resources();
        for resource in &mut resources {
            if let Resource::Download(download) = resource {
                download.reviewed = self.reviewed;
            }
        }
        if self.reversed {
            resources.reverse();
        }
        resources
            .into_iter()
            .chain(self.besides.iter().cloned())
            .for_each(|resource| out.declare(resource));
        Ok(())
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        self.legacy.map(|_| self as &dyn Legacy)
    }
}

impl Legacy for Faces {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, ModuleError> {
        Ok(self
            .legacy
            .map(|written| {
                Step::new(FACES, "write by hand", Limit::minutes(1))
                    .reads_nothing()
                    .writes(Place::path(written))
            })
            .into_iter()
            .collect())
    }

    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
}

/// A legacy module whose one step runs a program -- it writes anywhere --
/// and, where `order` is, writes the declaring module's file besides;
/// where `face` is, it wants the face's download by its name.
struct Programs {
    order: bool,
    face: bool,
}

impl Module for Programs {
    fn id(&self) -> ModuleId {
        PROGRAMS
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Programs {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, ModuleError> {
        // It installs packages, so it says how much it may write (Q-308).
        let mut step = Step::new(PROGRAMS, "install the programs", Limit::minutes(1))
            .reads_nothing()
            .bounded(atomos_modulekit::room::Room::mebibytes(64, 4096));
        if self.face {
            step = step.laying(
                Wanted {
                    name: "test-face",
                    template: "https://example.org/Test.ttf",
                    most: 64,
                    sha256: None,
                    git: None,
                    version: None,
                    purl: None,
                    carried: None,
                    module: None,
                },
                FACE_PATH,
                0o644,
            );
        }
        Ok(vec![if self.order {
            step.writes(Place::path(ORDER))
        } else {
            step.writes_anything()
        }])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), ModuleError> {
        if self.order {
            build
                .image
                .write(ORDER, b"by hand\n", 0o644)
                .map_err(|error| ModuleError::tree(PROGRAMS, "writing", error))?;
        }
        Ok(())
    }
}

/// A module named `id` that declares `resources` and nothing else.
struct Declaring {
    id: ModuleId,
    resources: Vec<Resource>,
}

impl Module for Declaring {
    fn id(&self) -> ModuleId {
        self.id
    }

    fn declare(&self, _: &Input<'_>, out: &mut Declarations) -> Result<(), ModuleError> {
        self.resources
            .iter()
            .cloned()
            .for_each(|resource| out.declare(resource));
        Ok(())
    }
}

/// A sandbox that runs nothing and gives the face's download as its
/// publisher serves `served`.
struct Serving {
    served: &'static [u8],
}

impl Sandbox for Serving {
    fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
        Ok(())
    }

    fn downloads(&self) -> Option<&dyn Downloads> {
        Some(self)
    }
}

impl Downloads for Serving {
    fn downloaded(&self, name: &str, _: Laid) -> Result<Vec<u8>, Refusal> {
        assert_eq!(name, "test-face");
        Ok(self.served.to_vec())
    }
}

/// The face's pin, of `bytes`.
fn face_pin(bytes: &[u8]) -> Pin {
    Pin {
        url: "https://example.org/Test.ttf".to_owned(),
        sha256: common::sha256(bytes),
        size: bytes.len() as u64,
    }
}

/// The registry of `modules`.
fn registry_of_modules(modules: Vec<Box<dyn Module>>) -> Registry {
    common::registry(modules, &[])
}

/// The plan of `gw` with `registry`, the face pinned to `pin` where one is.
fn face_plan(registry: &Registry, pin: Option<&Pin>) -> Result<Plan, plan::Error> {
    let mut aux = Auxiliary::new();
    if let Some(pin) = pin {
        aux.pin("test-face", pin.clone());
    }
    plan::derive(&common::config(""), registry, &aux)
}

/// The tree a build of `plan` leaves, its downloads served as `served`.
fn laid_with(registry: &Registry, plan: &Plan, served: &'static [u8]) -> Result<Rootfs, String> {
    let mut image = Rootfs::new();
    run::run(
        plan,
        registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &Serving { served },
        &Cache::none(),
    )
    .map_err(|error| atomos_error::said(&error))?;
    Ok(image)
}

/// Verifies: REQ-RESOURCE-39. Technique: scenario. Oracle: decision 0275
/// point 6 (steps derived from the resources, ordered by claims and reads)
/// and decision 0022 (a step that runs a program comes before one that
/// only writes files): a declaring module is one action of the plan, its
/// footprint the union of its resources', after every program step.
#[test]
fn a_declaring_module_is_one_action_of_the_plan_after_every_program_step() {
    let registry = registry_of_modules(vec![
        Box::new(Faces::new()),
        Box::new(Programs {
            order: false,
            face: false,
        }),
    ]);
    let plan =
        face_plan(&registry, None).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let steps: Vec<(ModuleId, &str)> = plan
        .steps
        .iter()
        .map(|planned| (planned.module, planned.step.summary.as_str()))
        .collect();
    assert_eq!(
        steps,
        [
            (PROGRAMS, "install the programs"),
            (FACES, "Realise the 4 resource(s) faces declares"),
        ]
    );
    let action = &plan.steps[1].step;
    let mut realised = face_resources();
    realised.sort();
    assert_eq!(
        action.realises(),
        realised,
        "each resource once, in their order"
    );
    assert_eq!(
        action.write_set(),
        &atomos_modulekit::effects::Places::nothing()
            .and(Place::under("/usr/share/fonts/test"))
            .and(Place::path(FACE_PATH))
            .and(Place::path(ORDER)),
        "what its resources claim, and nothing it was told"
    );
    assert_eq!(
        action.read_set(),
        &atomos_modulekit::effects::Places::nothing()
    );
    assert_eq!(
        action
            .realised_downloads()
            .map(|download| (download.name.text(), download.url.text()))
            .collect::<Vec<_>>(),
        [("test-face", "https://example.org/Test.ttf")]
    );
    assert_eq!(
        plan.downloads()
            .iter()
            .map(|(asked, planned)| (asked.name().to_owned(), planned.module))
            .collect::<Vec<_>>(),
        [("test-face".to_owned(), FACES)],
        "a declared download is resolved with the plan's others"
    );
    // The machine's modules, as `atomos validate --plan` lists them: the
    // one that declares beside the one that plans legacy steps.
    let modules = common::answers(
        &common::config(""),
        &registry,
        &atomos_modulekit::material::Generated::unknown(),
    )
    .and_then(|asked| asked.modules(&registry))
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        modules.iter().map(|(id, _)| id).collect::<Vec<_>>(),
        [FACES, PROGRAMS]
    );
}

/// Verifies: REQ-RESOURCE-39. Technique: scenario, end to end. Oracle:
/// decision 0275 points 1 and 3 and roadmap M15.79: the run realises every
/// resource of a declared action and lays it -- the directory with its
/// mode, the face with the pinned bytes, the lines each ended by a line
/// feed -- and the download lays nothing.
#[test]
fn the_executor_lays_every_resource_a_declared_action_realises() {
    let registry = registry_of_modules(vec![Box::new(Faces::new())]);
    let pin = face_pin(FACE);
    let plan = face_plan(&registry, Some(&pin))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        plan.steps[0].step.pinned("test-face"),
        Some(&pin),
        "the action's download is pinned as the build resolved it"
    );
    let image = laid_with(&registry, &plan, FACE).unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(image.read(FACE_PATH), Some(FACE));
    assert_eq!(image.read(ORDER), Some(&b"<fontconfig/>\n"[..]));
    let directory = image
        .entry("/usr/share/fonts/test")
        .unwrap_or_else(|| panic!("the face's directory"));
    assert_eq!(
        (directory.mode, directory.owner),
        (0o755, TreeOwner { uid: 0, gid: 0 })
    );
    let face = image.entry(FACE_PATH).unwrap_or_else(|| panic!("the face"));
    assert_eq!(
        (face.mode, face.owner),
        (0o644, TreeOwner { uid: 0, gid: 0 })
    );
    let paths: Vec<&str> = image.entries().keys().map(String::as_str).collect();
    assert_eq!(
        paths,
        [
            "etc",
            "etc/fonts",
            "etc/fonts/conf.d",
            "etc/fonts/conf.d/56-test-faces.conf",
            "usr",
            "usr/share",
            "usr/share/fonts",
            "usr/share/fonts/test",
            "usr/share/fonts/test/Test.ttf",
        ],
        "nothing besides what the resources make and the directories above them"
    );
}

/// Verifies: REQ-RESOURCE-39. Technique: state-transition -- a download's
/// bytes as pinned, then served otherwise, then with no pin at all.
/// Oracle: decision 0275 ("held to the digest the lock pins for that name")
/// and Q-307: a download's bytes are held to the lock's pin on every read,
/// and a plan whose action reads a download no pin names is refused before
/// its first step, never laid empty.
#[test]
fn a_download_s_bytes_not_the_pinned_ones_or_unpinned_are_refused_when_read() {
    let registry = registry_of_modules(vec![Box::new(Faces::new())]);
    let pin = face_pin(FACE);
    let plan = face_plan(&registry, Some(&pin))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let why = laid_with(&registry, &plan, b"another face entirely")
        .map(|_| ())
        .expect_err("refused");
    assert!(
        why.starts_with(
            "step 1 of 1, \"Realise the 4 resource(s) faces declares\": faces: realising (file \
             /usr/share/fonts/test/Test.ttf"
        ),
        "{why}"
    );
    assert!(
        why.contains(
            "the download test-face is not had as the lock pins it: `atomos lock` pins it, and \
             the build fetches what it pins: "
        ),
        "{why}"
    );
    let unpinned =
        face_plan(&registry, None).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut image = Rootfs::new();
    let why = run::run(
        &unpinned,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &Serving { served: FACE },
        &Cache::none(),
    )
    .map(|_| ())
    .map_err(|error| atomos_error::said(&error));
    assert_eq!(
        why,
        Err(
            "the declared action of faces reads the download test-face, which no pin names: the \
             build resolves every download -- as the lock list pins it, or fetched and pinned -- \
             before a step runs"
                .to_owned()
        )
    );
    assert!(image.is_empty(), "refused before its first step");
}

/// Verifies: REQ-RESOURCE-39. Technique: partition over the legacy work a
/// declared action is given as well -- packages, a download of its own, a
/// program's writes anywhere -- and none. Oracle: roadmap M15.79 and the
/// review of block declareexecutor, finding 5: a declared action is its
/// resources alone, so one that carries a legacy step's work is refused
/// before the first step, naming its module and the work, never run in
/// part.
#[test]
fn a_declared_action_that_carries_a_legacy_step_s_work_is_refused_before_its_first_step() {
    let registry = registry_of_modules(vec![Box::new(Faces::new())]);
    let pin = face_pin(FACE);
    let planned = face_plan(&registry, Some(&pin))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let given = |give: fn(Step) -> Step| {
        let mut plan = planned.clone();
        let step = &mut plan.steps[0].step;
        *step = give(step.clone());
        let mut image = Rootfs::new();
        let ran = run::run(
            &plan,
            &registry,
            &mut image,
            &Sources::new("/nonexistent"),
            &Serving { served: FACE },
            &Cache::none(),
        )
        .map(|_| ())
        .map_err(|error| atomos_error::said(&error));
        (ran, image.is_empty())
    };
    let refused = |carries: &str| {
        (
            Err(format!(
                "the declared action of faces {carries} as well, which a legacy step does and no \
                 realiser: a module's declared action is its resources alone (roadmap M15.79), \
                 and the rest of its work is a step of its own"
            )),
            true,
        )
    };
    assert_eq!(
        given(|step| step.installs(["vim"])),
        refused("installs packages")
    );
    assert_eq!(
        given(|step| step.laying(
            Wanted {
                name: "other-face",
                template: "https://example.org/Other.ttf",
                most: 64,
                sha256: None,
                git: None,
                version: None,
                purl: None,
                carried: None,
                module: None,
            },
            "/usr/share/fonts/test/Other.ttf",
            0o644,
        )),
        refused("downloads a file of its own")
    );
    assert_eq!(
        given(Step::writes_anything),
        refused("runs a program that writes anywhere")
    );
    assert_eq!(given(|step| step), (Ok(()), false), "its resources alone");
}

/// Verifies: REQ-RESOURCE-39. Technique: state-transition -- a build held
/// to its lock list, which pins the declared download and then does not.
/// Oracle: decision 0275 ("held to the digest the lock pins for that name,
/// never to one a module writes"), D-20261223-0803-4 (everything arrives as
/// a pinned download through the lock): a declared download is taken as the
/// lock pins it, and a build held to the lock refuses it unpinned, naming
/// it, the lock list's file and the command that pins it.
#[test]
fn a_declared_download_is_taken_as_the_lock_pins_it_and_refused_unpinned() {
    let registry = registry_of_modules(vec![Box::new(Faces::new())]);
    let plan =
        face_plan(&registry, None).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let none = Cache::none();
    let fetching = Fetching::new(&none, (&common::unasked, &common::unasked));
    let pin = face_pin(FACE);
    let lock = |pins: Vec<atomos_engine::lock::Download>| Locking {
        at: Some("/srv/project/atomos.project.lock".into()),
        lock: Lock::default().downloading(pins),
        image: common::NAME.to_owned(),
        mode: Locked::Held,
    };
    let pinned = download::resolved(
        &plan,
        Some(&lock(vec![atomos_engine::lock::Download {
            name: "test-face".to_owned(),
            pin: pin.clone(),
            images: [common::NAME.to_owned()].into(),
        }])),
        &fetching,
        common::then(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(pinned.get("test-face"), Some(&pin));
    let unpinned = download::resolved(&plan, Some(&lock(Vec::new())), &fetching, common::then())
        .map(|_| ())
        .map_err(|error| atomos_error::said(&error));
    assert_eq!(
        unpinned,
        Err(
            "not as locked: step \"Realise the 4 resource(s) faces declares\" of faces downloads \
             test-face, which the lock list at /srv/project/atomos.project.lock does not pin: a \
             build held to it (--locked) fetches nothing it does not pin for the image. `atomos \
             build` without --locked, or `atomos lock update`, pins it"
                .to_owned()
        )
    );
}

/// Verifies: REQ-SIGN-30, REQ-CONFIG-722. Technique: decision-table -- a
/// declared download reviewed as the lock's digest, reviewed as another,
/// and unreviewed, each under a lock list the build keeps and one it is
/// held to. Oracle:
/// decision 0275 as amended 2026-12-28 (the module says what was reviewed,
/// the lock what the image is built from, and they must agree): equal
/// passes, unequal is refused naming both digests and the module before
/// anything is fetched, unreviewed takes the lock's.
#[test]
fn a_reviewed_download_is_taken_only_as_reviewed_and_an_unreviewed_one_as_locked() {
    let none = Cache::none();
    let fetching = Fetching::new(&none, (&common::unasked, &common::unasked));
    let pin = face_pin(FACE);
    let digest = |text: &str| {
        atomos_hexadecimal::decode::<[u8; 32]>(text)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    };
    let other = [0x0f; 32];
    for mode in [Locked::Kept, Locked::Held] {
        let locking = Locking {
            at: None,
            lock: Lock::default().downloading(vec![atomos_engine::lock::Download {
                name: "test-face".to_owned(),
                pin: pin.clone(),
                images: [common::NAME.to_owned()].into(),
            }]),
            image: common::NAME.to_owned(),
            mode,
        };
        for (reviewed, taken) in [
            (Reviewed::Sha256(digest(&pin.sha256)), Ok(pin.clone())),
            (
                Reviewed::Sha256(other),
                Err(format!(
                    "the lock list pins the download test-face of faces with the SHA-256 {}, \
                     where faces declares the bytes reviewed as {}: a build takes no file the \
                     review did not see. The lock list's pin was edited, or is older than the \
                     review: drop its entry, and `atomos lock update` pins the reviewed file",
                    pin.sha256,
                    atomos_hexadecimal::encode(other)
                )),
            ),
            (Reviewed::Unreviewed, Ok(pin.clone())),
        ] {
            let registry = registry_of_modules(vec![Box::new(Faces {
                reviewed,
                ..Faces::new()
            })]);
            let plan = face_plan(&registry, None)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(
                download::resolved(&plan, Some(&locking), &fetching, common::then())
                    .map(|pins| pins["test-face"].clone())
                    .map_err(|error| atomos_error::said(&error)),
                taken,
                "{mode:?}, {reviewed:?}"
            );
        }
    }
}

/// Verifies: REQ-SIGN-30, REQ-CONFIG-722. Technique: state-transition -- a
/// declared download reviewed, fetched to be pinned (no lock list pins it)
/// while its address serves the reviewed file, and while it serves another.
/// Oracle: decision 0275 as amended 2026-12-28 ("a reviewed download
/// fetched to be pinned is held to its review"): the reviewed file is
/// pinned at its SHA-256, and another file is refused, naming the download,
/// its module, both digests and the review, never pinned.
#[test]
fn a_reviewed_download_fetched_to_be_pinned_is_held_to_its_review() {
    let reviewed = atomos_cryptography::digest::content(FACE);
    let registry = registry_of_modules(vec![Box::new(Faces {
        reviewed: Reviewed::Sha256(reviewed),
        ..Faces::new()
    })]);
    let plan =
        face_plan(&registry, None).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let none = Cache::none();
    let served = |bytes: &'static [u8]| {
        move |url: &str, _: u64| -> Result<Vec<u8>, atomos_engine::upstream::Unfetched> {
            assert_eq!(url, "https://example.org/Test.ttf");
            Ok(bytes.to_vec())
        }
    };
    let the_reviewed = served(FACE);
    let pinned = download::resolved(
        &plan,
        None,
        &Fetching::new(&none, (&the_reviewed, &common::unasked)),
        common::then(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(pinned.get("test-face"), Some(&face_pin(FACE)));
    let another = served(b"another face");
    let refused = download::resolved(
        &plan,
        None,
        &Fetching::new(&none, (&another, &common::unasked)),
        common::then(),
    )
    .map(|_| ())
    .map_err(|error| atomos_error::said(&error));
    assert_eq!(
        refused,
        Err(format!(
            "the download test-face of faces, at https://example.org/Test.ttf, has the SHA-256 \
             {}, where faces declares the bytes reviewed as {}: the publisher serves another \
             file at that address than the one reviewed, and a build takes no file the review \
             did not see",
            common::sha256(b"another face"),
            atomos_hexadecimal::encode(reviewed)
        ))
    );
}

/// Verifies: REQ-RESOURCE-39. Technique: metamorphic -- the same resources
/// declared in reverse. Oracle: decision 0275 point 6 ("committed in one
/// canonical order, so that the result is the same bytes however the work
/// was timed"): the order a module declares in reaches neither the action,
/// nor its key, nor the tree.
#[test]
fn the_order_a_module_declares_in_reaches_neither_the_action_nor_its_key_nor_the_tree() {
    let pin = face_pin(FACE);
    let forward = registry_of_modules(vec![Box::new(Faces::new())]);
    let backward = registry_of_modules(vec![Box::new(Faces {
        reversed: true,
        ..Faces::new()
    })]);
    let one = face_plan(&forward, Some(&pin))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let other = face_plan(&backward, Some(&pin))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(one, other);
    assert_eq!(one.result(), other.result());
    assert_eq!(
        laid_with(&forward, &one, FACE).map(Rootfs::into_entries),
        laid_with(&backward, &other, FACE).map(Rootfs::into_entries)
    );
    // And the pin is in the key: another file is another action.
    let repinned = face_plan(&forward, Some(&face_pin(b"another face")))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_ne!(one.result(), repinned.result());
}

/// Verifies: REQ-RESOURCE-39. Technique: boundary -- one path, a declared
/// module's and a legacy module's. Oracle: decision 0275 point 5 and §11c
/// (one writer of a path): the build is refused, naming both modules.
#[test]
fn a_path_a_declaring_and_a_legacy_module_both_write_is_refused_naming_both() {
    let registry = registry_of_modules(vec![
        Box::new(Faces::new()),
        Box::new(Programs {
            order: true,
            face: false,
        }),
    ]);
    let pin = face_pin(FACE);
    let why = face_plan(&registry, Some(&pin))
        .map_err(|error| atomos_error::said(&error))
        .and_then(|plan| laid_with(&registry, &plan, FACE).map(|_| ()))
        .expect_err("refused");
    assert!(why.contains("faces"), "{why}");
    assert!(why.contains("programs"), "{why}");
    assert!(why.contains(ORDER), "{why}");
}

/// Verifies: REQ-RESOURCE-42, REQ-RESOURCE-88. Technique: partition -- a
/// module whose legacy step writes a path its declared action writes, one
/// whose legacy step writes another, one that declares alone a resource of
/// a kind realised a set at a time, and one that declares a kind no
/// realiser makes. Oracle: the coordinator's ruling (a) of 2026-12-30 on
/// M3.207 (a module may declare part of its work, and its two halves never
/// write one place) and decision 0275 point 1 (each kind's realisation):
/// each refusal at the plan, before anything is built, naming the module,
/// the step and the place or the resource; the module of two halves apart
/// planned.
#[test]
fn two_halves_that_write_one_place_and_a_resource_no_realiser_makes_are_refused_at_the_plan() {
    let overlapping = registry_of_modules(vec![Box::new(Faces {
        legacy: Some(ORDER),
        ..Faces::new()
    })]);
    let why = face_plan(&overlapping, None)
        .map(|_| ())
        .map_err(|error| atomos_error::said(&error))
        .expect_err("refused");
    assert!(
        why.starts_with(
            "planning: faces's declared action and its step \"write by hand\" both write "
        ) && why.contains("56-test-faces.conf")
            && why.ends_with("the two halves of a module never write one place"),
        "{why}"
    );
    let apart = registry_of_modules(vec![Box::new(Faces {
        legacy: Some("/etc/fonts/conf.d/57-by-hand.conf"),
        ..Faces::new()
    })]);
    let planned = face_plan(&apart, Some(&face_pin(FACE)))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut halves: Vec<_> = planned
        .steps
        .iter()
        .map(|step| (step.module, step.step.is_declared()))
        .collect();
    halves.sort();
    assert_eq!(halves, [(FACES, false), (FACES, true)], "both halves");
    let sysctl = Resource::Sysctl(atomos_composition::resource::Sysctl {
        key: atomos_objects::SysctlKey::read("net.ipv4.ip_forward")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        value: Line::read("1").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    });
    let critical = Resource::BootCritical(atomos_composition::resource::BootCritical {
        unit: atomos_objects::UnitName::read("sshd.service")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    });
    // A sysctl declared alone, which no realiser makes so; a unit's being
    // boot-critical, a contribution to the boot assessment, which no
    // resource of the machine owns -- refused before any realiser is asked
    // (roadmap M3.207).
    let refusals = [
        format!(
            "planning: faces declares {}, which no realiser makes yet: a resource of the kind \
             sysctl is realised with every other its instance declares, never alone",
            sysctl.canonical()
        ),
        format!(
            "planning: faces: declares {}, a contribution to the boot-assessment, which no \
             resource of the machine owns",
            critical.canonical()
        ),
    ];
    for (besides, refused) in [sysctl, critical].into_iter().zip(refusals) {
        let unrealised = registry_of_modules(vec![Box::new(Faces {
            besides: vec![besides],
            ..Faces::new()
        })]);
        assert_eq!(
            face_plan(&unrealised, None)
                .map(|_| ())
                .map_err(|error| atomos_error::said(&error)),
            Err(refused)
        );
    }
}

/// Another declaring module's name, less than [`FACES`]: the action of a
/// resource both declare is its.
const ACCENTS: ModuleId = ModuleId::new("accents");

/// The plan's refusal of `modules`, said.
fn refusal_of(modules: Vec<Box<dyn Module>>) -> String {
    face_plan(&registry_of_modules(modules), None)
        .map(|_| ())
        .map_err(|error| atomos_error::said(&error))
        .expect_err("refused")
}

/// Verifies: REQ-RESOURCE-42. Technique: partition -- a download's name
/// declared at two addresses, a name a legacy step wants and a module
/// declares, and a file of a download no module declares. Oracle: the lock
/// list's one name, one file (Q-307): each is refused at the plan, naming
/// the module and the download, rather than laying another file's bytes or
/// failing at the run.
#[test]
fn a_download_s_name_of_two_files_is_refused_at_the_plan() {
    let elsewhere = Resource::Download(Download {
        name: vocabulary_name("test-face"),
        url: HttpsUrl::read("https://example.org/Other.ttf")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        reviewed: Reviewed::Unreviewed,
    });
    assert_eq!(
        refusal_of(vec![
            Box::new(Declaring {
                id: ACCENTS,
                resources: vec![elsewhere],
            }),
            Box::new(Faces::new()),
        ]),
        "planning: faces wants the download \"test-face\", which accents declares as well, as \
         (download test-face https://example.org/Other.ttf unreviewed): one name is one file"
    );
    assert_eq!(
        refusal_of(vec![
            Box::new(Faces::new()),
            Box::new(Programs {
                order: false,
                face: true,
            }),
        ]),
        "planning: faces wants the download \"test-face\", which programs wants as well, at \
         https://example.org/Test.ttf: one name is one file"
    );
    let undeclared = Resource::File(File {
        path: path("/usr/share/fonts/test/Other.ttf"),
        content: Content::Download(vocabulary_name("other-face")),
        mode: mode(0o644),
        owner: root(),
        replaces: false,
    });
    assert_eq!(
        refusal_of(vec![Box::new(Declaring {
            id: ACCENTS,
            resources: vec![undeclared],
        })]),
        "planning: accents wants the download \"other-face\", which a file reads, but no \
         module declares with its address"
    );
}

/// Verifies: REQ-RESOURCE-39. Technique: scenario -- the face's file
/// declared by one module, its download by another. Oracle: roadmap
/// M15.79 and the lock's pins (Q-307): a file reads the download wherever
/// it is declared, pinned as the lock pins it, and is laid with its bytes.
#[test]
fn a_file_of_a_download_another_module_declares_is_laid_with_its_pinned_bytes() {
    let mut face = face_resources();
    let download = face.pop().unwrap_or_else(|| panic!("the download"));
    let registry = registry_of_modules(vec![
        Box::new(Declaring {
            id: ACCENTS,
            resources: vec![download],
        }),
        Box::new(Declaring {
            id: FACES,
            resources: face,
        }),
    ]);
    let plan = face_plan(&registry, Some(&face_pin(FACE)))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let image = laid_with(&registry, &plan, FACE).unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(image.read(FACE_PATH), Some(FACE));
}

/// A module that declares from every fact the engine records before it
/// plans: the lock list's pin of `geo` and identity of `zfs`, the screen,
/// and the project's files `files/a` -- and `files/b`, which it reads only
/// where `files/a` is there -- and `files/deeper`, `unreadable` where a
/// test makes it unreadable.
struct FactsReader {
    unreadable: bool,
}

impl Module for FactsReader {
    fn id(&self) -> ModuleId {
        ModuleId::new("facts")
    }

    fn declare(&self, input: &Input<'_>, out: &mut Declarations) -> Result<(), ModuleError> {
        let project = |text: &str| {
            atomos_objects::ProjectPath::read(text)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        let said = |digest: Option<[u8; 32]>| {
            digest.map_or("absent".to_owned(), atomos_hexadecimal::encode)
        };
        let first = input.project(&project("files/a"));
        let second = first.and_then(|_| input.project(&project("files/b")));
        let directory = input.project(&project("files"));
        let deeper = if self.unreadable {
            input.project(&project("files/a/deeper"))
        } else {
            None
        };
        let pin = input.pin("geo", None)?;
        let identity = input.identity(
            &atomos_objects::PackageName::read("zfs")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            None,
        )?;
        let lines = [
            said(first),
            said(second),
            said(directory),
            pin.sha256.clone(),
            identity.to_owned(),
            format!("{:?}", input.screen()),
            said(deeper),
        ];
        out.declare(Resource::File(File {
            path: path("/etc/facts"),
            content: Content::Lines(
                lines
                    .iter()
                    .map(|line| {
                        Value::text(
                            Line::read(line)
                                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
                        )
                    })
                    .collect(),
            ),
            mode: mode(0o644),
            owner: root(),
            replaces: false,
        }));
        Ok(())
    }
}

/// Verifies: REQ-RESOURCE-39. Technique: scenario, then partition over a
/// project file there, read only once another is, a directory, a file not
/// there, and one that cannot be read. Oracle: roadmap M3.137 (the facts
/// recorded before planning: the project's file digests, the lock's pins
/// and the resolution's identities) and the review of block
/// declareexecutor, finding 2: a module declares from the lock list's pin
/// and identity and from the digests of the files it reads, through
/// `gather` and then `derive` -- never as if a file it reads were absent --
/// and a file that is there and cannot be read is refused by name.
#[test]
fn a_module_declares_from_the_lock_list_and_the_project_files_it_reads() {
    let project =
        tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let files = project.path().join("files");
    std::fs::create_dir(&files).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    std::fs::write(files.join("a"), b"first")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let sources = Sources::new(project.path());
    let geo = Pin {
        url: "https://example.org/geo.csv".to_owned(),
        sha256: "c".repeat(64),
        size: 3,
    };
    let zfs = atomos_engine::lock::Pinned {
        name: "zfs".to_owned(),
        version: "2.3.4".to_owned(),
        architecture: "amd64".to_owned(),
        sha256: "d".repeat(64),
        size: 1,
        path: "debian/pool/main/zfs_2.3.4_amd64.deb".to_owned(),
        images: [common::NAME.to_owned()].into(),
    };
    let locking = Locking {
        at: None,
        lock: Lock::of(Vec::new(), vec![zfs]).downloading(vec![atomos_engine::lock::Download {
            name: "geo".to_owned(),
            pin: geo.clone(),
            images: [common::NAME.to_owned()].into(),
        }]),
        image: common::NAME.to_owned(),
        mode: Locked::Held,
    };
    let config = common::config("");
    let generated = atomos_modulekit::material::Generated::unknown();
    let facts = |registry: &Registry| {
        let asked = common::answers(&config, registry, &generated)?;
        let aux = asked.gather(registry, &sources, Some(&locking))?;
        let plan = asked.derive(registry, &aux)?;
        Ok::<_, plan::Error>(plan.steps[0].step.realises().to_vec())
    };
    let reading = registry_of_modules(vec![Box::new(FactsReader { unreadable: false })]);
    let digest =
        |bytes: &[u8]| atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes));
    let declared = |lines: [&str; 7]| {
        format!(
            "(file /etc/facts (lines {}) 0644 (owner root root) no)",
            lines.map(|line| format!("({line})")).join(" ")
        )
    };
    let first = digest(b"first");
    let at = |facts: Result<Vec<Resource>, plan::Error>| {
        facts
            .map(|resources| {
                resources
                    .iter()
                    .map(Resource::canonical)
                    .collect::<Vec<_>>()
            })
            .map_err(|error| atomos_error::said(&error))
    };
    assert_eq!(
        at(facts(&reading)),
        Ok(vec![declared([
            &first,
            "absent",
            "absent",
            &"c".repeat(64),
            "zfs_2.3.4_amd64",
            "None",
            "absent"
        ])])
    );
    std::fs::write(files.join("b"), b"second")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        at(facts(&reading)),
        Ok(vec![declared([
            &first,
            &digest(b"second"),
            "absent",
            &"c".repeat(64),
            "zfs_2.3.4_amd64",
            "None",
            "absent"
        ])]),
        "files/b, read once files/a is known to be there"
    );
    let unreadable = registry_of_modules(vec![Box::new(FactsReader { unreadable: true })]);
    let why = at(facts(&unreadable)).expect_err("refused");
    assert!(
        why.starts_with("planning: \"files/a/deeper\", which a step reads"),
        "{why}"
    );
}
