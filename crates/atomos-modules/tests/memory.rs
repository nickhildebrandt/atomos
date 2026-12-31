// SPDX-License-Identifier: Apache-2.0

//! The memory module: zRAM, and every login bounded (Q-229) -- to what a
//! machine with a seat session, a desktop session or a kiosk, leaves them,
//! where it has one (measurement 0193).
//!
//! What it writes is the golden cases'; what is held here is what they cannot
//! show -- that the profile is in the image before the package whose script
//! reads it is installed, which is the only way it reaches every login's
//! session, and that the kiosk, whose session needs the same package, comes
//! after.

mod common;

use std::sync::Mutex;

use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
use atomos_modulekit::sources::Sources;

use common::files::text;

/// Where `pam-auth-update` reads the profile from.
const PROFILE: &str = "/usr/share/pam-configs/atomos-logins";

/// A sandbox that says, of every run that installs logind's PAM module,
/// whether the profile was already in the image, and the person's mask's
/// ([`atomos_modules::users::MASK_PROFILE`]).
#[derive(Default)]
struct Watching {
    profile_there: Mutex<Vec<(bool, bool)>>,
}

impl Sandbox for Watching {
    fn facility(&self) -> Option<&dyn atomos_modulekit::facility::Facility> {
        Some(&common::sandboxes::StandIn)
    }

    fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
        Some(&common::sandboxes::Chooses)
    }

    fn downloads(&self) -> Option<&dyn atomos_modulekit::download::Downloads> {
        Some(&common::sandboxes::Months)
    }

    fn run(&self, image: &mut Rootfs, grant: &Grant) -> Result<(), Refusal> {
        let commands = grant.commands();
        if common::sandboxes::handed(commands)
            .iter()
            .any(|name| name == "libpam-systemd")
        {
            self.profile_there
                .lock()
                .expect("nothing else holds it")
                .push((
                    image.exists(PROFILE),
                    image.exists(atomos_modules::users::MASK_PROFILE),
                ));
        }
        Ok(())
    }
}

/// `source` built with `sandbox`: the tree, and the modules of the plan's
/// steps in their order.
fn build_in_order(source: &str, sandbox: &Watching) -> (Rootfs, Vec<&'static str>) {
    let config = common::projects::alone(source).expect("the fixture parses");
    let registry = atomos_modules::registry().expect("it registers");
    let mut auxiliary = Auxiliary::new();
    common::faces_pinned_in(&mut auxiliary);
    let plan = plan::derive(&config, &registry, &auxiliary).expect("a plan");
    let order = plan
        .steps
        .iter()
        .map(|planned| planned.module.word())
        .collect();
    let mut image = common::image();
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        sandbox,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (image, order)
}

#[test]
fn every_login_s_profile_is_there_before_the_package_whose_script_reads_it() {
    // libpam-systemd's script runs pam-auth-update, which writes Debian's
    // sessions from the profiles there are: one written after it would be in
    // no login's session at all.
    let sandbox = Watching::default();
    let (image, _) = build_in_order("", &sandbox);
    assert_eq!(
        sandbox
            .profile_there
            .lock()
            .expect("ours")
            .iter()
            .map(|(profile, _)| *profile)
            .collect::<Vec<_>>(),
        [true],
        "installed once, with the profile there"
    );
    // A profile has no comments: its first line is its first field.
    let profile = text(&image, PROFILE);
    assert!(profile.starts_with("Name: "), "{profile}");
    assert!(
        profile.ends_with("Session:\n\trequired\tpam_namespace.so\n"),
        "{profile}"
    );
}

/// Verifies: REQ-PERM-295. Technique: scenario of the build's order, with
/// the profile's place and text. Oracle: pam-auth-update(8) -- the script of
/// a package that brings a profile puts the profiles there are into Debian's
/// sessions, so one laid after the last such script is in none -- and
/// `pam_umask(8)`.
#[test]
fn a_person_s_mask_is_there_before_the_package_whose_script_reads_it() {
    let sandbox = Watching::default();
    let (image, _) = build_in_order("", &sandbox);
    assert_eq!(
        sandbox
            .profile_there
            .lock()
            .expect("ours")
            .iter()
            .map(|(_, mask)| *mask)
            .collect::<Vec<_>>(),
        [true],
        "installed once, with the person's mask there"
    );
    // A profile of its own, the users module's, after Debian's own
    // `pam_umask`; and the memory module's without it.
    let mask = text(&image, atomos_modules::users::MASK_PROFILE);
    assert!(mask.starts_with("Name: "), "{mask}");
    assert!(
        mask.ends_with(&format!(
            "Session-Type: Additional\nSession:\n{}",
            atomos_config::accounts::persons_mask_in_a_session()
        )),
        "{mask}"
    );
    assert!(!text(&image, PROFILE).contains("pam_umask"));
}

#[test]
fn a_login_root_opens_for_an_account_is_every_login_s() {
    // With no `su` on an image (decision 0325), `runuser -l` is root's way
    // into an account -- the memory and media claims' -- and its session is
    // Debian's sessions, every login's, where the profile is.
    let (image, _) = build_in_order("", &Watching::default());
    let stack: Vec<String> = text(&image, "/etc/pam.d/runuser-l")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        stack,
        [
            "auth\tinclude\trunuser",
            "session\toptional\tpam_keyinit.so force revoke",
            "session\trequired\tpam_limits.so",
            "@include common-session",
        ]
    );
}

#[test]
fn each_login_has_its_own_temporary_directories_a_fifth_and_all_of_them_a_quarter() {
    let sandbox = Watching::default();
    let (image, _) = build_in_order("", &sandbox);
    // A tmpfs of its own on each, a tenth of the memory; root sees the
    // machine's, to clean up after the rest.
    let namespaces = text(&image, "/etc/security/namespace.conf");
    let lines: Vec<&str> = namespaces
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(
        lines,
        [
            "/tmp\t/tmp/\ttmpfs:mntopts=size=10%,nosuid,nodev,noexec:noinit\troot",
            "/var/tmp\t/var/tmp/\ttmpfs:mntopts=size=10%,nosuid,nodev,noexec:noinit\troot",
            "/dev/shm\t/dev/shm/\ttmpfs:mntopts=size=10%,nosuid,nodev,noexec:noinit\troot",
        ]
    );
    let slice = text(
        &image,
        "/etc/systemd/system/user.slice.d/20-atomos-logins.conf",
    );
    assert!(
        slice.ends_with("[Slice]\nMemoryMax=25%\nMemorySwapMax=0\n"),
        "{slice}"
    );
    // And each login a fifth, in the scope logind makes it: less than the
    // quarter, so one that fills what it may hold meets its own bound first.
    let each = text(
        &image,
        "/etc/systemd/system/session-.scope.d/20-atomos-login.conf",
    );
    assert!(
        each.ends_with("[Scope]\nMemoryMax=20%\nMemorySwapMax=0\n"),
        "{each}"
    );
    // And each account a quarter, its logins and its own service manager
    // together: above a login's fifth, so that the login is killed first.
    let account = text(
        &image,
        "/etc/systemd/system/user-.slice.d/20-atomos-account.conf",
    );
    assert!(
        account.ends_with("[Slice]\nMemoryMax=25%\nMemorySwapMax=0\n"),
        "{account}"
    );
}

/// A machine with a desktop session for ada.
const DESKTOP: &str =
    "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n";

/// A machine whose kiosk shows a page as the account kiosk.
const KIOSK_PAGE: &str = "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  url: \
                          https://intranet.example.com/lobby\n";

/// A machine whose kiosk shows one program on its console, as the account
/// kiosk.
const KIOSK_TEXT: &str = "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
                          command: [/usr/bin/top]\n  display: text\n";

/// Every kind of seat session, and the account it runs its programs as.
const SEAT_SESSIONS: [(&str, &str); 3] = [
    (DESKTOP, "ada"),
    (KIOSK_PAGE, "kiosk"),
    (KIOSK_TEXT, "kiosk"),
];

#[test]
fn a_seat_session_s_account_holds_what_every_login_together_may() {
    // Every other account a quarter; the seat session's, once it is made,
    // what every login together may, in swap and kept as they are, by the
    // id the image gave it -- the step of the session's module, after the
    // account's, which the build refuses to run before it. A desktop
    // session's person and a kiosk's account alike (partition: each kind of
    // seat session).
    for (source, name) in SEAT_SESSIONS {
        let sandbox = Watching::default();
        let (image, _) = build_in_order(source, &sandbox);
        let config = common::projects::alone(source).expect("the fixture parses");
        let uid = atomos_config::accounts::id_of(&config.users, name).expect("its id");
        let held = text(
            &image,
            &format!("/etc/systemd/system/user-{uid}.slice.d/30-atomos-seat-account.conf"),
        );
        assert!(
            held.ends_with("[Slice]\nMemoryMax=60%\nMemorySwapMax=15%\nMemoryLow=30%\n"),
            "{name}: {held}"
        );
        assert!(
            held.contains(&format!(
                "# {name}, an account the seat session runs its programs as"
            )),
            "{held}"
        );
        let account = text(
            &image,
            "/etc/systemd/system/user-.slice.d/20-atomos-account.conf",
        );
        assert!(account.contains("MemoryMax=25%\n"), "{name}: {account}");
        let slice = text(
            &image,
            "/etc/systemd/system/user.slice.d/20-atomos-logins.conf",
        );
        assert!(
            slice.ends_with("[Slice]\nMemoryMax=60%\nMemorySwapMax=15%\nMemoryLow=30%\n"),
            "{name}: {slice}"
        );
        // Each login a fifth, none of it in swap, as anywhere.
        let each = text(
            &image,
            "/etc/systemd/system/session-.scope.d/20-atomos-login.conf",
        );
        assert!(
            each.ends_with("[Scope]\nMemoryMax=20%\nMemorySwapMax=0\n"),
            "{name}: {each}"
        );
        let services = text(
            &image,
            "/etc/systemd/system/system.slice.d/20-atomos-services.conf",
        );
        assert!(
            services.ends_with("[Slice]\nMemoryMin=8%\n"),
            "{name}: {services}"
        );
    }
}

/// Requirement: decision 0152 as amended 2026-12-26 (measurement 0412) --
/// what an image's slices beside the base and the workload keep, as
/// atomos-init reads it from the image's own drop-ins at every start, is
/// what the build reckons the workload's declared need against
/// (`atomos_config::memory::Shares::kept`): the logins' protection and the
/// services' guarantee with a seat session, nothing without one. Technique:
/// partition, every kind of seat session and none. Oracle: the module's
/// drop-ins as built, read by atomos-init's one reader.
#[test]
fn what_the_slices_keep_is_what_the_build_reckons_the_workload_s_declared_need_against() {
    use atomos_config::memory::Shares;
    for (source, shares) in SEAT_SESSIONS
        .map(|(source, _)| (source, Shares::WITH_SEAT_SESSION))
        .into_iter()
        .chain([("", Shares::WITHOUT_SEAT_SESSION)])
    {
        let sandbox = Watching::default();
        let (image, _) = build_in_order(source, &sandbox);
        let root = tempfile::tempdir().expect("a directory of the test's own");
        for (path, _) in image.under(atomos_config::layers::UNITS) {
            let path = path.trim_start_matches('/');
            let Some(contents) = image.read(&format!("/{path}")) else {
                continue;
            };
            let laid = root.path().join(path);
            std::fs::create_dir_all(laid.parent().expect("its directory"))
                .and_then(|()| std::fs::write(&laid, contents))
                .expect("laid out");
        }
        assert_eq!(
            atomos_init_interface::layers::kept(root.path())
                .expect("the slices say what they keep"),
            shares.kept(),
            "{source}"
        );
    }
    assert_eq!(Shares::WITH_SEAT_SESSION.kept(), 38);
}

#[test]
fn a_kiosk_s_program_on_its_screen_runs_in_its_account_s_slice() {
    // What the seat shows runs as logins do, held with the logins'
    // (D-20261223-0720-3): the page's browser in the kiosk's account's
    // slice, the slice the account's drop-in holds; the compositor in the
    // session logind makes it, which no slice of the unit's says anything
    // of.
    let sandbox = Watching::default();
    let (image, _) = build_in_order(KIOSK_PAGE, &sandbox);
    let config = common::projects::alone(KIOSK_PAGE).expect("the fixture parses");
    let uid = atomos_config::accounts::id_of(&config.users, "kiosk").expect("its id");
    let program = text(&image, "/etc/systemd/system/atomos-kiosk-program.service");
    let slices: Vec<&str> = program
        .lines()
        .filter(|line| line.starts_with("Slice="))
        .collect();
    assert_eq!(slices, [format!("Slice=user-{uid}.slice")], "{program}");
    let compositor = text(&image, "/etc/systemd/system/atomos-kiosk.service");
    assert!(
        compositor.contains("\nPAMName=atomos-kiosk\n"),
        "{compositor}"
    );
}

#[test]
fn a_seat_session_s_survivors_are_each_kept_what_they_run_in() {
    // Each by its measured working set and room to spare, a size.
    let sandbox = Watching::default();
    let (image, _) = build_in_order(DESKTOP, &sandbox);
    for (unit, kept) in [
        ("systemd-logind.service", "4M"),
        ("systemd-journald.service", "16M"),
        ("NetworkManager.service", "16M"),
        ("atomos-time.service", "8M"),
        ("atomos-time-steer.service", "8M"),
    ] {
        let drop_in = text(
            &image,
            &format!("/etc/systemd/system/{unit}.d/20-atomos-survives.conf"),
        );
        assert!(
            drop_in.ends_with(&format!("[Service]\nMemoryMin={kept}\n")),
            "{unit}: {drop_in}"
        );
        assert!(drop_in.contains("measurement 0193"), "{unit}: {drop_in}");
    }
}

#[test]
fn without_a_seat_session_nothing_is_kept_for_the_services() {
    // Their three quarters are theirs by the logins' bound alone, as
    // measurement 0052 found.
    let sandbox = Watching::default();
    let (image, _) = build_in_order("", &sandbox);
    for nothing in [
        "/etc/systemd/system/system.slice.d/20-atomos-services.conf",
        "/etc/systemd/system/systemd-logind.service.d/20-atomos-survives.conf",
    ] {
        assert!(
            !image.exists(nothing),
            "a guarantee where nothing calls for one: {nothing}"
        );
    }
}

/// A build of `image` for the memory module's steps alone.
fn memory_runs(image: &mut Rootfs, step: &atomos_modulekit::step::Step) -> Result<(), String> {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;

    let mut build = Build {
        image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &common::sandboxes::Nothing,
        written: &atomos_modulekit::written::Written::default(),
    };
    atomos_modules::memory::Memory
        .run(step, &mut build)
        .map_err(|error| atomos_error::said(&error))
}

#[test]
fn a_step_with_shares_no_machine_is_held_to_is_refused_rather_than_guessed_at() {
    // The planner hands the run the shares as they print, one of the sets
    // there are: none, or a set that is none of them, is no step of its.
    use atomos_config::memory::Shares;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let step = || {
        Step::new(
            atomos_modules::memory::ID,
            "bound",
            atomos_modulekit::limit::Limit::minutes(1),
        )
    };
    let other = Shares {
        logins: 50,
        ..Shares::WITH_SEAT_SESSION
    };
    for refused in [step(), step().with("shares", other.to_string())] {
        let why = memory_runs(&mut image, &refused).expect_err("refused");
        assert!(
            why.contains("a step with no shares in it a machine is held to"),
            "{why}"
        );
    }
}

#[test]
fn under_the_preview_the_network_kept_is_the_atomos_network_manager() {
    // Requirement: the review's finding 1 on decision 0338 -- the step
    // that names the atomos Network Manager keeps it what it runs in, as
    // the network that must survive, and keeps NetworkManager's drop-in
    // for a unit the image does not carry nowhere. Technique: partition by
    // the step's network. Oracle: measurement 0193's rule and the
    // survivors' table.
    use atomos_config::machine::{NETWORK_MANAGER_UNIT, Subsystem};
    use atomos_config::memory::{Shares, survivors};
    use atomos_modulekit::step::Step;

    let step = || {
        Step::new(
            atomos_modules::memory::ID,
            "bound",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("shares", Shares::WITH_SEAT_SESSION.to_string())
        // Weighs none of the list here: what it weighs is
        // `every_unit_of_the_protected_list_is_written_with_its_row_s_weight`'s.
        .with("protected", "")
    };
    let mut image = common::image();
    memory_runs(&mut image, &step().with("network", NETWORK_MANAGER_UNIT)).expect("it runs");
    let network = survivors(Subsystem::AtomosNetworkManager)
        .into_iter()
        .find(|survivor| survivor.unit == NETWORK_MANAGER_UNIT)
        .expect("the network that must survive");
    let drop_in = text(
        &image,
        &format!("/etc/systemd/system/{NETWORK_MANAGER_UNIT}.d/20-atomos-survives.conf"),
    );
    assert!(
        drop_in.ends_with(&format!("[Service]\nMemoryMin={}M\n", network.mebibytes)),
        "{drop_in}"
    );
    // Without the input, the step is today's: NetworkManager's.
    let mut today = common::image();
    memory_runs(&mut today, &step()).expect("it runs");
    assert!(today.exists("/etc/systemd/system/NetworkManager.service.d/20-atomos-survives.conf"));
    // A network the planner names nothing by is refused, never guessed at.
    let why = memory_runs(
        &mut common::image(),
        &step().with("network", "NetworkManager.service"),
    )
    .expect_err("refused");
    assert!(
        why.contains(
            "a step whose network that must survive is NetworkManager.service, which the planner \
             does not produce"
        ),
        "{why}"
    );
}

#[test]
fn the_kiosk_whose_session_needs_the_same_package_comes_after() {
    // The kiosk's session is logind's too. Were the kiosk first to install
    // the package, the memory module's install would do nothing, and the
    // profile would be read by no script.
    let sandbox = Watching::default();
    let (_, order) = build_in_order(
        "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
         url: https://intranet.example.com/lobby\n",
        &sandbox,
    );
    let at = |module: &str| {
        order
            .iter()
            .position(|planned| *planned == module)
            .unwrap_or_else(|| panic!("{module} is planned: {order:?}"))
    };
    assert!(at("memory") < at("kiosk"), "{order:?}");
    assert_eq!(
        *sandbox.profile_there.lock().expect("ours"),
        [(true, true)],
        "{order:?}"
    );
}

#[test]
fn the_media_stack_whose_packages_bring_the_same_package_comes_after() {
    // WirePlumber, `pipewire-pulse` and GStreamer's plugins depend on
    // libpam-systemd (Debian 13). Installed before the memory module's step,
    // they bring it without the profile, its script runs then, and the
    // memory module's install of it later does nothing: no login has a
    // directory of its own (the desktop test's QEMU machine showed it).
    let sandbox = Watching::default();
    let (_, order) = build_in_order(DESKTOP, &sandbox);
    let at = |module: &str| {
        order
            .iter()
            .position(|planned| *planned == module)
            .unwrap_or_else(|| panic!("{module} is planned: {order:?}"))
    };
    assert!(at("memory") < at("media"), "{order:?}");
}

/// Verifies: speed-r8's D-R8-1 (a); decision 0354, item 2; the
/// coordinator's ruling of 2026-12-31 on a bound of its own. Technique: the
/// one table the modules write and the claims read, walked for every
/// example machine. Oracle: each unit of the protected list the machine
/// runs says its row's weight where systemd reads it last -- its own unit
/// where atomos writes it, the memory module's drop-in, read after every
/// other, where its package ships it -- -999 exactly where the image bounds
/// its memory (`MemoryMax=`) and -1000 where nothing does; and sshd's unit
/// says 0 and runs on past a killed connection.
#[test]
fn every_unit_of_the_protected_list_is_written_with_its_row_s_weight() {
    use atomos_config::memory::{Described, protected};

    for machine in &common::every_example_machine() {
        let (config, image) = common::example(machine);
        let rows = protected(&config);
        assert!(rows.len() >= 3, "{machine}: {rows:?}");
        for row in rows {
            let unit = &row.unit;
            let weight = format!("\nOOMScoreAdjust={}\n", row.weight());
            // Everything of the unit's the image writes: its unit, or each
            // of its drop-ins.
            let (path, written) = match row.described {
                Described::ByAtomos => {
                    let path = format!("/etc/systemd/system/{unit}");
                    let written = text(&image, &path);
                    (path, written)
                }
                Described::ByItsPackage => {
                    let directory = format!("/etc/systemd/system/{unit}.d");
                    let written = image
                        .under(&directory)
                        .into_iter()
                        .map(|(path, _)| {
                            text(&image, &format!("/{}", path.trim_start_matches('/')))
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    let weighed =
                        text(&image, &format!("{directory}/95-atomos-out-of-memory.conf"));
                    assert!(
                        weighed.contains("decision 0354") && weighed.ends_with(&weight[..]),
                        "{machine}: {unit}: {weighed}"
                    );
                    (directory, written)
                }
            };
            assert!(written.contains(&weight), "{machine}: {path}: {written}");
            assert_eq!(
                written.contains("\nMemoryMax="),
                row.bounded,
                "{machine}: {path} bounds its memory other than its row says: {written}"
            );
        }
        if config.ssh.is_some() {
            let ssh = text(
                &image,
                "/etc/systemd/system/ssh.service.d/95-atomos-out-of-memory.conf",
            );
            assert!(
                ssh.ends_with("[Service]\nOOMScoreAdjust=0\nOOMPolicy=continue\n"),
                "{machine}: {ssh}"
            );
        }
    }
}

/// A step of the memory module's with the shares a machine without a seat
/// session is held to, and `protected` the services of the list it weighs.
fn weighing(protected: Option<&str>) -> atomos_modulekit::step::Step {
    let step = atomos_modulekit::step::Step::new(
        atomos_modules::memory::ID,
        "bound",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with(
        "shares",
        atomos_config::memory::Shares::WITHOUT_SEAT_SESSION.to_string(),
    );
    match protected {
        Some(units) => step.with("protected", units.to_owned()),
        None => step,
    }
}

/// Verifies: decision 0354, item 2 (no second list). Technique: error
/// guessing at the step the planner hands the run. Oracle: a unit the
/// protected list does not name is refused, as is a step that names none.
#[test]
fn a_unit_the_protected_list_does_not_name_is_never_weighed_out_of_reach() {
    let mut image = common::image();
    let why = memory_runs(&mut image, &weighing(None)).expect_err("refused");
    assert!(
        why.contains("a step that names no services a package ships of the protected list"),
        "{why}"
    );
    let why =
        memory_runs(&mut image, &weighing(Some("dbus.service ssh.service"))).expect_err("refused");
    assert!(
        why.contains("ssh.service is weighed out of the out-of-memory killer's reach, and the protected list does not name it"),
        "{why}"
    );
    let mut image = common::image();
    memory_runs(
        &mut image,
        &weighing(Some("NetworkManager.service zfs-zed.service")),
    )
    .unwrap_or_else(|why| panic!("{why}"));
    let zed = text(
        &image,
        "/etc/systemd/system/zfs-zed.service.d/95-atomos-out-of-memory.conf",
    );
    assert!(
        zed.contains(
            "# Storage's response to what its pools go through:\n# on the protected list \
             (decision 0354), the kernel's out-of-memory\n"
        ),
        "{zed}"
    );
    // Each line of its reason as long as any drop-in's: 72 columns.
    for line in zed
        .lines()
        .skip_while(|line| !line.starts_with("# Storage's"))
        .take(3)
    {
        assert!(line.chars().count() <= 72, "{line:?}");
    }
    assert!(zed.ends_with("[Service]\nOOMScoreAdjust=-1000\n"), "{zed}");
}

/// Requirement: the system bus, out of the killer's reach, keeps an account
/// that reads nothing no more than its limits let it -- its sender held
/// back once the bus keeps what it reads of one connection, 1 MiB, and 96
/// connections an account -- and serves another connection meanwhile;
/// every example image has the limits (decision 0354, amended 2026-12-30).
/// Technique: the limits file every image writes, read by Debian's
/// `dbus-daemon` configured as an image's system bus, against a sender of
/// eight times the queue and connections opened until one is refused.
/// Oracle: dbus-daemon(1)'s `max_incoming_bytes`, `max_outgoing_bytes` and
/// `max_connections_per_user`, and the file's text in each image.
#[test]
fn the_bus_keeps_an_account_that_reads_nothing_within_its_limits() {
    use atomos_dbus::connection::{Connection, Error};
    use atomos_dbus::message::Message;
    use atomos_dbus::specified::{BUS, BUS_PATH, LIMITS_EXCEEDED};
    use atomos_dbus::value::{Array, Value};
    use atomos_modules::bus::{LIMITS, limits_text};
    use atomos_testkit::timeout::Timeout;

    const CHUNK: usize = 64 << 10;
    for machine in &common::every_example_machine() {
        let (_, image) = common::example(machine);
        assert_eq!(
            text(&image, LIMITS),
            format!("{}\n", limits_text()),
            "{machine}"
        );
    }
    let bus = atomos_testkit::dbus_daemon::DbusDaemon::system("bus-limits", Some(&limits_text()));
    let within = Timeout::Answer.duration();
    let (hoarder, mut sender, mut third) = (bus.connect(), bus.connect(), bus.connect());
    let signal = Message::signal("/", atomos_namespace::name!("Test"), "Hoarded")
        .and_then(|signal| signal.with_destination(hoarder.unique_name()))
        .and_then(|signal| signal.with_body(vec![Value::Array(Array::of_bytes(&[0; CHUNK]))]))
        .expect("a signal");
    // Sent until the bus stops reading the sender, once what it sent and
    // the bus keeps for the hoarder is what the bus reads of one
    // connection: held back, within 3 MiB -- that and the two sockets'
    // buffers -- of the 8 MiB it would send.
    let mut sent = 0;
    for _ in 0..128 {
        match sender.send(&signal, within) {
            Err(Error::TimedOut(_)) => break,
            done => {
                done.expect("sent");
                sent += CHUNK;
            }
        }
    }
    assert!(sent <= 3 << 20, "the bus took {sent} bytes for a hoarder");
    let ask = Message::method_call(BUS_PATH, "GetId")
        .and_then(|call| call.with_interface(BUS))
        .and_then(|call| call.with_destination(BUS.word()))
        .expect("a call");
    third
        .call(&ask, within)
        .expect("another connection is served");
    let mut held = vec![hoarder, sender, third];
    let refused = loop {
        match Connection::open(bus.address(), within) {
            Ok(connection) if held.len() < 97 => held.push(connection),
            Ok(_) => break None,
            Err(Error::Refused { name, .. }) => break Some(name),
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    };
    assert_eq!(refused.as_deref(), Some(LIMITS_EXCEEDED.word()));
    assert_eq!(held.len(), 96);
}
