// SPDX-License-Identifier: Apache-2.0

//! Installing a package, for real.
//!
//! Everything about what the module asks for is checked next door without a
//! network. What only this can answer is whether dpkg is content with the
//! tree it is handed: whether a root filesystem laid from Debian's own
//! packages (Q-375), owned by ids a user namespace made up, with `/proc`
//! bound in from the machine outside, is a system `dpkg` will install into --
//! and that no service starts while it does, and no policy that forbids one
//! is left behind (M15.30).
//!
//! Like the sandbox's own test, this binary is **both halves** — run with the
//! sentinel it is the inside of a sandbox — so it has a `main` rather than the
//! usual harness.
//!
//! Behind the `network` feature: it talks to a Debian mirror.

use std::path::PathBuf;
use std::process::ExitCode;

use atomos_error::said;
use atomos_fnmatch::Flags;
use atomos_journal::Priority;
use atomos_journal::message::build::FILE_ATTRIBUTE_LEFT_OUT;
use atomos_test_harness::{Failed, Threads, Trial};

mod common;

/// What this binary answers to when it is the inside rather than the test.
const SENTINEL: &str = "__sandbox";

/// What is installed: small, with one dependency nobody named.
///
/// The question here is whether dpkg is content with the tree it is handed,
/// not how long a big package takes.
const PACKAGES: &[&str] = &["tcpdump"];

/// How much the test's programs may write, each run (Q-308): the largest
/// is dpkg laying Debian's root, its files unpacked once more over the ones
/// the extractor laid. The engine grows a step's room by what it installs;
/// these runs are no step's, so the room is the root's whole.
const ROOM: atomos_modulekit::room::Room = atomos_modulekit::room::Room::large(
    2048,
    262_144,
    "Debian's root laid by dpkg in one run, which no step's room grows for here",
);

#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    // The program started again inside the sandbox, by its sentinel: a
    // child mode, no run of tests, its words the sandbox's own; every
    // other start is the harness's, which reads libtest's words.
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        let work = PathBuf::from(&arguments[2]);
        return match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", said(&error));
                ExitCode::FAILURE
            }
        };
    }
    atomos_test_harness::main(Threads::Main, |_| {
        vec![Trial::test(
            "a_package_is_installed_by_dpkg_into_a_root_of_debian_s_own_and_starts_no_service",
            || {
                // The run's log, said with it where it failed.
                let log = atomos_testkit::heard::listen();
                if run() == ExitCode::SUCCESS {
                    Ok(())
                } else {
                    Err(Failed::from(format!(
                        "a claim above failed; the run's log:\n{log}"
                    )))
                }
            },
        )]
    })
}

/// What one installed package leaves behind, claim by claim.
///
/// Out of line only because there is a limit on how long a function may be, and
/// a list of claims is the part of a test that should be readable straight
/// through.
fn what_the_package_left(
    image: &atomos_modulekit::rootfs::Rootfs,
    base: &std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
) -> Vec<(&'static str, bool)> {
    vec![
        (
            "the package is in the image",
            image.exists("/usr/bin/tcpdump"),
        ),
        (
            "dpkg says it is installed and configured",
            String::from_utf8_lossy(image.read("/var/lib/dpkg/status").unwrap_or_default())
                .contains("Package: tcpdump"),
        ),
        (
            // tcpdump cannot capture anything without libpcap, and nothing in
            // the configuration mentioned it: what is being checked is that the
            // resolver chose rather than that a name was copied.
            "its dependencies came with it",
            image.len() > base.len() && image.entries().keys().any(|path| path.contains("libpcap")),
        ),
        (
            "the index it was found through does not ship",
            !holds_files(image, "/var/lib/apt/lists"),
        ),
        (
            // Where the build handed dpkg the packages is bound over the tree
            // for the run alone, and its mount point goes too (Q-103).
            "neither do the packages it was installed from, nor where they were handed over",
            !image.exists("/var/cache/atomos") && !base.contains_key("var/cache/atomos"),
        ),
        (
            // atomos's own policy-rc.d, there for every run of dpkg so that no
            // script starts a service in the sandbox, and taken away after it
            // (M15.30): no image forbids its services to start.
            "no policy that forbids starting a service is left behind",
            !image.exists("/usr/sbin/policy-rc.d") && !base.contains_key("usr/sbin/policy-rc.d"),
        ),
        (
            "the binary belongs to root, as the package says",
            image
                .entry("/usr/bin/tcpdump")
                .is_some_and(|entry| entry.owner == atomos_modulekit::rootfs::Owner::ROOT),
        ),
        (
            // The one thing that cannot be checked from inside the image: that
            // the machine the sandbox ran on is not part of it.
            "the machine it was built on is not in the image",
            !image.exists("/proc/self") && !image.exists("/sys/kernel"),
        ),
        (
            // No file of an image raises a privilege (decision 0325): every
            // one the root and the install laid, not a few by name.
            "no file of the root or of what was installed is set-user-ID, set-group-ID or has \
             capabilities",
            raising(base.iter()).is_empty() && raising(image.entries().iter()).is_empty(),
        ),
        (
            // What Debian ships set-user-ID or set-group-ID and something
            // on a machine calls -- systemd's mounts, pam_unix's helper --
            // is there, without the bits.
            "the root's mount, umount and unix_chkpwd are there, without their bits",
            ["/usr/bin/mount", "/usr/bin/umount", "/usr/sbin/unix_chkpwd"]
                .iter()
                .all(|path| {
                    image
                        .entry(path)
                        .is_some_and(|entry| entry.mode & atomos_config::schema::SET_ID == 0)
                }),
        ),
        (
            // And what nothing calls is not unpacked at all.
            "the root's set-ID programs with no caller are left out",
            NO_CALLER
                .iter()
                .all(|path| !image.exists(path) && !base.contains_key(&path[1..])),
        ),
        (
            // What `useradd` leaves behind when a package's script makes a
            // service account: the previous contents of files this project
            // writes itself.
            "the account files a package's script replaced do not ship",
            !image.exists("/etc/passwd-") && !image.exists("/etc/group-"),
        ),
        (
            // The login records base-files' script makes (Q-145): with none
            // there, what would write them writes nothing.
            "wtmp, btmp and lastlog do not ship",
            ["/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog"]
                .iter()
                .all(|path| !image.exists(path)),
        ),
        (
            // Two copies of a one-and-a-half-megabyte template database, for
            // questions nothing will ask again.
            "the answers dpkg asked for while installing do not ship",
            !holds_files(image, "/var/cache/debconf"),
        ),
        (
            // Debian's presets enable a daily apt upgrade on any machine that
            // installs apt. This one updates by being replaced, so a timer that
            // fetches indexes every day is a network call that can achieve
            // nothing -- and a database backup into a RAM overlay is worse.
            "nothing periodic tries to administer the machine",
            [
                "apt-daily.timer",
                "apt-daily-upgrade.timer",
                "dpkg-db-backup.timer",
            ]
            .iter()
            .all(|unit| !image.exists(&format!("/etc/systemd/system/timers.target.wants/{unit}"))),
        ),
        (
            // And the cron half is turned off rather than taken away: those files
            // are the apt and dpkg packages' own, §12a says nothing a package
            // ships is deleted, and both of them read APT::Periodic.
            "the cron scripts a package shipped are neutralised, not deleted",
            image.exists("/etc/cron.daily/apt-compat")
                && image.exists("/etc/cron.daily/dpkg")
                && String::from_utf8_lossy(
                    image
                        .read("/etc/apt/apt.conf.d/99-atomos.conf")
                        .unwrap_or_default(),
                )
                .contains("APT::Periodic::Unattended-Upgrade \"0\""),
        ),
        (
            // The build reached the mirror, and dpkg reached nothing: what the
            // image carries is no resolver anybody inherited.
            "the resolver the build used is not the image's resolver",
            image
                .read("/etc/resolv.conf")
                .is_none_or(|holds| holds.trim_ascii().is_empty()),
        ),
    ]
}

/// What the root holds that systemd's `home.conf`, which its recipe leaves
/// out (D-20261226-1701), only made: `/home` and `/srv`, as base-files
/// makes them, so that nothing sets them again at a start.
fn what_home_conf_made(base: &atomos_modulekit::rootfs::Rootfs) -> (String, bool) {
    (
        "/home and /srv are in the root, directories, 0755, root's".to_owned(),
        ["/home", "/srv"].iter().all(|path| {
            base.entry(path).is_some_and(|entry| {
                matches!(entry.content, atomos_modulekit::rootfs::Content::Directory)
                    && entry.mode & 0o7777 == 0o755
                    && entry.owner == atomos_modulekit::rootfs::Owner::ROOT
            })
        }),
    )
}

/// What installing left under `/var/log`: nothing of anybody's own, as
/// everything logs to the journal.
fn what_it_logged(
    image: &atomos_modulekit::rootfs::Rootfs,
    base: &std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
) -> Vec<(&'static str, bool)> {
    vec![
        (
            // Everything logs to the journal: what dpkg and
            // update-alternatives would keep a file of goes nowhere, by a link
            // that is there after a real install. That dpkg's record reaches
            // the journal is the booted machine's to show.
            "dpkg's, update-alternatives' and fontconfig's logs are links to /dev/null",
            [
                "/var/log/dpkg.log",
                "/var/log/alternatives.log",
                "/var/log/fontconfig.log",
            ]
            .iter()
            .all(|path| {
                image.entry(path).map(|entry| &entry.content)
                    == Some(&atomos_modulekit::rootfs::Content::Symlink(
                        "/dev/null".to_owned(),
                    ))
            }),
        ),
        (
            // And no file of anybody's own is left under /var/log by
            // installing something -- what is there, the root had.
            "installing writes no log file",
            image.entries().iter().all(|(path, entry)| {
                !path.starts_with("var/log/")
                    || !matches!(entry.content, atomos_modulekit::rootfs::Content::File(_))
                    || base.contains_key(path)
            }),
        ),
    ]
}

/// One request, on a tree of its own.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn install_of(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
    packages: &[&str],
) -> Result<atomos_modulekit::rootfs::Rootfs, atomos_modulekit::module::Error> {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::sources::Sources;

    let mut image =
        atomos_modulekit::rootfs::Rootfs::seeded(entries).expect("a tree the image can hold");
    atomos_modules::apt::install(
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox,
            written: &atomos_modulekit::written::Written::default(),
        },
        &atomos_modules::apt::Request::of(packages).expect("packages by name"),
    )?;
    Ok(image)
}

/// The tree `outcome` laid; where it failed, none, and `FAILED:` said with
/// `what` was laid and [`why`].
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn laid_or_said(
    outcome: Result<atomos_modulekit::rootfs::Rootfs, atomos_modulekit::module::Error>,
    what: &str,
) -> Option<atomos_modulekit::rootfs::Rootfs> {
    outcome
        .map_err(|error| println!("FAILED: {what}{}", said(&error)))
        .ok()
}

/// The same request again, on the same tree, on the same day.
///
/// §13 says packages are the exception to byte identity *because a mirror
/// changes on somebody else's schedule*, and that is the only latitude it
/// gives. Two runs a second apart that disagree mean something inside the step
/// is not a function of its inputs — a timestamp, a map iterated, a temporary
/// name — and every layer built on it is a different image for a reason nobody
/// can see.
fn install_again(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
) -> Result<atomos_modulekit::rootfs::Rootfs, atomos_modulekit::module::Error> {
    install_of(entries, sandbox, PACKAGES)
}

/// What the root keeps of its packages, as dpkg configured them under the
/// filters: coreutils' translations, its licence and no manual page; and no
/// index of the info manuals, which base-files' script writes into their
/// directory wherever it is.
fn what_the_root_keeps(base: &atomos_modulekit::rootfs::Rootfs) -> Vec<(String, bool)> {
    vec![
        (
            "a package of the root keeps its translations: coreutils' German messages".to_owned(),
            base.exists("/usr/share/locale/de/LC_MESSAGES/coreutils.mo"),
        ),
        (
            "a package of the root keeps its licence and no manual: coreutils' copyright file, \
             and not ls(1)"
                .to_owned(),
            base.exists("/usr/share/doc/coreutils/copyright")
                && !base.exists("/usr/share/man/man1/ls.1.gz"),
        ),
        (
            "nor an index of the info manuals: base-files' script, which writes one into \
             their directory where it is, found none"
                .to_owned(),
            !base.exists("/usr/share/info/dir") && !base.exists("/usr/share/info"),
        ),
    ]
}

/// What dpkg leaves out of a package and what it keeps, by the filters the
/// module writes, from real dpkg: every package's translations reach the
/// image (the owner, 2026-12-20) -- coreutils' in the root
/// ([`what_the_root_keeps`]), and a catalogue of a package atomos built --
/// and a blocked kernel module does not, while one beside it does; and no
/// manual page, info manual or documentation reaches it but each package's
/// copyright file (D-20261227-2253-5) -- coreutils' in the root, and the
/// pages, the manual and the file of a package atomos built.
#[expect(
    clippy::disallowed_methods,
    reason = "the test installs a package atomos built, as the OpenZFS module does (§7a rule 17), into a tree it lays as the package manager does, systemd's directories open to it (ci/owners.tsv)"
)]
fn what_dpkg_unpacks(
    base: &atomos_modulekit::rootfs::Rootfs,
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
) -> Vec<(String, bool)> {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::sources::Sources;
    use atomos_modules::deb::{Control, Scripts};

    let mut claims = what_the_root_keeps(base);
    claims.push(what_home_conf_made(base));
    let release = "6.12.0-atomos-test";
    let mut tree = atomos_modulekit::rootfs::Rootfs::new();
    for path in [
        "/usr/share/locale/de/LC_MESSAGES/atomos-test.mo".to_owned(),
        "/usr/share/man/man1/atomos-test.1.gz".to_owned(),
        "/usr/share/man/de/man1/atomos-test.1.gz".to_owned(),
        "/usr/share/info/atomos-test.info.gz".to_owned(),
        "/usr/share/doc/atomos-test-filters/README".to_owned(),
        "/usr/share/doc/atomos-test-filters/copyright".to_owned(),
        format!("/usr/lib/modules/{release}/kernel/fs/hfs/hfs.ko.xz"),
        format!("/usr/lib/modules/{release}/kernel/fs/hfsplus/hfsplus.ko.xz"),
        format!("/usr/lib/modules/{release}/kernel/sound/firewire/snd-firewire-lib.ko.xz"),
        format!("/usr/lib/modules/{release}/kernel/fs/squashfs/squashfs.ko.xz"),
    ] {
        tree.write(&path, b"shipped", 0o644).expect("written");
    }
    lay_ways_in(&mut tree);
    let local = atomos_modules::apt::Local::written(
        (
            &Control {
                package: "atomos-test-filters".to_owned(),
                version: "1".to_owned(),
                architecture: "amd64".to_owned(),
                maintainer: "atomos tests <tests@atomos.invalid>".to_owned(),
                section: "admin".to_owned(),
                depends: Vec::new(),
                conflicts: Vec::new(),
                summary: "what dpkg's filters keep and leave out".to_owned(),
                description: "Made by tests/apt.rs.".to_owned(),
            },
            &Scripts::default(),
        ),
        &tree,
        1_790_812_800,
        "https://atomos.invalid/tests/apt.rs",
    )
    .expect("a package");
    let mut image =
        atomos_modulekit::rootfs::Rootfs::seeded(entries).expect("a tree the image can hold");
    let installed = atomos_modules::apt::install_local(
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox,
            written: &atomos_modulekit::written::Written::default(),
        },
        &local,
    );
    if let Err(error) = installed {
        claims.push((
            format!("installing a package atomos built: {}", said(&error)),
            false,
        ));
        return claims;
    }
    let under = format!("/usr/lib/modules/{release}/kernel");
    claims.extend([
        (
            "a translation in a package atomos built reaches the image".to_owned(),
            image.exists("/usr/share/locale/de/LC_MESSAGES/atomos-test.mo"),
        ),
        (
            "dpkg unpacks no blocked kernel module, wherever in the tree".to_owned(),
            !image.exists(&format!("{under}/fs/hfs/hfs.ko.xz"))
                && !image.exists(&format!("{under}/fs/hfsplus/hfsplus.ko.xz"))
                && !image.exists(&format!("{under}/sound/firewire/snd-firewire-lib.ko.xz")),
        ),
        (
            "and unpacks the module beside them that is not blocked".to_owned(),
            image.exists(&format!("{under}/fs/squashfs/squashfs.ko.xz")),
        ),
        (
            "dpkg unpacks no manual page, in any language, and no info manual".to_owned(),
            !image.exists("/usr/share/man/man1/atomos-test.1.gz")
                && !image.exists("/usr/share/man/de/man1/atomos-test.1.gz")
                && !image.exists("/usr/share/info/atomos-test.info.gz"),
        ),
        (
            "and of the package's documentation its copyright file alone".to_owned(),
            image.exists("/usr/share/doc/atomos-test-filters/copyright")
                && !image.exists("/usr/share/doc/atomos-test-filters/README"),
        ),
        ways_in_held(&image),
    ]);
    claims
}

/// What a package holds below the documentation's and the manuals'
/// directories, by its kind.
#[derive(Clone, Copy)]
enum Laid {
    Directory,
    File,
    Link(&'static str),
}

/// What the package atomos builds in [`what_dpkg_unpacks`] holds there
/// besides its files, each of a kind known as it is laid: a directory of
/// the documentation left empty, links into it -- one to a file the filters
/// leave out -- a registration's directory and its entry, a link and an
/// empty directory of the manual pages. What dpkg keeps of each is held to
/// the module's model (`apt::left_out`, `apt::reincluded`), its kind known
/// from the package, not read from what dpkg laid.
const DOCUMENTATION_S_WAYS_IN: [(&str, Laid); 7] = [
    (
        "/usr/share/doc/atomos-test-filters/examples",
        Laid::Directory,
    ),
    (
        "/usr/share/doc/atomos-test-filters/README.gz",
        Laid::Link("README"),
    ),
    (
        "/usr/share/doc/atomos-test-filters-common",
        Laid::Link("atomos-test-filters"),
    ),
    ("/usr/share/doc-base/atomos-test-filters", Laid::Directory),
    ("/usr/share/doc-base/atomos-test-filters/entry", Laid::File),
    (
        "/usr/share/man/man1/atomos-alias.1.gz",
        Laid::Link("atomos-test.1.gz"),
    ),
    ("/usr/share/man/man7", Laid::Directory),
];

/// [`DOCUMENTATION_S_WAYS_IN`] laid into the tree a package is made of.
fn lay_ways_in(tree: &mut atomos_modulekit::rootfs::Rootfs) {
    for (path, laid) in DOCUMENTATION_S_WAYS_IN {
        match laid {
            Laid::Directory => tree
                .directory(path, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
                .expect("a directory"),
            Laid::File => tree.write(path, b"shipped", 0o644).expect("written"),
            Laid::Link(target) => tree.link(path, target).expect("linked"),
        }
    }
}

/// Whether dpkg kept, of [`DOCUMENTATION_S_WAYS_IN`], what the module says
/// it keeps and nothing else: a file where the filters keep it, a directory
/// or a link also where dpkg keeps it for an inclusion.
fn ways_in_held(image: &atomos_modulekit::rootfs::Rootfs) -> (String, bool) {
    let wrong: Vec<String> = DOCUMENTATION_S_WAYS_IN
        .iter()
        .filter_map(|&(path, laid)| {
            let a_way_in = !matches!(laid, Laid::File);
            let kept = !atomos_modules::apt::left_out(path)
                || (a_way_in && atomos_modules::apt::reincluded(path));
            (image.entry(path).is_some() != kept).then(|| {
                format!(
                    "{path}: the module says {}, dpkg did not",
                    if kept { "kept" } else { "left out" }
                )
            })
        })
        .collect();
    (
        format!(
            "of a package's entries of known kinds below the documentation and the manual \
             pages, dpkg keeps what the module says and nothing else: {wrong:?}"
        ),
        wrong.is_empty(),
    )
}

/// Where the system bus reads its policies: a package's, and the machine's.
const BUS_POLICIES: &[&str] = &["/usr/share/dbus-1/system.d/", "/etc/dbus-1/system.d/"];

/// The image a radio ships on: the laptop's, with the atomos Desktop.
const THE_WIFI_IMAGE: &str = "laptop-desktop/kq7zvx.atomos.yaml";

/// Who may call the supplicant on the bus is atomos's policy alone, from
/// real dpkg (decision 0243, point 9): the wifi image's whole package set --
/// every package a step of its plan installs, Debian's `wpasupplicant` and
/// NetworkManager among them -- and its drivers' step, which writes atomos's
/// policy for the name, leave exactly one policy that names the name,
/// atomos's; and the supplicant arrived, its bus activation file with it.
fn whose_policy_names_the_supplicant(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    given: &atomos_engine::run::Supplied<'_>,
) -> Vec<(String, bool)> {
    use atomos_config::schema::hardware::SUPPLICANT_BUS_NAME;
    use atomos_modulekit::build::Build;
    use atomos_modulekit::rootfs::Content;

    let (config, sources) = common::assembled(THE_WIFI_IMAGE);
    let registry = atomos_modules::registry().expect("it registers");
    let asked = common::answers(
        &config,
        &registry,
        &atomos_modulekit::material::Generated::default(),
    )
    .expect("its steps");
    let auxiliary = asked
        .gather(&registry, &sources, None)
        .expect("what the steps read");
    let plan = asked.derive(&registry, &auxiliary).expect("a plan");
    let packages: std::collections::BTreeSet<&str> = plan
        .steps
        .iter()
        .flat_map(|planned| planned.step.installs.iter().map(String::as_str))
        .collect();
    let packages: Vec<&str> = packages.into_iter().collect();
    // Installed in one run, its room what a build gives a step that installs
    // them all: what such a step may write besides, grown by what they weigh
    // (Q-308).
    let weight = given
        .supplies
        .expect("what a build supplies")
        .catalogue
        .weight(
            packages.iter().copied(),
            "amd64",
            &mut std::collections::BTreeSet::new(),
        )
        .expect("their relationships read");
    let sandbox = &atomos_engine::run::Supplied {
        sandbox: given.sandbox,
        supplies: given.supplies,
        room: Some(atomos_engine::sandbox::room::grown(
            atomos_modules::rooms::INSTALLS,
            weight,
        )),
    };
    let mut image = match install_of(entries, sandbox, &packages) {
        Ok(image) => image,
        Err(error) => {
            return vec![(
                format!("installing the wifi image's packages: {}", said(&error)),
                false,
            )];
        }
    };
    let drivers = registry
        .get(atomos_modules::drivers::ID)
        .and_then(atomos_modulekit::module::Module::legacy)
        .expect("the drivers module's legacy steps");
    for planned in atomos_engine::plan::steps_of(&plan, atomos_modules::drivers::ID) {
        if let Err(error) = drivers.run(
            &planned.step,
            &mut Build {
                image: &mut image,
                sources: &sources,
                sandbox,
                written: &atomos_modulekit::written::Written::default(),
            },
        ) {
            return vec![(
                format!("the wifi image's drivers' step: {}", said(&error)),
                false,
            )];
        }
    }
    let naming: Vec<String> = image
        .entries()
        .iter()
        .filter(|(path, entry)| {
            BUS_POLICIES
                .iter()
                .any(|directory| format!("/{path}").starts_with(directory))
                && matches!(&entry.content, Content::File(text)
                    if text
                        .windows(SUPPLICANT_BUS_NAME.len())
                        .any(|window| window == SUPPLICANT_BUS_NAME.as_bytes()))
        })
        .map(|(path, _)| format!("/{path}"))
        .collect();
    vec![
        (
            format!(
                "the wifi image's {} packages bring Debian's supplicant and NetworkManager, and \
                 the supplicant's bus activation",
                packages.len()
            ),
            packages.contains(&"network-manager")
                && image.exists("/usr/sbin/wpa_supplicant")
                && image.exists(&format!(
                    "/usr/share/dbus-1/system-services/{SUPPLICANT_BUS_NAME}.service"
                )),
        ),
        (
            format!("the one bus policy that names the supplicant is atomos's: {naming:?}"),
            naming == [atomos_modules::drivers::SUPPLICANT_POLICY],
        ),
    ]
}

/// The machine's OpenSSL configuration is atomos's alone, from real dpkg,
/// whichever comes first (REQ-SEC-247): the `openssl` module's step, and
/// Debian's `ca-certificates`, which brings the `openssl` package and its
/// own `openssl.cnf` and link -- installed after the step, and installed
/// before it into a tree of its own. Each tree holds the module's file and
/// Debian's link to it, as the module wrote them, and the package arrived;
/// and `/etc/ssl` holds exactly what the `openssl` package lays there
/// besides -- its `certs` and `private` -- and so no copy of Debian's file
/// beside atomos's, which dpkg, keeping the file it finds
/// (`--force-confold`), would lay as `openssl.cnf.dpkg-dist` where the
/// file were unpacked at all.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn whose_openssl_configuration(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
) -> Vec<(String, bool)> {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::rootfs::Content;
    use atomos_modules::openssl::{CONFIGURATION, DEBIAN_S_LINK, OpenSsl};

    let (config, sources) = common::assembled(THE_WIFI_IMAGE);
    let steps = OpenSsl
        .steps(&config, &atomos_modulekit::material::Generated::default())
        .expect("the module's step");
    let written = |image: &mut atomos_modulekit::rootfs::Rootfs| {
        steps.iter().try_for_each(|step| {
            OpenSsl.run(
                step,
                &mut Build {
                    image,
                    sources: &sources,
                    sandbox,
                    written: &atomos_modulekit::written::Written::default(),
                },
            )
        })
    };
    let mut first = atomos_modulekit::rootfs::Rootfs::seeded(entries.clone())
        .expect("a tree the image can hold");
    if let Err(error) = written(&mut first) {
        return vec![(format!("the module's step: {}", said(&error)), false)];
    }
    let mut cases = Vec::new();
    match install_of(first.entries().clone(), sandbox, &["ca-certificates"]) {
        Ok(tree) => cases.push(("the step, then the package", tree)),
        Err(error) => {
            return vec![(
                format!("installing ca-certificates: {}", said(&error)),
                false,
            )];
        }
    }
    match install_of(entries, sandbox, &["ca-certificates"]) {
        Ok(mut tree) => match written(&mut tree) {
            Ok(()) => cases.push(("the package, then the step", tree)),
            Err(error) => {
                return vec![(
                    format!("the module's step after the package: {}", said(&error)),
                    false,
                )];
            }
        },
        Err(error) => {
            return vec![(
                format!("installing ca-certificates: {}", said(&error)),
                false,
            )];
        }
    }
    let ours = first.read(CONFIGURATION).map(<[u8]>::to_vec);
    cases
        .into_iter()
        .flat_map(|(order, tree)| {
            let link = tree.entry(DEBIAN_S_LINK).map(|entry| entry.content.clone());
            let in_ssl: Vec<&str> = tree
                .entries()
                .keys()
                .filter_map(|path| path.strip_prefix("etc/ssl/"))
                .filter(|name| !name.contains('/'))
                .collect();
            [
                (
                    format!("{order}: the openssl package arrived"),
                    tree.exists("/usr/bin/openssl"),
                ),
                (
                    format!("{order}: {CONFIGURATION} is the module's"),
                    ours.is_some()
                        && tree.read(CONFIGURATION).map(<[u8]>::to_vec) == ours
                        && String::from_utf8_lossy(ours.as_deref().unwrap_or_default())
                            .contains(&atomos_cryptography::tls::system::configuration()),
                ),
                (
                    format!("{order}: {DEBIAN_S_LINK} is the module's link to it: {link:?}"),
                    link == Some(Content::Symlink(CONFIGURATION.to_owned())),
                ),
                (
                    format!("{order}: /etc/ssl holds {in_ssl:?}"),
                    in_ssl == ["certs", "openssl.cnf", "private"],
                ),
            ]
        })
        .collect()
}

/// What maintainer scripts decide, as the image keeps it: an identity they
/// made is not kept, and a user unit whose file is left unpacked is
/// enabled by none.
fn what_scripts_decide(
    for_identity: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    for_user_units: &std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
) -> Vec<(String, bool)> {
    let mut claims = Vec::new();
    // A package whose maintainer script gives the thing it was installed into an
    // identity. `dbus` is the one that matters, because `network-manager` brings
    // it: `/var/lib/dbus/machine-id` belongs to no package on a Debian machine,
    // which means somebody's script wrote it -- and a script that ran in the
    // build sandbox wrote it once, for every machine built from that
    // configuration.
    match install_of(for_identity, sandbox, &["dbus"]) {
        Ok(tree) => {
            let found = an_identity_in(&tree);
            claims.push((
                format!(
                    "a package that makes an identity does not leave one in the image{}",
                    found
                        .as_deref()
                        .map_or_default(|found| format!(": it is {found}"))
                ),
                found.is_none(),
            ));
        }
        Err(error) => claims.push((format!("installing dbus: {}", said(&error)), false)),
    }

    // A package that enables a *user* unit. §12a says whether a shipped unit
    // starts is this project's decision: `pipewire`'s maintainer script runs
    // `deb-systemd-helper --user enable` for its units of a person's own
    // service manager, which dpkg's settings leave unpacked -- the media
    // module runs the sound stack as units of the system's manager
    // (D-20261223-0822). What the script makes of units that are not there
    // is measured here, inside a sandbox as on a build: the person's unit
    // directories hold what they held before, nothing of the package's.
    match install_of(for_user_units.clone(), sandbox, &["pipewire"]) {
        Ok(tree) => {
            let person_s = |entries: &std::collections::BTreeMap<
                String,
                atomos_modulekit::rootfs::Entry,
            >|
             -> Vec<String> {
                entries
                    .keys()
                    .map(|path| format!("/{path}"))
                    .filter(|path| {
                        path.starts_with("/etc/systemd/user/")
                            || path.starts_with("/usr/lib/systemd/user/")
                    })
                    .collect()
            };
            let before = person_s(for_user_units);
            let added: Vec<String> = person_s(tree.entries())
                .into_iter()
                .filter(|path| !before.contains(path))
                .collect();
            claims.push((
                format!(
                    "a package whose units of a person's own manager are left unpacked adds \
                     these to that manager: {added:?}"
                ),
                added.is_empty(),
            ));
        }
        Err(error) => claims.push((format!("installing pipewire: {}", said(&error)), false)),
    }
    claims
}

/// The questions [`who_the_answers_say`] has Perl ask.
const SCRIPT: &str = r#"
use strict; use warnings; use Socket; use POSIX ();
# Where an account writes what it found: the tree's root is root's, and the
# kernel holds an account to that.
mkdir "/said" or die "mkdir: $!";
chmod 01777, "/said" or die "chmod: $!";
my $path = "/run/peer.sock";
socket(my $server, AF_UNIX, SOCK_STREAM, 0) or die "socket: $!";
bind($server, pack_sockaddr_un($path)) or die "bind: $!";
# Anybody may connect, as to D-Bus's socket: connecting takes the right to
# write it, which the kernel holds an account to.
chmod 0777, $path or die "chmod: $!";
listen($server, 1) or die "listen: $!";
my $client = fork() // die "fork: $!";
if ($client == 0) {
    POSIX::setgid(43) or die "setgid: $!";
    POSIX::setuid(42) or die "setuid: $!";
    socket(my $to, AF_UNIX, SOCK_STREAM, 0) or die "socket: $!";
    connect($to, pack_sockaddr_un($path)) or die "connect: $!";
    sleep 2;
    POSIX::_exit(0);
}
accept(my $from, $server) or die "accept: $!";
my $peer = getsockopt($from, SOL_SOCKET, SO_PEERCRED) or die "getsockopt: $!";
my (undef, $uid, $gid) = unpack("iII", $peer);
waitpid($client, 0);
my $starter = fork() // die "fork: $!";
if ($starter == 0) {
    POSIX::setuid(44) or die "setuid: $!";
    # clone(CLONE_PARENT | SIGCHLD): a child of this one's parent.
    my $started = syscall(56, 0x8000 | 17, 0, 0, 0, 0);
    if ($started == 0) {
        open(my $said, ">", "/said/beside.said") or POSIX::_exit(1);
        print $said POSIX::getuid(), "\n";
        close $said;
    }
    POSIX::_exit(0);
}
1 while waitpid(-1, 0) > 0;
mkdir "/shared" or die "mkdir: $!";
chown 0, 45, "/shared" or die "chown: $!";
# Anybody may write here: what is asked is the group the directory gives.
chmod 02777, "/shared" or die "chmod: $!";
my $maker = fork() // die "fork: $!";
if ($maker == 0) {
    my $failed = sub {
        # Taken before open, which sets it again (Perl asks the new file
        # whether it is a terminal).
        my $error = $! + 0;
        open(my $why, ">", "/said/made.said") or POSIX::_exit(1);
        print $why "$_[0]: $error\n";
        close $why;
        POSIX::_exit(1);
    };
    POSIX::setgid(46) or $failed->("setgid");
    POSIX::setuid(47) or $failed->("setuid");
    # O_TMPFILE | O_WRONLY, then named with linkat(fd, "", ..., AT_EMPTY_PATH).
    sysopen(my $made, "/shared", 020200000 | 1, 0640) or $failed->("O_TMPFILE");
    # syscall takes strings as buffers it may write, so not as constants.
    my ($empty, $name) = ("", "/shared/made");
    syscall(265, fileno($made), $empty, -100, $name, 0x1000) == 0
        or $failed->("linkat");
    POSIX::_exit(0);
}
waitpid($maker, 0);
# A child that ended without saying why: its status says something.
if ($? != 0 && !-e "/said/made.said") {
    open(my $status, ">", "/said/made.said") or die "open: $!";
    print $status "ended with status $?\n";
    close $status;
}
my $keeper = fork() // die "fork: $!";
if ($keeper == 0) {
    # prctl(PR_SET_KEEPCAPS, 1), then root given up: the bit is still set,
    # and reading it back says so, as SECBIT_KEEP_CAPS (16).
    syscall(157, 8, 1, 0, 0, 0) == 0 or die "keepcaps: $!";
    POSIX::setuid(48) or die "setuid: $!";
    my $keeps = syscall(157, 7, 0, 0, 0, 0);
    my $bits = syscall(157, 27, 0, 0, 0, 0);
    # Securebits are set only with CAP_SETPCAP, which an account lacks.
    my $newer = syscall(157, 28, 0x100, 0, 0, 0) == -1 ? $! + 0 : 0;
    open(my $kept, ">", "/said/kept.said") or POSIX::_exit(1);
    print $kept "$keeps $bits $newer\n";
    close $kept;
    POSIX::_exit(0);
}
waitpid($keeper, 0);
# An ACL that names group 4 (adm), as systemd's tmpfiles sets on the journal:
# version 2, then user::rwx, group::r-x, group:4:r-x, mask::r-x, other::r-x.
# Set and read back as the kernel keeps it; the image's filesystem keeps none.
my ($target, $acl_name) = ("/acl.target", "system.posix_acl_access");
open(my $touched, ">", $target) or die "open: $!";
close $touched;
my $acl = pack("V", 2) . pack("vvV", 1, 7, 0xffffffff) . pack("vvV", 4, 5, 0xffffffff)
    . pack("vvV", 8, 5, 4) . pack("vvV", 0x10, 5, 0xffffffff) . pack("vvV", 0x20, 5, 0xffffffff);
my $set = syscall(188, $target, $acl_name, $acl, length($acl), 0) == -1 ? $! + 0 : 0;
my $buffer = "\0" x 64;
my $get = syscall(191, $target, $acl_name, $buffer, 64) == -1 ? $! + 0 : 0;
open(my $acl_said, ">", "/acl.said") or die "open: $!";
print $acl_said "$set $get\n";
close $acl_said;
# The same as a directory's default, which what is made in it inherits.
my ($directory, $default_name) = ("/acl.dir", "system.posix_acl_default");
mkdir $directory or die "mkdir: $!";
syscall(188, $directory, $default_name, $acl, length($acl), 0) == 0
    or die "default ACL: $!";
# clone with CLONE_NEWUSER | SIGCHLD: refused, ENOSPC (28), as the sandbox's
# namespace may make no other.
my $nested = syscall(56, 0x10000000 | 17, 0, 0, 0, 0);
POSIX::_exit(0) if $nested == 0;
my $nested_said = $nested == -1 ? $! + 0 : "started $nested";
open(my $nest_said, ">", "/nested.said") or die "open: $!";
print $nest_said "$nested_said\n";
close $nest_said;
open(my $said, ">", "/peer.said") or die "open: $!";
print $said "$uid:$gid\n";
close $said;
unlink $path;
"#;

// A program that is somebody else starts a child and ends at once at a
// signal from the kernel (SIGSEGV, a read of address 8): the child is who
// its parent was, never root.
const CRASHING: &str = r#"
use strict; use warnings; use POSIX ();
# Where an account writes what it found: the tree's root is root's, and the
# kernel holds an account to that.
mkdir "/said" or die "mkdir: $!";
chmod 01777, "/said" or die "chmod: $!";
my $parent = fork() // die "fork: $!";
if ($parent == 0) {
    POSIX::setuid(49) or die "setuid: $!";
    my $child = fork() // die "fork: $!";
    if ($child == 0) {
        sleep 1;
        open(my $said, ">", "/said/orphan.said") or POSIX::_exit(1);
        print $said POSIX::getuid(), "\n";
        close $said;
        POSIX::_exit(0);
    }
    my $nothing = unpack("p", pack("J", 8));
    POSIX::_exit(0);
}
waitpid($parent, 0);
sleep 2;
"#;

// A parent starts a process that becomes 52 and starts a child beside
// itself (CLONE_PARENT), and at once starts another of its own: the first is
// 52 and the second root, never one taken for the other.
const SIBLINGS: &str = r#"
use strict; use warnings; use POSIX ();
# Where an account writes what it found: the tree's root is root's, and the
# kernel holds an account to that.
mkdir "/said" or die "mkdir: $!";
chmod 01777, "/said" or die "chmod: $!";
my $caller = fork() // die "fork: $!";
if ($caller == 0) {
    POSIX::setuid(52) or die "setuid: $!";
    my $started = syscall(56, 0x8000 | 17, 0, 0, 0, 0);
    if ($started == 0) {
        sleep 2;
        open(my $said, ">", "/said/caller.said") or POSIX::_exit(1);
        print $said POSIX::getuid(), "\n";
        close $said;
        POSIX::_exit(0);
    }
    POSIX::_exit(0);
}
my $sibling = fork() // die "fork: $!";
if ($sibling == 0) {
    sleep 2;
    open(my $said, ">", "/said/sibling.said") or POSIX::_exit(1);
    print $said POSIX::getuid(), "\n";
    close $said;
    POSIX::_exit(0);
}
1 while waitpid(-1, 0) > 0;
"#;

/// Whether a child started beside its starter, while the parent started
/// another, is told apart from it, and what was found.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn siblings_kept(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &atomos_engine::sandbox::Sandbox,
) -> (bool, String) {
    let mut tree =
        atomos_modulekit::rootfs::Rootfs::seeded(entries).expect("a tree the image can hold");
    let ran = sandbox.run(
        &mut tree,
        &[vec![
            "/usr/bin/perl".to_owned(),
            "-e".to_owned(),
            SIBLINGS.to_owned(),
        ]],
        (&std::collections::BTreeMap::new(), ROOM),
    );
    if let Err(error) = ran {
        return (false, format!("refused: {}", said(&error)));
    }
    let said = |path: &str| match tree.entry(path).map(|entry| &entry.content) {
        Some(atomos_modulekit::rootfs::Content::File(bytes)) => {
            String::from_utf8_lossy(bytes).trim().to_owned()
        }
        _ => "nothing".to_owned(),
    };
    let (caller, sibling) = (said("/said/caller.said"), said("/said/sibling.said"));
    (
        caller == "52" && sibling == "0",
        format!("the caller's child is {caller}, the parent's {sibling}"),
    )
}

/// Whether a child whose parent the kernel ended as it started it is its
/// parent's, and what was found.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn provenance_kept(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &atomos_engine::sandbox::Sandbox,
) -> (bool, String) {
    let mut crashed =
        atomos_modulekit::rootfs::Rootfs::seeded(entries).expect("a tree the image can hold");
    let ran = sandbox.run(
        &mut crashed,
        &[vec![
            "/usr/bin/perl".to_owned(),
            "-e".to_owned(),
            CRASHING.to_owned(),
        ]],
        (&std::collections::BTreeMap::new(), ROOM),
    );
    if let Err(error) = ran {
        return (false, format!("refused: {}", said(&error)));
    }
    let uid = match crashed
        .entry("/said/orphan.said")
        .map(|entry| &entry.content)
    {
        Some(atomos_modulekit::rootfs::Content::File(bytes)) => {
            String::from_utf8_lossy(bytes).trim().to_owned()
        }
        _ => "nothing".to_owned(),
    };
    (uid == "49", format!("it is {uid}"))
}

/// What a program learns of who another is, with real ids under the
/// sandbox's subordinate range (decision 0055), asked by Debian's own Perl,
/// which every Debian image has:
///
/// - a server that is root asks a client that became `42:43` who it is
///   (`SO_PEERCRED`, as D-Bus asks): `42:43`;
/// - a process that became `44` starts a child beside itself, its own
///   parent's (`clone` with `CLONE_PARENT`): the child is `44`, as the one
///   that started it, not its parent's root;
/// - a process that became `47:46` makes a file without a name (`O_TMPFILE`)
///   in a set-group-ID directory of group `45`, and names it: `47:45`;
/// - `clone` with `CLONE_NEWUSER` is refused, `ENOSPC`: the sandbox's
///   namespace may make no other (R6);
/// - root sets a POSIX ACL that names a group, and a default one on a
///   directory, as the kernel takes them -- and neither is in the image,
///   whose filesystem has no place for one, and each is said (Q-305).
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn who_the_answers_say(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &atomos_engine::sandbox::Sandbox,
) -> Vec<(String, bool)> {
    let orphan = provenance_kept(entries.clone(), sandbox);
    let siblings = siblings_kept(entries.clone(), sandbox);
    let mut image =
        atomos_modulekit::rootfs::Rootfs::seeded(entries).expect("a tree the image can hold");
    let commands = vec![vec![
        "/usr/bin/perl".to_owned(),
        "-e".to_owned(),
        SCRIPT.to_owned(),
    ]];
    let environment = std::collections::BTreeMap::from([(
        "PATH".to_owned(),
        "/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
    )]);
    let orphaned = (
        format!(
            "a child whose parent the kernel ended as it started it is its parent's: {}",
            orphan.1
        ),
        orphan.0,
    );
    let log = atomos_testkit::heard::listen();
    if let Err(error) = sandbox.run(&mut image, &commands, (&environment, ROOM)) {
        return vec![
            orphaned,
            (format!("asking who is who: {}", said(&error)), false),
        ];
    }
    let said = |path: &str| match image.entry(path).map(|entry| &entry.content) {
        Some(atomos_modulekit::rootfs::Content::File(bytes)) => {
            String::from_utf8_lossy(bytes).trim().to_owned()
        }
        _ => "nothing".to_owned(),
    };
    let made = image.entry("/shared/made").map_or_else(
        || format!("nothing ({})", said("/said/made.said")),
        |entry| format!("{}:{}", entry.owner.uid, entry.owner.gid),
    );
    let mut claims = vec![
        orphaned,
        (
            format!(
                "a child beside its starter is told from one its parent started at once: {}",
                siblings.1
            ),
            siblings.0,
        ),
        (
            format!(
                "a file made without a name in a set-group-ID directory is its group's: {made}"
            ),
            // 95, EOPNOTSUPP: the kernel's own answer where its overlayfs makes
            // no unnamed file (Ubuntu 24.04's Linux 6.8).
            made == "47:45" || made == "nothing (O_TMPFILE: 95)",
        ),
    ];
    claims.extend(ANSWERS.iter().map(|(file, claim, expected)| {
        let found = said(file);
        (format!("{claim}: {found}"), found == *expected)
    }));
    claims.push(acls_said(&image, &log));
    claims
}

/// Each access control list a program set is said, with its path and kind,
/// and none is in the image (Q-305): squashfs, the image's filesystem, has no
/// place for one.
fn acls_said(
    image: &atomos_modulekit::rootfs::Rootfs,
    log: &atomos_testkit::heard::Heard,
) -> (String, bool) {
    let heard = log.said();
    let said: Vec<&String> = heard
        .iter()
        .filter(|line| {
            line.is(&FILE_ATTRIBUTE_LEFT_OUT)
                && line.priority <= Priority::Info
                && line.text.contains("access control list")
        })
        .map(|line| &line.text)
        .collect();
    let access = said.iter().any(|line| {
        line.starts_with("an access control list was set on /acl.target, and is not in the image")
    });
    let default = said.iter().any(|line| {
        line.starts_with(
            "a default access control list was set on /acl.dir, and is not in the image",
        )
    });
    let carried = image.entries().values().any(|entry| {
        entry
            .xattrs
            .keys()
            .any(|name| name.starts_with("system.posix_acl"))
    });
    (
        format!("each access control list set is said, and none is in the image: {said:?}"),
        access && default && !carried,
    )
}

/// What [`SCRIPT`] writes, what it shows, and what it must say.
const ANSWERS: &[(&str, &str, &str)] = &[
    (
        "/nested.said",
        "clone that makes a user namespace is refused, ENOSPC",
        "28",
    ),
    // 0 and 0: set, and read back, as the kernel keeps it.
    (
        "/acl.said",
        "a POSIX ACL is set and read back as the kernel keeps one",
        "0 0",
    ),
    // 1: kept; 16: SECBIT_KEEP_CAPS; 1: EPERM, without CAP_SETPCAP.
    (
        "/said/kept.said",
        "what was set of capabilities is what is read back",
        "1 16 1",
    ),
    (
        "/peer.said",
        "a socket's other end is who it became",
        "42:43",
    ),
    (
        "/said/beside.said",
        "a child started beside its starter is who its starter was",
        "44",
    ),
];

/// The owners Debian's own packages give what they install, held to what
/// Debian says rather than to what an earlier build happened to make.
///
/// The kernel keeps them, under the sandbox's range of subordinate ids
/// (decision 0055): what is checked here is that every `chown` a maintainer
/// script made reached the image as it made it. Each is a different way a
/// package sets an owner:
///
/// - `dbus`'s script gives its launch helper to the group it made and sets
///   it set-user-ID afterwards (`dpkg-statoverride`) -- where it is: the
///   build leaves the helper out (decision 0325), and dbus installs;
/// - `ssl-cert`'s script makes the group `ssl-cert` and gives it its
///   private directory to enter: `root:ssl-cert 0710` -- the key it would
///   generate there is not made (`machine_unique`);
/// - `man-db`'s script hands its cache to `man`, and `mandb` writes it as
///   `man`: everything in it is `man:man`, the directory and the
///   `CACHEDIR.TAG` mandb writes there, as it has no page to index under
///   the filters -- a maintainer script that
///   drops to its own account as it works, a property of the sandbox,
///   which man-db shows plainly though no image carries it
///   (D-20261227-2253-5);
/// - `fping`'s script gives its program `cap_net_raw` with `setcap`, and
///   makes it set-user-ID only where that fails: it did not fail, and the
///   image holds the program without the capability (decision 0325).
fn what_owners_debian_gives(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
) -> Vec<(String, bool)> {
    let tree = match install_of(entries, sandbox, &["dbus", "ssl-cert", "man-db", "fping"]) {
        Ok(tree) => tree,
        Err(error) => {
            return vec![(
                format!(
                    "installing dbus, ssl-cert, man-db and fping: {}",
                    said(&error)
                ),
                false,
            )];
        }
    };
    // An id by its name, from the image's own account files.
    let id = |file: &str, name: &str| -> Option<u32> {
        String::from_utf8_lossy(tree.read(file)?)
            .lines()
            .find_map(|line| {
                let mut fields = line.split(':');
                (fields.next() == Some(name))
                    .then(|| fields.nth(1)?.parse().ok())
                    .flatten()
            })
    };
    let is = |path: &str, user: Option<u32>, group: Option<u32>, mode: u32| {
        tree.entry(path).is_some_and(|entry| {
            Some(entry.owner.uid) == user && Some(entry.owner.gid) == group && entry.mode == mode
        })
    };
    let root = Some(0);
    let man = (id("/etc/passwd", "man"), id("/etc/group", "man"));
    let cache: Vec<_> = tree
        .entries()
        .iter()
        .filter(|(path, _)| path.as_str() == "var/cache/man" || path.starts_with("var/cache/man/"))
        .collect();
    vec![
        (
            // Its script's `dpkg-statoverride --update` of a file that is not
            // there is a warning, and changes nothing (decision 0325).
            "dbus's launch helper is not unpacked, and dbus is installed all the same".to_owned(),
            !tree.exists("/usr/lib/dbus-1.0/dbus-daemon-launch-helper")
                && tree.exists("/usr/bin/dbus-daemon"),
        ),
        (
            "ssl-cert's private directory is root:ssl-cert 0710, for the group its script \
             made"
                .to_owned(),
            is(
                "/etc/ssl/private",
                root,
                id("/etc/group", "ssl-cert"),
                0o710,
            ),
        ),
        (
            // The pair its script would make is made nowhere: below the
            // cryptography standard of 2026-12-13 (`machine_unique`).
            "ssl-cert's snakeoil key and certificate are not in the image".to_owned(),
            tree.entry("/etc/ssl/private/ssl-cert-snakeoil.key")
                .is_none()
                && tree.entry("/etc/ssl/certs/ssl-cert-snakeoil.pem").is_none(),
        ),
        (
            // Its script's `setcap cap_net_raw+ep` worked, so it did not
            // make it set-user-ID; the capability is not laid (decision
            // 0325), and fping reaches the network as a machine's ping
            // does, through ICMP sockets.
            "fping is in the image without the capability its script set, and is not \
             set-user-ID"
                .to_owned(),
            tree.entry("/usr/bin/fping").is_some_and(|entry| {
                entry.mode == 0o755
                    && entry.owner == atomos_modulekit::rootfs::Owner::ROOT
                    && !entry.xattrs.contains_key("security.capability")
            }),
        ),
        (
            format!(
                "everything in man-db's cache is man:man, written as man: {:?}",
                cache
                    .iter()
                    .map(|(path, _)| path.as_str())
                    .collect::<Vec<_>>()
            ),
            man.0.is_some()
                && cache.len() > 1
                && cache
                    .iter()
                    .all(|(_, entry)| (Some(entry.owner.uid), Some(entry.owner.gid)) == man),
        ),
    ]
}

/// The packages of the reference images that ship a file dpkg's filters
/// leave out, each with such a file: every package with a System V init
/// script on the gateway, the pooled, the vaulted or the desktop image,
/// x11-common's scripts of an X session, and base-files' of the message of
/// the day, which the root holds; network-manager, which every image with a
/// network holds, with each file of its script runner; alsa-utils', which
/// every image with a sound card holds, its udev rule and its units of a
/// card's stored state with their links (M4.165); the files no atomos
/// machine runs, or whose work atomos does itself (the owner,
/// D-20261226-1707), in pppd's hooks and those of ifupdown, ifplugd and
/// pm-utils with what only they run, Bluetooth's part of network-manager
/// and the Bluetooth controllers' firmware of each package that ships some
/// (decision 0406), wg-quick, networkd, systemd's System V
/// helper and its debug shell, the helpers no program calls,
/// `pam_namespace`'s script and helper and reportbug's hooks;
/// libpam-runtime's PAM fallback service, which atomos writes itself
/// (roadmap M4.353); and the manuals (D-20261227-2253-5) -- the firewall's
/// manual page, an example and the changelog of its documentation, and
/// sed's info manual, which the root holds. For each pattern one package of
/// the images that ships a file it takes, or more where they differ in kind
/// (reportbug's hooks: libvdpau1's directory, network-manager's control
/// file, udev's script), not every such package. Each package's copyright
/// file is among the paths its filters keep, which the claim of each holds
/// in the image.
const LEFT_OUT: &[(&str, &str)] = &[
    ("alsa-utils", "/usr/lib/udev/rules.d/90-alsa-restore.rules"),
    ("alsa-utils", "/usr/lib/systemd/system/alsa-restore.service"),
    ("alsa-utils", "/usr/lib/systemd/system/alsa-state.service"),
    (
        "alsa-utils",
        "/usr/lib/systemd/system/sound.target.wants/alsa-restore.service",
    ),
    (
        "alsa-utils",
        "/usr/lib/systemd/system/sound.target.wants/alsa-state.service",
    ),
    ("apparmor", "/etc/apparmor.d/abi/3.0"),
    ("apparmor", "/etc/apparmor/parser.conf"),
    ("apparmor", "/usr/lib/systemd/system/apparmor.service"),
    ("apparmor", "/usr/sbin/aa-status"),
    ("base-files", "/etc/issue"),
    ("base-files", "/etc/issue.net"),
    ("base-files", "/etc/update-motd.d/10-uname"),
    ("chrony", "/etc/init.d/chrony"),
    ("chrony", "/etc/network/if-up.d/chrony"),
    ("chrony", "/etc/ppp/ip-up.d/chrony"),
    ("console-setup-linux", "/etc/init.d/console-setup.sh"),
    ("console-setup-linux", "/etc/init.d/keyboard-setup.sh"),
    ("dbus", "/etc/init.d/dbus"),
    ("firmware-atheros", "/usr/lib/firmware/ar3k"),
    (
        "firmware-atheros",
        "/usr/lib/firmware/ar3k/AthrBT_0x01020001.dfu",
    ),
    ("firmware-atheros", "/usr/lib/firmware/ath3k-1.fw"),
    ("firmware-atheros", "/usr/lib/firmware/qca"),
    (
        "firmware-atheros",
        "/usr/lib/firmware/qca/rampatch_00130300.bin",
    ),
    (
        "firmware-iwlwifi",
        "/usr/lib/firmware/intel/ibt-0040-0041.sfi",
    ),
    (
        "firmware-mediatek",
        "/usr/lib/firmware/mediatek/mt7925/BT_RAM_CODE_MT7925_1_1_hdr.bin",
    ),
    (
        "firmware-mediatek",
        "/usr/lib/firmware/mediatek/mt7622pr2h.bin",
    ),
    (
        "firmware-mediatek",
        "/usr/lib/firmware/mediatek/mt7668pr2h.bin",
    ),
    (
        "firmware-misc-nonfree",
        "/usr/lib/firmware/brcm/BCM-0bb4-0306.hcd",
    ),
    (
        "firmware-misc-nonfree",
        "/usr/lib/firmware/nxp/helper_uart_3000000.bin",
    ),
    (
        "firmware-misc-nonfree",
        "/usr/lib/firmware/nxp/uartuart8987_bt.bin",
    ),
    ("firmware-realtek", "/usr/lib/firmware/rtl_bt"),
    (
        "firmware-realtek",
        "/usr/lib/firmware/rtl_bt/rtl8761b_fw.bin",
    ),
    (
        "firmware-ti-connectivity",
        "/usr/lib/firmware/ti-connectivity/TIInit_6.2.31.bts",
    ),
    ("kea-dhcp4-server", "/etc/init.d/kea-dhcp4-server"),
    (
        "libgcrypt20",
        "/usr/share/libgcrypt20/clean-up-unmanaged-libraries",
    ),
    ("libpam-modules", "/etc/security/namespace.init"),
    ("libpam-modules-bin", "/usr/sbin/pam_namespace_helper"),
    (
        "libpam-modules-bin",
        "/usr/lib/systemd/system/pam_namespace.service",
    ),
    ("libpam-runtime", "/etc/pam.d/other"),
    ("libvdpau1", "/usr/share/bug/libvdpau1"),
    ("network-manager", "/usr/libexec/nm-dispatcher"),
    (
        "network-manager",
        "/usr/lib/x86_64-linux-gnu/NetworkManager/1.52.1/libnm-device-plugin-bluetooth.so",
    ),
    (
        "network-manager",
        "/usr/lib/systemd/system/NetworkManager-dispatcher.service",
    ),
    (
        "network-manager",
        "/usr/share/dbus-1/system-services/org.freedesktop.nm_dispatcher.service",
    ),
    (
        "network-manager",
        "/usr/share/dbus-1/system.d/nm-dispatcher.conf",
    ),
    ("network-manager", "/usr/share/bug/network-manager/control"),
    ("nftables", "/usr/share/doc/nftables/examples/nat.nft"),
    ("nftables", "/usr/share/doc/nftables/changelog.Debian.gz"),
    ("nftables", "/usr/share/man/man8/nft.8.gz"),
    ("openssh-server", "/etc/init.d/ssh"),
    ("openssh-server", "/usr/lib/openssh/ssh-session-cleanup"),
    ("openssl", "/usr/lib/ssl/misc/CA.pl"),
    ("ppp", "/etc/ppp/ip-up"),
    ("ppp", "/etc/ppp/ip-up.d/0000usepeerdns"),
    ("procps", "/etc/init.d/procps"),
    ("sed", "/usr/share/info/sed.info.gz"),
    ("smartmontools", "/etc/init.d/smartmontools"),
    ("systemd", "/usr/lib/systemd/system/debug-shell.service"),
    ("systemd", "/usr/lib/systemd/system/getty.target"),
    (
        "systemd",
        "/usr/lib/systemd/system/multi-user.target.wants/getty.target",
    ),
    ("systemd", "/usr/lib/systemd/systemd-networkd"),
    (
        "systemd",
        "/usr/lib/systemd/system/systemd-networkd.service",
    ),
    ("systemd", "/usr/lib/systemd/systemd-sysv-install"),
    ("udev", "/usr/share/bug/udev/script"),
    ("unbound", "/etc/apparmor.d/usr.sbin.unbound"),
    ("unbound", "/etc/init.d/unbound"),
    ("wireguard-tools", "/usr/bin/wg-quick"),
    (
        "wireguard-tools",
        "/usr/lib/systemd/system/wg-quick@.service",
    ),
    ("wpasupplicant", "/etc/network/if-up.d/wpasupplicant"),
    (
        "wpasupplicant",
        "/usr/lib/pm-utils/sleep.d/60_wpa_supplicant",
    ),
    ("wpasupplicant", "/usr/sbin/wpa_action"),
    ("x11-common", "/etc/init.d/x11-common"),
    ("x11-common", "/etc/X11/Xsession"),
];

/// Firmware a Wi-Fi driver names that dpkg must unpack beside the
/// Bluetooth controllers' it leaves out (decision 0406, the coordinator's
/// ruling of 2026-12-27): of every package of [`LEFT_OUT`]'s firmware and
/// the two of Wi-Fi firmware with none of Bluetooth's, a file each,
/// the combined chips' among them -- the `MT7663`'s patch, which its
/// Wi-Fi and its Bluetooth both load, Marvell's combined firmware, and
/// libertas' name of `SD8688`'s, a link to the file under `mrvl/`.
const KEPT: &[(&str, &str)] = &[
    (
        "firmware-atheros",
        "/usr/lib/firmware/ath10k/QCA6174/hw3.0/firmware-6.bin",
    ),
    (
        "firmware-brcm80211",
        "/usr/lib/firmware/brcm/brcmfmac43241b0-sdio.bin",
    ),
    (
        "firmware-iwlwifi",
        "/usr/lib/firmware/iwlwifi-so-a0-gf-a0-89.ucode",
    ),
    ("firmware-libertas", "/usr/lib/firmware/libertas/sd8688.bin"),
    ("firmware-libertas", "/usr/lib/firmware/mrvl/sd8688.bin"),
    (
        "firmware-libertas",
        "/usr/lib/firmware/mrvl/sdsd8997_combo_v4.bin",
    ),
    (
        "firmware-mediatek",
        "/usr/lib/firmware/mediatek/mt7663pr2h.bin",
    ),
    (
        "firmware-mediatek",
        "/usr/lib/firmware/mediatek/mt7925/WIFI_RAM_CODE_MT7925_1_1.bin",
    ),
    (
        "firmware-realtek",
        "/usr/lib/firmware/rtw89/rtw8852b_fw-1.bin",
    ),
    (
        "firmware-ti-connectivity",
        "/usr/lib/firmware/ti-connectivity/wl18xx-fw-4.bin",
    ),
];

/// Whether dpkg's `status` says `package` is installed and nothing of it
/// left to do.
fn dpkg_finished(status: &str, package: &str) -> bool {
    status.split("\n\n").any(|stanza| {
        stanza
            .lines()
            .any(|line| line == format!("Package: {package}"))
            && stanza
                .lines()
                .any(|line| line == "Status: install ok installed")
    })
}

/// Whether dpkg keeps `path`, which the filters exclude, as a way in for
/// an inclusion, as the module says it does (`apt::reincluded`, held here
/// to dpkg): a way in by what dpkg laid in `tree` where it laid one, else
/// by the package's own list, `listed`, which names a directory's entries
/// after it. A link, or a directory with nothing listed below it, that
/// dpkg did not lay is not known from here: the package atomos builds in
/// `what_dpkg_unpacks` holds one of each kind, known
/// ([`DOCUMENTATION_S_WAYS_IN`]).
fn a_way_in(tree: &atomos_modulekit::rootfs::Rootfs, path: &str, listed: &[&str]) -> bool {
    tree.entry(path).map_or_else(
        || {
            let under = format!("{path}/");
            listed.iter().any(|other| other.starts_with(&under))
        },
        |entry| {
            matches!(
                entry.content,
                atomos_modulekit::rootfs::Content::Directory
                    | atomos_modulekit::rootfs::Content::Symlink(_)
            )
        },
    )
}

/// Verifies: REQ-IMAGE-342, REQ-IMAGE-346, REQ-IMAGE-365, REQ-BUILD-718,
/// REQ-PERIPHERAL-133. Technique: partition. Oracle: reference.
///
/// What dpkg's filters keep out of packages that stay -- the scripts no
/// atomos machine runs (the owner, D-20261223-0745), each a conffile of its
/// package, alsa-utils' rule and units, which the drivers module's own
/// rule replaces (M4.165), NetworkManager's script runner, whose work
/// atomos does itself (the owner, 2026-12-26 17:07), and the other files
/// no machine runs or whose work atomos does itself (D-20261226-1707) --
/// each file of [`LEFT_OUT`], and the Wi-Fi firmware of [`KEPT`] beside
/// the Bluetooth controllers' (decision 0406), its package installed by
/// real dpkg into the root: each package dpkg finished, its list names the
/// file, the filters dpkg read leave a file of [`LEFT_OUT`] out and keep
/// one of [`KEPT`], and the package's files in the image are exactly those
/// its list names less those the filters leave out (dpkg lists a file it
/// filtered).
///
/// The oracle is dpkg(1), the last matching filter deciding by fnmatch(3)
/// with no flags, for the packages dpkg unpacks. The root's packages,
/// base-files and the rest of the required ones, the extractor lays and
/// `filtered` prunes with the package facility's own matcher before dpkg
/// installs them again: a path that matcher took away wrongly, dpkg brings
/// back; one it kept wrongly, dpkg leaves as it is, and the one matcher,
/// `atomos_fnmatch`, which the facility matches with too, predicts it kept
/// -- for that half of the root's packages the oracle is that matcher,
/// held to glibc's `fnmatch(3)` by its own oracle test, not dpkg.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn what_dpkg_leaves_out_of_packages_that_stay(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
) -> Vec<(String, bool)> {
    let root = atomos_modulekit::rootfs::Rootfs::seeded(entries.clone())
        .expect("a tree the image can hold");
    let in_the_root =
        String::from_utf8_lossy(root.read("/var/lib/dpkg/status").unwrap_or_default()).into_owned();
    let mut asked: Vec<&str> = LEFT_OUT
        .iter()
        .chain(KEPT)
        .map(|(package, _)| *package)
        .filter(|package| !dpkg_finished(&in_the_root, package))
        .collect();
    asked.sort_unstable();
    asked.dedup();
    let tree = match install_of(entries, sandbox, &asked) {
        Ok(tree) => tree,
        Err(error) => {
            return vec![(
                format!("installing {}: {}", asked.join(", "), said(&error)),
                false,
            )];
        }
    };
    let text =
        |path: &str| String::from_utf8_lossy(tree.read(path).unwrap_or_default()).into_owned();
    let settings = text("/etc/dpkg/dpkg.cfg.d/99-atomos");
    let filters: Vec<(&str, bool)> = settings
        .lines()
        .filter_map(|line| {
            line.strip_prefix("path-exclude ")
                .map(|glob| (glob, true))
                .or_else(|| line.strip_prefix("path-include ").map(|glob| (glob, false)))
        })
        .collect();
    let left_out = |path: &str| {
        filters
            .iter()
            .rev()
            .find(|(glob, _)| {
                atomos_fnmatch::matches_bytes(glob.as_bytes(), path.as_bytes(), Flags::NONE)
            })
            .is_some_and(|(_, excluded)| *excluded)
    };
    let status = text("/var/lib/dpkg/status");
    let apparmor = what_of_apparmor_is_kept(&tree, &text);
    let rows = LEFT_OUT
        .iter()
        .map(|row| (row, true))
        .chain(KEPT.iter().map(|row| (row, false)));
    std::iter::once(apparmor)
        .chain(rows.map(|(&(package, file), out)| {
            let finished = dpkg_finished(&status, package);
            // A package of one architecture keeps its list under its name, one
            // that may be installed for several under its name and architecture.
            let list = [
                format!("/var/lib/dpkg/info/{package}.list"),
                format!("/var/lib/dpkg/info/{package}:amd64.list"),
            ]
            .iter()
            .map(|path| text(path))
            .find(|list| !list.is_empty())
            .unwrap_or_default();
            let listed: Vec<&str> = list.lines().filter(|path| *path != "/.").collect();
            let present: Vec<&str> = listed
                .iter()
                .copied()
                .filter(|path| tree.entry(path).is_some())
                // A directory dpkg left out and a script made again, for a
                // file it writes there: the script's, not the package's.
                .filter(|path| !(left_out(path) && holds_what_a_script_made(path)))
                .collect();
            let kept: Vec<&str> = listed
                .iter()
                .copied()
                .filter(|path| {
                    !left_out(path)
                        || (a_way_in(&tree, path, &listed) && atomos_modules::apt::reincluded(path))
                })
                .collect();
            // Where the two differ, said: each is in the list's order.
            let unkept: Vec<&&str> = present.iter().filter(|path| !kept.contains(path)).collect();
            let absent: Vec<&&str> = kept.iter().filter(|path| !present.contains(path)).collect();
            (
                format!(
                    "dpkg finished {package} ({finished}), and the image holds of its {} listed \
                 paths exactly the {} its filters keep, {file} {} (held though left out: \
                 {unkept:?}; kept though not held: {absent:?})",
                    listed.len(),
                    kept.len(),
                    if out { "not among them" } else { "among them" },
                ),
                finished && listed.contains(&file) && left_out(file) == out && present == kept,
            )
        }))
        .collect()
}

/// The files a maintainer script of a package `LEFT_OUT` names makes, which
/// no filter of dpkg's stops: `AppArmor`'s postinst writes the two variables
/// of profiles a person's home and documents are found by, and the
/// directories its list names above them are held for them.
const MADE_BY_SCRIPTS: [&str; 2] = [
    "/etc/apparmor.d/tunables/home.d/ubuntu",
    "/etc/apparmor.d/tunables/xdg-user-dirs.d/site.local",
];

/// Whether `path` is a directory a file of [`MADE_BY_SCRIPTS`] lies under.
fn holds_what_a_script_made(path: &str) -> bool {
    MADE_BY_SCRIPTS.iter().any(|file| {
        file.strip_prefix(path)
            .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Of `AppArmor`'s package as real dpkg installed it, the files the image
/// holds -- but its documentation, manual pages and translations, which
/// every package keeps (the owner, 2026-12-20) -- are exactly those
/// `APPARMOR_KEPT` names (the coordinator, 2026-12-29: "only what you name
/// is kept"); beside them only what its maintainer script makes, the two
/// variables of profiles a person's home and documents are found by, which
/// no profile of atomos's includes.
fn what_of_apparmor_is_kept(
    tree: &atomos_modulekit::rootfs::Rootfs,
    text: &dyn Fn(&str) -> String,
) -> (String, bool) {
    use atomos_modules::hardening::APPARMOR_KEPT;
    let listed = text("/var/lib/dpkg/info/apparmor.list");
    let shared = ["/usr/share/doc/", "/usr/share/man/", "/usr/share/locale/"];
    let held: Vec<&str> = listed
        .lines()
        .filter(|path| !shared.iter().any(|prefix| path.starts_with(prefix)))
        .filter(|path| {
            tree.entry(path).is_some_and(|entry| {
                !matches!(entry.content, atomos_modulekit::rootfs::Content::Directory)
            })
        })
        .collect();
    let made = MADE_BY_SCRIPTS;
    let named: Vec<&str> = APPARMOR_KEPT.to_vec();
    let mut sorted = held.clone();
    sorted.sort_unstable();
    let mut wanted = named.clone();
    wanted.sort_unstable();
    (
        format!(
            "of apparmor's files the image holds exactly those named kept, {named:?}, beside its \
             documentation; it holds {held:?}, and its script made {:?}",
            made.iter()
                .filter(|path| tree.entry(path).is_some())
                .collect::<Vec<_>>()
        ),
        !listed.is_empty() && sorted == wanted,
    )
}

/// The packages of firmware a Wi-Fi card may need, every one a `wifi`
/// image installs (`atomos_modules::drivers`), and the general firmware every
/// image installs beside them (`atomos_modules::kernel`).
const WI_FI_FIRMWARE: &[&str] = &[
    "firmware-atheros",
    "firmware-brcm80211",
    "firmware-iwlwifi",
    "firmware-libertas",
    "firmware-mediatek",
    "firmware-misc-nonfree",
    "firmware-realtek",
    "firmware-ti-connectivity",
];

/// Where the kernel looks for firmware, and Debian's packages lay it.
const FIRMWARE: &str = "/usr/lib/firmware";

/// Verifies: REQ-PERIPHERAL-133. Technique: exhaustive. Oracle: reference
/// -- Debian's kernel, the one every image installs, and each of its Wi-Fi
/// drivers' own word of the firmware it may load (its `.modinfo`'s
/// `firmware`, `MODULE_FIRMWARE`, what `modinfo -F firmware` prints),
/// with real dpkg (decision 0406, the coordinator's ruling of 2026-12-27):
/// the kernel's package and [`WI_FI_FIRMWARE`] installed into the root,
/// no firmware a Wi-Fi driver names is a path dpkg's filters leave out,
/// and every such file a package of them ships -- a link and what it leads
/// to alike -- is in the image. A name may be a pattern
/// (`ath11k/WCN6855/hw2.0/*`): no file of the packages it matches is left
/// out, and every one is in the image.
fn what_the_wi_fi_drivers_find(
    entries: &std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
) -> Vec<(String, bool)> {
    let mut asked = vec!["linux-image-amd64"];
    asked.extend(WI_FI_FIRMWARE);
    let tree = match install_of(entries.clone(), sandbox, &asked) {
        Ok(tree) => tree,
        Err(error) => {
            return vec![(
                format!("installing {}: {}", asked.join(", "), said(&error)),
                false,
            )];
        }
    };
    let (drivers, named) = match firmware_named(&tree) {
        Ok(named) => named,
        Err(why) => return vec![(why, false)],
    };
    let text =
        |path: &str| String::from_utf8_lossy(tree.read(path).unwrap_or_default()).into_owned();
    // What the firmware packages ship, by dpkg's lists.
    let shipped: Vec<String> = WI_FI_FIRMWARE
        .iter()
        .flat_map(|package| {
            text(&format!("/var/lib/dpkg/info/{package}.list"))
                .lines()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect();
    let mut taken = Vec::new();
    let mut missing = Vec::new();
    for (driver, file) in &named {
        // A pattern is judged by the files it matches that a package ships;
        // a name, whether shipped or not.
        let (left_out, matched): (bool, Vec<&String>) = if file.contains(['*', '?']) {
            let matched: Vec<&String> = shipped
                .iter()
                .filter(|path| {
                    atomos_fnmatch::matches_bytes(file.as_bytes(), path.as_bytes(), Flags::NONE)
                })
                .collect();
            (
                matched
                    .iter()
                    .any(|path| atomos_modules::apt::left_out(path)),
                matched,
            )
        } else {
            (
                atomos_modules::apt::left_out(file),
                shipped.iter().filter(|path| *path == file).collect(),
            )
        };
        if left_out {
            taken.push(format!("{file} ({driver})"));
        }
        missing.extend(
            matched
                .into_iter()
                .filter(|path| !found_by_the_loader(&tree, path))
                .map(|path| format!("{path} ({driver})")),
        );
    }
    let found = named
        .iter()
        .filter(|(_, file)| shipped.contains(file))
        .count();
    vec![
        (
            format!(
                "the kernel's {drivers} Wi-Fi drivers name {} firmware files, Intel's among \
                 them, and the firmware packages ship {found} of them",
                named.len()
            ),
            drivers > 100
                && found > 100
                && named
                    .iter()
                    .any(|(_, file)| file.starts_with(&format!("{FIRMWARE}/iwlwifi-"))),
        ),
        (
            format!("no firmware a Wi-Fi driver names is left out by dpkg's filters: {taken:?}"),
            taken.is_empty(),
        ),
        (
            format!(
                "every firmware file a Wi-Fi driver names that a package ships is in the image: \
                 {missing:?}"
            ),
            missing.is_empty(),
        ),
    ]
}

/// The most a module is read at once decompressed: twice the largest in
/// Debian's kernel today, `amdgpu`'s 36 MiB, rounded up, as the kernel
/// module's own bound.
const LARGEST_MODULE: u64 = 128 << 20;

/// How many Wi-Fi drivers the kernel installed in `tree` has, and each
/// firmware file one names, beside the driver's path: what its `.modinfo`
/// says, read by the one reader of it.
fn firmware_named(
    tree: &atomos_modulekit::rootfs::Rootfs,
) -> Result<(usize, Vec<(String, String)>), String> {
    let mut named = Vec::new();
    let mut drivers = 0;
    for path in tree.entries().keys().filter(|path| {
        path.starts_with("usr/lib/modules/") && path.contains("/kernel/drivers/net/wireless/")
    }) {
        let Some(bytes) = tree.read(&format!("/{path}")) else {
            continue;
        };
        // An xz stream, as Kbuild compresses Debian's modules, told by its
        // first bytes, through the one decoder, bounded.
        let object = if atomos_archive_decoder::Encoding::of(bytes)
            == Some(atomos_archive_decoder::Encoding::Xz)
        {
            let bounds = atomos_archive_decoder::Bounds {
                expanded_bytes: LARGEST_MODULE,
                memory_bytes: atomos_archive_decoder::PRESET_MEMORY,
            };
            atomos_archive_decoder::decode(atomos_archive_methods::Xz::default(), bytes, bounds)
                .map_err(|error| format!("/{path}: {}", atomos_error::said(&error)))?
        } else {
            bytes.to_vec()
        };
        let modinfo = atomos_kernel_modules::modinfo::read(&object)
            .map_err(|error| format!("/{path}: {}", atomos_error::said(&error)))?;
        drivers += 1;
        named.extend(
            modinfo
                .firmware
                .into_iter()
                .map(|file| (path.clone(), format!("{FIRMWARE}/{file}"))),
        );
    }
    Ok((drivers, named))
}

/// Whether `path` is in `tree` as the kernel's loader finds it: a file
/// where it is, a link where what it leads to is too.
fn found_by_the_loader(tree: &atomos_modulekit::rootfs::Rootfs, path: &str) -> bool {
    match tree.entry(path).map(|entry| &entry.content) {
        Some(atomos_modulekit::rootfs::Content::Symlink(target)) => {
            let at = std::path::Path::new(path)
                .parent()
                .unwrap_or(std::path::Path::new("/"))
                .join(target);
            let mut whole = std::path::PathBuf::new();
            for part in at.components() {
                if part == std::path::Component::ParentDir {
                    whole.pop();
                } else {
                    whole.push(part);
                }
            }
            tree.entry(&whole.to_string_lossy()).is_some()
        }
        Some(_) => true,
        None => false,
    }
}

/// A machine identity in a tree, if there is one.
///
/// Two files, and neither may travel: a build machine's idea of who it is,
/// copied into every image, makes a fleet of machines that agree about
/// something they should each have decided for themselves (master prompt
/// section 25).
fn an_identity_in(image: &atomos_modulekit::rootfs::Rootfs) -> Option<String> {
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if image
            .read(path)
            .is_some_and(|holds| !holds.trim_ascii().is_empty())
        {
            return Some(path.to_owned());
        }
    }
    None
}

/// Where two trees disagree, in the words a person would want.
///
/// The first difference, not all of them: a list of four thousand paths is a
/// list nobody reads, and the first one is nearly always the reason.
fn differ(
    one: &atomos_modulekit::rootfs::Rootfs,
    other: &atomos_modulekit::rootfs::Rootfs,
) -> Option<String> {
    for (path, entry) in one.entries() {
        match other.entries().get(path) {
            None => return Some(format!("{path:?} is in the first tree and not the second")),
            Some(theirs) if theirs != entry => {
                return Some(format!("{path:?} is not the same file in both"));
            }
            Some(_) => {}
        }
    }
    for path in other.entries().keys() {
        if !one.entries().contains_key(path) {
            return Some(format!("{path:?} is in the second tree and not the first"));
        }
    }
    None
}

/// A build's fetcher that notes every package it is asked for and does not
/// find in its place already: what goes to the archive.
struct Counted<'a> {
    asked: std::sync::Mutex<Vec<String>>,
    fetch: &'a dyn atomos_engine::pool::Fetcher,
}

impl atomos_engine::pool::Fetcher for Counted<'_> {
    fn ahead(&self, wanted: Vec<atomos_oci::fetch::Wanted>) {
        self.fetch.ahead(wanted);
    }

    fn have(
        &self,
        wanted: &atomos_oci::fetch::Wanted,
    ) -> Result<std::fs::File, atomos_engine::upstream::Unfetched> {
        if !wanted.into.is_file() {
            self.asked
                .lock()
                .expect("held by nobody")
                .push(wanted.sources.join(" "));
        }
        self.fetch.have(wanted)
    }
}

/// The package cache every build shares (§13), claim by claim.
///
/// Two installs through it: the first fetches, the second must ask the
/// archive for nothing and find the same file -- the same inode, never put
/// there again -- marked used, so that it is the last of the cache to go
/// (Q-213); and neither may put any of the cache into the image. And the cache
/// is the builder's: apt downloads as `_apt`, which on the host is an id the
/// builder cannot delete as.
fn through_the_cache(
    entries: std::collections::BTreeMap<String, atomos_modulekit::rootfs::Entry>,
    work: &std::path::Path,
    supplies: &atomos_engine::run::Supplies<'_>,
) -> Vec<(String, bool)> {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-packages-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let packages = temporary.path();
    // Made here, by this process, so that its owner is the person building.
    std::fs::create_dir_all(packages).expect("a directory for the cache");
    let cached = atomos_engine::sandbox::Sandbox::with_helper(
        work.join("cached"),
        packages,
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");
    // Every package the archive is asked for through the cache, in order.
    let asking = Counted {
        asked: std::sync::Mutex::new(Vec::new()),
        fetch: supplies.fetch,
    };
    let asked = &asking.asked;
    let counted = atomos_engine::run::Supplies {
        fetch: &asking,
        ..*supplies
    };
    let cached = atomos_engine::run::Supplied {
        sandbox: &cached,
        supplies: Some(&counted),
        room: Some(ROOM),
    };

    let first = install_of(entries.clone(), &cached, PACKAGES);
    let fetched = find_deb(packages, supplies.catalogue, "tcpdump");
    let before = asked.lock().expect("held by nobody").len();
    let second = install_of(entries.clone(), &cached, PACKAGES);
    let kept = find_deb(packages, supplies.catalogue, "tcpdump");
    let again = asked.lock().expect("held by nobody").split_off(before);
    // And once with a pool of its own, empty, which must make the same
    // image (Q-103).
    let unshared = pool_of_its_own();
    let fresh = atomos_engine::sandbox::Sandbox::with_helper(
        work.join("fresh"),
        unshared.path(),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");
    let fresh = atomos_engine::run::Supplied {
        sandbox: &fresh,
        supplies: Some(supplies),
        room: Some(ROOM),
    };
    let without = install_of(entries, &fresh, PACKAGES);

    match (first, second) {
        (Ok(one), Ok(two)) => vec![
            (
                "a package is kept in the shared cache".to_owned(),
                fetched.is_some(),
            ),
            reused(fetched, kept, &again),
            (
                // What the cache's ceiling counts a package's last use by:
                // what was used last goes last (Q-213).
                "and marks it used".to_owned(),
                fetched.zip(kept).is_some_and(|(one, two)| two.1 > one.1),
            ),
            (
                "the cache belongs to the person building, not to apt's account".to_owned(),
                owned_by_the_builder(packages, owner(packages)),
            ),
            (
                "and nothing of it is in the image".to_owned(),
                !holds_files(&one, "/var/cache/atomos") && !holds_files(&two, "/var/cache/atomos"),
            ),
            match &without {
                Ok(without) => {
                    let difference = differ(&one, without);
                    (
                        format!(
                            "and the image is the one a build without the cache makes{}",
                            difference
                                .as_deref()
                                .map_or_default(|why| format!(": {why}"))
                        ),
                        difference.is_none(),
                    )
                }
                Err(error) => (
                    format!("installing without the cache: {}", said(&error)),
                    false,
                ),
            },
        ],
        (first, second) => [first, second]
            .into_iter()
            .filter_map(Result::err)
            .map(|error| {
                (
                    format!("installing through the cache: {}", said(&error)),
                    false,
                )
            })
            .collect(),
    }
}

/// Whether anything but a directory lies beneath `directory`.
fn holds_files(image: &atomos_modulekit::rootfs::Rootfs, directory: &str) -> bool {
    let within = format!("{}/", directory.trim_start_matches('/'));
    image.entries().iter().any(|(path, entry)| {
        path.starts_with(&within) && entry.content != atomos_modulekit::rootfs::Content::Directory
    })
}

/// Whether the second install through the cache used its package rather
/// than fetching it again: it asked the archive for nothing, and the file is
/// the one the first install put there -- the same inode, which a file
/// fetched or put in its place again would not have. Not its modification
/// time: using a package marks it, for the cache's ceiling (Q-213).
fn reused(
    fetched: Option<(u64, std::time::SystemTime)>,
    kept: Option<(u64, std::time::SystemTime)>,
    again: &[String],
) -> (String, bool) {
    (
        format!(
            "and the second build uses it rather than fetching it again{}",
            if again.is_empty() {
                String::new()
            } else {
                format!(": it fetched {}", again.join(", "))
            }
        ),
        again.is_empty() && fetched.is_some_and(|(one, _)| kept.is_some_and(|(two, _)| one == two)),
    )
}

/// A downloaded package in the cache's pool, by the hash the verified
/// indexes give its newest version, as its inode and modification time.
fn find_deb(
    packages: &std::path::Path,
    catalogue: &atomos_engine::index::Catalogue,
    name: &str,
) -> Option<(u64, std::time::SystemTime)> {
    use std::os::unix::fs::MetadataExt as _;

    let (_, entry) = catalogue.newest(name, "amd64")?;
    std::fs::metadata(packages.join(atomos_engine::pool::DIRECTORY).join(format!(
        "{}{}",
        entry.sha256,
        atomos_cache::places::POOL_ENDING
    )))
    .ok()
    .and_then(|metadata| Some((metadata.ino(), metadata.modified().ok()?)))
}

/// Who a path belongs to.
fn owner(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(path).map_or(u32::MAX, |metadata| metadata.uid())
}

/// Whether everything in the cache belongs to the person running the build.
fn owned_by_the_builder(directory: &std::path::Path, me: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    let Ok(entries) = std::fs::read_dir(directory) else {
        return false;
    };
    entries.flatten().all(|entry| {
        let owned = entry.metadata().is_ok_and(|metadata| metadata.uid() == me);
        let inside = !entry.file_type().is_ok_and(|kind| kind.is_dir())
            || owned_by_the_builder(&entry.path(), me);
        owned && inside
    })
}

/// Every file of `entries` that raises a privilege: set-user-ID,
/// set-group-ID, or with capabilities. A directory's set-group-ID bit hands
/// down its group, and raises nothing.
fn raising<'a>(
    entries: impl Iterator<Item = (&'a String, &'a atomos_modulekit::rootfs::Entry)>,
) -> Vec<&'a String> {
    entries
        .filter(|(_, entry)| {
            !matches!(entry.content, atomos_modulekit::rootfs::Content::Directory)
                && (entry.mode & atomos_config::schema::SET_ID != 0
                    || entry.xattrs.contains_key("security.capability"))
        })
        .map(|(path, _)| path)
        .collect()
}

/// A pool of packages of a sandbox's own, empty: outside the sandbox's
/// directory, whose every directory no build holds is cleared, and gone
/// with the test.
fn pool_of_its_own() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-apt-packages-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// The sandbox the run installs in: in `work`, its packages in `pool`.
fn sandbox_in(work: &std::path::Path, pool: &std::path::Path) -> atomos_engine::sandbox::Sandbox {
    atomos_engine::sandbox::Sandbox::with_helper(
        work,
        pool,
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own")
}

/// What the build leaves out of a package because nothing calls it (decision
/// 0325), those the root's packages ship: their paths; their manual pages
/// go with every other (D-20261227-2253-5).
const NO_CALLER: &[&str] = &[
    "/usr/bin/su",
    "/usr/bin/passwd",
    "/usr/bin/chfn",
    "/usr/bin/chsh",
    "/usr/bin/gpasswd",
    "/usr/bin/chage",
    "/usr/bin/expiry",
    "/usr/bin/newgrp",
    "/usr/bin/sg",
];

#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn run() -> ExitCode {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-apt-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let work = temporary.path();
    let pool = pool_of_its_own();
    let sandbox = sandbox_in(work, pool.path());

    // What a build gives its package steps in place of a network (§15.5),
    // found out as a build does.
    let debian = common::debian::Debian::asked();
    let packages = |path: &str, size: u64| debian.fetch(path, size);
    let universe = atomos_engine::resolve::Universe::of(&debian.catalogue);
    // What the packages handed over are noted in: a build's, with no cache.
    let noted = atomos_engine::store::Cache::none();
    let supplies = atomos_engine::run::Supplies {
        catalogue: &debian.catalogue,
        universe: &universe,
        fetch: &packages,
        epoch: debian.epoch,
        admitted: None,
        recipes: None,
        downloads: None,
        usage: noted.usage(),
    };
    let given = atomos_engine::run::Supplied {
        sandbox: &sandbox,
        supplies: Some(&supplies),
        room: Some(ROOM),
    };

    // The root a build lays, kept so that every run below starts from the
    // same tree rather than from a second download.
    let Some(base) = laid_or_said(common::debian::root(&given), "laying the root: ") else {
        return ExitCode::FAILURE;
    };
    let base_entries = base.entries().clone();

    // One small package with one dependency, so the test is about the
    // mechanism rather than about how long a big package takes.
    let Some(image) = laid_or_said(install_of(base_entries.clone(), &given, PACKAGES), "") else {
        return ExitCode::FAILURE;
    };

    let for_identity = base_entries.clone();
    let for_user_units = base_entries.clone();
    let for_cache = base_entries.clone();
    let for_owners = base_entries.clone();
    let for_answers = base_entries.clone();
    let for_filters = base_entries.clone();
    let for_policies = base_entries.clone();
    let for_out = base_entries.clone();
    let for_openssl = base_entries.clone();
    let Some(again) = laid_or_said(
        install_again(base_entries, &given),
        "the same request a second time: ",
    ) else {
        return ExitCode::FAILURE;
    };

    let (mut passed, mut failed) = (0, 0);
    let mut check = |claim: &str, ok: bool| {
        if ok {
            println!("ok: {claim}");
            passed += 1;
        } else {
            println!("FAILED: {claim}");
            failed += 1;
        }
    };

    for (claim, ok) in what_the_package_left(&image, &for_cache)
        .into_iter()
        .chain(what_it_logged(&image, &for_cache))
    {
        check(claim, ok);
    }

    for (claim, ok) in what_scripts_decide(for_identity, &for_user_units, &given)
        .into_iter()
        .chain(what_owners_debian_gives(for_owners, &given))
        .chain(who_the_answers_say(for_answers, &sandbox))
        .chain(what_dpkg_unpacks(&base, for_filters, &given))
        .chain(whose_policy_names_the_supplicant(for_policies, &given))
        .chain(what_the_wi_fi_drivers_find(&for_out, &given))
        .chain(what_dpkg_leaves_out_of_packages_that_stay(for_out, &given))
        .chain(whose_openssl_configuration(for_openssl, &given))
    {
        check(&claim, ok);
    }

    for (claim, ok) in through_the_cache(for_cache, work, &supplies) {
        check(&claim, ok);
    }
    // Last: every install above goes through it.

    match differ(&image, &again) {
        None => check("the same request twice produces the same tree", true),
        Some(why) => check(
            &format!("the same request twice produced the same tree: {why}"),
            false,
        ),
    }

    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
