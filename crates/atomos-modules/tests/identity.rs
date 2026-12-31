// SPDX-License-Identifier: Apache-2.0

//! What an image says it is, to somebody who has only the image.

mod common;

use atomos_config::{expectations, os_release};
use atomos_engine::plan::{self, Auxiliary};
use atomos_engine::run;
use atomos_engine::store::Cache;
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
use atomos_modulekit::sources::Sources;

use common::files::text;

/// What the root says before anything of ours is in it.
const DEBIAN: &str = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n\
                      NAME=\"Debian GNU/Linux\"\n\
                      VERSION_ID=\"13\"\n\
                      VERSION_CODENAME=trixie\n\
                      ID=debian\n\
                      HOME_URL=\"https://www.debian.org/\"\n\
                      SUPPORT_URL=\"https://www.debian.org/support\"\n\
                      BUG_REPORT_URL=\"https://bugs.debian.org/\"\n";

const OS_RELEASE: &str = "/usr/lib/os-release";

/// `source` built on the stand-in image with Debian's os-release in it, as
/// the root has it: a file, and a link to it.
fn build_on_debian(source: &str) -> Rootfs {
    build_on(DEBIAN, source)
}

/// `source` built on the stand-in image whose os-release says `said`.
fn build_on(said: &str, source: &str) -> Rootfs {
    let mut image = common::image();
    image
        .write(OS_RELEASE, said.as_bytes(), 0o644)
        .expect("the root has one");
    image
        .put(
            "/etc/os-release",
            Entry {
                content: atomos_modulekit::rootfs::Content::Symlink(
                    "../usr/lib/os-release".to_owned(),
                ),
                mode: 0o777,
                owner: atomos_modulekit::rootfs::Owner::ROOT,
                xattrs: std::collections::BTreeMap::new(),
            },
        )
        .expect("and a link to it");

    let config = common::alone(source);
    common::build_into(&mut image, &config, &common::sandboxes::Nothing);
    image
}

/// The file a shell reads `path` of `image` as, sourced as os-release(5)
/// allows -- the specification's own reader for a shell -- and `fields`
/// said back, one a line: what the file says, read as its readers read it.
fn sourced(image: &Rootfs, path: &str, fields: &[&str]) -> String {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let file = directory.path().join("release");
    std::fs::write(&file, text(image, path)).expect("written");
    let script = fields
        .iter()
        .map(|field| format!("printf '%s\\n' \"${field}\""))
        .collect::<Vec<_>>()
        .join("; ");
    // In an environment of the test's own writing, so that nothing of the
    // test's is what the file is read as.
    let output = atomos_testkit::run::cleared("sh")
        .arg("-ec")
        .arg(format!(". \"$1\"; {script}"))
        .arg("sh")
        .arg(&file)
        .output()
        .expect("sh runs");
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("text")
}

/// Requirement: M24.56 (the owner, 2026-12-23 04:09), the system names
/// itself atomos with atomos's version. Technique: the file built on
/// Debian's, read by a shell. Oracle: os-release(5) -- `NAME`, `ID`,
/// `VERSION_ID`, `PRETTY_NAME`, `IMAGE_ID`, `HOME_URL`, `BUG_REPORT_URL`
/// -- the release every program of atomos says, `os_release::VERSION`, and
/// the project's one contact address (Q-420).
#[test]
fn the_system_names_itself_atomos_with_atomos_s_version() {
    let image = build_on_debian("");
    assert_eq!(
        sourced(
            &image,
            OS_RELEASE,
            &[
                "NAME",
                "ID",
                "VERSION_ID",
                "PRETTY_NAME",
                "IMAGE_ID",
                "HOME_URL",
                "BUG_REPORT_URL"
            ]
        ),
        format!(
            "atomos\natomos\n{0}\natomos {0}\ngw\n{1}\nmailto:info@ts13.de\n",
            os_release::VERSION,
            os_release::HOMEPAGE
        )
    );
    // The link every tool reads too, through to the same file.
    assert_eq!(
        image
            .entry("/etc/os-release")
            .map(|entry| entry.content.clone()),
        Some(atomos_modulekit::rootfs::Content::Symlink(
            "../usr/lib/os-release".to_owned()
        ))
    );
}

/// Requirement: M24.56, nothing of the packages' base names the system.
/// Technique: every field Debian's file says, looked for after the build.
/// Oracle: os-release(5)'s fields, by name.
#[test]
fn nothing_the_distribution_said_about_itself_is_kept() {
    let written = text(&build_on_debian(""), OS_RELEASE);
    for gone in [
        "Debian",
        "debian",
        "trixie",
        "VERSION_CODENAME",
        "ID_LIKE",
        "IMAGE_VERSION",
    ] {
        assert!(!written.contains(gone), "{gone} is still there:\n{written}");
    }
}

/// Requirement: M24.56 and os-release(5), every line once. Technique:
/// whole file, as written. Oracle: the specification's fields in the
/// module's order, each once, under the header every system file has.
#[test]
fn a_build_id_the_base_already_says_is_replaced_and_never_said_twice() {
    // A base image of atomos's own says which build it was: this build's
    // line takes its place.
    let written = text(
        &build_on(&format!("{DEBIAN}IMAGE_ID=an-earlier-build\n"), ""),
        OS_RELEASE,
    );
    assert!(written.contains("IMAGE_ID=gw\n"), "{written}");
    assert_eq!(written.matches("IMAGE_ID=").count(), 1, "{written}");
}

#[test]
fn the_statement_is_the_whole_file_each_field_once() {
    let written = text(
        &build_on_debian("description: The one in the cupboard\n"),
        OS_RELEASE,
    );
    let fields: Vec<&str> = written
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split('=').next().unwrap_or_default())
        .collect();
    assert_eq!(
        fields,
        [
            "NAME",
            "ID",
            "VERSION_ID",
            "PRETTY_NAME",
            "IMAGE_ID",
            "HOME_URL",
            "BUG_REPORT_URL"
        ],
        "{written}"
    );
}

/// Verifies: REQ-RESOURCE-83. Technique: scenario -- the file the image
/// holds against the resource the module declares, realised by the build's
/// realiser; partition over the resource's parameters. Oracle: decision
/// 0275 point 5 (b) (a whole file in the place of the one a package ships
/// says `replaces`), D-20261223-0206 (nothing is edited: atomos writes the
/// file whole), §5a (a system file is `0644` and root's), and M24.56 (the
/// statement under the header every system file has).
#[test]
fn the_statement_is_a_whole_file_that_takes_the_place_of_the_base_s() {
    use atomos_composition::Resource;
    use atomos_composition::resource::{Content, File, Mode, Piece};

    let image = build_on_debian("");
    let declared = atomos_modules::systemfile::whole(
        atomos_modules::identity::ID,
        OS_RELEASE,
        &atomos_modules::identity::statement(os_release::VERSION, "gw"),
        "what the system is -- atomos, and the release of it -- and which image, which is how \
         an image nobody has the configuration for still says what it is",
        true,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let Resource::File(File {
        path,
        content: Content::Lines(lines),
        mode,
        owner,
        replaces,
    }) = &declared
    else {
        panic!("{declared:?} is no whole file of lines");
    };
    assert_eq!(
        (
            path.text(),
            *mode,
            owner.user.text(),
            owner.group.text(),
            *replaces
        ),
        (OS_RELEASE, Mode::READ_BY_ALL, "root", "root", true)
    );
    let said: Vec<String> = lines
        .iter()
        .map(|line| {
            line.0
                .iter()
                .map(|piece| match piece {
                    Piece::Text(text) => text.text(),
                    other => {
                        panic!("{other:?} names an identifier, which os-release holds none of")
                    }
                })
                .collect::<String>()
        })
        .collect();
    assert_eq!(said.join("\n") + "\n", text(&image, OS_RELEASE));
    let mut laid = Rootfs::default();
    atomos_modules::systemfile::lay(&mut laid, atomos_modules::identity::ID, &declared)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(text(&laid, OS_RELEASE), text(&image, OS_RELEASE));
    assert_eq!(
        (
            laid.entry(OS_RELEASE).map(|entry| entry.mode),
            image.entry(OS_RELEASE).map(|entry| entry.mode)
        ),
        (Some(0o644), Some(0o644))
    );
}

/// What base-files' script leaves in `/etc/motd` when it is configured:
/// Debian's text, which every SSH login opened with before roadmap M18.55.
const DEBIAN_GREETING: &str = "\nThe programs included with the Debian GNU/Linux system are free \
                               software;\nthe exact distribution terms for each program are \
                               described in the\nindividual files in \
                               /usr/share/doc/*/copyright.\n\nDebian GNU/Linux comes with \
                               ABSOLUTELY NO WARRANTY, to the extent\npermitted by applicable \
                               law.\n";

/// Requirement: roadmap M18.55, an SSH login is greeted by atomos -- the
/// machine's name and its description where it has one; the system's line
/// below them is the build's, which knows the image's version
/// (`atomos_engine::deliver::greeted`) -- in place of Debian's text, with
/// nothing a login runs to say it (D-20261223-0745). Technique:
/// equivalence partitioning, with a description and without, on a root
/// that holds Debian's greeting. Oracle: the text by hand, its labels
/// right-aligned on their colon as wide as the system's line will be.
#[test]
fn an_ssh_login_is_greeted_by_the_machine() {
    for (source, greeting) in [
        (
            "description: The one in the cupboard\n",
            "    Machine: gw\nDescription: The one in the cupboard\n",
        ),
        ("", "Machine: gw\n"),
    ] {
        let mut image = common::image();
        image
            .write("/etc/motd", DEBIAN_GREETING.as_bytes(), 0o644)
            .expect("base-files' script made it");
        common::build_into(
            &mut image,
            &common::alone(source),
            &common::sandboxes::Nothing,
        );
        assert_eq!(text(&image, "/etc/motd"), greeting, "for {source:?}");
        assert_eq!(
            image.entry("/etc/motd").map(|entry| entry.mode),
            Some(0o644),
            "a file every login reads"
        );
    }
}

/// Requirement: M24.56, the description is the machine's name for a
/// person, not the system's. Technique: with and without one. Oracle:
/// machine-info(5)'s `PRETTY_HOSTNAME`, read by a shell.
#[test]
fn a_description_becomes_the_machine_s_name_for_a_person() {
    let image = build_on_debian("description: The one in the cupboard\n");
    assert_eq!(
        sourced(&image, "/etc/machine-info", &["PRETTY_HOSTNAME"]),
        "The one in the cupboard\n"
    );
    assert_eq!(
        sourced(&image, OS_RELEASE, &["PRETTY_NAME"]),
        format!("atomos {}\n", os_release::VERSION),
        "the system's own name stays atomos's"
    );
    assert!(build_on_debian("").read("/etc/machine-info").is_none());
}

#[test]
fn a_description_a_shell_would_read_differently_is_written_as_it_was_meant() {
    // machine-info is read by shells as well as by systemd: an unescaped
    // quote would end the value early, and a `$` would be expanded. Read
    // back by a shell, it is what was written.
    let image = build_on_debian("description: 'Ben''s \"lab\", $5 a `month` \\o/'\n");
    let written = text(&image, "/etc/machine-info");
    assert!(
        written.contains(r#"PRETTY_HOSTNAME="Ben's \"lab\", \$5 a \`month\` \\o/""#),
        "{written}"
    );
    assert_eq!(
        sourced(&image, "/etc/machine-info", &["PRETTY_HOSTNAME"]),
        "Ben's \"lab\", $5 a `month` \\o/\n"
    );
}

proptest::proptest! {
    // Each case starts a shell to read the file back, so it runs fewer
    // than a tier's count: 64 still reach both forms' lengths.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Requirement: M24.56, one source of the version. Technique: property
    /// over versions of os-release(5)'s `VERSION_ID` form and names of the
    /// schema's. Oracle: the file read by a shell gives back the version and
    /// the name, and the pretty name the two together.
    #[test]
    fn the_statement_says_any_version_and_name_it_is_given(
        version in "[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}(-[a-z0-9.]{1,12})?",
        name in "[a-z][a-z0-9-]{0,20}",
    ) {
        let mut image = Rootfs::new();
        image
            .write(OS_RELEASE, atomos_modules::identity::statement(&version, &name).as_bytes(), 0o644)
            .expect("written");
        proptest::prop_assert_eq!(
            sourced(&image, OS_RELEASE, &["ID", "VERSION_ID", "PRETTY_NAME", "IMAGE_ID"]),
            format!("atomos\n{version}\natomos {version}\n{name}\n")
        );
    }
}

#[test]
fn every_claim_about_identity_is_a_line_something_writes() {
    // The rule this file exists for: a claim nothing makes true is a sentence
    // in a document. A claim of a file holds a line of what was written; a
    // claim of a command, what a shell or a login reads of it -- or the line
    // the build adds to it.
    use atomos_config::expectations::Check;

    // With a quote in it, so that the claim has to spell it the way the
    // module writes it.
    let source = "description: The \"one\" in the cupboard\n";
    let config = common::alone(source);
    let image = build_on_debian(source);
    let pretty = format!("atomos {}", os_release::VERSION);

    let mut seen = Vec::new();
    for claim in expectations::derive(&config) {
        if !claim.id.starts_with("identity:") {
            continue;
        }
        match &claim.check {
            Check::FileContains { path, needle } => {
                assert!(
                    text(&image, path).contains(needle),
                    "{} claims {needle:?} of {path}",
                    claim.id
                );
            }
            Check::CommandOutputContains { argv, needle } if claim.id == "identity:named" => {
                // The claim's own reading, of the file written.
                let said = sourced(&image, OS_RELEASE, &["NAME", "ID", "VERSION_ID"]);
                let fields: Vec<&str> = said.lines().collect();
                assert_eq!(
                    needle,
                    &format!(
                        "NAME={} ID={} VERSION_ID={}",
                        fields[0], fields[1], fields[2]
                    )
                );
                assert!(argv.iter().any(|word| word.contains("/etc/os-release")));
            }
            Check::CommandOutputContains { needle, .. } => {
                // hostnamectl shows PRETTY_NAME as written.
                assert!(needle.ends_with(&pretty), "{} claims {needle:?}", claim.id);
                assert_eq!(
                    sourced(&image, OS_RELEASE, &["PRETTY_NAME"]),
                    format!("{pretty}\n")
                );
            }
            // The greeting's last line, which the build adds below what the
            // module wrote, aligned with it: the line the claim looks for.
            Check::CommandSucceeds { argv } if claim.id == "identity:greeting_version" => {
                let written = text(&image, "/etc/motd");
                let line = os_release::system_line(&written, "$IMAGE_VERSION");
                assert!(
                    argv.last()
                        .is_some_and(|script| script.contains(line.trim_end_matches('\n'))),
                    "{} looks for another line than {line:?} below {written:?}: {argv:?}",
                    claim.id
                );
            }
            // The link the root carries, which the module writes through.
            Check::SymlinkTargetEndsWith { path, suffix } => {
                let entry = image.entry(path).expect("the link is there");
                let atomos_modulekit::rootfs::Content::Symlink(target) = &entry.content else {
                    panic!("{path} is not a link: {:?}", entry.content);
                };
                assert!(
                    target.ends_with(suffix.as_str()),
                    "{} claims {suffix:?}",
                    claim.id
                );
            }
            other => panic!("{} is a claim of another kind: {other:?}", claim.id),
        }
        seen.push(claim.id);
    }
    assert_eq!(
        seen,
        [
            "identity:image_id",
            "identity:named",
            "identity:hostnamectl",
            "identity:greeting_version",
            "identity:pretty_hostname",
            "identity:os_release",
        ]
    );
}

#[test]
fn a_base_image_that_says_nothing_still_produces_a_file() {
    // Nothing of the base's is read: the file is written whole.
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    atomos_modules::identity::Identity
        .run(
            &Step::new(
                atomos_modules::identity::ID,
                "say what this is",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .with("name", "gw")
            .with("version", "0.1.0")
            .with("target", "installation")
            .with("floor", "the floor's lines\n"),
            &mut Build {
                image: &mut image,
                sources: &common::nothing_to_read(),
                sandbox: &common::sandboxes::Nothing,
                written: &atomos_modulekit::written::Written::default(),
            },
        )
        .expect("a file of its own");
    assert!(text(&image, OS_RELEASE).contains("IMAGE_ID=gw\nHOME_URL="));
    assert!(text(&image, OS_RELEASE).contains("\nVERSION_ID=0.1.0\n"));
    // And the floor, in every image whichever modules it has (the
    // coordinator's ruling of 2026-12-27), as the step says it.
    let floor = text(&image, atomos_hardware::requirements::FLOOR_IN_IMAGE);
    assert!(floor.ends_with("\nthe floor's lines\n"), "{floor}");
}

#[test]
fn the_image_carries_no_machine_identity_of_its_own() {
    // A root can hold one, and it is the same one in every copy: every
    // machine built from one configuration would answer to the same name on a
    // DHCP lease and in a journal. Empty is systemd's own way of saying "make
    // one on the first boot".
    let mut image = common::image();
    image
        .write(
            "/etc/machine-id",
            b"490263ea89ff4cd4abeeb912c01cd79d\n",
            0o444,
        )
        .expect("the one the root holds");

    let config = common::alone("");
    let registry = atomos_modules::registry().expect("it registers");
    let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
    run::run(
        &plan,
        &registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &common::sandboxes::Nothing,
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));

    let entry = image.entry("/etc/machine-id").expect("still there");
    assert_eq!(
        image.read("/etc/machine-id"),
        Some(&b""[..]),
        "empty, not absent: an absent one is a machine that may decide the identity is transient"
    );
    assert_eq!(entry.mode, 0o444, "the mode systemd ships");
    // Where the identity is kept, the ESP, mounted before systemd starts
    // where `atomos-init` mounts it: a directory of the image's, which no
    // start makes (STD-STRUCT-27).
    let esp = image
        .entry(atomos_boot_disk::esp::RUNNING_AT)
        .expect("the ESP's mount point");
    assert!(matches!(esp.content, Content::Directory), "{esp:?}");
    assert_eq!(esp.mode, 0o755);
}

#[test]
fn a_package_that_made_one_in_the_sandbox_does_not_get_to_keep_it() {
    // A maintainer script that runs systemd-machine-id-setup makes an identity
    // for the sandbox, which is not a machine. This is why emptying it is also
    // apt's business and not only this module's.

    use atomos_modulekit::build::Build;

    struct Generating;
    impl atomos_modulekit::sandbox::Sandbox for Generating {
        fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
            Some(&common::sandboxes::Chooses)
        }

        #[expect(
            clippy::disallowed_methods,
            reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
        )]
        fn run(
            &self,
            image: &mut Rootfs,
            _: &atomos_modulekit::sandbox::Grant,
        ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
            let mut entries = image.entries().clone();
            entries.insert(
                "etc/machine-id".to_owned(),
                atomos_modulekit::rootfs::Entry::file("0123456789abcdef0123456789abcdef", 0o444),
            );
            image
                .undergo(&[], entries.into_iter().collect())
                .expect("a tree the image can hold");
            Ok(())
        }
    }

    let mut image = common::image();
    atomos_modules::apt::install(
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &Generating,
            written: &atomos_modulekit::written::Written::default(),
        },
        &atomos_modules::apt::Request::of(["anything"]).expect("packages by name"),
    )
    .expect("an install");
    assert_eq!(image.read("/etc/machine-id"), Some(&b""[..]));
}

#[test]
fn a_machine_id_a_package_rewrote_is_not_a_package_taking_the_file() {
    // When a module wrote the machine id before an install -- this one, if a
    // step that installs ever came after it -- a maintainer script that makes
    // one is not taking a file of ours: apt empties it again after every run,
    // and that is apt's own correction rather than a package's decision.
    use std::collections::BTreeSet;

    use atomos_modulekit::build::Build;

    struct Generating;
    impl atomos_modulekit::sandbox::Sandbox for Generating {
        fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
            Some(&common::sandboxes::Chooses)
        }

        #[expect(
            clippy::disallowed_methods,
            reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
        )]
        fn run(
            &self,
            image: &mut Rootfs,
            _: &atomos_modulekit::sandbox::Grant,
        ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
            let mut entries = image.entries().clone();
            entries.insert(
                "etc/machine-id".to_owned(),
                atomos_modulekit::rootfs::Entry::file("fedcba9876543210fedcba9876543210", 0o444),
            );
            image
                .undergo(&[], entries.into_iter().collect())
                .expect("a tree the image can hold");
            Ok(())
        }
    }

    let mut image = common::image();
    atomos_modules::identity::forget_the_machine(&mut image).expect("forgotten");
    let mut written = atomos_modulekit::written::Written::default();
    written.wrote(
        atomos_modules::identity::ID,
        &BTreeSet::from(["etc/machine-id".to_owned()]),
    );
    atomos_modules::apt::install(
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &Generating,
            written: &written,
        },
        &atomos_modules::apt::Request::of(["anything"]).expect("packages by name"),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(image.read("/etc/machine-id"), Some(&b""[..]));
}

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let Err(error) = atomos_modules::identity::Identity.run(
        &Step::new(
            atomos_modules::identity::ID,
            "say what this is",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        &mut Build {
            image: &mut image,
            sources: &common::nothing_to_read(),
            sandbox: &common::sandboxes::Nothing,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a step with no name should be refused");
    };
    assert!(
        error.to_string().contains("no name"),
        "{}",
        atomos_error::said(&error)
    );
}

// --- how the image reaches its machine ---------------------------------

#[test]
fn the_image_says_how_it_reaches_its_machine() {
    // The one thing about an image that changes what an installer or an
    // update may assume of the machine: installed on its disks, or a
    // virtual machine's disk.
    for (source, expected) in [
        ("", "installation\n"),
        ("target: installation\n", "installation\n"),
        ("target: vm\n", "vm\n"),
    ] {
        let image = build_on_debian(source);
        assert_eq!(
            String::from_utf8(
                image
                    .read("/etc/atomos/target")
                    .expect("the image says so")
                    .to_vec()
            )
            .expect("text"),
            expected,
            "for {source:?}"
        );
    }
}

#[test]
fn changing_how_it_reaches_its_machine_is_a_different_step() {
    // §13: a step served from the cache with the previous answer would tell the
    // first boot the wrong thing about the machine it is on.
    use atomos_engine::plan::{self, Auxiliary};

    let key = |source: &str| {
        let config = common::alone(source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, atomos_modules::identity::ID)
            .first()
            .expect("the step")
            .key
    };
    assert_ne!(key("target: installation\n"), key("target: vm\n"));
}

#[test]
fn d_bus_s_copy_of_the_identity_becomes_a_link_and_none_is_made_where_there_was_none() {
    // State transition of `/var/lib/dbus/machine-id`: a file D-Bus's script
    // made becomes a link to the machine's own, a link made before stays one,
    // and an image without D-Bus gets none. Oracle: `forget_the_machine`'s
    // contract.
    let mut image = common::image();
    image
        .write(
            "/var/lib/dbus/machine-id",
            b"490263ea89ff4cd4abeeb912c01cd79d\n",
            0o444,
        )
        .expect("the one the sandbox made");
    atomos_modules::identity::forget_the_machine(&mut image)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let linked = |image: &Rootfs| {
        image
            .entry("/var/lib/dbus/machine-id")
            .map(|entry| entry.content.clone())
    };
    let link = Some(atomos_modulekit::rootfs::Content::Symlink(
        "/etc/machine-id".to_owned(),
    ));
    assert_eq!(linked(&image), link);
    atomos_modules::identity::forget_the_machine(&mut image)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(linked(&image), link, "forgotten again, as apt does");

    let mut without = common::image();
    atomos_modules::identity::forget_the_machine(&mut without)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(linked(&without), None);
    assert_eq!(without.read("/etc/machine-id"), Some(&b""[..]));
}

#[test]
fn an_identity_the_tree_cannot_reach_fails_the_build_by_what_was_being_done() {
    // Partition of where the tree refuses: the machine's own id, where a
    // directory is, and /var/lib/dbus, where D-Bus's copy would be, a file.
    // The latter is refused rather than passed over: a copy below a link or
    // a file would be an identity every machine built shares. Oracle: the
    // module's contract, [`Error::Tree`] naming what was being done.
    let mut blocked = common::image();
    blocked
        .directory(
            "/etc/machine-id",
            0o755,
            atomos_modulekit::rootfs::Owner::ROOT,
        )
        .expect("a directory");
    let refused = atomos_modules::identity::forget_the_machine(&mut blocked)
        .expect_err("a directory where the machine's id goes");
    assert_eq!(refused.to_string(), "identity: emptying the machine id");

    let mut blocked = common::image();
    blocked
        .write("/var/lib/dbus", b"a file\n", 0o644)
        .expect("written");
    let refused = atomos_modules::identity::forget_the_machine(&mut blocked)
        .expect_err("no D-Bus directory to look into");
    assert_eq!(
        refused.to_string(),
        "identity: taking D-Bus's machine id away"
    );
}
