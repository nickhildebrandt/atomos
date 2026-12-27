// SPDX-License-Identifier: Apache-2.0

//! The authority module: atomos's own polkit laid on every image -- its
//! account, its unit, its name on the system bus -- and its table compiled
//! from the image's actions at build (decision 0297 point 4; roadmap
//! M4.125).

mod common;

use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::Legacy as _;
use atomos_modulekit::rootfs::{Entry, Rootfs};
use atomos_modulekit::step::Step;
use atomos_modules::authority::{ACTIONS, Authority, BUS_FILE, POLICY, policy};

use common::build;
use common::files::text;
use common::sandboxes::Recording;

/// logind's console switch, as an actions' file declares it: written for
/// atomos's tests from logind's documented action, with the defaults
/// systemd v263 ships (src/login/org.freedesktop.login1.policy:405-413).
const CHVT: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE policyconfig PUBLIC \"-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN\"\n\
        \"https://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd\">\n\
<policyconfig>\n\
  <action id=\"org.freedesktop.login1.chvt\">\n\
    <description>Change Session</description>\n\
    <message>Authentication is required to change the virtual terminal.</message>\n\
    <defaults>\n\
      <allow_any>auth_admin_keep</allow_any>\n\
      <allow_inactive>yes</allow_inactive>\n\
      <allow_active>yes</allow_active>\n\
    </defaults>\n\
  </action>\n\
</policyconfig>\n";

/// The image's accounts: root, an administrator `ada` and the login
/// daemon's account.
const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\n\
                      ada:x:1000:1000:Ada:/home/ada:/bin/bash\n\
                      atomos-login:x:990:990::/:/usr/sbin/nologin\n";

/// The module's step whose part is `part`, as it plans one for `source`.
fn the_step(source: &str, part: &str) -> Step {
    Authority
        .steps(&common::alone(source), &Generated::default())
        .expect("planned")
        .into_iter()
        .find(|step| step.inputs.get("part").map(String::as_str) == Some(part))
        .expect("the step")
}

/// The system bus's activation file of `name` laid on `image`: a
/// mechanism the image holds.
fn activated_on_the_bus(image: &mut Rootfs, name: &str) {
    image
        .write(
            &format!("/usr/share/dbus-1/system-services/{name}.service"),
            format!("[D-BUS Service]\nName={name}\nExec=/bin/false\nUser=root\n").as_bytes(),
            0o644,
        )
        .expect("written");
}

/// An actions' file declaring `action`, an administrator's, its owner
/// `owner` where one is given.
fn declaring(action: &str, owner: Option<&str>) -> String {
    let annotation = owner.map_or_else(String::new, |owner| {
        format!(r#"<annotate key="org.freedesktop.policykit.owner">unix-user:{owner}</annotate>"#)
    });
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
        "https://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="{action}">
    <description>An action</description>
    <message>An action is asked.</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin</allow_active>
    </defaults>
    {annotation}
  </action>
</policyconfig>
"#
    )
}

/// `step` run on `image`.
fn ran(image: &mut Rootfs, step: &Step) -> Result<(), String> {
    Authority
        .run(
            step,
            &mut Build {
                image,
                sources: &common::nothing_to_read(),
                sandbox: &atomos_modulekit::sandbox::Refusing,
                written: &atomos_modulekit::written::Written::default(),
            },
        )
        .map_err(|error| atomos_error::said(&error))
}

/// Requirement: every image answers polkit's name with atomos's own
/// authority (decision 0297 point 4): its own account, no capability, every
/// process's files readable to it and nothing else of the baseline lifted,
/// started by the system bus for its name; the bus's policy lets its
/// account alone own the name and everybody call it; and its table laid
/// where the program reads it. Technique: the bare image's files read.
/// Oracle: dbus-daemon(1)'s activation files and polkit's own
/// `org.freedesktop.PolicyKit1.conf`.
#[test]
fn every_image_answers_polkit_s_name_with_atomos_s_own_authority() {
    let image = build("", &Recording::default());
    let unit = text(&image, "/etc/systemd/system/atomos-authority.service");
    for line in [
        "ExecStart=/usr/lib/atomos/atomos-authority /usr/lib/atomos-authority/table.json\n",
        "Type=notify\n",
        "User=atomos-authority\n",
        "CapabilityBoundingSet=\n",
        "RestrictAddressFamilies=AF_UNIX\n",
        "ProcSubset=pid\n",
        "NoNewPrivileges=yes\n",
        "SystemCallFilter=@system-service\n",
        "TasksMax=2\n",
        "MemoryMax=96M\n",
        "StartLimitIntervalSec=0\n",
        "Restart=on-failure\nRestartSec=1s\nRestartSteps=6\nRestartMaxDelaySec=1min\n",
    ] {
        assert!(unit.contains(line), "{line:?} in {unit}");
    }
    assert!(!unit.contains("ProtectProc="), "{unit}");
    assert!(unit.contains("has ProtectProc lifted"), "{unit}");
    // Started by the bus alone: nothing wants it.
    assert!(!unit.contains("WantedBy="), "{unit}");
    let passwd = text(&image, "/etc/passwd");
    assert!(
        passwd
            .lines()
            .any(|line| line.starts_with("atomos-authority:")
                && line.ends_with(":/nonexistent:/usr/sbin/nologin")),
        "{passwd}"
    );
    // XML from its first line: the bus reads a file with a `#` line as no
    // configuration.
    assert_eq!(text(&image, POLICY), policy());
    assert!(text(&image, BUS_FILE).ends_with(
        "[D-BUS Service]\nName=org.freedesktop.PolicyKit1\nExec=/bin/false\n\
         User=atomos-authority\nSystemdService=atomos-authority.service\n"
    ));
    let table = text(&image, atomos_authority_interface::TABLE);
    atomos_authority_model::table::read(table.as_bytes()).expect("a table the program reads");
}

/// Requirement: the table is compiled from the actions' files the image
/// holds when every package is in -- every one of them, nothing else in
/// their directory -- with the administrators who hold `full` and have an
/// account here, and the build fails where the model refuses (decision
/// 0297 point 4). Technique: the step run on images of each kind. Oracle:
/// the model's own compilation of the same files.
#[test]
fn the_image_s_actions_are_compiled_into_the_authority_s_table() {
    let step = the_step("", "compiled");
    let mut image = Rootfs::new();
    image
        .write("/etc/passwd", PASSWD.as_bytes(), 0o644)
        .expect("written");
    image
        .write("/etc/group", b"root:x:0:\n", 0o644)
        .expect("written");
    image
        .write(
            "/usr/share/polkit-1/actions/org.freedesktop.login1.policy",
            CHVT.as_bytes(),
            0o644,
        )
        .expect("written");
    activated_on_the_bus(&mut image, "org.freedesktop.login1");
    // Neither an actions' file nor a file at all: not read as one.
    image
        .write("/usr/share/polkit-1/actions/README", b"not XML", 0o644)
        .expect("written");
    image
        .link("/usr/share/polkit-1/actions/linked.policy", "elsewhere")
        .expect("linked");
    let mut asked = step.clone();
    asked
        .inputs
        .insert("administrators".to_owned(), "ada grace".to_owned());
    asked.inputs.insert("persons".to_owned(), "ada".to_owned());
    ran(&mut image, &asked).expect("compiled");
    let table = String::from_utf8(
        image
            .read(atomos_authority_interface::TABLE)
            .expect("laid")
            .to_vec(),
    )
    .expect("text");
    let read = atomos_authority_model::table::read(table.as_bytes()).expect("read");
    // grace holds `full` and has no account here: nobody to authorise.
    assert_eq!(read.administrators.into_iter().collect::<Vec<_>>(), [1000]);
    assert_eq!(
        read.actions.keys().map(String::as_str).collect::<Vec<_>>(),
        ["org.freedesktop.login1.chvt"]
    );
    // A file of a mechanism the image holds that does not read fails the
    // build, saying which.
    image
        .write(
            "/usr/share/polkit-1/actions/org.example.Broken.policy",
            b"<policyconfig",
            0o644,
        )
        .expect("written");
    activated_on_the_bus(&mut image, "org.example.Broken");
    let why = ran(&mut image, &step).expect_err("refused");
    assert!(
        why.starts_with(
            "authority: the image's polkit actions do not compile into the authority's table: \
             the actions' file org.example.Broken.policy does not read"
        ),
        "{why}"
    );
    // A step of neither part is none the planner writes.
    let mut neither = step;
    neither.inputs.remove("part");
    let why = ran(&mut Rootfs::new(), &neither).expect_err("refused");
    assert!(why.contains("neither its laying nor its table's"), "{why}");
}

/// networkd's rules file, which the step leaves out.
const NETWORKD_RULES: &str = "/usr/share/polkit-1/rules.d/systemd-networkd.rules";

/// An image of five actions' files, timesync1's of no mechanism here and
/// four of mechanisms each answering its own way, with networkd's rules.
fn of_five_mechanisms_files() -> Rootfs {
    let mut image = Rootfs::new();
    image
        .write("/etc/passwd", PASSWD.as_bytes(), 0o644)
        .expect("written");
    image
        .write("/etc/group", b"root:x:0:\n", 0o644)
        .expect("written");
    let files = [
        (
            "org.freedesktop.timesync1",
            "org.freedesktop.timesync1.set-runtime-servers",
            Some("systemd-timesync"),
        ),
        (
            "org.freedesktop.upower",
            "org.freedesktop.upower.suspend",
            None,
        ),
        (
            "org.freedesktop.color",
            "org.freedesktop.color-manager.create-device",
            None,
        ),
        (
            "io.systemd.credentials",
            "io.systemd.credentials.encrypt",
            None,
        ),
        (
            "org.freedesktop.hostname1",
            "org.freedesktop.hostname1.set-hostname",
            None,
        ),
    ];
    for (file, action, owner) in files {
        image
            .write(
                &format!("{ACTIONS}/{file}.policy"),
                declaring(action, owner).as_bytes(),
                0o644,
            )
            .expect("written");
    }
    // Each way a mechanism answers: a service's bus name, in another case;
    // a longer bus name the file's begins; a Varlink socket; and a unit of
    // the machine's own beside the packages'.
    for (unit, line) in [
        (
            "/usr/lib/systemd/system/upower.service",
            "BusName=org.freedesktop.UPower",
        ),
        (
            "/usr/lib/systemd/system/colord.service",
            "BusName=org.freedesktop.ColorManager",
        ),
        (
            "/usr/lib/systemd/system/systemd-creds.socket",
            "ListenStream=/run/systemd/io.systemd.Credentials",
        ),
        (
            "/etc/systemd/system/hostnamed.service",
            "BusName=org.freedesktop.hostname1",
        ),
    ] {
        // A package's unit or the machine's own, placed as the unit
        // builder places one: only it writes where systemd reads.
        image
            .place_unit(
                unit,
                Entry::file(format!("[Unit]\n[Service]\n  {line}\n"), 0o644),
                common::granted(),
            )
            .expect("placed");
    }
    // networkd's rules, which would grant its account the machine's host
    // name: networkd's polkit files leave every image (D-20261226-1707).
    image
        .write(
            NETWORKD_RULES,
            b"polkit.addRule(function(action, subject) {\n    \
              if (action.id == \"org.freedesktop.hostname1.set-hostname\" &&\n        \
              subject.user == \"systemd-network\") {\n        \
              return polkit.Result.YES;\n    }\n});\n",
            0o644,
        )
        .expect("written");
    image
}

/// Requirement: a package file the step must leave out, which the tree
/// cannot give up, fails the build naming it, rather than compiling the
/// table with it (the coordinator, 2026-12-27). Technique: error guessing,
/// the rules' directory laid as a file. Oracle: the build's refusal.
#[test]
fn a_file_the_tree_cannot_leave_out_fails_the_build() {
    let step = the_step("", "compiled");
    let mut image = Rootfs::new();
    image
        .write("/etc/passwd", PASSWD.as_bytes(), 0o644)
        .expect("written");
    image
        .write("/usr/share/polkit-1/rules.d", b"no directory", 0o644)
        .expect("written");
    let why = ran(&mut image, &step).expect_err("refused");
    assert!(
        why.contains(&format!("leaving out {NETWORKD_RULES}")),
        "{why}"
    );
}

/// Requirement: an actions' file of a mechanism the image does not hold --
/// no activation file, unit or Varlink socket answers under its name -- is
/// a package file no machine runs, and is left out before the table is
/// compiled: timesync1's, whose owner has no account on any image; a file
/// of a mechanism the image holds is kept, its name matched in any case or
/// as the beginning of the mechanism's, and its owner without an account
/// still fails the build (the coordinator, 2026-12-27; M4.124). Technique:
/// equivalence classes of the ways a mechanism answers. Oracle: the files
/// left and the table's actions.
#[test]
fn an_actions_file_of_no_mechanism_here_is_left_out_and_any_other_kept() {
    let step = the_step("", "compiled");
    let mut image = of_five_mechanisms_files();
    ran(&mut image, &step).expect("compiled");
    assert!(!image.exists(&format!("{ACTIONS}/org.freedesktop.timesync1.policy")));
    assert!(!image.exists(NETWORKD_RULES));
    let table = atomos_authority_model::table::read(
        image.read(atomos_authority_interface::TABLE).expect("laid"),
    )
    .expect("read");
    assert_eq!(
        table.actions.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "io.systemd.credentials.encrypt",
            "org.freedesktop.color-manager.create-device",
            "org.freedesktop.hostname1.set-hostname",
            "org.freedesktop.upower.suspend",
        ]
    );
    // Kept, a file whose owner has no account here fails the build still.
    image
        .write(
            &format!("{ACTIONS}/org.freedesktop.hostname1.policy"),
            declaring(
                "org.freedesktop.hostname1.set-hostname",
                Some("systemd-hostname"),
            )
            .as_bytes(),
            0o644,
        )
        .expect("written");
    let why = ran(&mut image, &step).expect_err("refused");
    assert!(why.contains("systemd-hostname is no account"), "{why}");
}

/// Requirement: the name the bus starts the authority for, and lets its
/// account own, is the one the program takes. Technique: the activation
/// file read. Oracle: the program's own constant.
#[test]
fn the_name_the_bus_starts_the_authority_for_is_the_one_it_takes() {
    assert_eq!(
        atomos_modules::authority::bus_file()
            .lines()
            .find_map(|line| line.strip_prefix("Name=")),
        Some(atomos_authority_interface::NAME)
    );
    assert_eq!(atomos_modules::authority::UNIT, "atomos-authority");
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_authority_s_unit_under_its_ceiling() {
    // Technique: an independent oracle -- systemd's own scoring of the unit
    // as the build writes it. Oracle: the ceiling the booted machine is
    // held to (`hardening:confined/atomos-authority.service`).
    use atomos_config::expectations::{AUTHORITY_EXPOSURE, AUTHORITY_UNIT};
    let image = build("", &Recording::default());
    let temporary = common::oracle::scratch("atomos-authority-unit-");
    let root = temporary.path();
    common::oracle::laid_out(
        &image,
        &["etc/systemd/system/", "etc/passwd", "etc/group"],
        root,
    );
    let program = root.join(&atomos_programs::AUTHORITY.path[1..]);
    std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
    std::fs::write(&program, b"").expect("laid");
    let out = atomos_testkit::run::Run::new("systemd-analyze")
        .args([
            "security".to_owned(),
            "--offline=true".to_owned(),
            format!("--root={}", root.display()),
            format!("--threshold={AUTHORITY_EXPOSURE}"),
            AUTHORITY_UNIT.to_owned(),
        ])
        .env("LANG", "C")
        .timeout(atomos_testkit::timeout::Timeout::Start)
        .output()
        .expect("systemd-analyze runs");
    let said = String::from_utf8_lossy(&out.stdout);
    let score = said
        .lines()
        .find(|line| line.contains("Overall exposure level"))
        .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
    assert!(
        out.status.success(),
        "{AUTHORITY_UNIT} over {AUTHORITY_EXPOSURE}: {score}\n{said}"
    );
    // The score read back into the run's evidence.
    eprintln!("{AUTHORITY_UNIT}: {score}");
}
