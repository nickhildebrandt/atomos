// SPDX-License-Identifier: Apache-2.0

//! The clock, which nobody configures.
//!
//! A network of machines that disagree about the time is a network where every
//! certificate is arguable and every log is unorderable, and it produces a
//! dozen symptoms with no obvious cause. So every machine keeps time, and a
//! machine that tells a network "the clock is here" has one.

mod common;

use atomos_engine::plan::{self, Auxiliary};
use atomos_modulekit::rootfs::Content;
use atomos_modulekit::sources::Sources;

use common::files::text;
use common::sandboxes::Recording;

/// A router of two networks, beside an uplink of somebody else's and its
/// way out.
const GATEWAY: common::Case<'static> = (
    "domain: home.arpa
networks:
  - name: private
    range: 192.168.10.0/24
    vlan: 10
  - name: guest
    range: 10.20.16.0/20
    vlan: 20
  - name: external
    internet: none
  - name: wan
    internet: exposed
",
    "vault:
  unlock: passphrase
networks:
  - network: private
    role: provider
  - network: guest
    role: provider
    address: 10.20.30.1
  - network: external
  - network: wan
dns:
  upstream: [9.9.9.9, 149.112.112.112]
",
);

/// A machine on a network it only uses, behind which the internet is: its
/// project keeps time from the servers atomos recommends.
const LAPTOP: common::Case<'static> = (
    "networks:\n  - name: office\n    internet: outbound\n",
    "networks:\n  - network: office\n",
);

/// Where the time module writes what it decides: the whole of chrony's file.
const CONFIGURATION: &str = "/etc/chrony/chrony.conf";

// --- every machine -----------------------------------------------------

#[test]
fn every_machine_keeps_time_without_being_asked() {
    // There is no field for this, and the master prompt says there will not be
    // one: time is configured without the user having to do anything for it.
    let sandbox = Recording::default();
    common::build_case(LAPTOP, &sandbox);

    let asked = sandbox.installed();
    assert!(asked.contains(&"chrony".to_owned()), "{asked:?}");
    // And the authorities NTS checks a server's certificate against, which
    // chrony does not depend on.
    assert!(asked.contains(&"ca-certificates".to_owned()), "{asked:?}");
}

#[test]
fn what_keeps_the_clock_is_started() {
    let sandbox = Recording::default();
    let image = common::build_case(LAPTOP, &sandbox);

    assert_eq!(
        image
            .entry("/etc/systemd/system/multi-user.target.wants/chrony.service")
            .expect("enabled")
            .content,
        Content::Symlink("/usr/lib/systemd/system/chrony.service".to_owned())
    );
}

#[test]
fn what_waits_for_the_clock_waits_until_chrony_has_set_it() {
    // Decision 0255: time-sync.target means the clock is synchronised. The
    // package's unit that waits for chrony is enabled -- it pulls the target
    // in and orders itself before it -- and asks over chrony's Unix socket,
    // as _chrony, since this machine opens no command port (cmdport 0).
    let image = common::build_case(LAPTOP, &Recording::default());
    assert_eq!(
        image
            .entry("/etc/systemd/system/multi-user.target.wants/chrony-wait.service")
            .expect("enabled")
            .content,
        Content::Symlink("/usr/lib/systemd/system/chrony-wait.service".to_owned())
    );
    // It requires chrony by the name chrony's unit is enabled under too.
    assert_eq!(
        image
            .entry("/etc/systemd/system/chronyd.service")
            .expect("the alias")
            .content,
        Content::Symlink("/usr/lib/systemd/system/chrony.service".to_owned())
    );
    let changed = text(
        &image,
        "/etc/systemd/system/chrony-wait.service.d/20-atomos-socket.conf",
    );
    assert!(
        changed.ends_with(
            "[Service]\nDynamicUser=no\nUser=_chrony\nGroup=_chrony\nExecStart=\n\
             ExecStart=/usr/bin/chronyc -n waitsync 0 0.1 0.0 1\n"
        ),
        "{changed}"
    );
    // Confined to the socket and the directory chronyc binds its end in.
    let hardened = text(
        &image,
        "/etc/systemd/system/chrony-wait.service.d/90-atomos-hardening.conf",
    );
    for line in [
        "\nRestrictAddressFamilies=AF_UNIX\n",
        "\nCapabilityBoundingSet=\n",
        "\nReadWritePaths=/run/chrony\n",
        "\nPrivateDevices=yes\n",
    ] {
        assert!(hardened.contains(line), "{line:?} in {hardened}");
    }
}

#[test]
fn the_clock_comes_from_ptb_and_netnod_over_nts_and_from_nothing_unproven() {
    // Q-150: two servers each of two national time institutes, each proving
    // who it is -- and neither Debian's pool nor the servers DHCP names,
    // which chrony would ask over plain NTP.
    let written = text(
        &common::build_case(LAPTOP, &Recording::default()),
        CONFIGURATION,
    );
    let servers: Vec<&str> = written
        .lines()
        .filter(|line| line.starts_with("server "))
        .collect();
    assert_eq!(
        servers,
        [
            "server ptbtime1.ptb.de iburst nts",
            "server ptbtime4.ptb.de iburst nts",
            "server sth1.nts.netnod.se iburst nts",
            "server sth2.nts.netnod.se iburst nts",
        ]
    );
    assert!(written.contains("\nauthselectmode require\n"), "{written}");
    for unwanted in ["pool ", "sourcedir ", "keyfile "] {
        assert!(!written.contains(unwanted), "{unwanted}in {written}");
    }
    // What NTS agreed on is kept, so that a restart asks nothing again; and
    // what a test adds is read last.
    assert!(
        written.contains("\nntsdumpdir /var/lib/chrony\n"),
        "{written}"
    );
    assert!(
        written.ends_with("confdir /etc/chrony/conf.d\n"),
        "{written}"
    );
}

#[test]
fn a_network_with_its_own_clock_names_it_and_plain_ntp_only_where_it_says_so() {
    let named = text(
        &common::build_case(
            (
                &format!(
                    "{}time:\n  servers: [clock.example.net, 10.0.0.123]\n",
                    LAPTOP.0
                ),
                LAPTOP.1,
            ),
            &Recording::default(),
        ),
        CONFIGURATION,
    );
    assert!(
        named.contains("\nserver clock.example.net iburst nts\nserver 10.0.0.123 iburst nts\n"),
        "{named}"
    );
    assert!(!named.contains("ptb.de"), "in their place: {named}");
    assert!(named.contains("\nauthselectmode require\n"), "{named}");

    assert!(named.contains("\nnocerttimecheck 1\n"), "{named}");

    // And never over plain NTP (Q-243): there is no way to say it.
    let plain = common::projects::on("time:\n  servers: [10.0.0.123]\n  nts: false\n", "")
        .expect_err("refused");
    assert!(
        plain.to_string().contains("unknown field `nts`"),
        "{}",
        atomos_error::said(&plain)
    );
}

// --- a machine that serves ---------------------------------------------

#[test]
fn a_machine_serves_time_exactly_where_it_serves_addresses() {
    // The DHCP option says "the clock is here", so here is where it has to be.
    let sandbox = Recording::default();
    let written = text(&common::build_case(GATEWAY, &sandbox), CONFIGURATION);

    assert!(written.contains("allow 192.168.10.0/24"), "{written}");
    assert!(
        written.contains("allow 10.20.16.0/20"),
        "the network around the address, not the address: {written}"
    );
    assert!(
        !written.contains("192.168.10.1/24"),
        "the host part is cleared rather than trusted to be zero: {written}"
    );
    assert!(
        written.contains("\nratelimit\n"),
        "each client answered at chrony's rate limit: {written}"
    );
}

#[test]
fn no_account_but_root_drives_the_clock() {
    // The UDP command port on the loopback is every account's; the Unix
    // socket root's and _chrony's (cut to atomos, the module's page).
    for source in [GATEWAY, LAPTOP] {
        let written = text(
            &common::build_case(source, &Recording::default()),
            CONFIGURATION,
        );
        assert!(written.contains("\ncmdport 0\n"), "{written}");
    }
}

#[test]
fn a_network_this_machine_only_uses_is_not_served_even_at_a_fixed_address() {
    // Serving follows the role, not whether there is a subnet to name: an
    // uplink with an address of its own is the provider's network, and a
    // time server open to it is open to whoever else is on it.
    let sandbox = Recording::default();
    let written = text(
        &common::build_case(
            (
                "domain: home.arpa\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
                 vlan: 10\n  - name: external\n    internet: none\n  - name: wan\n    internet: \
                 exposed\n",
                "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: \
                 provider\n  - network: external\n    address: 203.0.113.5/24\n  - network: \
                 wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
            ),
            &sandbox,
        ),
        CONFIGURATION,
    );
    assert!(written.contains("allow 192.168.10.0/24"), "{written}");
    assert!(!written.contains("203.0.113"), "{written}");
}

#[test]
fn a_machine_that_serves_nothing_answers_nobody() {
    let sandbox = Recording::default();
    let written = text(&common::build_case(LAPTOP, &sandbox), CONFIGURATION);

    assert!(!written.contains("allow"), "{written}");
    assert!(!written.contains("ratelimit"), "nobody to limit: {written}");
    assert!(
        written.contains("answers nobody"),
        "and says so, rather than being an empty file somebody has to interpret: {written}"
    );
}

#[test]
fn the_step_says_which_of_the_two_it_is() {
    for (source, expected) in [
        (LAPTOP, "Configure time synchronisation over NTS (chrony)"),
        (
            GATEWAY,
            "Configure time synchronisation over NTS (chrony), serving 192.168.10.0/24, \
             10.20.16.0/20",
        ),
    ] {
        let config = common::assembled_case(source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");

        let steps = plan::steps_of(&plan, "time");
        assert_eq!(steps.len(), 1);
        assert_eq!(steps[0].step.summary, expected);
    }
}

// --- the clock of the machine that runs the network ---------------------

#[test]
fn a_machine_asks_its_router_s_clock_first_over_nts_where_it_serves_one() {
    // Q-243: by its name on the network, which its certificate is for, and
    // preferred; the servers every machine has behind it.
    let asked = |config: atomos_config::schema::Config| {
        let built = common::built_assembled(config);
        String::from_utf8(built.image.read(CONFIGURATION).expect("the file").to_vec())
            .expect("text")
    };
    // The router of this project has no way out, and so no clock of its own
    // to serve: nobody asks it first.
    assert!(!asked(common::the_router_s_neighbour()).contains(" prefer"));
    // One that keeps a clock, as the project tells its neighbours of it.
    let mut told = common::the_router_s_neighbour();
    told.networks[0]
        .named_by
        .as_mut()
        .expect("told who runs lan")
        .clock = Some("gw.lan.office.example.com".to_owned());
    let named = asked(told);
    let first = named
        .lines()
        .find(|line| line.starts_with("server "))
        .expect("a server");
    assert_eq!(
        first, "server gw.lan.office.example.com iburst nts prefer minpoll 4",
        "{named}"
    );
    // And no server of the internet, which nothing of the project reaches:
    // its project writes none.
    assert!(!named.contains("ptbtime1.ptb.de"), "{named}");
    assert!(named.contains("# No server of the internet"), "{named}");
}

// --- a virtual machine -------------------------------------------------

/// A virtual machine and nothing else to it.
const GUEST: common::Case<'static> = ("", "target: vm\n");

/// The unit that hands chrony the hypervisor's clock, where systemd reads it.
const HANDING: &str = "/etc/systemd/system/atomos-ptp-kvm.service";

/// What systemd's unit that loads the hypervisor clock's driver is asked.
const LOADED: &str = "/etc/systemd/system/modprobe@ptp_kvm.service.d/10-atomos.conf";

#[test]
fn a_virtual_machine_reads_its_hypervisor_s_clock_first_where_that_is_kvm() {
    // Round 16, M5.7: PTP-KVM is chrony's reference clock on a virtual
    // machine, included first -- from where the unit links it, which a
    // machine whose hypervisor is not KVM never has.
    let image = common::build_case(GUEST, &Recording::default());
    let written = text(&image, CONFIGURATION);
    let included = written
        .lines()
        .find(|line| !line.starts_with('#') && !line.is_empty())
        .expect("a line");
    assert_eq!(included, "include /run/atomos-ptp-kvm*/refclock.conf");
    // The wildcard is where the unit's runtime directory is, and nowhere
    // else: what it matches is the link the unit makes, alone.
    assert_eq!(
        included.trim_start_matches("include ").replacen('*', "", 1),
        atomos_config::schema::time::HYPERVISOR_CLOCK
    );
    assert!(written.contains("\nauthselectmode require\n"), "{written}");

    // The line it links: read four times a second, preferred, never trusted.
    let line = text(&image, "/etc/chrony/atomos-ptp-kvm.conf");
    assert!(
        line.ends_with("\nrefclock PHC /dev/ptp_kvm poll 2 dpoll -2 prefer\n"),
        "{line}"
    );
    assert!(line.contains("outvoted"), "{line}");
    assert!(
        !line
            .lines()
            .any(|said| said.starts_with("refclock ") && said.contains("trust")),
        "{line}"
    );
    // The driver, loaded by systemd's own unit where the hypervisor is KVM
    // and asked nowhere else, where it refuses to load.
    let driver = text(&image, LOADED);
    assert!(
        driver.ends_with(
            "ConditionPathExists=\nConditionCapability=CAP_SYS_MODULE\n\
             ConditionVirtualization=kvm\n"
        ),
        "{driver}"
    );

    // The unit: where the hypervisor is KVM, before chrony and pulled in by
    // it, standing once it has linked the line -- and only once udev has
    // named the clock, which it waits for no longer than ten seconds.
    let unit = text(&image, HANDING);
    for directive in [
        "ConditionVirtualization=kvm",
        "Before=chrony.service",
        "Type=oneshot",
        "RemainAfterExit=yes",
        "RuntimeDirectory=atomos-ptp-kvm",
        "Restart=no",
        "WantedBy=chrony.service",
        "Wants=modprobe@ptp_kvm.service",
        "After=modprobe@ptp_kvm.service",
    ] {
        assert!(
            unit.contains(&format!("\n{directive}\n")),
            "{directive}: {unit}"
        );
    }
    assert!(
        unit.contains(
            "[ -e /dev/ptp_kvm ] && exec ln -s /etc/chrony/atomos-ptp-kvm.conf \
             /run/atomos-ptp-kvm/refclock.conf"
        ),
        "{unit}"
    );
    assert!(unit.contains("while [ $$tenth -lt 100 ]"), "{unit}");
    assert_eq!(
        image
            .entry("/etc/systemd/system/chrony.service.wants/atomos-ptp-kvm.service")
            .expect("enabled")
            .content,
        Content::Symlink("../atomos-ptp-kvm.service".to_owned())
    );

    // And chrony may open the clock, to read it.
    let hardening = text(
        &image,
        "/etc/systemd/system/chrony.service.d/90-atomos-hardening.conf",
    );
    assert!(
        hardening.contains("\nDeviceAllow=char-ptp r\n"),
        "{hardening}"
    );
    assert!(
        hardening.contains("\nDeviceAllow=char-rtc rw\n"),
        "{hardening}"
    );
}

#[test]
fn a_real_machine_reads_no_hypervisor_s_clock() {
    let image = common::build_case(LAPTOP, &Recording::default());
    let written = text(&image, CONFIGURATION);
    assert!(!written.contains("include"), "{written}");
    assert!(!written.contains("refclock"), "{written}");
    for path in [HANDING, "/etc/chrony/atomos-ptp-kvm.conf", LOADED] {
        assert!(image.entry(path).is_none(), "{path}");
    }
    let hardening = text(
        &image,
        "/etc/systemd/system/chrony.service.d/90-atomos-hardening.conf",
    );
    assert!(!hardening.contains("char-ptp"), "{hardening}");
}

#[test]
fn a_virtual_machine_s_step_is_not_a_real_machine_s() {
    // As the kernel's: what the step does differs, so its key does.
    let input = |source: common::Case<'_>| {
        let config = common::assembled_case(source);
        let registry = atomos_modules::registry().expect("it registers");
        let plan = plan::derive(&config, &registry, &Auxiliary::new()).expect("a plan");
        plan::steps_of(&plan, "time")[0]
            .step
            .inputs
            .get("hypervisor")
            .cloned()
    };
    assert_eq!(input(GUEST).as_deref(), Some("kvm"));
    assert_eq!(input(LAPTOP), None);
}

// --- what is refused ---------------------------------------------------

#[test]
fn a_step_without_what_it_needs_is_refused_rather_than_guessed_at() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::step::Step;

    let sandbox = Recording::default();
    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &sandbox,
        written: &atomos_modulekit::written::Written::default(),
    };

    for step in [
        Step::new(
            "time",
            "keep the clock",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        Step::new(
            "time",
            "keep the clock",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("served", ""),
        Step::new(
            "time",
            "keep the clock",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("servers", "ptbtime1.ptb.de"),
    ] {
        let Err(error) = atomos_modules::time::Time.run(&step, &mut build) else {
            panic!("a step that does not even say \"no networks\" should be refused");
        };
        assert!(
            error.to_string().contains("not even no"),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_clock_that_cannot_be_installed_is_not_a_clock() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Module as _;
    use atomos_modulekit::sandbox::Refusing;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &Refusing,
        written: &atomos_modulekit::written::Written::default(),
    };

    let Err(error) = atomos_modules::time::Time.run(
        &Step::new(
            "time",
            "keep the clock",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("served", "")
        .with("servers", "ptbtime1.ptb.de")
        .with("nts", "yes"),
        &mut build,
    ) else {
        panic!("a machine whose clock could not be installed is not a machine");
    };
    assert!(
        atomos_error::said(&error).contains("verified no index of the archive"),
        "{}",
        atomos_error::said(&error)
    );
}

// --- what chronyd itself says (§7) ---------------------------------------

/// chronyd's own reading of the file this build writes for it, for a machine
/// that serves two networks and one that serves none.
///
/// `-p` parses the configuration, prints it and exits. A copy of the program
/// is what is asked, not the installed one: Debian confines `/usr/sbin/chronyd`
/// with an `AppArmor` profile to reading its own directories, which would turn
/// every answer into "permission denied". The program is the same either way.
#[test]
#[ignore = "an oracle: needs chronyd, and the mechanism stage runs it"]
fn chronyd_reads_the_file_this_build_writes_for_it() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-chrony-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let chronyd = directory.join("chronyd");
    atomos_testkit::executable::write(
        &chronyd,
        std::fs::read("/usr/sbin/chronyd")
            .expect("chronyd is installed; the mechanism stage checks for it"),
        0o755,
    );

    for (what, source, expected) in [
        ("two served networks", GATEWAY, "allow 10.20.16.0/20"),
        ("two served networks", GATEWAY, "ratelimit"),
        ("none", LAPTOP, "cmdport 0"),
        ("none", LAPTOP, "server sth2.nts.netnod.se iburst nts"),
        ("none", LAPTOP, "authselectmode require"),
        ("none", LAPTOP, "nocerttimecheck 1"),
    ] {
        let image = common::build_case(source, &Recording::default());
        let file = directory.join("chrony.conf");
        // The directory a test image fills, as an empty one of this test's:
        // this machine's own is not what is asked about.
        let added = directory.join("conf.d");
        std::fs::create_dir_all(&added).expect("a directory");
        std::fs::write(
            &file,
            text(&image, CONFIGURATION).replace(
                "confdir /etc/chrony/conf.d",
                &format!("confdir {}", added.display()),
            ),
        )
        .expect("written");

        let asked = std::process::Command::new(&chronyd)
            .arg("-p")
            .arg("-f")
            .arg(&file)
            .output()
            .expect("the copy runs");
        let said = String::from_utf8_lossy(&asked.stdout);
        assert!(
            asked.status.success(),
            "chronyd refused the file for {what}:\n{}",
            String::from_utf8_lossy(&asked.stderr)
        );
        assert!(said.contains(expected), "for {what}, chronyd read:\n{said}");
    }

    // A virtual machine's: the hypervisor's clock included from where the
    // unit links it, in a directory of this test's own -- nothing, and
    // quietly, where the unit linked nothing, as on a hypervisor that is not
    // KVM; the line, where it did.
    let image = common::build_case(GUEST, &Recording::default());
    let file = directory.join("chrony.conf");
    std::fs::write(
        &file,
        text(&image, CONFIGURATION)
            .replace(
                "confdir /etc/chrony/conf.d",
                &format!("confdir {}", directory.join("conf.d").display()),
            )
            .replace(
                "include /run/",
                &format!("include {}/", directory.display()),
            ),
    )
    .expect("written");
    let line = "refclock PHC /dev/ptp_kvm poll 2 dpoll -2 prefer";
    for linked in [false, true] {
        if linked {
            let at = directory.join("atomos-ptp-kvm");
            std::fs::create_dir_all(&at).expect("a directory");
            std::fs::write(
                at.join("refclock.conf"),
                text(&image, "/etc/chrony/atomos-ptp-kvm.conf"),
            )
            .expect("written");
        }
        let asked = std::process::Command::new(&chronyd)
            .arg("-p")
            .arg("-f")
            .arg(&file)
            .output()
            .expect("the copy runs");
        let said = String::from_utf8_lossy(&asked.stdout);
        assert!(
            asked.status.success(),
            "chronyd refused a virtual machine's file, linked {linked}:\n{}",
            String::from_utf8_lossy(&asked.stderr)
        );
        assert_eq!(said.contains(line), linked, "linked {linked}: {said}");
        assert!(said.contains("authselectmode require"), "{said}");
    }
}

/// chrony itself, as the machine and as the world: the world's clock served
/// by chronyd with the certificate a test's world is handed, and the machine's
/// chronyd reading the file this build writes -- in a namespace of their own,
/// the time servers' names in its `/etc/hosts` and their addresses on its
/// loopback, `/run`, chrony's state and the directory a test image fills its
/// own. The machine's claims about its clock are asked there as they are on
/// the machine, by `chronyc` over its socket (Q-150).
///
/// Three machines: one whose test image trusts the world's authority, whose
/// clock follows a server that proved who it is; one that does not, whose
/// clock follows nothing, though every server answers; and one told what the
/// claim's breaker tells it -- select what you like, and a server that proves
/// nothing -- which the claim that nothing unproven may set the clock finds.
#[test]
#[ignore = "an oracle: needs chronyd, chronyc, ip and unshare, and the mechanism stage runs it"]
fn chrony_keeps_time_only_from_a_server_that_proves_who_it_is() {
    use atomos_config::expectations::{Check, derive};

    let temporary = tempfile::Builder::new()
        .prefix("atomos-nts-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    the_world_in(directory);
    // A machine whose way out is the network it joins, as a laptop's is.
    let roaming = (
        "networks:\n  - name: office\n    internet: exposed\n",
        LAPTOP.1,
    );
    std::fs::write(
        directory.join("chrony.conf"),
        text(
            &common::build_case(roaming, &Recording::default()),
            CONFIGURATION,
        ),
    )
    .expect("written");
    let config = common::assembled_case(roaming);
    let claims: Vec<(String, String)> = derive(&config)
        .into_iter()
        .filter(|claim| claim.id.starts_with("time:"))
        .filter_map(|claim| match claim.check {
            Check::CommandSucceeds { argv } if argv.len() == 3 && argv[0] == "sh" => {
                Some((claim.id, argv[2].clone()))
            }
            Check::CommandSucceeds { argv } => Some((claim.id, argv.join(" "))),
            _ => None,
        })
        .collect();
    let ids: Vec<&str> = claims.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "time:kept",
            "time:command_closed",
            "time:authenticated",
            "time:synchronised"
        ]
    );
    for (case, expected) in [
        ("trusted", ["held", "held", "held", "held"]),
        ("untrusted", ["held", "held", "held", "failed"]),
        ("unproven", ["held", "held", "failed", "held"]),
    ] {
        let said = asked_in_a_namespace(directory, case, &claims);
        let machine = std::fs::read_to_string(directory.join(format!("machine-{case}.log")))
            .unwrap_or_default();
        assert_eq!(said, expected, "{case}: {ids:?}\n{machine}");
    }
}

/// The world's clock in `directory`: a copy of chronyd, the certificate the
/// world is handed for atomos's time servers and its key, the authority and
/// the file a test image trusts it by, the servers' names as `/etc/hosts`
/// gives them, and the world's chronyd's configuration.
fn the_world_in(directory: &std::path::Path) {
    use std::fmt::Write as _;

    use atomos_config::expectations::world::CLOCKS;

    std::fs::create_dir_all(directory.join("server")).expect("a directory for the files");
    atomos_testkit::executable::write(
        directory.join("chronyd"),
        std::fs::read("/usr/sbin/chronyd")
            .expect("chronyd is installed; the mechanism stage checks for it"),
        0o755,
    );
    let write = |name: &str, contents: &str| {
        std::fs::write(directory.join(name), contents).expect("written");
    };
    let clocks: Vec<String> = atomos_config::choices::TIME_SERVERS
        .iter()
        .map(|server| (*server).to_owned())
        .collect();
    let world = atomos_engine::world::signed(std::time::SystemTime::now(), &clocks)
        .expect("the world, certified");
    let key_at = world
        .clock
        .find("-----BEGIN PRIVATE KEY-----")
        .expect("a key");
    write("certificate.pem", &world.clock[..key_at]);
    write("key.pem", &world.clock[key_at..]);
    std::fs::set_permissions(
        directory.join("key.pem"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("the key, the world's own");
    write(
        "authority.pem",
        &atomos_engine::world::authority().expect("the world's authority"),
    );
    write(
        "trust.conf",
        &format!(
            "ntstrustedcerts {}\n",
            directory.join("authority.pem").display()
        ),
    );
    write(
        "hosts",
        &CLOCKS
            .iter()
            .fold(String::new(), |mut out, (name, address)| {
                let _ = writeln!(out, "{} {name}", std::net::Ipv4Addr::from(*address));
                out
            }),
    );
    write(
        "server.conf",
        &format!(
            "local stratum 1\nallow\nntsservercert {dir}/certificate.pem\n\
             ntsserverkey {dir}/key.pem\nntsdumpdir {dir}/server\n\
             pidfile /run/world/chronyd.pid\nbindcmdaddress /run/world/chronyd.sock\n\
             cmdport 0\n",
            dir = directory.display()
        ),
    );
}

/// The world's chronyd and the machine's, in a namespace of their own --
/// trusting the world's authority, not trusting it, or told to select what
/// it likes and given a server that proves nothing -- and each claim's
/// script asked there, `held` or `failed` a line each.
fn asked_in_a_namespace(
    directory: &std::path::Path,
    case: &str,
    claims: &[(String, String)],
) -> Vec<String> {
    use atomos_config::expectations::world::CLOCKS;

    let script = format!(
        "dir=$1; case=$2; shift 2\n\
         ip link set lo up\n\
         for address in {addresses}; do ip addr add \"$address/32\" dev lo; done\n\
         mount -t tmpfs tmpfs /run && mkdir -m 0700 /run/chrony /run/world\n\
         mount -t tmpfs tmpfs /var/lib/chrony\n\
         mount -t tmpfs tmpfs /etc/chrony/conf.d\n\
         mount --bind \"$dir/hosts\" /etc/hosts\n\
         [ \"$case\" = untrusted ] || cp \"$dir/trust.conf\" /etc/chrony/conf.d/90-world.conf\n\
         [ \"$case\" = unproven ] && printf 'authselectmode ignore\\nserver 192.0.2.1 iburst\\n' \
           > /etc/chrony/conf.d/99-atomos-broken.conf\n\
         \"$dir/chronyd\" -x -u root -f \"$dir/server.conf\" -l \"$dir/server-$case.log\"\n\
         \"$dir/chronyd\" -x -u root -f \"$dir/chrony.conf\" -l \"$dir/machine-$case.log\"\n\
         waited=0\n\
         while [ $waited -lt 25 ] && ! chronyc -c -n selectdata 2>/dev/null | grep -q '^\\*'; do\n\
           sleep 1; waited=$((waited + 1))\n\
         done\n\
         for claim in \"$@\"; do\n\
           if sh -c \"$claim\" > /dev/null 2>&1; then echo held; else echo failed; fi\n\
         done\n",
        addresses = CLOCKS
            .iter()
            .map(|(_, address)| std::net::Ipv4Addr::from(*address).to_string())
            .collect::<Vec<_>>()
            .join(" ")
    );
    let out = std::process::Command::new("unshare")
        .args([
            "--map-root-user",
            "--net",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
            &script,
            "sh",
        ])
        .arg(directory)
        .arg(case)
        .args(claims.iter().map(|(_, check)| check))
        .output()
        .expect("unshare runs; the mechanism stage checks that it is installed");
    let said: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    let log = |name: &str| {
        std::fs::read_to_string(directory.join(format!("{name}-{case}.log"))).unwrap_or_default()
    };
    assert_eq!(
        said.len(),
        claims.len(),
        "{case}: {said:?}\n{}\nmachine:\n{}\nworld:\n{}",
        String::from_utf8_lossy(&out.stderr),
        log("machine"),
        log("server")
    );
    said
}
