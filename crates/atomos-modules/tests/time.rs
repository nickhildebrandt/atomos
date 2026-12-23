// SPDX-License-Identifier: Apache-2.0

//! The clock, which nobody configures.
//!
//! A network of machines that disagree about the time is a network where every
//! certificate is arguable and every log is unorderable, and it produces a
//! dozen symptoms with no obvious cause. So every machine keeps time, and a
//! machine that tells a network "the clock is here" has one: chrony, which
//! serves it, where the machine runs a network; the time service of
//! atomos's own, `atomos-time`, everywhere else (decision 0207) -- never
//! both.

mod common;

use std::collections::BTreeMap;

use atomos_config::schema::time::{ACCOUNT, PROGRAM, STEERER_UNIT, SYNCHRONISER_UNIT, WAITER_UNIT};
use atomos_engine::plan::{self, Auxiliary};
use atomos_modulekit::download::Downloads;
use atomos_modulekit::facility::Facility;
use atomos_modulekit::packages::Packages;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modulekit::sandbox::{Refusal, Sandbox};
use atomos_modulekit::sources::Sources;
use atomos_time::configuration::{Configuration, Hypervisor, Server};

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
/// project keeps time from the servers atomos recommends, and it serves no
/// time -- the time service keeps its clock.
const LAPTOP: common::Case<'static> = (
    "networks:\n  - name: office\n    internet: outbound\n",
    "networks:\n  - network: office\n",
);

/// Where the time module writes what it decides for chrony: the whole of
/// chrony's file.
const CONFIGURATION: &str = "/etc/chrony/chrony.conf";

// --- every machine -----------------------------------------------------

#[test]
fn every_machine_keeps_time_without_being_asked() {
    // There is no field for this, and the master prompt says there will not be
    // one: time is configured without the user having to do anything for it.
    // A machine that serves time keeps chrony, any other the time service,
    // and none both: two clients disciplining one clock fight over it.
    for (source, keeper, not) in [
        (GATEWAY, &["chrony"][..], "publicsuffix"),
        (LAPTOP, &["publicsuffix"][..], "chrony"),
    ] {
        let sandbox = Recording::default();
        common::build_case(source, &sandbox);
        let asked = sandbox.installed();
        for package in keeper {
            assert!(asked.contains(&(*package).to_owned()), "{asked:?}");
        }
        assert!(!asked.contains(&not.to_owned()), "{asked:?}");
        // And the authorities NTS checks a server's certificate against,
        // which neither depends on.
        assert!(asked.contains(&"ca-certificates".to_owned()), "{asked:?}");
    }
}

#[test]
fn what_keeps_the_clock_is_started() {
    let sandbox = Recording::default();
    let image = common::build_case(GATEWAY, &sandbox);

    assert_eq!(
        image
            .entry("/etc/systemd/system/multi-user.target.wants/chrony.service")
            .expect("enabled")
            .content,
        Content::Symlink("/usr/lib/systemd/system/chrony.service".to_owned())
    );
}

#[test]
fn the_clock_comes_from_three_keepers_of_legal_time_over_nts_and_from_nothing_unproven() {
    // Q-150, decision 0207: two servers each of three operators of legal time, each proving
    // who it is -- and neither Debian's pool nor the servers DHCP names,
    // which chrony would ask over plain NTP.
    let written = text(
        &common::build_case(GATEWAY, &Recording::default()),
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
            "server ntppool3.time.nl iburst nts",
            "server ntppool4.time.nl iburst nts",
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
                    GATEWAY.0
                ),
                GATEWAY.1,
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
fn a_step_that_names_no_names_to_serve_nts_under_serves_plain_ntp_alone() {
    // Equivalence class of the serving step with no names (`nts` empty),
    // which the planner writes where no CA vouches for this machine
    // (Q-278): chrony serves its networks plain NTP, is handed no
    // certificate and asks the keyring for none -- where GATEWAY's step,
    // with its names, has all three.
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
    let step = atomos_modules::systemd::Failed::Said.carry(
        Step::new(
            "time",
            "keep and serve the clock",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("keeper", "chrony")
        .with("served", "192.168.10.0/24")
        .with("servers", "ptbtime1.ptb.de")
        .with("routers", "")
        .with("nts", ""),
    );
    atomos_modules::time::Time
        .run(&step, &mut build)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let written = text(&image, CONFIGURATION);
    assert!(written.contains("allow 192.168.10.0/24"), "{written}");
    assert!(!written.contains("ntsserver"), "{written}");
    let served = common::build_case(GATEWAY, &Recording::default());
    assert!(text(&served, CONFIGURATION).contains("\nntsserverkey "));
    for path in [
        "/etc/atomos/credentials.d/chrony",
        "/etc/chrony/atomos-gnutls.conf",
    ] {
        assert!(image.entry(path).is_none(), "{path}");
        assert!(served.entry(path).is_some(), "{path}");
    }
}

#[test]
fn no_account_but_root_drives_the_clock() {
    // The UDP command port on the loopback is every account's; the Unix
    // socket root's and _chrony's (cut to atomos, the module's page).
    for source in [GATEWAY, SERVING_GUEST] {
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
fn the_step_says_which_of_the_two_it_is() {
    for (source, expected) in [
        (
            LAPTOP,
            "Configure time synchronisation over NTS (atomos-time)",
        ),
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
    // The neighbour serves no time: the time service asks the router, by
    // its name there, nearby -- from every sixteen seconds on.
    let asked = |config: atomos_config::schema::Config| {
        let built = common::built_assembled(config);
        Configuration::read(&text(&built.image, TIME_SERVICE_FILE)).expect("its file")
    };
    // The router of this project has no way out, and so no clock of its own
    // to serve: nobody asks it first.
    assert!(
        !asked(common::the_router_s_neighbour())
            .servers
            .iter()
            .any(|server| server.nearby)
    );
    // One that keeps a clock, as the project tells its neighbours of it.
    let mut told = common::the_router_s_neighbour();
    told.networks[0]
        .named_by
        .as_mut()
        .expect("told who runs lan")
        .clock = Some("gw.lan.office.example.com".to_owned());
    let named = asked(told);
    assert_eq!(
        named.servers,
        [Server {
            name: "gw.lan.office.example.com".to_owned(),
            nearby: true
        }],
        "and no server of the internet, which nothing of the project reaches: its \
         project writes none"
    );
    // chrony, on a machine that serves time and is told of another's.
    let mut serving = common::assembled_case(GATEWAY);
    if let Some(named_by) = serving.networks[0].named_by.as_mut() {
        named_by.clock = Some("gw.lan.office.example.com".to_owned());
    } else {
        serving.networks[0].named_by = Some(atomos_config::project::NamedBy {
            resolver: "10.0.0.1".to_owned(),
            entered: atomos_config::error::Location { line: 1, column: 1 },
            also: Vec::new(),
            domain: None,
            clock: Some("gw.lan.office.example.com".to_owned()),
        });
    }
    let chrony = text(&common::built_assembled(serving).image, CONFIGURATION);
    let first = chrony
        .lines()
        .find(|line| line.starts_with("server "))
        .expect("a server");
    assert_eq!(
        first, "server gw.lan.office.example.com iburst nts prefer minpoll 4",
        "{chrony}"
    );
}

// --- a virtual machine -------------------------------------------------

/// A virtual machine and nothing else to it: the time service keeps its
/// clock.
const GUEST: common::Case<'static> = ("", "target: vm\n");

/// [`GATEWAY`], as a virtual machine: chrony keeps and serves its clock.
const SERVING_GUEST: common::Case<'static> = (
    GATEWAY.0,
    "target: vm\nvault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: \
     provider\n  - network: guest\n    role: provider\n    address: 10.20.30.1\n  - network: \
     external\n  - network: wan\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
);

/// The unit that hands chrony the hypervisor's clock, where systemd reads it.
const HANDING: &str = "/etc/systemd/system/atomos-ptp-kvm.service";

/// What systemd's unit that loads the hypervisor clock's driver is asked.
const LOADED: &str = "/etc/systemd/system/modprobe@ptp_kvm.service.d/10-atomos.conf";

#[test]
fn a_virtual_machine_reads_its_hypervisor_s_clock_first_where_that_is_kvm() {
    // Round 16, M5.7: PTP-KVM is chrony's reference clock on a virtual
    // machine that serves time, included first -- from where the unit links
    // it, which a machine whose hypervisor is not KVM never has.
    let image = common::build_case(SERVING_GUEST, &Recording::default());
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
    let image = common::build_case(GATEWAY, &Recording::default());
    let written = text(&image, CONFIGURATION);
    assert!(!written.contains("include"), "{written}");
    assert!(!written.contains("refclock"), "{written}");
    for path in [HANDING, "/etc/chrony/atomos-ptp-kvm.conf", LOADED] {
        assert!(image.entry(path).is_none(), "{path}");
    }
    // Nor does the time service on one.
    let laptop = common::build_case(LAPTOP, &Recording::default());
    assert_eq!(
        Configuration::read(&text(&laptop, TIME_SERVICE_FILE))
            .expect("its file")
            .hypervisor,
        None
    );
    assert!(laptop.entry(LOADED).is_none());
    let synchronising = text(&laptop, &unit(SYNCHRONISER_UNIT));
    assert!(!synchronising.contains("ptp"), "{synchronising}");
    assert!(
        synchronising.contains("\nPrivateDevices=yes\n"),
        "{synchronising}"
    );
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

// --- the time service, on a machine that serves no time ------------------

/// Where the time service's file is, as its program reads it.
const TIME_SERVICE_FILE: &str = atomos_time::configuration::FILE;

/// Where the image carries `unit`.
fn unit(unit: &str) -> String {
    format!("/etc/systemd/system/{unit}")
}

#[test]
fn a_machine_that_serves_no_time_carries_no_chrony_and_answers_nobody() {
    // Two clients disciplining one clock fight over it (decision 0207):
    // chrony's file, units and drop-ins are not there, and the time
    // service listens on no port -- its one socket a file under /run.
    let image = common::build_case(LAPTOP, &Recording::default());
    for path in [
        CONFIGURATION,
        "/etc/systemd/system/multi-user.target.wants/chrony.service",
        "/etc/systemd/system/chrony.service.d/90-atomos-hardening.conf",
    ] {
        assert!(image.entry(path).is_none(), "{path}");
    }
    let synchronising = text(&image, &unit(SYNCHRONISER_UNIT));
    assert!(!synchronising.contains("Listen"), "{synchronising}");
    let socket = text(&image, "/etc/systemd/system/atomos-time-steer.socket");
    assert!(
        socket.contains("\nListenSequentialPacket=/run/atomos-time/steer\n"),
        "{socket}"
    );
    assert_eq!(socket.matches("Listen").count(), 1, "{socket}");
}

#[test]
fn the_time_service_asks_the_routers_first_then_the_project_s_servers_each_once() {
    // Q-243: the clock of the machine that runs a network this one is on,
    // nearby; then the project's servers -- one the router's name besides
    // counted once, as the file refuses a server named twice.
    let mut told = common::the_router_s_neighbour();
    told.networks[0]
        .named_by
        .as_mut()
        .expect("told who runs lan")
        .clock = Some("gw.lan.office.example.com".to_owned());
    told.time = atomos_config::recommended::on(
        "time:\n  servers: [GW.lan.office.example.com, clock.example.net, 10.0.0.123]\n",
        "",
    )
    .expect("a project's servers")
    .time;
    let read = Configuration::read(&text(
        &common::built_assembled(told).image,
        TIME_SERVICE_FILE,
    ))
    .expect("the program reads its file");
    assert_eq!(
        read.servers,
        [
            Server {
                name: "gw.lan.office.example.com".to_owned(),
                nearby: true
            },
            Server {
                name: "clock.example.net".to_owned(),
                nearby: false
            },
            Server {
                name: "10.0.0.123".to_owned(),
                nearby: false
            },
        ]
    );
}

#[test]
fn the_time_service_s_file_is_written_with_the_writer_its_program_reads() {
    // One format, both sides (CONTRIBUTING §7): the module writes the file
    // through the program's own writer, everyone's to read, root's.
    let image = common::build_case(LAPTOP, &Recording::default());
    let written = text(&image, TIME_SERVICE_FILE);
    let read = Configuration::read(&written).expect("the program reads its file");
    assert_eq!(written, read.written());
    assert!(written.starts_with("# Written by atomos"), "{written}");
    assert_eq!(
        written.matches("# Written by atomos").count(),
        1,
        "{written}"
    );
    let entry = image.entry(TIME_SERVICE_FILE).expect("the file");
    assert_eq!(entry.mode, 0o644);
    assert_eq!(entry.owner, atomos_modulekit::rootfs::Owner::ROOT);
    // The recommended servers, none of them nearby.
    let names: Vec<&str> = read
        .servers
        .iter()
        .map(|server| server.name.as_str())
        .collect();
    assert_eq!(names, atomos_config::choices::TIME_SERVERS);
    assert!(read.servers.iter().all(|server| !server.nearby));
}

/// [`Recording`], standing for a build that knows the archive's state:
/// the moment it stamps.
struct Dated(Recording);

impl Sandbox for Dated {
    fn run(
        &self,
        image: &mut Rootfs,
        commands: &[Vec<String>],
        environment: &BTreeMap<String, String>,
    ) -> Result<(), Refusal> {
        self.0.run(image, commands, environment)
    }

    fn facility(&self) -> Option<&dyn Facility> {
        self.0.facility()
    }

    fn packages(&self) -> Option<&dyn Packages> {
        self.0.packages()
    }

    fn downloads(&self) -> Option<&dyn Downloads> {
        self.0.downloads()
    }

    fn moment(&self) -> Option<u64> {
        Some(1_796_774_400)
    }
}

#[test]
fn the_image_s_date_bounds_the_clock_as_the_build_stamps_it() {
    // Q-244, Q-277: the moment the build stamps its programs with is the
    // image's date, before which no clock is set; where a build knows no
    // state of the archive, trixie's release, before which no image of this
    // atomos was built.
    let epoch = |sandbox: &dyn Sandbox| {
        Configuration::read(&text(
            &common::build_case(LAPTOP, sandbox),
            TIME_SERVICE_FILE,
        ))
        .expect("its file")
        .epoch
    };
    assert_eq!(epoch(&Dated(Recording::default())), 1_796_774_400);
    assert_eq!(
        epoch(&Recording::default()),
        atomos_config::debian::RELEASED.at
    );
}

#[test]
fn the_steerer_holds_the_clock_alone_and_nothing_else_and_starts_once_a_boot() {
    // Decision 0207: CAP_SYS_TIME and the clock's calls, no network but
    // local sockets, a user of the moment, its socket the synchronising
    // account's alone, and one start a boot -- its socket's next
    // connection starts no second one.
    let image = common::build_case(LAPTOP, &Recording::default());
    let steering = text(&image, &unit(STEERER_UNIT));
    for line in [
        &format!("ExecStart={PROGRAM} steer"),
        "Type=exec",
        "Requires=atomos-time-steer.socket",
        "StandardInput=socket",
        "DynamicUser=yes",
        "Restart=no",
        "StartLimitIntervalSec=infinity",
        "StartLimitBurst=1",
        "PrivateNetwork=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "CapabilityBoundingSet=CAP_SYS_TIME",
        "AmbientCapabilities=CAP_SYS_TIME",
        "SystemCallFilter=@clock",
        "PrivateDevices=yes",
        "ReadOnlyPaths=/etc/atomos/time.yaml",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
    ] {
        assert!(
            steering.contains(&format!("\n{line}\n")),
            "{line}: {steering}"
        );
    }
    assert!(!steering.contains("ProtectClock=yes"), "{steering}");
    assert!(
        steering.contains("# ProtectClock= left out: setting the clock is what this unit is for"),
        "{steering}"
    );
    assert!(
        !steering.contains("[Install]"),
        "its socket starts it: {steering}"
    );
    let socket = text(&image, "/etc/systemd/system/atomos-time-steer.socket");
    for line in [
        "SocketMode=0600",
        &format!("SocketUser={ACCOUNT}"),
        &format!("SocketGroup={ACCOUNT}"),
        "Accept=no",
        "WantedBy=sockets.target",
    ] {
        assert!(socket.contains(&format!("\n{line}\n")), "{line}: {socket}");
    }
    assert!(
        image
            .entry("/etc/systemd/system/sockets.target.wants/atomos-time-steer.socket")
            .is_some()
    );
}

#[test]
fn the_synchronising_process_reaches_the_internet_with_no_capability_at_all() {
    // Decision 0207: the process that parses what the internet sends holds
    // nothing; it reads the kernel's discipline of the clock, and changes it
    // only by asking the steerer. Its own account, which the steerer's
    // socket belongs to; its status beside that socket, kept when it stops,
    // so that the socket is never taken away with it.
    let image = common::build_case(LAPTOP, &Recording::default());
    let synchronising = text(&image, &unit(SYNCHRONISER_UNIT));
    for line in [
        &format!("ExecStart={PROGRAM} synchronise"),
        "Type=exec",
        &format!("User={ACCOUNT}"),
        "Restart=on-failure",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
        "CapabilityBoundingSet=",
        "SystemCallFilter=@clock",
        "RuntimeDirectory=atomos-time",
        "RuntimeDirectoryPreserve=yes",
        "ReadOnlyPaths=/etc/atomos/time.yaml /usr/share/publicsuffix/public_suffix_list.dat",
        "Wants=network-online.target",
        "After=network-online.target nss-lookup.target",
        "WantedBy=multi-user.target",
    ] {
        assert!(
            synchronising.contains(&format!("\n{line}\n")),
            "{line}: {synchronising}"
        );
    }
    for absent in ["AmbientCapabilities", "ProtectClock=yes", "PrivateNetwork"] {
        assert!(!synchronising.contains(absent), "{absent}: {synchronising}");
    }
    // Its account, a service account of its own (§12b).
    let passwd = text(&image, "/etc/passwd");
    assert!(
        passwd
            .lines()
            .any(|line| line.starts_with(&format!("{ACCOUNT}:x:"))
                && line.ends_with(":/nonexistent:/usr/sbin/nologin")),
        "{passwd}"
    );
    // A check of the boot's assessment, as the clock's keeper is (Q-383).
    assert_eq!(
        image
            .entry(&format!(
                "/etc/systemd/system/boot-complete.target.requires/{SYNCHRONISER_UNIT}"
            ))
            .expect("required")
            .content,
        Content::Symlink(format!("../{SYNCHRONISER_UNIT}"))
    );
}

#[test]
fn time_sync_target_is_reached_once_the_kernel_says_the_clock_is_set() {
    // systemd.special(7): a provider pulls the target in and orders itself
    // before it; consumers order after it alone -- not multi-user.target,
    // which the default dependencies would hold back while it waits, as
    // systemd-time-wait-sync has none. Bounded, as Debian's chrony-wait is,
    // and a wait whose time ran out no failure of the unit's, which a boot's
    // assessment would count; no network and no capability.
    let image = common::build_case(LAPTOP, &Recording::default());
    let waiting = text(&image, &unit(WAITER_UNIT));
    for line in [
        &format!("ExecStart={PROGRAM} wait 180"),
        "Type=oneshot",
        "RemainAfterExit=yes",
        "TimeoutStartSec=200s",
        "Wants=time-sync.target",
        "Before=time-sync.target shutdown.target",
        // Stopped at the machine's stop, as systemd-time-wait-sync is.
        "Conflicts=shutdown.target",
        &format!("After={SYNCHRONISER_UNIT}"),
        "WantedBy=multi-user.target",
        "DefaultDependencies=no",
        // The status the program ends a wait whose time ran out with.
        &format!("SuccessExitStatus={}", atomos_time::waiting::NOT_YET),
        "PrivateNetwork=yes",
        "RestrictAddressFamilies=none",
        "CapabilityBoundingSet=",
        "SystemCallFilter=@clock",
        "DynamicUser=yes",
        "Restart=no",
    ] {
        assert!(
            waiting.contains(&format!("\n{line}\n")),
            "{line}: {waiting}"
        );
    }
}

/// A machine on a network the internet is not on, which no machine of its
/// project runs: no server it reaches and no hypervisor's clock -- nothing
/// sets its clock (`settable` false), as the installed machine of the QEMU
/// tier.
const UNREACHED: common::Case<'static> = (
    "networks:\n  - name: lab\n    internet: none\n",
    "networks:\n  - network: lab\n",
);

#[test]
fn a_machine_nothing_can_set_the_clock_of_waits_for_no_clock() {
    // Requirement: the wait for the clock where anything can set it
    // (`atomos_config::schema::time::settable`), and nowhere else: a wait
    // that can only run out holds `time-sync.target` -- and every
    // calendar timer and unit ordered after it -- back for three minutes at
    // every boot, a verdict delayed and never changed, as the updater
    // already reads it. Its claims follow it. Technique: equivalence
    // classes -- a machine with a server, one with a hypervisor's clock,
    // one with neither. Oracle: the image's units and the claims derived.
    for (case, waits) in [(LAPTOP, true), (GUEST, true), (UNREACHED, false)] {
        let config = common::assembled_case(case);
        assert_eq!(
            atomos_config::schema::time::settable(&config),
            waits,
            "{case:?}"
        );
        let image = common::build_case(case, &Recording::default());
        assert_eq!(image.entry(&unit(WAITER_UNIT)).is_some(), waits, "{case:?}");
        let claims = atomos_config::expectations::derive(&config);
        let about_the_wait = claims
            .iter()
            .filter(|claim| {
                claim.id == "time:sync_target"
                    || claim.id == format!("hardening:running/{WAITER_UNIT}")
                    || claim.id == format!("hardening:confined/{WAITER_UNIT}")
            })
            .count();
        assert_eq!(about_the_wait, if waits { 3 } else { 0 }, "{case:?}");
        // The time service itself everywhere.
        assert!(image.entry(&unit(SYNCHRONISER_UNIT)).is_some(), "{case:?}");
    }
}

#[test]
fn a_virtual_machine_s_time_service_reads_its_hypervisor_s_clock_where_that_is_kvm() {
    // Round 16, M5.7: the driver loaded where the hypervisor is KVM, before
    // the synchronising process starts; the clock's class read, nothing
    // else; the file says the hypervisor. No unit links a line for chrony.
    let image = common::build_case(GUEST, &Recording::default());
    let read = Configuration::read(&text(&image, TIME_SERVICE_FILE)).expect("its file");
    assert_eq!(read.hypervisor, Some(Hypervisor::Kvm));
    let synchronising = text(&image, &unit(SYNCHRONISER_UNIT));
    for line in [
        "DeviceAllow=char-ptp r",
        "Wants=network-online.target modprobe@ptp_kvm.service",
        "After=network-online.target nss-lookup.target modprobe@ptp_kvm.service",
    ] {
        assert!(
            synchronising.contains(&format!("\n{line}\n")),
            "{line}: {synchronising}"
        );
    }
    assert!(!synchronising.contains("PrivateDevices"), "{synchronising}");
    let driver = text(&image, LOADED);
    assert!(
        driver.ends_with(
            "ConditionPathExists=\nConditionCapability=CAP_SYS_MODULE\n\
             ConditionVirtualization=kvm\n"
        ),
        "{driver}"
    );
    assert!(image.entry(HANDING).is_none());
    // Debian leaves the clock's device root's alone, 0600: the account's
    // group is given it to read, by a rule of udev's that names the clock
    // as Debian's own rule does, and nobody else.
    let readers = text(&image, "/etc/udev/rules.d/70-atomos-ptp-kvm.rules");
    assert!(
        readers.ends_with(
            "SUBSYSTEM==\"ptp\", ATTR{clock_name}==\"KVM virtual PTP\", GROUP=\"atomos-time\", \
             MODE=\"0640\"\n"
        ),
        "{readers}"
    );
    // A real machine has no clock of a hypervisor's to give anyone.
    let laptop = common::build_case(LAPTOP, &Recording::default());
    assert!(
        laptop
            .entry("/etc/udev/rules.d/70-atomos-ptp-kvm.rules")
            .is_none()
    );
}

#[test]
fn a_file_the_time_service_would_refuse_is_refused_by_the_build() {
    // What the program would refuse at its start, the build refuses first:
    // a name no server has, which the configuration's check lets by.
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
    let step = Step::new(
        "time",
        "keep the clock",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("keeper", "atomos-time")
    .with("servers", "clock_one.example.net")
    .with("routers", "")
    .with("settable", "true");
    let error = atomos_modules::time::Time
        .run(&step, &mut build)
        .expect_err("refused");
    assert!(
        error
            .to_string()
            .contains("the time service would refuse the file this build writes for it"),
        "{}",
        atomos_error::said(&error)
    );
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

    let step = || {
        Step::new(
            "time",
            "keep the clock",
            atomos_modulekit::limit::Limit::minutes(1),
        )
    };
    for (step, said) in [
        (step(), "keeper of the clock is named nowhere"),
        (
            step().with("keeper", "ntpd"),
            "keeper of the clock is \"ntpd\", where the planner names chrony or atomos-time",
        ),
        (step().with("keeper", "chrony"), "not even none"),
        (
            step().with("keeper", "chrony").with("served", ""),
            "not even none",
        ),
        (
            step()
                .with("keeper", "chrony")
                .with("servers", "ptbtime1.ptb.de"),
            "not even none",
        ),
        (step().with("keeper", "atomos-time"), "not even none"),
        (
            step().with("keeper", "atomos-time").with("servers", ""),
            "not even none",
        ),
        (
            step().with("keeper", "atomos-time").with("routers", ""),
            "not even none",
        ),
    ] {
        let Err(error) = atomos_modules::time::Time.run(&step, &mut build) else {
            panic!("a step that does not even say \"no servers\" should be refused");
        };
        assert!(
            error.to_string().contains(said),
            "{said}: {}",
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

    for step in [
        Step::new(
            "time",
            "keep the clock",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("keeper", "chrony")
        .with("served", "")
        .with("servers", "ptbtime1.ptb.de")
        .with("nts", "yes"),
        Step::new(
            "time",
            "keep the clock",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("keeper", "atomos-time")
        .with("servers", "ptbtime1.ptb.de")
        .with("routers", "")
        .with("settable", "true"),
    ] {
        let Err(error) = atomos_modules::time::Time.run(&step, &mut build) else {
            panic!("a machine whose clock could not be installed is not a machine");
        };
        assert!(
            atomos_error::said(&error).contains("verified no index of the archive"),
            "{}",
            atomos_error::said(&error)
        );
    }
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
        ("two served networks", GATEWAY, "cmdport 0"),
        (
            "two served networks",
            GATEWAY,
            "server sth2.nts.netnod.se iburst nts",
        ),
        ("two served networks", GATEWAY, "authselectmode require"),
        ("two served networks", GATEWAY, "nocerttimecheck 1"),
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

        let asked = atomos_testkit::run::command(&chronyd)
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
    let image = common::build_case(SERVING_GUEST, &Recording::default());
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
        let asked = atomos_testkit::run::command(&chronyd)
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
    // A machine that serves time, which chrony keeps -- plain NTP alone to
    // its networks, as it is given no NTS name to serve.
    let serving = GATEWAY;
    std::fs::write(
        directory.join("chrony.conf"),
        text(
            &common::build_case(serving, &Recording::default()),
            CONFIGURATION,
        ),
    )
    .expect("written");
    let config = common::assembled_case(serving);
    let asked = [
        "time:kept",
        "time:command_closed",
        "time:authenticated",
        "time:synchronised",
    ];
    let claims: Vec<(String, String)> = derive(&config)
        .into_iter()
        .filter(|claim| asked.contains(&claim.id.as_str()))
        .filter_map(|claim| match claim.check {
            Check::CommandSucceeds { argv } if argv.len() == 3 && argv[0] == "sh" => {
                Some((claim.id, argv[2].clone()))
            }
            Check::CommandSucceeds { argv } => Some((claim.id, argv.join(" "))),
            _ => None,
        })
        .collect();
    let ids: Vec<&str> = claims.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(ids, asked);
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
    let out = atomos_testkit::run::command("unshare")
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

#[test]
fn the_places_the_claims_read_are_the_program_s_own() {
    // The claims (atomos-config, which reads no program) name the time
    // service's file and its record by constants of their own: held here,
    // where both are known, to the places the program reads and writes.
    let machine = atomos_time::program::Context::of_the_machine();
    assert_eq!(
        machine.configuration,
        std::path::Path::new(atomos_config::schema::time::CONFIGURATION)
    );
    assert_eq!(
        machine.status,
        std::path::Path::new(atomos_config::schema::time::STATUS)
    );
}

#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_scores_the_time_service_s_units_under_their_ceilings() {
    // Decision 0207, Q-091: the steerer, the synchronising process and the
    // waiter, units of atomos's own under the baseline from the start, each
    // held under the ceiling the booted machine is held to
    // (`hardening:confined/<unit>`) -- on a real machine, and on a virtual
    // one, whose synchronising process reads the hypervisor's clock.
    use atomos_config::expectations::{
        TIME_STEERER_EXPOSURE, TIME_SYNCHRONISER_EXPOSURE, TIME_WAITER_EXPOSURE,
    };
    for (case, kind) in [(LAPTOP, "a real machine"), (GUEST, "a virtual machine")] {
        let image = common::build_case(case, &Recording::default());
        let temporary = tempfile::Builder::new()
            .prefix("atomos-hardened-time-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let root = temporary.path();
        let units = root.join("etc/systemd/system");
        std::fs::create_dir_all(&units).expect("made");
        for unit in [
            STEERER_UNIT,
            SYNCHRONISER_UNIT,
            WAITER_UNIT,
            "atomos-time-steer.socket",
        ] {
            std::fs::write(
                units.join(unit),
                text(&image, &format!("/etc/systemd/system/{unit}")),
            )
            .expect("the unit");
        }
        let program = root.join(&PROGRAM[1..]);
        std::fs::create_dir_all(program.parent().expect("a directory")).expect("made");
        std::fs::write(&program, b"").expect("the program");
        for (unit, ceiling) in [
            (STEERER_UNIT, TIME_STEERER_EXPOSURE),
            (SYNCHRONISER_UNIT, TIME_SYNCHRONISER_EXPOSURE),
            (WAITER_UNIT, TIME_WAITER_EXPOSURE),
        ] {
            let out = atomos_testkit::run::command("systemd-analyze")
                .arg("security")
                .arg("--offline=true")
                .arg(format!("--root={}", root.display()))
                .arg(format!("--threshold={ceiling}"))
                .arg(unit)
                .output()
                .expect("systemd-analyze runs");
            let said = String::from_utf8_lossy(&out.stdout);
            let score = said
                .lines()
                .find(|line| line.contains("Overall exposure level"))
                .unwrap_or_default();
            assert!(
                !said.contains("System call deny list defined"),
                "{unit} runs on a deny list:\n{said}"
            );
            assert!(
                out.status.success(),
                "{unit} is over its ceiling of {ceiling}: {score}\n{said}"
            );
            eprintln!("{unit}, {kind}: {score}");
        }
    }
}
