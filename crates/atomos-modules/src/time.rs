// SPDX-License-Identifier: Apache-2.0

//! `time` — the clock, which nobody should have to configure.
//!
//! Every machine keeps time, and a machine that serves a network serves time
//! on it. Neither is a field: the master prompt says time is configured
//! without the user having to do anything for it, and a network told where its
//! clock comes from by DHCP ([`crate::kea`]) has to find something there.
//!
//! ## Why it matters more than it sounds
//!
//! A network of machines that disagree about the time is a network where every
//! certificate is arguable, every log is unorderable and every token expires
//! at a time nobody agrees on. It is the kind of fault that produces a dozen
//! symptoms and no obvious cause.
//!
//! ## Two keepers, never both
//!
//! **A machine that serves no time keeps its clock with `atomos-time`**, the
//! time service of atomos's own (decision 0207), and carries no chrony. **A
//! machine that serves time** -- one that runs a network
//! ([`atomos_config::schema::time::serves`]), whose clients the DHCP option
//! points at its clock -- **keeps chrony**, which keeps and serves the clock
//! there until the time service serves (roadmap M5.155). Never both: two
//! clients disciplining one clock fight over it, each taking the other's
//! steps for the clock's own error.
//!
//! ## What this module decides, and no caller can
//!
//! - **The clock comes from servers that prove who they are** (Q-150): over
//!   NTS (RFC 8915), from the clocks of the machines that run its networks
//!   first, then from the project's `time.servers` -- never over plain NTP
//!   (Q-243). And **nothing that has not proven who it is sets the clock**,
//!   whoever adds it: `atomos-time` speaks NTS alone, and chrony's
//!   `authselectmode require` refuses to select such a source.
//! - **The process that talks to the network sets nothing** (decision 0207).
//!   `atomos-time.service` synchronises -- its own account, the internet,
//!   no capability at all -- and asks `atomos-time-steer.service` over a
//!   socket of records that systemd makes, the synchronising account's
//!   alone, to change the clock. The steerer holds `CAP_SYS_TIME` and
//!   nothing else, reaches no network, holds every request to the image's
//!   bounds, and starts once a boot: whether the clock was set this boot
//!   lives in its process, and another start would grant a step anew
//!   ([`systemd::Restart::OnceABoot`]). chrony keeps the capability in the
//!   process that parses NTS from the internet.
//! - **`time-sync.target` is reached once the kernel says the clock is
//!   set**, as `systemd.special(7)` has a provider do it:
//!   `atomos-time-wait.service` pulls the target in, orders itself before
//!   it and waits, bounded, for the kernel's mark (`atomos-time wait`).
//! - **The image's date bounds the clock** (Q-244): no step lands before
//!   the date the build stamps (Q-277), nor past five years after it; a
//!   certificate is judged at no earlier moment.
//! - **A virtual machine reads its hypervisor's clock, where that is KVM**
//!   (round 16, M5.7): the host keeps the guest's clock in its hands anyway.
//!   Only the running machine knows its hypervisor: the driver loads where it
//!   is KVM, and anywhere else -- the same image on VMware or Hyper-V --
//!   nothing is read. `atomos-time` reads `/dev/ptp_kvm` once udev has named
//!   it; chrony through a line a unit links in, as a reference clock it
//!   cannot open is one it refuses to start over. Either way the NTS
//!   servers still vote, and outvote a host clock far from them.
//! - **The whole of `chrony.conf` is this module's**, where chrony runs.
//!   Debian's names its pool over plain NTP, and the servers each network
//!   names by DHCP, over plain NTP too, from the directory its
//!   NetworkManager script fills: a fragment beside it could only add
//!   servers, never take those away, and §12a makes a configuration file
//!   ours to rewrite where that makes the machine smaller and more closed.
//!   The script still runs, and fills a directory nothing reads
//!   ([Q-243](../../../docs/QUESTIONS.md)).
//! - **A machine serves time on every network it runs**, as it serves names
//!   there. Where it hands out addresses, the DHCP option says "the clock is
//!   here", so here is where the clock has to be; where it does not, a client
//!   with an address of its own is told the same thing by whoever configured
//!   it. `allow` is per served network and names no interface, so it needs
//!   nothing the hardware has not told us yet
//!   ([Q-034](../../../docs/QUESTIONS.md)).
//! - **Nothing else may ask.** A machine that serves no network answers no
//!   query about the time: `atomos-time` has no listener at all, and the
//!   status it keeps is a file ([`atomos_time::status`]).
//! - **Cut to atomos** (§12e, the module's page): chronyd opens no command
//!   port -- `chronyc` reaches it over its Unix socket, which root and
//!   `_chrony` alone can open -- and where it serves, it answers each address
//!   at chrony's own rate limit.
//! - **What a test adds is read last**, from `/etc/chrony/conf.d`, empty on a
//!   machine that ships: the authority the test's world signs its clock with,
//!   which a test image alone trusts. `atomos-time` is told it as every
//!   program of atomos's that asks the world over TLS is, in a drop-in of
//!   the test's over its unit (`SSL_CERT_DIR`).

use std::fmt::Write as _;

use atomos_config::choices::TIME_SERVERS;
use atomos_config::schema::Config;
use atomos_config::schema::networks::{Role, subnet};
use atomos_config::schema::time::{
    ACCOUNT, HYPERVISOR_CLOCK, HYPERVISOR_CLOCK_UNIT, PROGRAM, STEERER_UNIT, SYNCHRONISER_UNIT,
    WAITER_UNIT,
};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;
use atomos_time::configuration::{Configuration, Hypervisor, Server};
use atomos_time::program::Context;

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{
    self, ClockAccess, Device, Directories, Kind, Listening, Network, Restart, Service, User,
};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "time";

/// What keeps the clock, and serves it, on a machine that serves time.
const PACKAGE: &str = "chrony";

/// The authorities a server's certificate is checked against, which NTS's
/// handshake needs and neither keeper depends on.
const AUTHORITIES: &str = "ca-certificates";

/// Debian's Public Suffix List, which `atomos-time` tells a server's
/// operator by -- the registrable domain its name lies in, whose servers
/// count as one vote (decision 0207) -- and refuses to start without.
const SUFFIXES: &str = "publicsuffix";

/// The step's input that says which keeps the clock: [`CHRONY`] where the
/// machine serves time, [`TIME_SERVICE`] everywhere else.
const KEEPER: &str = "keeper";

/// [`KEEPER`]'s word for chrony.
const CHRONY: &str = "chrony";

/// [`KEEPER`]'s word for the time service, `atomos-time`.
const TIME_SERVICE: &str = "atomos-time";

/// The directory under `/run` the synchronising process keeps its status
/// record in, beside the steerer's socket ([`atomos_time::status::FILE`],
/// [`atomos_time::steering::SOCKET`]).
const RUNTIME: &str = "atomos-time";

/// The step's input that says whether anything can set the machine's clock
/// ([`atomos_config::schema::time::settable`]): `true` or `false`.
const SETTABLE: &str = "settable";

/// How long `atomos-time-wait.service` waits for the kernel to say the
/// clock is set, in seconds: three minutes, the bound Debian's
/// `chrony-wait.service` sets its own wait (`TimeoutStartSec=180`). A
/// machine on a network is set within seconds of its first answers; one
/// that is not by then is offline or refused, and what is ordered after
/// `time-sync.target` -- the timers that run on the calendar -- starts
/// with the clock as it is rather than waiting on.
const WAITED: &str = "180";

/// The unit's own bound past the program's, as every run is bounded
/// (decision 0051): the program's three minutes and the time to start it.
const WAITED_AT_MOST: &str = "200s";

/// The unit that comes with the package.
const UNIT: &str = "chrony.service";

/// What chrony can live with (Q-091). Debian's unit confines it already --
/// `systemd-analyze security` scores it 3.5 -- and the drop-in takes it the
/// rest of the way to the baseline: what it keeps is setting the clock and
/// answering for it.
pub(crate) const HARDENED: systemd::Daemon<'static> = systemd::Daemon {
    unit: UNIT,
    because: &[
        "chrony keeps the clock, and answers for it on the networks this machine serves.",
        "It starts as root, binds port 123, then becomes _chrony and keeps CAP_SYS_TIME,",
        "which setting the clock is; the real-time clock is the one device it opens. As",
        "root it writes its pid file into /run/chrony, which belongs to _chrony: a boot",
        "test found that takes CAP_DAC_OVERRIDE. Debian's unit lets it open netlink",
        "sockets for sendmail, which this unit does not let it start.",
    ],
    families: &["AF_UNIX", "AF_INET", "AF_INET6"],
    capabilities: &[
        systemd::Capability::SetClock,
        systemd::Capability::BindPrivilegedPort,
        systemd::Capability::SwitchUser,
        systemd::Capability::ChangeOwner,
        systemd::Capability::OverridePermissions,
    ],
    writes: &[],
    runtime: None,
    state: None,
    configuration_mode: None,
    devices: &["char-rtc rw"],
    system_calls: &["@clock"],
    lifted: &[("ProtectClock", "setting the clock is what chrony is for")],
};

/// The same, on a virtual machine whose hypervisor is KVM: chrony reads the
/// hypervisor's clock too, a PTP clock it opens to read and nothing more.
pub(crate) const HARDENED_AS_A_GUEST: systemd::Daemon<'static> = systemd::Daemon {
    because: &[
        "chrony keeps the clock, and answers for it on the networks this machine serves.",
        "It starts as root, binds port 123, then becomes _chrony and keeps CAP_SYS_TIME,",
        "which setting the clock is. It opens two devices: the real-time clock, and on a",
        "virtual machine whose hypervisor is KVM the hypervisor's clock, /dev/ptp_kvm, a",
        "PTP clock it reads alone. As root it writes its pid file into /run/chrony, which",
        "belongs to _chrony: a boot test found that takes CAP_DAC_OVERRIDE. Debian's unit",
        "lets it open netlink sockets for sendmail, which this unit does not let it start.",
    ],
    devices: &["char-rtc rw", "char-ptp r"],
    ..HARDENED
};

/// The step's input that says the machine is a virtual one, and which
/// hypervisor's clock it is made to read: a virtual machine's step is not
/// served a real machine's, as the kernel's is not.
const HYPERVISOR: &str = "hypervisor";

/// What that input says: KVM, whose clock a guest reads as a PTP clock
/// (round 16, M5.7) -- where it runs under KVM, which only the machine
/// running finds out.
const KVM: &str = "kvm";

/// What loads the kernel's driver for the hypervisor's clock: systemd's own
/// unit for one module, which ignores a module that will not load. On KVM the
/// driver makes the PTP clock udev names `/dev/ptp_kvm`; anywhere else it
/// refuses to load (`EOPNOTSUPP`), which in `/etc/modules-load.d` would be
/// `systemd-modules-load.service` failed at every boot -- so the unit is
/// asked only where the hypervisor is KVM.
const PTP_KVM: &str = "modprobe@ptp_kvm.service";

/// The line that reads the hypervisor's clock, as the image carries it:
/// chrony reads it only through the link the unit makes.
const REFERENCE_CLOCK: &str = "/etc/chrony/atomos-ptp-kvm.conf";

/// Where udev is told who may read the hypervisor's clock: the time
/// service's account, by its group. Debian's rule names the device
/// `/dev/ptp_kvm` and leaves it root's alone (`0600`), which chrony, opening
/// it as root before it drops privileges, never noticed; the synchronising
/// process runs as its own account from the start.
const HYPERVISOR_CLOCK_READERS: &str = "/etc/udev/rules.d/70-atomos-ptp-kvm.rules";

/// What that file says: the reference clock, and why it is preferred and not
/// trusted.
const READ_FROM_THE_HYPERVISOR: &str = "\
# The host keeps this machine's clock in its hands anyway -- it pauses it,
# moves it to another host and starts it again -- so its clock is the one
# to follow. Read four times a second, filtered into a sample every four
# seconds, and preferred: the NTS servers in chrony.conf still vote, so a
# host clock far from them is outvoted rather than trusted blindly.
refclock PHC /dev/ptp_kvm poll 2 dpoll -2 prefer
";

/// The unit's runtime directory, under `/run`, which [`HYPERVISOR_CLOCK`]
/// is in.
const LINKED_IN: &str = "atomos-ptp-kvm";

/// What chrony's file includes: [`HYPERVISOR_CLOCK`], with a wildcard in its
/// directory's name. chrony refuses to start over an `include` whose
/// directory is missing, and reads nothing, quietly, where a wildcard matches
/// nothing -- as on a machine whose hypervisor is not KVM, where the unit
/// that makes the directory does not run.
const INCLUDED: &str = "/run/atomos-ptp-kvm*/refclock.conf";

/// How long the unit waits for udev to name the hypervisor's clock, in
/// tenths of a second: ten seconds, where udev takes milliseconds once the
/// driver has loaded.
const PATIENCE: u32 = 100;

/// Where what this project decides goes: the whole of it (the module's
/// documentation says why).
const CONFIGURATION: &str = "/etc/chrony/chrony.conf";

/// The module.
#[derive(Debug)]
pub struct Time;

impl Module for Time {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[systemfile::ID, systemd::ID, apt::ID, account::ID]
    }

    /// chrony's unit, which this module enables itself.
    fn package_units(&self) -> &'static [&'static str] {
        &[UNIT]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // The networks this machine serves, as the subnets they are: what a
        // time server opens is a range of addresses, not an interface.
        let served: Vec<String> = config
            .networks
            .iter()
            .filter(|network| network.role.value == Role::Provider)
            .filter_map(|network| subnet(&network.address.value))
            .collect();

        let time = config.time.as_ref().map(|time| &time.value);
        // The clock of the machine that runs a network this one is on, asked
        // first, where it serves NTS (Q-243).
        let routers = atomos_config::schema::time::routers(config);
        // The project's servers; none where it names none, and no machine
        // of it reaches the internet (decision 0100).
        let servers: Vec<&str> = time
            .iter()
            .flat_map(|time| &time.servers)
            .map(|server| server.value.as_str())
            .collect();
        // A machine that serves no time keeps its clock with the time
        // service alone (decision 0207).
        if !atomos_config::schema::time::serves(config) {
            let step = systemd::Failed::carried(
                apt::installing(
                    Step::new(
                        ID,
                        "Configure time synchronisation over NTS (atomos-time)",
                        crate::limits::INSTALLS,
                    ),
                    [AUTHORITIES, SUFFIXES],
                ),
                config,
            )
            .with(KEEPER, TIME_SERVICE)
            .with("servers", servers.join(" "))
            .with("routers", routers.join(" "))
            .with(
                SETTABLE,
                atomos_config::schema::time::settable(config).to_string(),
            );
            return Ok(vec![as_a_guest(config, step)]);
        }
        let summary = format!(
            "Configure time synchronisation over NTS (chrony), serving {}",
            served.join(", ")
        );
        // The names it serves NTS under, where there is a CA to vouch for
        // them (Q-263).
        let nts = atomos_config::schema::time::certified_names(config).unwrap_or_default();
        let step = systemd::Failed::carried(
            apt::installing(
                Step::new(ID, summary, crate::limits::INSTALLS),
                [PACKAGE, AUTHORITIES],
            ),
            config,
        )
        .with(KEEPER, CHRONY)
        .with("served", served.join(" "))
        .with("servers", servers.join(" "))
        .with("routers", routers.join(" "))
        .with("nts", nts.join(","));
        Ok(vec![as_a_guest(config, step)])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        match step.inputs.get(KEEPER).map(String::as_str) {
            Some(TIME_SERVICE) => return kept_by_the_time_service(step, build),
            Some(CHRONY) => {}
            keeper => {
                let named = keeper.map_or_else(
                    || "named nowhere".to_owned(),
                    |keeper| format!("{keeper:?}"),
                );
                return Err(Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "a step whose keeper of the clock is {named}, where the planner names \
                         {CHRONY} or {TIME_SERVICE}"
                    ),
                });
            }
        }
        let (Some(served), Some(servers)) = (step.inputs.get("served"), step.inputs.get("servers"))
        else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step of chrony without its served networks or its servers -- not \
                          even none, which is what the planner produces where a project names no \
                          server"
                    .to_owned(),
            });
        };

        apt::install(build, &Request::of([PACKAGE, AUTHORITIES])?)?;
        systemd::enable(build.image, UNIT, "multi-user.target")?;
        // The clock every certificate, signature and update is judged by
        // (Q-383).
        systemd::boot_critical(build.image, UNIT, systemd::Failed::declared(step)?)?;
        let guest = step.inputs.get(HYPERVISOR).is_some_and(|word| word == KVM);
        let hardened = if guest {
            &HARDENED_AS_A_GUEST
        } else {
            &HARDENED
        };
        systemd::harden(build.image, hardened)?;

        let routers = step.inputs.get("routers").map_or("", String::as_str);
        let mut contents = if guest {
            hypervisor_clock(build.image)?
        } else {
            String::new()
        };
        contents.push_str(&sources(routers, servers));
        // chrony runs where the machine serves time, and serves it on every
        // network it runs.
        contents.push_str("\n# The networks this machine runs are told the clock is here.\n");
        for subnet in names(served) {
            let _ = writeln!(contents, "allow {subnet}");
        }
        // Per address: on average one answer every eight seconds, bursts of
        // eight, which a client that keeps time needs nowhere near; a broken
        // or hostile one is answered less.
        contents.push_str("\n# Each client is answered at chrony's own rate limit.\nratelimit\n");
        // NTS for the clients that speak it, plain NTP beside it for the
        // devices that do not (Q-263): its keys agreed over TLS, with a
        // certificate the keyring issues at every start for this machine's
        // names, from the instance's CA.
        let nts = step.inputs.get("nts").map_or("", String::as_str);
        if !nts.is_empty() {
            let _ = write!(
                contents,
                "\n# Clients that speak NTS agree its keys with this machine over TLS (Q-263), with\n\
                 # a certificate for {} the keyring issued at this start\n\
                 # from the instance's CA; the devices that speak none are answered plain NTP.\n\
                 ntsserverkey {CREDENTIALS}/{NTS_KEY}\n\
                 ntsservercert {CREDENTIALS}/{NTS_CERTIFICATE}\n",
                nts.replace(',', ", ")
            );
            served_over_nts(build.image, nts)?;
        }
        // The UDP command port on the loopback lets every account on the
        // machine drive chronyd; `chronyc` as root goes through the Unix
        // socket, which nothing else can open, and needs no port.
        contents.push_str(
            "\n# chronyc reaches chronyd over its Unix socket, as root; no UDP command port.\n\
             cmdport 0\n",
        );
        contents.push_str(
            "\n# Read last, and empty on a machine that ships: where a test image adds the\n\
             # authority its world's clock is signed by.\n\
             confdir /etc/chrony/conf.d\n",
        );

        systemfile::install(
            build.image,
            &SystemFile {
                path: CONFIGURATION.to_owned(),
                contents,
                because: "the clock, from servers that prove who they are (time, Q-150), and \
                          served where networks.role says this machine runs a network"
                    .to_owned(),
            },
        )
    }
}

/// Where systemd puts the credentials chrony is given as it starts it.
const CREDENTIALS: &str = "/run/credentials/chrony.service";

/// The credential chrony's NTS certificate is, the chain a client is handed.
const NTS_CERTIFICATE: &str = "nts.pem";

/// The credential its key is.
const NTS_KEY: &str = "nts.key";

/// The keyring's table, that chrony may be issued them.
const TABLE: &str = "/etc/atomos/credentials.d/chrony";

/// What `GnuTLS`, which chrony speaks TLS with, reads in place of the machine's
/// own system-wide file, for chrony alone: in chrony's own directory, which
/// its packaged confinement lets it read.
const GNUTLS: &str = "/etc/chrony/atomos-gnutls.conf";

/// What chrony's `GnuTLS` is told (Q-249): `ffdhe2048`, which its default
/// takes, refused -- 112 bits, where every other step the machine chooses
/// holds 128. chrony has no word of its own for the groups it agrees keys in.
const GNUTLS_OVERRIDES: &str = "# Written by atomos: the groups chrony's NTS port agrees keys in, held to 128\n\
     # bits as every TLS server of this machine's is (Q-249).\n\
     [overrides]\n\
     tls-disabled-group = GROUP-FFDHE2048\n";

/// chrony given what it serves NTS with (Q-263): systemd asks the keyring
/// for the certificate it issued at this start for `names`, and its key,
/// into chrony's own credential directory, which belongs to `_chrony` -- whom
/// chronyd reads them as, once it has dropped root. And the keyring's table
/// lets it; and chrony's `GnuTLS` refuses the one group under 128 bits it
/// would take.
fn served_over_nts(image: &mut atomos_modulekit::rootfs::Rootfs, names: &str) -> Result<(), Error> {
    use atomos_config::schema::vault::GIVE;
    let table = format!(
        "# Written by atomos: chrony is issued a certificate for this machine's names, and\n\
         # its key, from the instance's CA at every start, to serve NTS with (Q-263).\n\
         issue\t{UNIT}\t{NTS_CERTIFICATE}\t{NTS_KEY}\t{names}\n"
    );
    let written = image.write(TABLE, table.as_bytes(), 0o600);
    written.map_err(|error| Error::tree(ID, "the table of the clock's certificate", error))?;
    let written = image.write(GNUTLS, GNUTLS_OVERRIDES.as_bytes(), 0o644);
    written.map_err(|error| Error::tree(ID, "what chrony's GnuTLS refuses", error))?;
    systemd::change(
        image,
        &systemd::Changed {
            unit: UNIT,
            name: "20-atomos-nts",
            because: &[
                "The clock served over NTS (Q-263): systemd asks the keyring for the certificate",
                "it issued at this start for this machine's names, from the instance's CA, and",
                "its key, into chrony's own credential directory, when chrony starts. Its",
                "GnuTLS reads what it refuses from a file of chrony's own (Q-249).",
            ],
            description: None,
            requires: &["atomos-keyring.service"],
            after: &["atomos-keyring.service"],
            start: &[],
            then: &[],
            credentials: &[(NTS_CERTIFICATE, GIVE), (NTS_KEY, GIVE)],
            environment: &[("GNUTLS_SYSTEM_PRIORITY_FILE", GNUTLS)],
            groups: &[],
            bound_to: &[],
            wants: &[],
            part_of: &[],
            start_before: &[],
            reloaded: &[],
        },
    )
}

/// The hypervisor's clock, on a virtual machine (round 16, M5.7), and what
/// chrony's file says of it first: the driver loaded where the hypervisor is
/// KVM; the line that reads the clock; and the unit that links that line where chrony's
/// file includes it, before chrony starts -- where the hypervisor is KVM, and
/// once udev has named the clock. Anywhere else nothing is linked, and chrony
/// starts as on a real machine: a reference clock it cannot open is one it
/// refuses to start over.
fn hypervisor_clock(image: &mut atomos_modulekit::rootfs::Rootfs) -> Result<String, Error> {
    driver_where_kvm(image)?;
    systemfile::install(
        image,
        &SystemFile {
            path: REFERENCE_CLOCK.to_owned(),
            contents: READ_FROM_THE_HYPERVISOR.to_owned(),
            because: "the hypervisor's clock, as chrony reads it where the hypervisor is KVM \
                      (time)"
                .to_owned(),
        },
    )?;
    let mut service = Service::new(
        HYPERVISOR_CLOCK_UNIT.trim_end_matches(".service"),
        "Hand chrony the hypervisor's clock, where the hypervisor is KVM",
    )
    .running(&[
        "/bin/sh",
        "-c",
        &format!(
            "tenth=0; while [ $tenth -lt {PATIENCE} ]; do \
             [ -e /dev/ptp_kvm ] && exec ln -s {REFERENCE_CLOCK} {HYPERVISOR_CLOCK}; \
             sleep 0.1; tenth=$((tenth + 1)); done; \
             echo 'udev named no /dev/ptp_kvm in time: chrony keeps the clock without the \
             hypervisor' >&2; exit 1"
        ),
    ])
    .wanted_by(UNIT);
    // The driver loaded first, where the hypervisor is KVM.
    service.wants = vec![PTP_KVM.to_owned()];
    service.after = vec![PTP_KVM.to_owned()];
    service.kind = Kind::Standing;
    service.restart = Restart::Never;
    service.conditions = vec![(
        "ConditionVirtualization".to_owned(),
        systemd::Checked::Literal(KVM.to_owned()),
    )];
    service.before = vec![UNIT.to_owned()];
    service.directories.runtime = vec![LINKED_IN.to_owned()];
    systemd::install(image, &service)?;
    Ok(format!(
        "# The hypervisor's clock first, where there is one to read: on KVM a unit links\n\
         # its line here before chrony starts, once udev has named it; on any other\n\
         # hypervisor, and on a real machine, this includes nothing.\n\
         include {INCLUDED}\n\n"
    ))
}

/// The hypervisor's clock's driver, loaded where the hypervisor is KVM and
/// not asked anywhere else, where it refuses to load: what either keeper of
/// the clock reads on a virtual machine.
fn driver_where_kvm(image: &mut atomos_modulekit::rootfs::Rootfs) -> Result<(), Error> {
    systemd::condition(
        image,
        &systemd::Conditions {
            unit: PTP_KVM,
            because: &[
                "The hypervisor's clock, which the clock's keeper reads on a virtual machine",
                "(time): its driver loads where the hypervisor is KVM, and is not asked",
                "anywhere else, where it refuses to load.",
            ],
            asked: &[
                ("ConditionCapability", "CAP_SYS_MODULE"),
                ("ConditionVirtualization", KVM),
            ],
        },
    )
}

/// `step`, told it is a virtual machine's where `config` is one: a virtual
/// machine reads its hypervisor's clock, where that is KVM.
fn as_a_guest(config: &Config, step: Step) -> Step {
    if atomos_config::schema::time::reads_the_hypervisor_clock(config) {
        step.with(HYPERVISOR, KVM)
    } else {
        step
    }
}

/// The words of a step's input, as the planner wrote them: its caller
/// names each once whatever its case, as the time service's file may name
/// a server once (`Configuration::read` refuses one named twice, which
/// would vote twice).
fn names(input: &str) -> impl Iterator<Item = &str> {
    input.split(' ').filter(|name| !name.is_empty())
}

/// The clock kept by the time service, on a machine that serves no time
/// (decision 0207): the authorities and the Public Suffix List it reads,
/// the account it synchronises as, its file -- read back as the program
/// reads it before the image has it -- and its units: the steerer and the
/// synchronising one, a check of the boot's assessment (Q-383), always;
/// the wait for the clock where anything can set it.
fn kept_by_the_time_service(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    let (Some(servers), Some(routers), Some(settable)) = (
        step.inputs.get("servers"),
        step.inputs.get("routers"),
        step.inputs.get(SETTABLE),
    ) else {
        return Err(Error::Unsupported {
            module: ID,
            problem: "a step of the time service without its servers, its routers or whether \
                      anything can set the clock -- not even none, which is what the planner \
                      produces for a machine that asks none"
                .to_owned(),
        });
    };
    apt::install(build, &Request::of([AUTHORITIES, SUFFIXES])?)?;
    account::install(build.image, &Account::service(ACCOUNT))?;
    let guest = step.inputs.get(HYPERVISOR).is_some_and(|word| word == KVM);
    // The routers first, asked from every sixteen seconds on; then the
    // project's servers, each once.
    let mut named: Vec<Server> = Vec::new();
    for (name, nearby) in names(routers)
        .map(|name| (name, true))
        .chain(names(servers).map(|name| (name, false)))
    {
        if !named
            .iter()
            .any(|earlier| earlier.name.eq_ignore_ascii_case(name))
        {
            named.push(Server {
                name: name.to_owned(),
                nearby,
            });
        }
    }
    let configuration = Configuration {
        servers: named,
        hypervisor: guest.then_some(Hypervisor::Kvm),
        epoch: image_date(build),
    };
    let written = configuration.written();
    // What the program would refuse at its start, the build refuses now.
    if let Err(error) = Configuration::read(&written) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the time service would refuse the file this build writes for it: {}",
                atomos_error::said(&error)
            ),
        });
    }
    let places = Context::of_the_machine();
    // The program's own writer heads the file with who wrote it.
    systemfile::install_value(
        build.image,
        &SystemFile {
            path: places.configuration.display().to_string(),
            contents: written,
            because: "the clock's servers and bounds, as atomos-time reads them (time, decision \
                      0207)"
                .to_owned(),
        },
    )?;
    if guest {
        driver_where_kvm(build.image)?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: HYPERVISOR_CLOCK_READERS.to_owned(),
                contents: format!(
                    "# The hypervisor's clock, which Debian's own rule names /dev/ptp_kvm,\n\
                     # read by the time service's synchronising process, under its own\n\
                     # account: its group may read it, and nobody else but root.\n\
                     SUBSYSTEM==\"ptp\", ATTR{{clock_name}}==\"KVM virtual PTP\", \
                     GROUP=\"{ACCOUNT}\", MODE=\"0640\"\n"
                ),
                because: "who reads the hypervisor's clock (time, decision 0207)".to_owned(),
            },
        )?;
    }
    systemd::install(build.image, &steerer(&places))?;
    systemd::install(build.image, &synchroniser(&places, guest))?;
    // The wait for the clock, where anything can set it: elsewhere it is a
    // verdict delayed and never changed, `time-sync.target` and every
    // calendar timer behind it held back at every boot for nothing -- as
    // the updater asks the kernel once there (`settable`).
    if settable == "true" {
        systemd::install(build.image, &waiter())?;
    }
    // The clock every certificate, signature and update is judged by
    // (Q-383): the process that keeps it started, its file read.
    systemd::boot_critical(
        build.image,
        SYNCHRONISER_UNIT,
        systemd::Failed::declared(step)?,
    )
}

/// The image's date (Q-244): the moment the build stamps for now, its
/// archive's state's (Q-277) -- or, where the build knows no state, the
/// date trixie was released, before which no image of this atomos was
/// built.
fn image_date(build: &Build<'_>) -> i64 {
    build
        .sandbox
        .moment()
        .and_then(|moment| i64::try_from(moment).ok())
        .unwrap_or(atomos_config::debian::RELEASED.at)
}

/// `atomos-time-steer.service`: the one process that sets the clock
/// (decision 0207), started by its socket's first connection and never
/// again this boot -- whether the clock was set this boot lives in it, and
/// one step a boot is all it grants. A user of
/// the moment: it owns nothing that outlasts it. `CAP_SYS_TIME` and the
/// clock's calls, nothing else; no network, local sockets alone; its
/// configuration, for the image's dates. Its socket is the synchronising
/// account's, `0600`, and it answers that account alone.
fn steerer(places: &Context) -> Service {
    Service {
        kind: Kind::Exec,
        capabilities: vec![systemd::Capability::SetClock],
        restart: Restart::OnceABoot,
        listening: Some(Listening {
            path: places.socket.display().to_string(),
            mode: 0o600,
            owner: Some(ACCOUNT.to_owned()),
        }),
        readable: vec![places.configuration.display().to_string()],
        private_devices: true,
        // One process, one thread, as the broker that wakes the machine is.
        limits: systemd::Limits {
            memory: Some("32M".to_owned()),
            tasks: Some(2),
            ..systemd::Limits::default()
        },
        ..Service::new(
            STEERER_UNIT.trim_end_matches(".service"),
            "Set the clock as the time service asks, within the image's bounds",
        )
        .running(&[PROGRAM, "steer"])
        .reaching(Network::Unix)
    }
}

/// `atomos-time.service`: the clock kept over NTS from servers that prove
/// who they are (decision 0207) -- its own account, which the steerer's
/// socket belongs to; the internet; no capability, the kernel's discipline
/// of the clock read and never changed; its configuration and the Public
/// Suffix List, without which it does not start. Its status record under
/// `/run`, kept when it stops: the steerer's socket lies beside it, and a
/// directory taken away with the synchronising process would take the
/// socket with it. Once the network is up and names can be asked: it reads
/// the machine's resolvers as it starts. On a virtual machine whose
/// hypervisor is KVM, the hypervisor's clock too, to read -- once its
/// driver is loaded.
fn synchroniser(places: &Context, guest: bool) -> Service {
    let mut after = vec![
        "network-online.target".to_owned(),
        "nss-lookup.target".to_owned(),
    ];
    let mut wants = vec!["network-online.target".to_owned()];
    if guest {
        after.push(PTP_KVM.to_owned());
        wants.push(PTP_KVM.to_owned());
    }
    Service {
        kind: Kind::Exec,
        user: User::Fixed(ACCOUNT.to_owned()),
        clock: ClockAccess::Read,
        directories: Directories {
            runtime: vec![RUNTIME.to_owned()],
            runtime_preserved: true,
            ..Directories::default()
        },
        readable: vec![
            places.configuration.display().to_string(),
            places.suffixes.display().to_string(),
        ],
        devices: if guest {
            vec![Device::PtpClocks]
        } else {
            Vec::new()
        },
        private_devices: !guest,
        after,
        wants,
        ..Service::new(
            SYNCHRONISER_UNIT.trim_end_matches(".service"),
            "Keep the clock over NTS from servers that prove who they are",
        )
        .running(&[PROGRAM, "synchronise"])
        .reaching(Network::Internet)
        .wanted_by("multi-user.target")
    }
}

/// `atomos-time-wait.service`: `time-sync.target`'s provider, as
/// `systemd.special(7)` has one -- it pulls the target in and orders itself
/// before it, and is done once the kernel says the clock is set, or after
/// [`WAITED`] seconds. A user of the moment, no network and no capability;
/// the kernel's discipline of the clock read.
///
/// Waited for by what is ordered after `time-sync.target` alone: none of
/// systemd's default dependencies, which would hold `multi-user.target`
/// back as long as it waits, as `systemd-time-wait-sync.service` has none --
/// and, as that one does, stopped at the machine's stop
/// (`Conflicts=`/`Before=shutdown.target`), which a default dependency
/// would otherwise order, so that a stop within its wait ends it there
/// rather than at the last kill.
/// And a wait whose time ran out -- a machine offline at its start, or
/// one nothing can set the clock of -- is said and no failure of the
/// unit's: a boot's assessment fails on any unit failed, and would send a
/// version on trial back for the world's doing.
fn waiter() -> Service {
    Service {
        kind: Kind::Standing,
        restart: Restart::Never,
        early: true,
        refused_status: Some(atomos_time::waiting::NOT_YET),
        clock: ClockAccess::Read,
        private_devices: true,
        limits: systemd::Limits {
            time: Some(WAITED_AT_MOST.to_owned()),
            ..systemd::Limits::default()
        },
        after: vec![SYNCHRONISER_UNIT.to_owned()],
        before: vec!["time-sync.target".to_owned(), "shutdown.target".to_owned()],
        wants: vec!["time-sync.target".to_owned()],
        conflicts: vec!["shutdown.target".to_owned()],
        ..Service::new(
            WAITER_UNIT.trim_end_matches(".service"),
            "Wait until the kernel says the clock is set",
        )
        .running(&[PROGRAM, "wait", WAITED])
        .wanted_by("multi-user.target")
    }
}

/// Where the clock comes from and how, and what chrony keeps of it.
fn sources(routers: &str, servers: &str) -> String {
    let mut out = String::new();
    for router in routers.split(' ').filter(|router| !router.is_empty()) {
        let _ = writeln!(
            out,
            "# The clock of the machine that runs a network this one is on, asked first\n\
             # over NTS (Q-243): its name there, which its resolver answers. One network\n\
             # away, it is asked from every sixteen seconds on: a router booted beside\n\
             # this machine answers unsynchronised at first, and is followed as soon as\n\
             # it is not.\n\
             server {router} iburst nts prefer minpoll 4"
        );
    }
    out.push_str(if servers.is_empty() {
        "# No server of the internet: no machine of the project takes its time from\n\
         # there, so its project writes none (time.servers).\n"
    } else if servers == TIME_SERVERS.join(" ") {
        "# PTB keeps Germany's legal time, Netnod Sweden's and TimeNL carries the\n\
         # Netherlands': two servers of each, so that one that lies is outvoted, and an\n\
         # operator whose servers both lie is outvoted by the other two. Each proves who\n\
         # it is with NTS.\n"
    } else {
        "# The servers time.servers names, each proving who it is with NTS.\n"
    });
    for server in servers.split(' ').filter(|server| !server.is_empty()) {
        let _ = writeln!(out, "server {server} iburst nts");
    }
    out.push_str(
        "\n# Nothing that has not proven who it is sets the clock, whoever adds it.\n\
         authselectmode require\n\
         # The first update checks each server's certificate in full but its dates: a\n\
         # clock far behind at boot finds every certificate not valid yet, and would\n\
         # never be set. Every update after it is checked whole (Q-244).\n\
         nocerttimecheck 1\n",
    );
    out.push_str(
        "\n# Kept from one start to the next: the cookies NTS agreed on, so that a restart\n\
         # asks for none again, and how fast this machine's clock runs.\n\
         ntsdumpdir /var/lib/chrony\n\
         driftfile /var/lib/chrony/chrony.drift\n\
         # A measurement of the drift this uncertain, in parts per million, is not used.\n\
         maxupdateskew 100.0\n\
         # A clock more than a second off is set at once in the first three updates, and\n\
         # slewed after that.\n\
         makestep 1 3\n\
         # The real-time clock follows every eleven minutes, so that the next boot starts\n\
         # close to the time.\n\
         rtcsync\n\
         leapseclist /usr/share/zoneinfo/leap-seconds.list\n",
    );
    out
}
