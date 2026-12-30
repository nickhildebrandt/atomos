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
//! ## One keeper, and a server beside it
//!
//! **Every machine keeps its clock with `atomos-time`**, the time service of
//! atomos's own (decision 0207). **A machine that serves time** -- one that
//! runs a network ([`atomos_config::schema::time::serves`]), whose clients
//! the DHCP option points at its clock -- keeps it the same way, and
//! **`atomos-time serve` serves it** there (roadmap M5.155): a process of its
//! own, under an account of its own, that answers with what the time
//! service says over its interface and sets nothing.
//!
//! ## What this module decides, and no caller can
//!
//! - **The clock comes from servers that prove who they are** (Q-150): over
//!   NTS (RFC 8915), from the clocks of the machines that run its networks
//!   first, then from the project's `time.servers` -- never over plain NTP
//!   (Q-243). `atomos-time` speaks NTS alone.
//! - **The process that talks to the network sets nothing** (decision 0207).
//!   `atomos-time.service` synchronises -- its own account, the internet,
//!   no capability at all -- and asks `atomos-time-steer.service` over a
//!   socket of records that systemd makes, the synchronising account's
//!   alone, to change the clock. The steerer holds `CAP_SYS_TIME` and
//!   nothing else, reaches no network, holds every request to the image's
//!   bounds, and starts once a boot: whether the clock was set this boot
//!   lives in its process, and another start would grant a step anew
//!   ([`atomos_program_manifest::Restart::OnceABoot`]).
//! - **`time-sync.target` is reached once the time service says the clock
//!   is set**, as `systemd.special(7)` has a provider do it:
//!   `atomos-time-wait.service` pulls the target in, orders itself before
//!   it and waits, bounded, on the time service's interface
//!   (`atomos-time wait`): synchronised from sources that met the quorum,
//!   the kernel's mark set too.
//! - **Programs learn the clock's state through the time service's
//!   interface, never a file** (the owner, D-20261224-1329-4):
//!   `de.ts13.atomos.Time` on atomos's Varlink, at
//!   `/run/atomos-time/de.ts13.atomos.Time`, a socket systemd listens on
//!   from the start of the boot (`atomos-time.socket`) and hands the
//!   synchronising process, which it starts at the first connection. A
//!   unit that starts before the time service connects all the same, and
//!   is answered once the service has started; the waiters order
//!   themselves after the service, so that their first question is
//!   answered within its bound.
//! - **What waits for the clock however late it comes is wanted by
//!   `atomos-time-synchronised.target`**, reached once the time service
//!   says the clock synchronised, over its interface like everything else
//!   -- `atomos-time-synchronised.service`, `atomos-time wait` with no
//!   bound, ends well there alone and its success starts the target
//!   (`OnSuccess=`), once a boot, as a target stays active -- and never by
//!   a wait running out, nor by a stop: the minimum's raise, which a clock
//!   later than its own wait leaves outstanding, is started again by it
//!   (the brief raiseunsaid; decision 0207, amended 2026-12-26).
//! - **The image's date bounds the clock** (Q-244): no step lands before
//!   the date the build stamps (Q-277), nor past five years after it; a
//!   certificate is judged at no earlier moment. PID 1 reads the same date
//!   as it starts, from `/usr/lib/clock-epoch`, and starts no clock before
//!   it.
//! - **And so does the latest time the machine vouches for**, where it is
//!   later (decision 0207, amended 2026-12-29): the steerer keeps the time
//!   its clock reads, once the quorum set it, in the TPM's record beside
//!   the minimum version, and takes it as the floor at its next start --
//!   the one process of the time service given the TPM, in its role
//!   ([`systemd::TpmRole::ClockFloor`]), with the TPM Software Stack it
//!   links installed by this module.
//! - **The last time the clock was known is kept**, where the machine has a
//!   pool: the time service saves it, in systemd-timesyncd's place and
//!   format, and raises the clock to it at its next start -- a place of the
//!   state model it never waits for (`atomos_config::state::CLOCK`), so
//!   that a pool that did not import never keeps the clock from starting.
//! - **A virtual machine reads its hypervisor's clock, where that is KVM**
//!   (round 16, M5.7): the host keeps the guest's clock in its hands anyway.
//!   Only the running machine knows its hypervisor: systemd's own unit, as
//!   systemd ships it, asks for the driver on every virtual machine's
//!   image; it loads where the hypervisor is KVM, and anywhere else -- the
//!   same image on VMware or Hyper-V -- refuses to, the unit ends all the
//!   same, and nothing is read. `atomos-time` reads `/dev/ptp_kvm` once
//!   udev has named it. The NTS servers still vote, and outvote a host
//!   clock far from them.
//! - **A machine serves time on every network it runs**, as it serves names
//!   there, on its address there and on a router pair's shared one: NTS for
//!   the clients that speak it, with a certificate the keyring issues at
//!   every start for its names, and plain NTP beside it for the devices that
//!   speak none (Q-263). Where it hands out addresses, the DHCP option says
//!   "the clock is here", so here is where the clock has to be; where it
//!   does not, a client with an address of its own is told the same thing
//!   by whoever configured it ([Q-034](../../../docs/QUESTIONS.md)).
//! - **The server binds nothing and holds nothing.** systemd binds its
//!   sockets -- on the addresses the machine serves on, whether it holds
//!   them yet or not -- open to the networks it runs alone, and hands them
//!   to `atomos-time serve`, which runs with no capability and no network
//!   of its own. Each client is answered at the firewall's rate limit.
//! - **Anyone on the machine may ask, nothing on the network.** A machine
//!   that serves no network answers no query about the time on it; on the
//!   machine its interface is everyone's to read (mode `0666`) -- nothing
//!   it says is secret and no method changes anything -- and the service
//!   judges each connection by its user, so that the people of the machine
//!   never crowd out the system's own callers (decision 0207).
//! - **What a test adds is a drop-in of its own**: the authority the test's
//!   world signs its clock with, which a test image alone trusts, is told
//!   `atomos-time` as every program of atomos's that asks the world over TLS
//!   is, in a drop-in of the test's over its unit (`SSL_CERT_DIR`).

use atomos_config::layers::Layer;
use atomos_config::schema::Config;
use atomos_config::schema::time::{
    ACCOUNT, CLOCK_EPOCH, NTP, NTS_KE, SAVED_TIME, SERVER_ACCOUNT, SERVER_UNIT, STEERER_ACCOUNT,
    STEERER_UNIT, SYNCHRONISED_TARGET, SYNCHRONISED_WAITER_UNIT, SYNCHRONISER_SOCKET,
    SYNCHRONISER_UNIT, WAITER_AT_MOST, WAITER_UNIT, server_table,
};
use atomos_modulekit::build::Build;
use atomos_modulekit::declare::Accounts;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_objects::Name;
use atomos_program_manifest::{
    Capability, ClockAccess, Device, Directories, Enforcement, Kind, Limits, Network,
    ProgramManifest, Recovery, Restart, Stopped, User,
};
use atomos_time::configuration::{
    Configuration, Hypervisor, NamesOverTls, ResolverOverTls, Server,
};
use atomos_time::hypervisor::KVM_CLOCK;
use atomos_time::program::Context;

use crate::account;
use crate::apt::{self, Request};
use crate::systemd::{self, Framing, Listening, Service, Serving, Stage, TpmRole};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("time");

/// The authorities a server's certificate is checked against, which NTS's
/// handshake needs.
const AUTHORITIES: &str = "ca-certificates";

/// Debian's package of the Public Suffix List, which `atomos-time` tells a
/// server's operator by -- the registrable domain its name lies in, whose
/// servers count as one vote (decision 0207) -- and refuses to start
/// without: it lays the list where every image carries it
/// (`atomos_publicsuffix::LIST`) on an image laid from Debian's packages,
/// as the base line's libpsl recipe does on one laid from the recipes
/// (D-20261229-0227).
const SUFFIXES: &str = "publicsuffix";

/// Debian's packages `atomos-time` needs: the authorities, the Public
/// Suffix List, and the TPM Software Stack it is linked against -- ESAPI,
/// the response codes and marshalling, over atomos's own transmission
/// interface --, through which its steerer keeps the latest time the
/// machine vouches for: on every machine, as every machine keeps its clock.
/// The stack comes whole, the device's TCTI with it
/// ([`systemd::TPM_STACK`]), which systemd's measurements load on every
/// machine.
fn packages() -> impl Iterator<Item = &'static str> {
    [AUTHORITIES, SUFFIXES]
        .into_iter()
        .chain(systemd::TPM_STACK.iter().copied())
}

/// The step's input that names the addresses this machine serves time on,
/// where it serves any ([`atomos_config::schema::time::served_addresses`]).
const SERVED: &str = "served";

/// The clock as a check of the boot's assessment (Q-383): what every
/// certificate, signature and update is judged by -- the time service's
/// synchroniser started, its file read. It starts with no source reached --
/// it sets the clock once the servers that answer meet the quorum, which no
/// check waits for -- and reads the hypervisor's clock only where the
/// driver's unit, ordered before it on KVM ([`PTP_KVM`]), loaded it: a
/// module loaded once, no wait. chrony's loop for `/dev/ptp_kvm` is gone
/// with chrony (roadmap M5.133, M4.73: the time service ended it). The check
/// needs nothing its unit does not order it after.
const CHECKED: systemd::BootCheck<'static> = systemd::BootCheck {
    unit: SYNCHRONISER_UNIT,
    prerequisites: &[],
    passed: None,
};

/// The step's input that names the networks it serves, as subnets: the
/// only addresses its sockets take packets from.
const NETWORKS: &str = "networks";

/// The step's input that names the vault entry of the machine's issuing
/// intermediate (Q-485, roadmap M4.59), which the keyring issues the
/// certificate it serves NTS with from: where it serves NTS.
const ISSUING: &str = "issuing";

/// The step's input that names the saved time's directory: the step that
/// lays it ([`saved_step`]).
const SAVED: &str = "saved";

/// The step's input that names what it serves NTS under, comma-separated:
/// empty where it serves plain NTP alone.
const NTS: &str = "nts";

/// The directory under `/run` the time service's sockets are in: its
/// interface's, which the synchronising process is handed
/// ([`atomos_time::program::Context::interface`]), and the steerer's
/// ([`atomos_time::steering::SOCKET`]).
const RUNTIME: &str = "atomos-time";

/// The step's input that says whether anything can set the machine's clock
/// ([`atomos_config::schema::time::settable`]): `true` or `false`.
const SETTABLE: &str = "settable";

/// The step's input that names what the time service asks its servers'
/// names of over TLS itself, where it does ([`crate::unbound::names_over_tls`];
/// decision 0207, "names over TLS"): the root's file, then each resolver's
/// address and name, apart by spaces.
const NAMES_OVER_TLS: &str = "names_over_tls";

/// How long `atomos-time-wait.service` waits for the kernel to say the
/// clock is set, in seconds: three minutes, the bound Debian sets its own
/// waits for an NTP client at (`TimeoutStartSec=180`). A
/// machine on a network is set within seconds of its first answers; one
/// that is not by then is offline or refused, and what is ordered after
/// `time-sync.target` -- the timers that run on the calendar -- starts
/// with the clock as it is rather than waiting on.
const WAITED: &str = "180";

/// The step's input that says the machine is a virtual one, and which
/// hypervisor's clock it is made to read: a virtual machine's step is not
/// served a real machine's, as the kernel's is not.
const HYPERVISOR: &str = "hypervisor";

/// What that input says: KVM, whose clock a guest reads as a PTP clock
/// (round 16, M5.7) -- where it runs under KVM, which only the machine
/// running finds out.
const KVM: &str = "kvm";

/// What loads the kernel's driver for the hypervisor's clock: systemd's own
/// unit for one module, as systemd ships it, which asks for the capability
/// to load modules and ignores a module that will not load
/// (`ExecStart=-/sbin/modprobe -abq %i`). On KVM the driver makes the PTP
/// clock udev names `/dev/ptp_kvm`; anywhere else it refuses to load
/// (`EOPNOTSUPP`), `modprobe` exits 1, and the unit ends as it does on KVM,
/// finished with its result a success (measured under KVM and under TCG,
/// 2026-12-24) -- where `/etc/modules-load.d` would have
/// `systemd-modules-load.service` failed at every boot.
const PTP_KVM: &str = "modprobe@ptp_kvm.service";

/// Where udev is told who may read the hypervisor's clock: the time
/// service's account, by its group. Debian's rule names the device
/// `/dev/ptp_kvm` and leaves it root's alone (`0600`); the synchronising
/// process runs as its own account from the start.
const HYPERVISOR_CLOCK_READERS: &str = "/etc/udev/rules.d/70-atomos-ptp-kvm.rules";

/// The credential the server's NTS certificate is, the chain a client is
/// handed.
const NTS_CERTIFICATE: &str = "nts.pem";

/// The credential its key is.
const NTS_KEY: &str = "nts.key";

/// The module.
#[derive(Debug)]
pub struct Time;

impl Module for Time {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The conventions it writes through have to be registered, or the
        // declaration that this module calls them is only a comment. Where its
        // steps run is worked out from what they read and write (Q-106).
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::TIME,
            mode: 0o755,
        }]
    }

    /// For every machine (decision 0207): its units keep the clock, or
    /// serve it, and every unit that judges by the clock waits for it with
    /// the program's `wait`.
    fn runs(&self, _: &Config, _: &atomos_programs::Program) -> bool {
        true
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Time {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let time = config.time.as_ref().map(|time| &time.value);
        // The clock of the machine that runs a network this one is on, asked
        // first, where it serves NTS (Q-243).
        let routers = atomos_config::schema::time::routers(config);
        // The project's servers; none where it names none, and no machine
        // of it reaches the internet (decision 0100).
        // Each in the form it is asked in: a name written absolute, with
        // its final dot, as its relative form.
        let servers: Vec<&str> = time
            .iter()
            .flat_map(|time| time.named())
            .map(|(_, server)| server)
            .collect();
        let kept = |summary: String| {
            let step = systemd::Failed::carried(
                apt::installing(Step::new(ID, summary, crate::limits::INSTALLS), packages()),
                config,
            )
            .with("servers", servers.join(" "))
            .with("routers", routers.join(" "))
            .with(
                SETTABLE,
                atomos_config::schema::time::settable(config).to_string(),
            );
            match crate::unbound::names_over_tls(config) {
                Some((resolvers, root)) => step.with(
                    NAMES_OVER_TLS,
                    std::iter::once(root.to_owned())
                        .chain(
                            resolvers
                                .iter()
                                .map(|resolver| format!("{} {}", resolver.address, resolver.name)),
                        )
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
                None => step,
            }
        };
        if !atomos_config::schema::time::serves(config) {
            let step = kept("Configure time synchronisation over NTS (atomos-time)".to_owned());
            return Ok(vec![as_a_guest(config, step), saved_step()?]);
        }
        // The networks this machine serves, as the subnets they are: what a
        // time server opens is a range of addresses, not an interface.
        let networks = atomos_config::schema::time::served_networks(config);
        // The names it serves NTS under, where there is a CA to vouch for
        // them (Q-263).
        let nts = atomos_config::schema::time::certified_names(config).unwrap_or_default();
        let step = kept(format!(
            "Configure time synchronisation over NTS (atomos-time), serving {}",
            networks.join(", ")
        ))
        .with(
            SERVED,
            atomos_config::schema::time::served_addresses(config).join(" "),
        )
        .with(NETWORKS, networks.join(" "))
        .with(NTS, nts.join(","))
        .with(
            ISSUING,
            atomos_config::schema::vault::issuing_entry(&config.name.value),
        );
        Ok(vec![as_a_guest(config, step), saved_step()?])
    }

    /// The time service's accounts, on every machine: the synchronising
    /// process's and the steerer's, whose number its name leads to
    /// (decision 0295); and the server's, where the machine serves time --
    /// the condition its step is planned on (roadmap M3.207).
    fn declare(&self, config: &Config, out: &mut Accounts<'_, '_>) -> Result<(), Error> {
        account::service(out, &atomos_config::accounts::TIME_SYNCHRONISER)?;
        account::service(out, &atomos_config::accounts::TIME_STEERER)?;
        if atomos_config::schema::time::serves(config) {
            account::service(out, &atomos_config::accounts::TIME_SERVER)?;
        }
        Ok(())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if step.inputs.contains_key(SAVED) {
            return saved(build.image);
        }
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
        // Where the machine serves time, the addresses and the networks
        // both, or it is no step the planner wrote.
        let serving = match (step.inputs.get(SERVED), step.inputs.get(NETWORKS)) {
            (None, None) => None,
            (Some(addresses), Some(networks)) => Some((addresses, networks)),
            _ => {
                return Err(Error::Unsupported {
                    module: ID,
                    problem: "a step that serves time without both the addresses it serves on \
                              and the networks it serves"
                        .to_owned(),
                });
            }
        };
        let over_tls = step
            .inputs
            .get(NAMES_OVER_TLS)
            .map(String::as_str)
            .map(names_over_tls)
            .transpose()?;
        kept_by_the_time_service(
            step,
            build,
            (servers, routers, over_tls),
            settable == "true",
        )?;
        if let Some((addresses, networks)) = serving {
            let nts = step.inputs.get(NTS).map_or("", String::as_str);
            let issuing = step.inputs.get(ISSUING).map_or("", String::as_str);
            served(build.image, addresses, networks, (nts, issuing))?;
        }
        Ok(())
    }
}

/// What the time service asks its servers' names of over TLS, as the
/// step's input [`NAMES_OVER_TLS`] says it: the root's file, then each
/// resolver's address and name.
///
/// # Errors
///
/// [`Error::Unsupported`] for an input that names no resolver, or one
/// without its name, which the planner does not produce.
fn names_over_tls(said: &str) -> Result<NamesOverTls, Error> {
    let words: Vec<&str> = said.split(' ').filter(|word| !word.is_empty()).collect();
    let unsaid = || Error::Unsupported {
        module: ID,
        problem: format!(
            "a step of the time service whose names over TLS are no root and resolvers, each its \
             address and its name: {said:?}"
        ),
    };
    let (root, resolvers) = words.split_first().ok_or_else(unsaid)?;
    let resolvers: Vec<ResolverOverTls> = resolvers
        .chunks(2)
        .map(|pair| match pair {
            [address, name] => Some(ResolverOverTls {
                address: (*address).to_owned(),
                name: (*name).to_owned(),
            }),
            _ => None,
        })
        .collect::<Option<_>>()
        .filter(|resolvers: &Vec<ResolverOverTls>| !resolvers.is_empty())
        .ok_or_else(unsaid)?;
    Ok(NamesOverTls {
        root: (*root).to_owned(),
        resolvers,
    })
}

/// The clock kept by the time service, on every machine (decision 0207):
/// the authorities and the Public Suffix List it reads, the account it
/// synchronises as, its file -- `servers`, `routers` and what it asks its
/// servers' names of over TLS, `over_tls`, where it does, read back as the
/// program reads it before the image has it -- the image's date where PID 1
/// reads it, the place it keeps the last time it knew, and its units: the
/// steerer and the synchronising one, a check of the boot's assessment
/// (Q-383), always; the wait for the clock where anything can set it
/// (`settable`).
fn kept_by_the_time_service(
    step: &Step,
    build: &mut Build<'_>,
    (servers, routers, over_tls): (&str, &str, Option<NamesOverTls>),
    settable: bool,
) -> Result<(), Error> {
    apt::install(build, &Request::of(packages())?)?;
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
    let epoch = image_date(build);
    let root = over_tls.as_ref().map(|over_tls| over_tls.root.clone());
    let configuration = Configuration {
        servers: named,
        hypervisor: guest.then_some(Hypervisor::Kvm),
        epoch,
        names_over_tls: over_tls,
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
        systemfile::install(
            build.image,
            &SystemFile {
                path: HYPERVISOR_CLOCK_READERS.to_owned(),
                contents: format!(
                    "# The hypervisor's clock, which Debian's own rule names /dev/ptp_kvm,\n\
                     # read by the time service's synchronising process, under its own\n\
                     # account: its group may read it, and nobody else but root.\n\
                     SUBSYSTEM==\"ptp\", ATTR{{clock_name}}==\"{KVM_CLOCK}\", \
                     GROUP=\"{ACCOUNT}\", MODE=\"0640\"\n"
                ),
                because: "who reads the hypervisor's clock (time, decision 0207)".to_owned(),
            },
        )?;
    }
    dated(build.image)?;
    systemd::install(build.image, ID, &steerer(&places))?;
    systemd::install(
        build.image,
        ID,
        &synchroniser(&places, guest, root.as_deref()),
    )?;
    // The wait for the clock, where anything can set it: elsewhere it is a
    // verdict delayed and never changed, `time-sync.target` and every
    // calendar timer behind it held back at every boot for nothing -- as
    // the updater's own question ends there at the service's first answer,
    // that nothing can set it (`settable`).
    if settable {
        systemd::install(build.image, ID, &waiter())?;
    }
    // What is to happen once the clock is set, whenever it is set -- the
    // minimum's raise, which a clock that came after its wait leaves
    // outstanding -- is wanted by a target the time service's word reaches,
    // through the waiter with no bound; on every machine, as a clock judged
    // unsettable from the configuration may still be set (`settable`
    // misjudged).
    systemd::reached_by(
        build.image,
        ID,
        &systemd::ReachedBy {
            target: SYNCHRONISED_TARGET,
            description: "The clock synchronised by the time service",
            by: &synchronised_waiter(),
        },
    )?;
    // The clock every certificate, signature and update is judged by
    // (Q-383): the process that keeps it started, its file read.
    systemd::boot_check(build.image, ID, &CHECKED, systemd::Failed::declared(step)?)
}

/// What the clock starts from: `/usr/lib/clock-epoch`, the file PID 1
/// reads the image's date from as it starts and sets no earlier clock --
/// empty, its modification time the date ([`image_date`]), which the
/// packed image gives it.
fn dated(image: &mut Rootfs) -> Result<(), Error> {
    image
        .write(CLOCK_EPOCH, b"", 0o644)
        .map_err(|error| Error::tree(ID, "the image's date, where PID 1 reads it", error))
}

/// The step that lays the directory the time service keeps the last time
/// it knew in ([`saved`]): a step of its own, after the accounts' composer
/// that gives the synchronising account its identifiers, which it reads --
/// the step that installs the service's packages runs a program, and so
/// comes before the composer (roadmap M3.207, the coordinator's ruling of
/// 2026-12-30). It goes when the time module declares its work whole.
fn saved_step() -> Result<Step, Error> {
    let account = Name::read(atomos_config::accounts::TIME_SYNCHRONISER.name)
        .map_err(Error::vocabulary(ID, "the synchronising account's name"))?;
    Ok(Step::new(
        ID,
        "Lay the place the clock's last known time is kept, the synchronising account's",
        crate::limits::WRITES,
    )
    .reading_account(&account)
    .writes(Place::path(SAVED_TIME))
    .with(SAVED, SAVED_TIME))
}

/// The directory the time service keeps the last time it knew in
/// ([`SAVED_TIME`]), the synchronising account's: in the image, so that it
/// is there to write where nothing is mounted over it, and the dataset of
/// the state model where a pool keeps it.
fn saved(image: &mut Rootfs) -> Result<(), Error> {
    let synchroniser = atomos_config::accounts::TIME_SYNCHRONISER.name;
    let owner = account::owner(image, synchroniser)?.ok_or_else(|| Error::Unsupported {
        module: ID,
        problem: format!(
            "the image has no account {synchroniser:?} to keep the last time the clock knew: \
             the accounts' composer makes it before this step"
        ),
    })?;
    image
        .directory(SAVED_TIME, 0o755, owner)
        .map_err(|error| Error::tree(ID, "where the last time the clock knew is kept", error))
}

/// The image's date (Q-244): the moment the build stamps for now, its
/// archive's state's (Q-277) -- or, where the build knows no state, the
/// date trixie was released, before which no image of this atomos was
/// built.
fn image_date(build: &Build<'_>) -> i64 {
    atomos_config::debian::image_date(build.sandbox.moment())
}

/// `atomos-time-steer.service`: the one process that sets the clock
/// (decision 0207), started by its socket's first connection and never
/// again this boot -- whether the clock was set this boot lives in it, and
/// one step a boot is all it grants. An account of its own
/// ([`atomos_config::accounts::TIME_STEERER`]), numbered by its name: its
/// records of the clock outlast it in the journal, where the retention
/// takes them by that number (decision 0295), which a user of the moment
/// would hand to the next service that starts. `CAP_SYS_TIME` and the
/// clock's calls; no network, local sockets alone; its configuration, for
/// the image's dates; and the TPM, in its role
/// ([`TpmRole::ClockFloor`]), for the latest time the machine vouches for
/// -- after `tpm2.target`, so that a TPM the firmware names is there when
/// it reads it, and on a machine whose firmware names none at once. Its
/// socket is the synchronising account's, `0600`, and it answers that
/// account alone.
fn steerer(places: &Context) -> Service {
    let mut service = Service::declared(
        TpmRole::ClockFloor.granted(ProgramManifest {
            kind: Kind::Exec,
            capabilities: vec![Capability::SetClock],
            restart: Restart::OnceABoot,
            readable: vec![places.configuration.display().to_string()],
            user: User::Fixed(STEERER_ACCOUNT.to_owned()),
            // One process, one thread, as the broker that wakes the machine is.
            limits: Limits {
                memory: Some("32M".to_owned()),
                tasks: Some(2),
                ..Limits::default()
            },
            ..ProgramManifest::new(
                STEERER_UNIT.trim_end_matches(".service"),
                "Set the clock as the time service asks, within the image's bounds",
            )
            .program(&atomos_programs::TIME, &["steer"])
            .reaching(Network::Unix)
        }),
    )
    .in_layer(Layer::Clock);
    service.after = vec!["tpm2.target".to_owned()];
    service.listening = Some(Listening {
        path: places.socket.display().to_string(),
        mode: 0o600,
        owner: Some(ACCOUNT.to_owned()),
        framing: Framing::Records,
    });
    service
}

/// `atomos-time.service`: the clock kept over NTS from servers that prove
/// who they are (decision 0207) -- its own account, which the steerer's
/// socket belongs to; the internet; no capability, the kernel's discipline
/// of the clock read and never changed; its configuration and the Public
/// Suffix List, without which it does not start; the directory it keeps the
/// last time it knew the clock in, never waited for. Started by the first
/// connection to its interface, `de.ts13.atomos.Time` (D-20261224-1329-4),
/// whose socket systemd listens on from the start of the boot
/// (`atomos-time.socket`) and hands it as its standard input -- a stream,
/// everyone's to connect to, as the service judges each caller by its
/// user -- and wanted by `multi-user.target` besides, so that the clock is
/// kept whether anyone asks or not. Its runtime directory kept when it
/// stops: both sockets lie in it, and a directory taken away with the
/// synchronising process would take them with it. Once names can be asked
/// of the machine's own resolver, where it runs one; never after the
/// network (`network-online.target`):
/// `multi-user.target` waits for it, and a network that never answers
/// would hold the boot, and the assessment of a version on trial, for the
/// world's doing -- it asks its servers again the moment the kernel
/// announces a route, which it hears over netlink
/// (`atomos_time::synchronise::routes`), and reads the machine's resolvers
/// anew at every key exchange. On a virtual machine whose hypervisor is
/// KVM, the hypervisor's clock too, to read -- once its driver is loaded.
/// Where it asks its servers' names over TLS itself, the project's root it
/// proves their resolvers by, `root`, which it does not start without.
fn synchroniser(places: &Context, guest: bool, root: Option<&str>) -> Service {
    let mut after = vec!["nss-lookup.target".to_owned()];
    let mut wants = Vec::new();
    if guest {
        after.push(PTP_KVM.to_owned());
        wants.push(PTP_KVM.to_owned());
    }
    let mut service = Service::declared(ProgramManifest {
        kind: Kind::Exec,
        user: User::Fixed(ACCOUNT.to_owned()),
        clock: ClockAccess::Read,
        directories: Directories {
            runtime: vec![RUNTIME.to_owned()],
            runtime_preserved: atomos_program_manifest::Preserved::Yes,
            ..Directories::default()
        },
        readable: [
            places.configuration.display().to_string(),
            places.suffixes.display().to_string(),
        ]
        .into_iter()
        .chain(root.map(str::to_owned))
        .collect(),
        // The last time it knew the clock, kept where a pool keeps it and
        // never waited for: left out where it is not there.
        writable: vec![format!("-{SAVED_TIME}")],
        devices: if guest {
            vec![Device::PtpClocks]
        } else {
            Vec::new()
        },
        private_devices: !guest,
        // The kernel's announcements of its routes, heard over netlink.
        families: vec![atomos_program_manifest::AddressFamily::Netlink],
        ..ProgramManifest::new(
            SYNCHRONISER_UNIT.trim_end_matches(".service"),
            "Keep the clock over NTS from servers that prove who they are",
        )
        .program(&atomos_programs::TIME, &["synchronise"])
        .reaching(Network::Internet)
    })
    .in_layer(Layer::Network)
    .at_boot(
        Stage::MultiUser,
        "the clock is kept for as long as the machine runs",
    );
    service.listening = Some(Listening {
        path: places.interface.display().to_string(),
        mode: 0o666,
        owner: None,
        framing: Framing::Stream,
    });
    service.after = after;
    service.wants = wants;
    service
}

/// `atomos-time-wait.service`: `time-sync.target`'s provider, as
/// `systemd.special(7)` has one -- it pulls the target in and orders itself
/// before it, and is done once the time service says the clock is set, or
/// says nothing can set it, or after [`WAITED`] seconds. A user of the
/// moment, local sockets alone and no capability. It asks the time
/// service's interface, and so wants its socket and orders itself after
/// it, and after the service, whose start its question waits for no
/// longer than the client's bound on an answer
/// (`atomos_time_interface::client::ANSWERED_WITHIN`): ordered after it,
/// its first question comes once the service is started and answers at
/// once.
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
    let mut service = Service::declared(ProgramManifest {
        kind: Kind::Standing,
        restart: Restart::Never,
        declared_status: Some(atomos_time::program::NOT_YET),
        private_devices: true,
        limits: Limits {
            time: Some(format!("{WAITER_AT_MOST}s")),
            ..Limits::default()
        },
        ..ProgramManifest::new(
            WAITER_UNIT.trim_end_matches(".service"),
            "Wait until the time service says the clock is set",
        )
        .program(&atomos_programs::TIME, &["wait", WAITED])
        .reaching(Network::Unix)
    })
    .in_layer(Layer::Network)
    .at_boot(
        Stage::MultiUser,
        "time-sync.target is reached once the clock is set, which the boot's timers wait for",
    );
    service.ordering = systemd::Ordering::Unwaited;
    service.after = vec![SYNCHRONISER_SOCKET.to_owned(), SYNCHRONISER_UNIT.to_owned()];
    service.before = vec!["time-sync.target".to_owned()];
    service.wants = vec![
        "time-sync.target".to_owned(),
        SYNCHRONISER_SOCKET.to_owned(),
    ];
    service
}

/// `atomos-time-synchronised.service`: what reaches
/// `atomos-time-synchronised.target` -- `atomos-time wait` with no bound,
/// which ends well (exit 0) only once the time service says the clock
/// synchronised, past holdover and past `unsettable`, which a hypervisor's
/// clock read later withdraws; its success starts the target
/// (`OnSuccess=`, written by [`systemd::reached_by`]). Its account and its
/// walls are the waiter's ([`waiter`]): a user of the moment, local
/// sockets alone, no capability; after the interface's socket and the
/// service, so that its first question is answered within the client's
/// bound -- and, with systemd's default dependencies, after
/// `sockets.target`, so that it wants the socket no more than the boot
/// does: a start of its own never starts a socket somebody stopped.
///
/// Up once executed (`Type=exec`) and wanted by `multi-user.target`, so
/// that no job of the boot waits for it: a oneshot would stay activating
/// as long as the clock is not synchronised, and keep the boot unfinished.
/// A socket away -- stopped, as the breakers of `time:kept` and
/// `time:nts_served` stop it, or not there yet -- ends nothing: the program
/// says once that the service is away, waits for it to come back, and
/// says once that it is back, so that the journal holds two lines for the
/// whole of it and systemd starts nothing again. `Restart=on-failure`
/// catches real failures alone -- a connection the service ended before
/// it answered -- after a wait that grows from a second to a minute,
/// never given up ([`WAITER_RECOVERY`]); and never where it was stopped
/// itself. Killed at a stop (`KillSignal=SIGKILL`, [`Stopped::AtOnce`]):
/// systemd.service(5) of systemd 257 counts an end by `SIGTERM` as a clean
/// one, so a stop -- the machine's, or a breaker's -- would be a success
/// and reach the target through `OnSuccess=`; the waiter only reads a
/// socket and holds nothing to put away, so a stop is plainly no success,
/// and a wait that ended itself with 0 is the only one. The time service
/// gains no right to start units for it, and nothing polls a file.
///
/// It runs under its own `AppArmor` profile, enforced: a new unit brings
/// its own profile (D-20261230-0038-3), compiled from this manifest --
/// its program and the libraries mapped, local sockets to ask the
/// interface over, its own temporary files and nothing else: no path to
/// read or write beyond them and no capability -- and loaded before it
/// starts by a loader of its own, so that it never runs unconfined.
fn synchronised_waiter() -> Service {
    let mut service = Service::declared(ProgramManifest {
        kind: Kind::Exec,
        restart: Restart::Recovering(WAITER_RECOVERY),
        stopped: Stopped::AtOnce,
        private_devices: true,
        apparmor: Enforcement::Enforced,
        ..ProgramManifest::new(
            SYNCHRONISED_WAITER_UNIT.trim_end_matches(".service"),
            "Wait until the time service says the clock is synchronised, however late",
        )
        .program(&atomos_programs::TIME, &["wait"])
        .reaching(Network::Unix)
    })
    .in_layer(Layer::Network)
    .at_boot(
        Stage::MultiUser,
        "what waits for a synchronised clock is started when the time service says so",
    );
    service.after = vec![SYNCHRONISER_SOCKET.to_owned(), SYNCHRONISER_UNIT.to_owned()];
    service
}

/// How the waiter that reaches the target of the clock synchronised is
/// started again after it failed for real -- a service away it waits for
/// itself: soon, and never given up, as a target that is never reached
/// holds back what waits for the clock, and each start is a connection and
/// nothing more.
const WAITER_RECOVERY: Recovery = Recovery {
    first: "1s",
    steps: 6,
    last: "1min",
};

/// The time served on the networks this machine runs (roadmap M5.155): the
/// server's own account; where it serves NTS (Q-263), the keyring's table
/// that has the keyring issue it a certificate for this machine's names
/// `nts`, comma-separated, and its key, from the machine's issuing
/// intermediate, the vault entry `issuing`; and its units.
fn served(
    image: &mut Rootfs,
    addresses: &str,
    networks: &str,
    (nts, issuing): (&str, &str),
) -> Result<(), Error> {
    let certified = !nts.is_empty();
    if certified {
        let names: Vec<String> = nts.split(',').map(str::to_owned).collect();
        crate::keyring::issue(
            image,
            ID,
            &crate::keyring::Issue {
                table: &server_table(),
                unit: SERVER_UNIT,
                certificate: NTS_CERTIFICATE,
                key: NTS_KEY,
                issuing,
                names: &names,
                why: "the time service's server is issued a certificate for this machine's \
                      names, and its key, from the machine's issuing intermediate at every \
                      start, to serve NTS with (Q-263, Q-485)",
            },
        )?;
    }
    systemd::install(
        image,
        ID,
        &server(
            names(addresses).map(str::to_owned).collect(),
            names(networks).map(str::to_owned).collect(),
            certified,
        ),
    )
}

/// `atomos-time-serve.service`: the clock served (roadmap M5.155) on
/// `addresses`, to `networks` alone -- a datagram socket of NTP's on each,
/// and where the machine is `certified` a stream socket of NTS-KE's beside
/// it, which systemd binds and hands it. Its own account, which holds the
/// key its certificate is for; no capability, and no network of its own: it
/// binds nothing, and what it is handed it answers on. What the time
/// service knows it follows over the service's interface, as everybody
/// may (`Watch`), and so wants the interface's socket and orders itself
/// after it, and after the service without wanting it, which its question
/// starts: stopped before the service, at the machine's stop as at any
/// other, so that its watch, ended, starts no service again. Where it
/// serves NTS, the certificate and its key the keyring issues at its
/// start, from the instance's CA -- each one it starts without.
fn server(addresses: Vec<String>, networks: Vec<String>, certified: bool) -> Service {
    let credentials = if certified {
        use atomos_config::schema::vault::GIVE;
        vec![
            (NTS_CERTIFICATE.to_owned(), GIVE.to_owned()),
            (NTS_KEY.to_owned(), GIVE.to_owned()),
        ]
    } else {
        Vec::new()
    };
    // Optional to it (Q-499; the coordinator's ruling of 2026-12-24, made
    // for chrony's): where the vault did not open, it is given the unit's
    // default, serves NTP plain and refuses the key exchange; nothing else
    // waits for the vault.
    let optional_credentials = if certified {
        vec![NTS_CERTIFICATE.to_owned(), NTS_KEY.to_owned()]
    } else {
        Vec::new()
    };
    let mut service = Service::declared(ProgramManifest {
        kind: Kind::Exec,
        user: User::Fixed(SERVER_ACCOUNT.to_owned()),
        private_devices: true,
        credentials,
        optional_credentials,
        ..ProgramManifest::new(
            SERVER_UNIT.trim_end_matches(".service"),
            "Serve the clock over NTS and NTP to the networks this machine runs",
        )
        .program(&atomos_programs::TIME, &["serve"])
        .reaching(Network::Unix)
    })
    .in_layer(Layer::Network)
    .at_boot(
        Stage::MultiUser,
        "the clock is served to the networks from the start",
    );
    service.after = vec![SYNCHRONISER_SOCKET.to_owned(), SYNCHRONISER_UNIT.to_owned()];
    service.wants = vec![SYNCHRONISER_SOCKET.to_owned()];
    service.serving = Some(Serving {
        addresses,
        datagrams: vec![NTP],
        streams: if certified { vec![NTS_KE] } else { Vec::new() },
        from: networks,
    });
    service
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
/// would vote twice), and a socket is bound to an address once.
fn names(input: &str) -> impl Iterator<Item = &str> {
    input.split(' ').filter(|name| !name.is_empty())
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::{Owner, Rootfs};

    use super::{CLOCK_EPOCH, SAVED_TIME, dated, saved};

    #[test]
    fn the_image_s_date_and_the_saved_time_s_place_are_refused_where_something_else_stands() {
        // A directory where PID 1 reads the image's date: the file is not
        // written over it, and the error names which of the two it was.
        let mut image = Rootfs::new();
        image
            .directory(CLOCK_EPOCH, 0o755, Owner::ROOT)
            .expect("made");
        let said = dated(&mut image).expect_err("refused").to_string();
        assert!(
            said.contains("the image's date, where PID 1 reads it"),
            "{said}"
        );
        // A file where the saved time's directory goes.
        let mut image = synchronised();
        image.write(SAVED_TIME, b"", 0o644).expect("written");
        let said = saved(&mut image).expect_err("refused").to_string();
        assert!(
            said.contains("where the last time the clock knew is kept"),
            "{said}"
        );
        // An empty tree: both made, the place the account's.
        let mut image = synchronised();
        dated(&mut image).expect("made");
        saved(&mut image).expect("made");
        assert!(image.read(CLOCK_EPOCH).is_some_and(<[u8]>::is_empty));
        assert_eq!(
            image.entry(SAVED_TIME).map(|entry| entry.owner),
            Some(Owner { uid: 7, gid: 8 })
        );
    }

    #[test]
    fn the_saved_time_s_place_is_refused_where_the_image_has_no_synchronising_account() {
        // The composer has not run: no account to own the place, and the
        // error says so rather than giving it to root.
        let said = saved(&mut Rootfs::new()).expect_err("refused").to_string();
        assert!(said.contains("the accounts' composer makes it"), "{said}");
        assert!(
            said.contains(atomos_config::accounts::TIME_SYNCHRONISER.name),
            "{said}"
        );
    }

    /// A tree whose databases hold the synchronising account, user id 7 and
    /// its group 8, as the accounts' composer writes it.
    fn synchronised() -> Rootfs {
        let name = atomos_config::accounts::TIME_SYNCHRONISER.name;
        let mut image = Rootfs::new();
        image
            .write(
                atomos_accounts::tables::PASSWD,
                format!("{name}:x:7:8:{name}:/nonexistent:/usr/sbin/nologin\n").as_bytes(),
                0o644,
            )
            .expect("written");
        image
            .write(
                atomos_accounts::tables::GROUP,
                format!("{name}:x:8:\n").as_bytes(),
                0o644,
            )
            .expect("written");
        image
    }
}
