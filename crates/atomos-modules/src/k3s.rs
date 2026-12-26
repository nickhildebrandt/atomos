// SPDX-License-Identifier: Apache-2.0

//! `k3s` -- a member of a site's Kubernetes cluster (roadmap M5.1,
//! [decision 0148]): k3s, its control plane and embedded etcd, on every
//! machine its site's block names, and on no other.
//!
//! What the build writes for it, where the machine is a member
//! ([`Config::cluster`]):
//!
//! - **k3s itself**, `/usr/bin/k3s`: the upstream binary of the release
//!   [`VERSION`] names, downloaded at build time from its publisher and held
//!   to the SHA-256 written here, which k3s's own release lists
//!   ([`SHA256`]): the download's own pin, which what is fetched and what
//!   the lock list pins are held to ([`Wanted::sha256`]), never another
//!   file at the address. The publisher signs nothing a build could check:
//!   the pin in this file is what a change of version is reviewed by. It
//!   unpacks what it carries -- containerd, runc, flannel's plugins -- into
//!   its data at its first start, which a dataset of the member's pool
//!   holds (`atomos_config::project::CLUSTER_DATA`), able to run what is on
//!   it.
//! - **Its configuration**, `/etc/rancher/k3s/config.yaml` ([`settings`]):
//!   the member's name and address on the cluster's network, the pods'
//!   and the services' addresses, flannel's `WireGuard` backend between the
//!   members, the secrets encrypted in etcd, the API server, the kubelet and
//!   etcd at TLS 1.3 and nothing older, its requests audited to the journal
//!   ([`AUDIT`]), every pod below the base in the workload's slice
//!   (`cgroup-root`, decision 0152), every
//!   pod held to Kubernetes's restricted standard ([`ADMISSION`]) and no
//!   namespace labelled with less ([`POLICY`], which `atomos-node cluster-join` lays among the manifests
//!   k3s applies at its start), the
//!   kubelet held to the kernel's settings the hardening module writes, and
//!   none of k3s's bundled components -- Traefik, its load balancer, its
//!   local storage, its metrics, `CoreDNS`, the Helm controller and the
//!   Gateway API's definitions, a chart of the Helm controller's -- whose
//!   images a member does not pull: no registry is asked
//!   ([`REGISTRIES`], `disable-default-registry-endpoint`), as none is the
//!   machine's to ask until the cluster's images are built (roadmap M5.9).
//!   How it joins is a drop-in of the start's own ([`atomos_node::cluster`]).
//! - **Two units** through the unit module: the cluster's authorities laid
//!   down from the vault by `atomos-node cluster-authorities`, as root with
//!   no network, given the cluster's entry by the keyring; and k3s itself,
//!   after it, whose start asks `atomos-node cluster-join` how it joins --
//!   the one unit of root that keeps running and reaches the network, the
//!   container host's exception (Q-550).
//! - **The keyring's table** for it: the authorities' unit is given the
//!   cluster's entry of the project's vault, `k3s_<site>`, and nothing else.
//!
//! [decision 0148]: ../../../docs/decisions/0148-k3s-the-cluster-of-a-site.md

use std::fmt::Write as _;

use atomos_config::layers::Layer;
use atomos_config::project::{
    CLUSTER_DATA, CLUSTER_RESOLVER, HOLDER_ACCOUNT, K3S_PROGRAM, K3S_SHA256, K3S_SIZE, K3S_VERSION,
    POD_RANGE, PODS_ROOT, PODS_SLICE, SERVICE_RANGE,
};
use atomos_config::requirements::CLUSTER_MEMORY;
use atomos_config::schema::telemetry::PROGRAM;
use atomos_config::schema::vault::{CREDENTIAL_TABLES, GIVE, cluster_entry};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::download::Wanted;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_node::cluster::{
    API_PORT, CREDENTIAL, DROP_INS, GUARD_POLICY, HOLDER_CLIENT, MEMBER, RUNTIME, TOKEN,
};

use crate::account::{self, Account};
use crate::systemd::{
    self, Accepting, Address, Answers, Capability, Directories, Exception, Hung, Kind, Limits,
    Network, Patience, Recovery, Restart, Root, User,
};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("k3s");

/// The release of k3s a member runs ([`K3S_VERSION`]).
pub const VERSION: &str = K3S_VERSION;

/// The SHA-256 of the release's binary ([`K3S_SHA256`]).
pub const SHA256: &str = K3S_SHA256;

/// Its size, in bytes ([`K3S_SIZE`]).
pub const SIZE: u64 = K3S_SIZE;

/// The name its download is pinned under in the lock list.
pub const BINARY_NAME: &str = "k3s";

/// Where its publisher posts the release's binary: the release's tag, as
/// [`VERSION`] is said, in the address.
pub const BINARY_URL: &str = concat!(
    "https://github.com/k3s-io/k3s/releases/download/",
    atomos_config::k3s_version!(),
    "/k3s"
);

/// The binary, as its publisher posts it.
const BINARY: Wanted = Wanted {
    name: BINARY_NAME,
    template: BINARY_URL,
    most: SIZE,
    sha256: Some(SHA256),
};

/// Where it is in the image.
pub const PATH: &str = K3S_PROGRAM;

/// Its configuration.
pub const SETTINGS: &str = "/etc/rancher/k3s/config.yaml";

/// The directory of its configuration's drop-ins, as k3s finds it beside
/// its configuration: a link to [`DROP_INS`], in memory, which the start
/// writes how it joins into.
const LINKED_DROP_INS: &str = "/etc/rancher/k3s/config.yaml.d";

/// Where k3s keeps its node's password: a link to the directory of it on
/// the member's dataset ([`atomos_node::cluster::NODE`]), so that a member
/// started again is the node the cluster knows, by the password it knows.
const NODE_PASSWORD: &str = "/etc/rancher/node";

/// The registries it may pull from: none.
pub const REGISTRIES: &str = "/etc/rancher/k3s/registries.yaml";

/// What the API server audits.
pub const AUDIT: &str = "/etc/rancher/k3s/audit-policy.yaml";

/// What every pod is held to as it is admitted.
pub const ADMISSION: &str = "/etc/rancher/k3s/admission.yaml";

/// The policy that holds every namespace's Pod Security labels to the
/// restricted standard, as the image ships it for `atomos-node
/// cluster-join` to lay among k3s's manifests
/// ([`atomos_node::cluster::POLICY`]).
pub const POLICY: &str = atomos_node::cluster::POLICY;

/// The unit that lays the cluster's authorities down.
pub const AUTHORITIES_UNIT: &str = "atomos-k3s-authorities";

/// k3s's unit.
pub const UNIT: &str = "k3s";

/// The holder of the guard Leases on the member (decision 0127): its unit,
/// and the fence's unit, a template started for each connection. Its
/// account, whose alone the fence's socket is, is the configuration's
/// ([`HOLDER_ACCOUNT`]), whose claims cut it from the API server.
pub const HOLDER_UNIT: &str = "atomos-holder";

/// The fence's unit, as its template is named.
pub const FENCE_UNIT: &str = "atomos-holder-fence";

/// How long the holder may go without telling systemd it is alive, as
/// `WatchdogSec=` reads a span: the watchdog interval `w` of the timing
/// the holder holds by (decision 0127 rule 4), in milliseconds.
fn holder_watchdog() -> String {
    format!("{}ms", atomos_holder::program::TIMING.watchdog.as_millis())
}

/// How k3s and the authorities' unit are started again after they failed:
/// soon, as a member that could not join yet waits for one that answers and
/// the authorities wait for the keyring, and never given up.
const RECOVERY: Recovery = Recovery {
    first: "5s",
    steps: 4,
    last: "1min",
};

/// The keyring's table of the authorities' unit.
fn table() -> String {
    format!("{CREDENTIAL_TABLES}/k3s")
}

/// The inputs of the step, by name.
const NAME: &str = "name";
const SITE: &str = "site";
const NETWORK: &str = "network";
const ADDRESS: &str = "address";
const FOUNDER: &str = "founder";
const OTHERS: &str = "others";
const MEMBERS: &str = "members";

/// The module.
#[derive(Debug)]
pub struct K3s;

impl Module for K3s {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, systemd::ID, account::ID]
    }

    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::HOLDER,
            mode: 0o755,
        }]
    }

    /// On a member of a site's cluster, whose guard Leases it holds
    /// (decision 0127).
    fn runs(&self, config: &Config, _: &atomos_programs::Program) -> bool {
        config.cluster.is_some()
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(cluster) = &config.cluster else {
            return Ok(Vec::new());
        };
        let name = config.name.value.as_str();
        let others: Vec<&str> = cluster
            .others(name)
            .map(|member| member.address.as_str())
            .collect();
        let mut step = Step::new(
            ID,
            format!(
                "Run k3s {VERSION}, a server of the cluster {} on {}",
                cluster.name, cluster.network
            ),
            crate::limits::WRITES,
        )
        .reads_nothing()
        .declared("name", at(&config.name))
        .with(NAME, name)
        .with(SITE, cluster.name.as_str())
        .with(NETWORK, cluster.network.as_str())
        .with(ADDRESS, cluster.address.as_str())
        .with(FOUNDER, (cluster.founder() == name).to_string())
        .with(OTHERS, others.join(" "))
        .with(
            MEMBERS,
            cluster
                .members
                .iter()
                .map(|member| member.name.as_str())
                .collect::<Vec<_>>()
                .join(" "),
        )
        .downloading(BINARY);
        for path in [
            PATH,
            SETTINGS,
            LINKED_DROP_INS,
            NODE_PASSWORD,
            REGISTRIES,
            AUDIT,
            ADMISSION,
            POLICY,
            GUARD_POLICY,
        ] {
            step = step.writes(Place::path(path));
        }
        step = step.writes(Place::path(table()));
        // The holder's account, made in the four files every account is.
        step = account::DATABASES.iter().fold(step, |step, file| {
            step.reads(Place::path(*file)).writes(Place::path(*file))
        });
        for service in [authorities(name), server(true, &[]), holder(), fence()] {
            for place in systemd::written_by(&service) {
                step = step.writes(place);
            }
        }
        // The units' lines in the preset, added to the preset as the steps
        // before it left it (Q-106).
        Ok(vec![systemd::presets::deciding(step)])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let input = |name: &str| {
            step.inputs.get(name).ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: format!("a step with no {name} in it, which the planner does not produce"),
            })
        };
        let (name, site, network, address) =
            (input(NAME)?, input(SITE)?, input(NETWORK)?, input(ADDRESS)?);
        let founder = input(FOUNDER)? == "true";
        let others: Vec<&str> = input(OTHERS)?.split_whitespace().collect();
        let members: Vec<&str> = input(MEMBERS)?.split_whitespace().collect();

        let binary = build
            .downloaded(BINARY.name)
            .map_err(|refusal| Error::download(ID, BINARY.name, refusal))?;
        build
            .image
            .write(PATH, &binary, 0o755)
            .map_err(|error| Error::tree(ID, format!("laying {PATH} down"), error))?;

        for (path, contents, because) in [
            (
                SETTINGS,
                settings(name, network, address),
                "how k3s runs a server of the site's cluster (decision 0148)",
            ),
            (
                REGISTRIES,
                REGISTRIES_FILE.to_owned(),
                "the registries k3s may pull from: none (decision 0148)",
            ),
            (
                AUDIT,
                AUDIT_POLICY.to_owned(),
                "what the API server audits (decision 0148)",
            ),
            (
                ADMISSION,
                ADMISSION_FILE.to_owned(),
                "what every pod is held to as it is admitted (decision 0148)",
            ),
            (
                POLICY,
                POLICY_FILE.to_owned(),
                "no namespace labelled with less than the restricted standard (decision 0148)",
            ),
            (
                GUARD_POLICY,
                guard_policies(&members),
                "who holds a guard Lease and how it is written (decision 0127)",
            ),
        ] {
            systemfile::install(
                build.image,
                &SystemFile {
                    path: path.to_owned(),
                    contents,
                    because: because.to_owned(),
                },
            )?;
        }
        build
            .image
            .link(LINKED_DROP_INS, DROP_INS)
            .map_err(|error| Error::tree(ID, "linking k3s's drop-ins", error))?;
        build
            .image
            .link(
                NODE_PASSWORD,
                &format!("{CLUSTER_DATA}/{}", atomos_node::cluster::NODE),
            )
            .map_err(|error| Error::tree(ID, "linking the node's password", error))?;
        // Root's alone, as every part of the table is.
        build
            .image
            .write(
                &table(),
                format!(
                    "# Written by atomos: the cluster's authorities and its token, the site's\n\
                     # entry of the project's vault, given to the unit that lays them down\n\
                     # where k3s finds them (decision 0148).\n\
                     give\t{AUTHORITIES_UNIT}.service\t{CREDENTIAL}\t{}\n",
                    cluster_entry(site)
                )
                .as_bytes(),
                0o600,
            )
            .map_err(|error| Error::tree(ID, "its part of the keyring's table", error))?;
        systemd::install(build.image, ID, &authorities(name))?;
        systemd::install(build.image, ID, &server(founder, &others))?;
        account::install(build.image, &Account::service(HOLDER_ACCOUNT))?;
        systemd::install(build.image, ID, &fence())?;
        systemd::install(build.image, ID, &holder())
    }
}

/// The unit that lays the cluster's authorities down: as root, which k3s
/// reads them as, with no network, given the cluster's entry by the keyring
/// -- and holding the directory the token and how k3s joins are in, for as
/// long as it is active; and the certificate of the holder of guard Leases
/// on the member `name` issued in it ([`HOLDER_CLIENT`]).
fn authorities(name: &str) -> systemd::Service {
    systemd::Service {
        kind: Kind::Standing,
        // Tried again until the keyring gives the entry, never given up: k3s
        // waits on it, started again by its own recovery.
        restart: Restart::Recovering(RECOVERY),
        user: User::Root(Root::ClusterAuthorities),
        environment: [(MEMBER.to_owned(), name.to_owned())].into(),
        credentials: vec![(CREDENTIAL.to_owned(), GIVE.to_owned())],
        directories: Directories {
            runtime: vec![RUNTIME.trim_start_matches("/run/").to_owned()],
            ..Directories::default()
        },
        writable: vec![CLUSTER_DATA.to_owned()],
        mounts: vec![CLUSTER_DATA.to_owned()],
        after: vec!["atomos-keyring.service".to_owned()],
        ..systemd::Service::new(
            AUTHORITIES_UNIT,
            "Lay the cluster's authorities down where k3s finds them",
        )
        .running(&[PROGRAM, "cluster-authorities"])
        .reaching(Network::None)
    }
}

/// k3s's unit: a server of the cluster, after the authorities are laid
/// down, stopped and started again with them, asking at every start how it
/// joins -- as the `founder`, or not, the other members at `others`. It
/// wants them rather than requiring them: where laying them down failed,
/// its start fails on the missing token and is tried again by its own
/// recovery, until the authorities' unit, started again, has laid them --
/// a start that required them would fail once and never be queued again.
/// Once started, the addresses its pods send from -- the member's subnet,
/// as flannel says it -- are written and loaded into the firewall's set
/// ([`atomos_node::pods`]); a start that cannot is a failed one.
fn server(founder: bool, others: &[&str]) -> systemd::Service {
    let mut joining = vec![
        PROGRAM.to_owned(),
        "cluster-join".to_owned(),
        if founder { "founder" } else { "member" }.to_owned(),
    ];
    joining.extend(others.iter().map(|address| (*address).to_owned()));
    let authorities = format!("{AUTHORITIES_UNIT}.service");
    systemd::Service {
        kind: Kind::Notify,
        restart: Restart::Recovering(RECOVERY),
        user: User::Root(Root::ContainerHost),
        start_before: vec![joining],
        start_after: vec![
            vec![
                PROGRAM.to_owned(),
                "cluster-pods".to_owned(),
                POD_RANGE.to_owned(),
                atomos_node::pods::WAIT_SECONDS.to_string(),
            ],
            vec![
                crate::threats::NFT.to_owned(),
                "-f".to_owned(),
                atomos_node::pods::FILE.to_owned(),
            ],
        ],
        mounts: vec![CLUSTER_DATA.to_owned()],
        // Its start ends once its cluster answers (decision 0148).
        start_patience: Some(Patience::ItsReadiness),
        // A file for every container's every socket and log it holds open,
        // as k3s's own unit says.
        limits: Limits {
            files: Some(CONTAINER_HOST_FILES),
            ..Limits::default()
        },
        part_of: vec![authorities.clone()],
        after: vec![
            authorities.clone(),
            "network-online.target".to_owned(),
            "nftables.service".to_owned(),
        ],
        wants: vec![authorities, "network-online.target".to_owned()],
        ..systemd::Service::new(UNIT, "Run k3s, a server of the site's cluster")
            .running(&[PATH, "server"])
            .reaching(Network::Internet)
            .excepted(Exception::ContainerHost)
            .wanted_by("multi-user.target")
    }
}

/// `atomos-holder.service`: the guard Leases of the member held (decision
/// 0127), the member its certificate names -- its own account, this machine's API server alone
/// over IP, no capability. It tells systemd it is alive every quarter of
/// [`holder_watchdog`], and one that does not is killed outright
/// (`WatchdogSignal=SIGKILL`); however it stopped, its stop has the fence
/// stop every pod it recorded as guarded. Its records outlast each run
/// (`RuntimeDirectoryPreserve=yes`), until the machine stops: a stop the
/// fence could not carry out leaves them for the next run, which fences
/// each pod again until the API says it is gone -- the account is its own,
/// never a user of the moment's. It is ordered after the fence's socket,
/// so that a shutdown stops it, and its stop asks the fence, before the
/// socket would go. Its client certificate, which the authorities' unit
/// issued at the boot's start, and the servers' authority, as credentials.
fn holder() -> systemd::Service {
    let authorities = format!("{AUTHORITIES_UNIT}.service");
    systemd::Service {
        kind: Kind::Notify,
        user: User::Fixed(HOLDER_ACCOUNT.to_owned()),
        restart: Restart::Recovering(RECOVERY),
        watchdog: Some(holder_watchdog()),
        hung: Hung::Killed,
        stop_after: vec![vec![
            atomos_programs::HOLDER.path.to_owned(),
            "stop".to_owned(),
        ]],
        directories: Directories {
            runtime: vec![
                atomos_holder::program::RUNTIME
                    .trim_start_matches("/run/")
                    .to_owned(),
            ],
            runtime_preserved: true,
            ..Directories::default()
        },
        credentials: vec![
            (
                "authority".to_owned(),
                atomos_node::cluster::servers_authority(std::path::Path::new(CLUSTER_DATA))
                    .display()
                    .to_string(),
            ),
            ("client".to_owned(), HOLDER_CLIENT.to_owned()),
        ],
        // One process and the thread that asks the API.
        limits: Limits {
            memory: Some("64M".to_owned()),
            tasks: Some(4),
            ..Limits::default()
        },
        // Wanted, never required: k3s and its authorities' unit run in the
        // workload's slice, and a stop of that layer -- or of k3s -- must
        // not stop the holder with it, which would then stay stopped. A
        // holder whose API server is gone fences, as its belief runs out.
        after: vec![
            format!("{UNIT}.service"),
            authorities.clone(),
            format!("{FENCE_UNIT}.socket"),
        ],
        wants: vec![format!("{UNIT}.service"), authorities],
        ..systemd::Service::new(
            HOLDER_UNIT,
            "Hold the guard Leases of the volumes on this member",
        )
        .in_layer(Layer::Agent)
        .running(&[
            atomos_programs::HOLDER.path,
            "hold",
            &format!("https://127.0.0.1:{API_PORT}"),
        ])
        .reaching(Network::Loopback)
        .wanted_by("multi-user.target")
    }
}

/// `atomos-holder-fence@.service`: the fence (decision 0127), started by
/// systemd for each connection to its socket, which is the holder's
/// account's alone -- a user of the moment with no network, which may
/// write the pods' control groups' files whatever their permissions say,
/// and reset the machine: what stopping a pod is, and what an unconfirmed
/// stop ends in. Its namespace is made as each connection starts it, with
/// the pods' control groups there then. It serves a shutdown's stops
/// ([`systemd::Shutdown::Serves`]): the holder's stop asks it
/// then. A run of it that fails -- it could not start, ran past its time,
/// or its reset was refused -- resets the machine (`Failing::Resets`): a
/// stop that may not have happened is a reset (decision 0127 rule 5).
fn fence() -> systemd::Service {
    let pods = format!("/sys/fs/cgroup/{PODS_SLICE}");
    systemd::Service {
        kind: Kind::Exec,
        restart: Restart::Never,
        shutdown: systemd::Shutdown::Serves,
        failing: systemd::Failing::Resets,
        capabilities: vec![Capability::OverridePermissions, Capability::Reset],
        accepting: Some(Accepting {
            at: Address::Path {
                path: atomos_holder::program::FENCE_SOCKET.to_owned(),
                account: HOLDER_ACCOUNT.to_owned(),
            },
            connections: 4,
            answers: Answers::InTheJournal,
        }),
        // Missing until the kubelet made it: no pod to stop then.
        writable: vec![format!("-{pods}")],
        leaves_nothing: Some(
            "it writes the kill and freeze files of the pods' control groups, which are the \
             kernel's, and makes nothing"
                .to_owned(),
        ),
        private_devices: true,
        limits: Limits {
            memory: Some("16M".to_owned()),
            tasks: Some(1),
            time: Some("10s".to_owned()),
            ..Limits::default()
        },
        ..systemd::Service::new(FENCE_UNIT, "Stop the pods the holder of guard Leases names")
            .in_layer(Layer::Agent)
            .running(&[atomos_programs::HOLDER.path, "fence", &pods])
            .reaching(Network::Unix)
    }
}

/// How many files k3s may hold open, soft and hard alike: k3s's own unit's
/// ceiling.
const CONTAINER_HOST_FILES: u32 = 1_048_576;

/// k3s's configuration on the member `name`, on the cluster's `network` at
/// `address`.
#[must_use]
pub fn settings(name: &str, network: &str, address: &str) -> String {
    let mut out = String::from(
        "# Written by atomos: a server of the site's cluster (decision 0148). How it\n\
         # joins is a drop-in of its start's own, in config.yaml.d.\n",
    );
    let _ = write!(
        out,
        "node-name: {name}\n\
         node-ip: {address}\n\
         advertise-address: {address}\n\
         flannel-iface: {network}\n\
         flannel-backend: wireguard-native\n\
         cluster-cidr: {POD_RANGE}\n\
         service-cidr: {SERVICE_RANGE}\n\
         cluster-dns: {CLUSTER_RESOLVER}\n\
         token-file: {TOKEN}\n\
         write-kubeconfig-mode: \"0600\"\n\
         protect-kernel-defaults: true\n\
         secrets-encryption: true\n\
         secrets-encryption-provider: secretbox\n\
         disable-default-registry-endpoint: true\n\
         disable-helm-controller: true\n\
         disable:\n\
         \x20 - traefik\n\
         \x20 - servicelb\n\
         \x20 - local-storage\n\
         \x20 - metrics-server\n\
         \x20 - coredns\n\
         \x20 - gateway-api-crd\n\
         kube-apiserver-arg:\n\
         \x20 - tls-min-version=VersionTLS13\n\
         \x20 - profiling=false\n\
         \x20 - audit-log-path=-\n\
         \x20 - audit-policy-file={AUDIT}\n\
         \x20 - admission-control-config-file={ADMISSION}\n\
         kube-controller-manager-arg:\n\
         \x20 - profiling=false\n\
         kube-scheduler-arg:\n\
         \x20 - profiling=false\n\
         etcd-arg:\n\
         \x20 - tls-min-version=TLS1.3\n\
         kubelet-arg:\n\
         \x20 - tls-min-version=VersionTLS13\n\
         \x20 - streaming-connection-idle-timeout=5m\n\
         \x20 - cgroup-root={PODS_ROOT}\n\
         \x20 - kube-reserved=memory={CLUSTER_MEMORY}\n"
    );
    out
}

/// The registries k3s may pull from: no mirror, and -- with
/// `disable-default-registry-endpoint` -- not the registry an image's name
/// names either.
const REGISTRIES_FILE: &str = "\
# Written by atomos: no registry is asked for an image (decision 0148).
mirrors: {}
configs: {}
";

/// What the API server audits, to the journal: who read a secret, and who
/// changed anything -- but the leases every member renews every few
/// seconds, the events and the nodes' status, which would bury the rest.
const AUDIT_POLICY: &str = "\
# Written by atomos: what the API server audits (decision 0148).
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages:
  - RequestReceived
rules:
  - level: Metadata
    resources:
      - group: \"\"
        resources: [secrets]
  - level: None
    resources:
      - group: coordination.k8s.io
        resources: [leases]
      - group: \"\"
        resources: [events, nodes/status, pods/status]
      - group: events.k8s.io
        resources: [events]
  - level: None
    verbs: [get, list, watch]
  - level: Metadata
";

/// What every pod is held to as it is admitted: Kubernetes's restricted
/// standard, every namespace's default, none exempted. A namespace labelled
/// with a level of its own would be held to that instead, as Pod Security
/// admission has it, which [`POLICY_FILE`] refuses for every namespace.
const ADMISSION_FILE: &str = "\
# Written by atomos: every pod is held to the restricted standard (decision 0148).
apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
  - name: PodSecurity
    configuration:
      apiVersion: pod-security.admission.config.k8s.io/v1
      kind: PodSecurityConfiguration
      defaults:
        enforce: restricted
        enforce-version: latest
        audit: restricted
        audit-version: latest
        warn: restricted
        warn-version: latest
      exemptions:
        usernames: []
        runtimeClasses: []
        namespaces: []
";

/// No namespace held to less than the restricted standard of the latest
/// version, by its Pod Security labels -- the level each mode enforces,
/// audits and warns at, and the version of it -- refused, not warned of
/// (decision 0148). None is excepted, by name least of all: whoever may
/// make a namespace may name it as they please. `KubeVirt`'s and CDI's
/// come with their operators (roadmap M11), excepted by the identity of
/// their installer -- `request.userInfo` of the operators' service accounts
/// in a match condition -- never by a namespace's name. `kube-system` is
/// none: none of k3s's components runs there as a pod, and k3s labels it
/// with nothing. Every write that carries a namespace's labels is asked:
/// the namespace's own and its `status` and `finalize` subresources'.
const POLICY_FILE: &str = "\
# Written by atomos: no namespace is labelled with less than the restricted
# standard (decision 0148).
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: atomos-pod-security-labels
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [\"\"]
        apiVersions: [v1]
        operations: [CREATE, UPDATE]
        resources: [namespaces, namespaces/status, namespaces/finalize]
  validations:
    - expression: >-
        !has(object.metadata.labels) ||
        ['enforce', 'audit', 'warn'].all(mode,
        (!(('pod-security.kubernetes.io/' + mode) in object.metadata.labels) ||
        object.metadata.labels['pod-security.kubernetes.io/' + mode] == 'restricted') &&
        (!(('pod-security.kubernetes.io/' + mode + '-version') in object.metadata.labels) ||
        object.metadata.labels['pod-security.kubernetes.io/' + mode + '-version'] == 'latest'))
      message: >-
        a namespace is held to the restricted standard of the latest version
        (decision 0148)
      reason: Forbidden
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: atomos-pod-security-labels
spec:
  policyName: atomos-pod-security-labels
  validationActions: [Deny]
";

/// The guard Leases' policies (decision 0127), which `atomos-node
/// cluster-join` lays among k3s's manifests: the role of the holders of
/// guard Leases on `members`, each known by its certificate's user
/// ([`atomos_holder::guard::USER`]) -- the Leases read and written, a
/// node read, a pod read and written -- and five admission policies,
/// each bound to refuse:
///
/// - **The generation token** (`atomos-guard-leases`): a guard Lease
///   stays one; its `leaseTransitions` never fall, rise by exactly one
///   where its `holderIdentity` changes and stay where it does not; its
///   holder is one of its volume's machines ([`atomos_holder::guard::MACHINES`]);
///   a holder writes a Lease only as its holder or as the one taking it;
///   and a Lease is made unheld, at no transitions.
/// - **The machines** (`atomos-guard-machines`): the annotation that names
///   them written by the CSI controller alone
///   ([`atomos_holder::guard::MACHINES_WRITER`]).
/// - **The holders' Leases** (`atomos-guard-holders`): a holder writes
///   guard Leases alone.
/// - **The gate** (`atomos-guard-gate`): a holder writes a pod only to
///   take its own gate ([`atomos_holder::guard::GATE`]) away and nothing
///   else, and to bind it to its own machine, every term of its node
///   affinity requiring the machine's name (KEP-3838); every other field
///   such a write could change -- its containers, tolerations, node
///   selector, labels and the like -- stays as it was.
/// - **The deletes** (`atomos-guard-deletes`): a guard Lease deleted by
///   the CSI controller alone.
///
/// Every write the policies match is held to them whoever makes it: they
/// are the API server's, and the last word on what a guard Lease says.
#[must_use]
pub fn guard_policies(members: &[&str]) -> String {
    use atomos_holder::guard::USER;
    let mut out = String::from(HOLDER_ROLE);
    for member in members {
        let _ = write!(
            out,
            "  - apiGroup: rbac.authorization.k8s.io\n    kind: User\n    name: {USER}{member}\n"
        );
    }
    let guarded = guarded();
    out.push_str(&generation_policy(&guarded));
    out.push_str(&machines_policy(&guarded));
    out.push_str(&holders_policy(&guarded));
    out.push_str(&gate_policy());
    out.push_str(&deletes_policy());
    out
}

/// The deletes' policy (`atomos-guard-deletes`) and its binding: a guard
/// Lease deleted by the CSI controller alone
/// ([`atomos_holder::guard::MACHINES_WRITER`]), as its volume is. A Lease
/// deleted and made again would start its transitions anew, and a holder
/// that held it before would read its older generation as the newer;
/// made again, a Lease starts unheld at none (`atomos-guard-leases`). A
/// namespace with guard Leases in it is deleted once the controller
/// deleted them: its controller's deletes are refused until then.
fn deletes_policy() -> String {
    use atomos_holder::guard::{LABEL, MACHINES_WRITER};
    format!(
        "\
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: atomos-guard-deletes
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [coordination.k8s.io]
        apiVersions: [v1]
        operations: [DELETE]
        resources: [leases]
  matchConditions:
    - name: guard
      expression: >-
        has(oldObject.metadata.labels) && '{LABEL}' in oldObject.metadata.labels
  validations:
    - expression: >-
        request.userInfo.username == '{MACHINES_WRITER}'
      message: a guard Lease is the CSI controller's to delete (decision 0127)
      reason: Forbidden
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: atomos-guard-deletes
spec:
  policyName: atomos-guard-deletes
  validationActions: [Deny]
"
    )
}

/// The holders' Leases' policy (`atomos-guard-holders`) and its binding: a
/// holder writes guard Leases alone -- the role grants every Lease, as a
/// role cannot name a label, and no holder may write a node's heartbeat or
/// a controller's election.
fn holders_policy(guarded: &str) -> String {
    use atomos_holder::guard::USER;
    format!(
        "\
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: atomos-guard-holders
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [coordination.k8s.io]
        apiVersions: [v1]
        operations: [CREATE, UPDATE]
        resources: [leases]
  matchConditions:
    - name: holder
      expression: >-
        request.userInfo.username.startsWith('{USER}')
  validations:
    - expression: >-
        {guarded}
      message: a holder writes guard Leases alone (decision 0389)
      reason: Forbidden
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: atomos-guard-holders
spec:
  policyName: atomos-guard-holders
  validationActions: [Deny]
"
    )
}

/// The role of the holders of guard Leases, and the head of its binding,
/// whose subjects follow: each member's holder.
const HOLDER_ROLE: &str = "\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: atomos-holder
rules:
  - apiGroups: [coordination.k8s.io]
    resources: [leases]
    verbs: [get, list, update]
  - apiGroups: [\"\"]
    resources: [nodes]
    verbs: [get]
  - apiGroups: [\"\"]
    resources: [pods]
    verbs: [get, update]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: atomos-holder
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: atomos-holder
subjects:
";

/// Whether a write's object, or the object it changes, is a guard Lease:
/// what each guard Lease's policy matches.
fn guarded() -> String {
    use atomos_holder::guard::LABEL;
    format!(
        "(has(object.metadata.labels) && '{LABEL}' in object.metadata.labels) ||
        (oldObject != null && has(oldObject.metadata.labels) &&
        '{LABEL}' in oldObject.metadata.labels)"
    )
}

/// The generation token's policy (`atomos-guard-leases`) and its binding,
/// over the guard Leases `guarded` matches.
fn generation_policy(guarded: &str) -> String {
    use atomos_holder::guard::{LABEL, MACHINES, USER};
    format!(
        "\
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: atomos-guard-leases
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [coordination.k8s.io]
        apiVersions: [v1]
        operations: [CREATE, UPDATE]
        resources: [leases]
  matchConditions:
    - name: guard
      expression: >-
        {guarded}
  variables:
    - name: holder
      expression: >-
        has(object.spec.holderIdentity) ? object.spec.holderIdentity : ''
    - name: transitions
      expression: >-
        has(object.spec.leaseTransitions) ? object.spec.leaseTransitions : 0
    - name: oldHolder
      expression: >-
        oldObject != null && has(oldObject.spec.holderIdentity) ?
        oldObject.spec.holderIdentity : ''
    - name: oldTransitions
      expression: >-
        oldObject != null && has(oldObject.spec.leaseTransitions) ?
        oldObject.spec.leaseTransitions : 0
    - name: machines
      expression: >-
        has(object.metadata.annotations) && '{MACHINES}' in object.metadata.annotations ?
        object.metadata.annotations['{MACHINES}'].split(',') : []
  validations:
    - expression: >-
        has(object.metadata.labels) && '{LABEL}' in object.metadata.labels
      message: a guard Lease stays one (decision 0127)
      reason: Forbidden
    - expression: >-
        oldObject == null ||
        (variables.holder == variables.oldHolder ?
        variables.transitions == variables.oldTransitions :
        variables.transitions == variables.oldTransitions + 1)
      message: >-
        a guard Lease's transitions rise by one where its holder changes, and
        stay where it does not (decision 0127 rule 2)
      reason: Forbidden
    - expression: >-
        variables.holder == '' || variables.holder in variables.machines
      message: a guard Lease is held by one of its volume's machines (decision 0127)
      reason: Forbidden
    - expression: >-
        !request.userInfo.username.startsWith('{USER}') ||
        request.userInfo.username == '{USER}' + variables.holder ||
        request.userInfo.username == '{USER}' + variables.oldHolder
      message: a holder writes a guard Lease it holds or takes (decision 0127)
      reason: Forbidden
    - expression: >-
        oldObject != null || (variables.holder == '' && variables.transitions == 0)
      message: a guard Lease is made unheld, at no transitions (decision 0127)
      reason: Forbidden
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: atomos-guard-leases
spec:
  policyName: atomos-guard-leases
  validationActions: [Deny]
"
    )
}

/// The machines' policy (`atomos-guard-machines`) and its binding, over the
/// guard Leases `guarded` matches.
fn machines_policy(guarded: &str) -> String {
    use atomos_holder::guard::{MACHINES, MACHINES_WRITER};
    format!(
        "\
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: atomos-guard-machines
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [coordination.k8s.io]
        apiVersions: [v1]
        operations: [CREATE, UPDATE]
        resources: [leases]
  matchConditions:
    - name: guard
      expression: >-
        {guarded}
    - name: notTheController
      expression: >-
        request.userInfo.username != '{MACHINES_WRITER}'
  variables:
    - name: machines
      expression: >-
        has(object.metadata.annotations) && '{MACHINES}' in object.metadata.annotations ?
        object.metadata.annotations['{MACHINES}'] : ''
    - name: oldMachines
      expression: >-
        oldObject != null && has(oldObject.metadata.annotations) &&
        '{MACHINES}' in oldObject.metadata.annotations ?
        oldObject.metadata.annotations['{MACHINES}'] : ''
  validations:
    - expression: >-
        variables.machines == variables.oldMachines
      message: a volume's machines are the CSI controller's to name (decision 0127)
      reason: Forbidden
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: atomos-guard-machines
spec:
  policyName: atomos-guard-machines
  validationActions: [Deny]
"
    )
}

/// The gate's policy (`atomos-guard-gate`) and its binding.
fn gate_policy() -> String {
    use atomos_holder::guard::{GATE, USER};
    let prefix = USER.len();
    format!(
        "\
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: atomos-guard-gate
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [\"\"]
        apiVersions: [v1]
        operations: [UPDATE]
        resources: [pods]
  matchConditions:
    - name: holder
      expression: >-
        request.userInfo.username.startsWith('{USER}')
  variables:
    - name: machine
      expression: >-
        request.userInfo.username.substring({prefix})
    - name: gates
      expression: >-
        has(object.spec.schedulingGates) ?
        object.spec.schedulingGates.map(gate, gate.name) : []
    - name: oldGates
      expression: >-
        has(oldObject.spec.schedulingGates) ?
        oldObject.spec.schedulingGates.map(gate, gate.name) : []
  validations:
    - expression: >-
        '{GATE}' in variables.oldGates &&
        variables.gates == variables.oldGates.filter(gate, gate != '{GATE}')
      message: a holder takes its own gate away, and nothing else (decision 0127)
      reason: Forbidden
    - expression: >-
        has(object.spec.affinity) && has(object.spec.affinity.nodeAffinity) &&
        has(object.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution) &&
        object.spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms.all(term,
        has(term.matchFields) && term.matchFields.exists(field,
        field.key == 'metadata.name' && field.operator == 'In' &&
        field.values == [variables.machine]))
      message: a holder releases a pod to its own machine alone (decision 0127)
      reason: Forbidden
    - expression: >-
        {kept}
      message: >-
        a holder changes nothing of a pod but its gate and its machine
        (decision 0127)
      reason: Forbidden
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: atomos-guard-gate
spec:
  policyName: atomos-guard-gate
  validationActions: [Deny]
",
        kept = kept()
    )
}

/// The fields of a pod that a write of it may change besides its gates and
/// its required node affinity -- what the API server lets an update of a
/// pod change, its scheduling gates held (`ValidatePodUpdate`, KEP-3838),
/// and the metadata a write may change of any object. A holder's write
/// keeps each as it was: its certificate releases a pod and does no more,
/// and the rest of a pod the API server keeps as it was itself.
const KEPT: [&str; 11] = [
    "spec.containers",
    "spec.initContainers",
    "spec.tolerations",
    "spec.activeDeadlineSeconds",
    "spec.terminationGracePeriodSeconds",
    "spec.nodeSelector",
    "spec.affinity.nodeAffinity.preferredDuringSchedulingIgnoredDuringExecution",
    "metadata.labels",
    "metadata.annotations",
    "metadata.finalizers",
    "metadata.ownerReferences",
];

/// The expression that holds each field of [`KEPT`] as `oldObject` has it:
/// present in both or in neither, and equal where present -- every step of
/// a path below `spec` or `metadata` tested, as `has` of a path whose
/// parent is missing is an error, not false.
fn kept() -> String {
    KEPT.iter()
        .map(|path| {
            let present = |object: &str| {
                let mut steps = path.split('.');
                let mut prefix = format!("{object}.{}", steps.next().unwrap_or_default());
                steps
                    .map(|step| {
                        prefix = format!("{prefix}.{step}");
                        format!("has({prefix})")
                    })
                    .collect::<Vec<_>>()
                    .join(" && ")
            };
            let (new, old) = (present("object"), present("oldObject"));
            format!("({new}) == ({old}) && (!({new}) || object.{path} == oldObject.{path})")
        })
        .collect::<Vec<_>>()
        .join(" &&\n        ")
}

#[cfg(test)]
mod tests {
    use super::{
        AUTHORITIES_UNIT, BINARY, Exception, SETTINGS, SHA256, SIZE, VERSION, server, settings,
    };

    /// Verifies: STD-SEC-32 (CONTRIBUTING §15.17). Requirement: the one unit
    /// the unit builder writes with the container host's exception, which
    /// lifts its baseline whole, is the unit the grant names where the
    /// running machine's claim lets it through
    /// (`atomos_config::expectations::Excepted`), founder and member alike;
    /// and the unit that lays the authorities down is the one its ceiling
    /// and claims name. Technique: the written services against the
    /// grant's case. Oracle: CONTRIBUTING §15.17's scope, one unit.
    #[test]
    fn the_unit_written_with_the_container_host_s_exception_is_the_one_its_grant_names() {
        use atomos_config::expectations::Excepted;
        for founder in [true, false] {
            let service = server(founder, &["10.9.1.12"]);
            assert_eq!(service.exception, Some(Exception::ContainerHost));
            assert_eq!(
                format!("{}.service", service.name),
                Excepted::ContainerHost.unit()
            );
        }
        assert_eq!(
            format!("{AUTHORITIES_UNIT}.service"),
            atomos_config::project::AUTHORITIES_UNIT
        );
    }

    #[test]
    fn the_binary_is_the_release_its_module_pins() {
        assert_eq!(BINARY.checked(), Ok(()));
        assert_eq!((BINARY.sha256, BINARY.most), (Some(SHA256), SIZE));
        assert_eq!(
            BINARY.template,
            format!("https://github.com/k3s-io/k3s/releases/download/{VERSION}/k3s")
        );
    }

    #[test]
    fn the_settings_name_the_member_and_its_network() {
        let written = settings("node2", "lan", "192.168.10.12");
        for line in [
            "node-name: node2\n",
            "node-ip: 192.168.10.12\n",
            "advertise-address: 192.168.10.12\n",
            "flannel-iface: lan\n",
            "token-file: /run/atomos-k3s/token\n",
            "  - audit-policy-file=/etc/rancher/k3s/audit-policy.yaml\n",
            // etcd, as the API server and the kubelet, at TLS 1.3 alone.
            "etcd-arg:\n  - tls-min-version=TLS1.3\n",
            "  - tls-min-version=VersionTLS13\n",
            // Every pod below the base, in the workload's slice, and k3s's
            // own measured need kept from them (decision 0152, measurement
            // 0136).
            "  - cgroup-root=/workload\n",
            "  - kube-reserved=memory=1073741824\n",
        ] {
            assert!(written.contains(line), "{line:?} in {SETTINGS}:\n{written}");
        }
    }
}
