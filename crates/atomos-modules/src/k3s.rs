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
//!   unpacks what it carries -- its server, runc, flannel's plugins -- into
//!   its data at its first start, which a dataset of the member's pool
//!   holds (`atomos_config::project::CLUSTER_DATA`), able to run what is on
//!   it. Laid by the one call that lays a download as it is
//!   (`Build::lay`), it is a component of the image's bill: its release,
//!   its publisher's package URL ([`PACKAGE`]), and the Go modules its own
//!   build information names -- of k3s's launcher, which the release
//!   publishes; what it unpacks at its start, its server among it, is said
//!   there as carried and not inventoried ([`CARRIED`]) until those
//!   programs are built from recipes of their own (roadmap M24.74).
//! - **Its configuration**, `/etc/rancher/k3s/config.yaml` ([`settings`]):
//!   the member's name and address on the cluster's network, the pods' and
//!   the services' addresses, flannel's `WireGuard` backend between the
//!   members, the secrets encrypted in etcd, the API server, the kubelet and
//!   etcd at TLS 1.3 and nothing older, its requests audited to the journal
//!   ([`AUDIT`]), every pod below the base in the workload's slice, in k3s's
//!   own control group, which k3s alone writes (`cgroup-root`, decision 0152,
//!   roadmap M11.22), every pod held to Kubernetes's restricted standard
//!   ([`ADMISSION`]) and no namespace labelled with less ([`POLICY`], which
//!   `atomos-node cluster-join` lays among the manifests k3s applies at its
//!   start, beside the objects of the workloads the cluster runs,
//!   [`WORKLOADS`], derived from their lines), no object written by hand into
//!   a workload's namespace ([`WORKLOAD_OBJECTS`], laid beside them; roadmap
//!   M5.88), no pod created by a node of the cluster ([`NODE_PODS`], laid
//!   beside them), the kubelet held to the kernel's settings the hardening
//!   module writes, the kubelet's and the controller manager's `FlexVolume`
//!   directory below `/var` (`/var/lib/kubelet/volumeplugins`), where a start
//!   writes (STD-STRUCT-27), its pods told of a resolver file of atomos's own
//!   ([`PODS_RESOLVER`]), and none of k3s's bundled components -- Traefik,
//!   its load balancer, its local storage, its metrics, `CoreDNS`, the Helm
//!   controller and the Gateway API's definitions, a chart of the Helm
//!   controller's -- whose images a member does not pull: no registry is
//!   asked ([`REGISTRIES`], `disable-default-registry-endpoint`), as none is
//!   the machine's to ask until the cluster's images are built (roadmap
//!   M5.9). How it joins is a drop-in of the start's own
//!   ([`atomos_node::cluster`]).
//! - **Where its pods ask about names** (roadmap M5.245): the kubelet's
//!   resolver file, naming the member's own resolver on its address on the
//!   cluster's network -- answered there to the pods' range and the member
//!   itself ([`unbound::answer_pods`]), let in from their bridge by the
//!   firewall's one table -- or no name server, where the member runs no
//!   resolver of its own (`atomos_config::schema::Config::pods_resolver`):
//!   never one k3s's agent writes itself, which names Google's resolvers
//!   where the machine's own file names only the loopback, nor another
//!   machine's, which a pod would ask in the clear. Every pod asks it: one
//!   of `dnsPolicy: Default` and one on the host's network as the
//!   kubelet's file says, and `CoreDNS`, once the cluster's images bring
//!   it (roadmap M5.9), forwarding as its own file says, which is this
//!   one -- on members that each run their own resolver, which M5.9
//!   waits for (M3.196): on a file with no name server `CoreDNS` does not
//!   load.
//! - **Two units** through the unit module: the cluster's authorities laid
//!   down from the vault by `atomos-node cluster-authorities`, as root with
//!   no network, given the cluster's entry by the keyring once it is ready;
//!   and k3s itself, which requires it, whose start asks `atomos-node
//!   cluster-join` how it joins -- the one unit of root that keeps running
//!   and reaches the network, the container host's exception (Q-550) --
//!   and which no start of the machine waits for: what the base provides
//!   never waits on the cluster's quorum (Q-623).
//! - **The keyring's table** for it: the authorities' unit is given the
//!   cluster's entry of the project's vault, `k3s_<site>`, and nothing else.
//!
//! Its second step, on a machine of any project with a management plane
//! that holds a seat of the sites' agreement group -- a member of a k3s or
//! not --, lays that seat: etcd of its own, never part of a k3s
//! ([`crate::sitesgroup`]).
//!
//! [decision 0148]: ../../../docs/decisions/0148-k3s-the-cluster-of-a-site.md

use core::net::IpAddr;
use std::fmt::Write as _;

use atomos_config::layers::{AGENT_OOM_SCORE_ADJUST, Layer};
use atomos_config::project::{
    CLUSTER_DATA, CLUSTER_DATASET, CLUSTER_RESOLVER, K3S_KUBECONFIG, K3S_PROGRAM, K3S_SETTINGS,
    K3S_SETTINGS_DROP_INS, K3S_SHA256, K3S_SIZE, K3S_VERSION, NODE_PODS_POLICY, NODE_PODS_REFUSAL,
    NODE_USER_PREFIX, POD_PREFIX, POD_RANGE, PODS_GROUP, PODS_RESOLVER, PODS_ROOT, SERVICE_RANGE,
};
use atomos_config::requirements::K3S;
use atomos_config::schema::networks::Served;
use atomos_config::schema::storage::{EARLY_KEY_UNIT, dataset, import_unit, key_unit};
use atomos_config::schema::telemetry::PROGRAM;
use atomos_config::schema::vault::{GIVE, cluster_entry};
use atomos_config::schema::{Config, at};
use atomos_config::workload::admission::{
    Applied, Identity, MANAGED_BY, MANAGER, NAMESPACE_SUBRESOURCES, POD_BOUND,
    POLICY as ADMISSION_POLICY, REFUSAL, REQUESTERS,
};
use atomos_modulekit::build::Build;
use atomos_modulekit::declare::Accounts;
use atomos_modulekit::download::Wanted;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;
use atomos_node::cluster::{CREDENTIAL, DROP_INS, ETCD_MEMBER, RUNTIME, TOKEN};
use atomos_pools_model::datasets::things::founding;
use atomos_program_manifest::{
    Capability, Device, Directories, Enforcement, Exception, Kind, Limits, Network, Patience,
    ProgramManifest, Recovery, Restart, Root, User,
};

use crate::account;
use crate::sitesgroup;
use crate::systemd::{self, Framing, Listening, Stage};
use crate::systemfile::{self, SystemFile};
use crate::unbound::{self, Pods};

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

/// Its publisher's package URL, of no version: a release of the GitHub
/// repository `k3s-io/k3s` (purl-spec's type `github`).
pub const PACKAGE: &str = "pkg:github/k3s-io/k3s";

/// What the binary carries that no reader of the build opens, as the bill
/// says it beside it: the programs its data archive holds, which it unpacks
/// at its first start -- k3s's server, which links containerd, Kubernetes
/// and etcd, runc, the containerd shim and the CNI plugins among them --
/// until each is built from a recipe of its own, with its record (roadmap
/// M24.74). The binary published is k3s's launcher (`cmd/k3s`): its own
/// build information, which the bill lists, names the few modules the
/// launcher links, and none of the server's (read of v1.37.4+k3s1,
/// 2026-12-30).
pub const CARRIED: &str = "the programs its data archive holds and it unpacks at its first start \
     (k3s's server, which links containerd, Kubernetes and etcd; runc, the containerd shim and \
     the CNI plugins): carried, not inventoried (M24.74)";

/// The Go module k3s's binary is built as, its main module, which its
/// build information names of no version (`(devel)`): the bill names it at
/// [`VERSION`], so that the scan holds k3s itself to Go's records.
pub const MODULE: &str = "github.com/k3s-io/k3s";

/// The binary, as its publisher posts it, laid at [`PATH`].
pub const BINARY: Wanted = Wanted {
    name: BINARY_NAME,
    template: BINARY_URL,
    most: SIZE,
    sha256: Some(SHA256),
    git: None,
    version: Some(VERSION),
    purl: Some(PACKAGE),
    carried: Some(CARRIED),
    module: Some(MODULE),
};

/// Where it is in the image.
pub const PATH: &str = K3S_PROGRAM;

/// Its configuration ([`K3S_SETTINGS`]).
pub const SETTINGS: &str = K3S_SETTINGS;

/// The directory of its configuration's drop-ins, as k3s finds it beside
/// its configuration: a link to [`DROP_INS`], in memory, which the start
/// writes how it joins into.
const LINKED_DROP_INS: &str = K3S_SETTINGS_DROP_INS;

/// Where k3s keeps its node's password: a link to the directory of it on
/// the member's dataset ([`atomos_node::cluster::NODE`]), so that a member
/// started again is the node the cluster knows, by the password it knows.
const NODE_PASSWORD: &str = "/etc/rancher/node";

/// The registries it may pull from: none.
pub const REGISTRIES: &str = "/etc/rancher/k3s/registries.yaml";

/// What the API server audits.
pub const AUDIT: &str = "/etc/rancher/k3s/audit-policy.yaml";

/// Where the kubelet and the controller manager look for `FlexVolume`
/// drivers, of which a member has none: below `/var`, beside the kubelet's
/// own directory, where a start writes (STD-STRUCT-27) -- Kubernetes makes
/// the directory it looks in at every start where it is not, and its
/// default is the image's `/usr/libexec/kubernetes/kubelet-plugins/volume/exec`,
/// measured made 42 s into a member's start (2026-12-27).
const VOLUME_PLUGINS: &str = "/var/lib/kubelet/volumeplugins";

/// What every pod is held to as it is admitted.
pub const ADMISSION: &str = "/etc/rancher/k3s/admission.yaml";

/// The policy that holds every namespace's Pod Security labels to the
/// restricted standard, as the image ships it for `atomos-node
/// cluster-join` to lay among k3s's manifests
/// ([`atomos_node::cluster::POLICY`]).
pub const POLICY: &str = atomos_node::cluster::POLICY;

/// The objects of the workloads the cluster runs, derived from their lines
/// (roadmap M5.87), as the image ships them for `atomos-node cluster-join`
/// to lay among k3s's manifests ([`atomos_node::cluster::WORKLOADS`]).
pub const WORKLOADS: &str = atomos_node::cluster::WORKLOADS;

/// The policy that keeps every object written by hand out of a workload's
/// namespace (roadmap M5.88, Q-396), as the image ships it for `atomos-node
/// cluster-join` to lay among k3s's manifests
/// ([`atomos_node::cluster::WORKLOAD_OBJECTS`]).
pub const WORKLOAD_OBJECTS: &str = atomos_node::cluster::WORKLOAD_OBJECTS;

/// The policy that refuses every pod a node of the cluster asks to create
/// (decision 0148, "What one member's root holds"), as the image ships it
/// for `atomos-node cluster-join` to lay among k3s's manifests
/// ([`atomos_node::cluster::NODE_PODS`]).
pub const NODE_PODS: &str = atomos_node::cluster::NODE_PODS;

/// The unit that lays the cluster's authorities down.
pub const AUTHORITIES_UNIT: &str = "atomos-k3s-authorities";

/// k3s's unit.
pub const UNIT: &str = "k3s";

/// The unit that says each pod that reaches its bound of tasks
/// (`atomos-node cluster-tasks`, [`atomos_node::pod_tasks`]).
pub const TASKS_UNIT: &str = "atomos-pod-tasks";

/// Where the kubelet links each container's log, named by its pod's name
/// and namespace and the container's identifier: what the pods are named
/// by, and readable by all, where each pod's own directory of logs under
/// `/var/log/pods` is root's alone (measurement 0488).
pub const CONTAINER_LOGS: &str = "/var/log/containers";

/// How k3s is started again after it failed: a crash, or a start that
/// found no member to join yet -- the network's way, as a member that
/// answers may come at any time -- soon, and never given up.
const RECOVERY: Recovery = Recovery {
    first: "5s",
    steps: 4,
    last: "1min",
};

/// The keyring's table of the authorities' unit.
fn table() -> String {
    format!("{}/k3s", atomos_vault::CREDENTIAL_TABLES)
}

/// The inputs of the step, by name.
const NAME: &str = "name";
const SITE: &str = "site";
const NETWORK: &str = "network";
const ADDRESS: &str = "address";
const FOUNDER: &str = "founder";
const OTHERS: &str = "others";
const OBJECTS: &str = "objects";

/// The input that names the pool k3s's dataset is on: the machine's state
/// pool, which every member has (`atomos_config::project`'s coherence).
const POOL: &str = "pool";

/// The pools' act that answers k3s's unit what its pool's record holds of
/// etcd's data ([`founding`]): its socket and its service, started for a
/// connection, which it answers alone and ends.
pub const FOUNDING_UNIT: &str = "atomos-cluster-founding";
/// The address the pods ask about names, where the member runs a resolver
/// of its own: absent where it runs none.
const PODS_ASK: &str = "pods_ask";
/// Whether the member serves the cluster's network, its resolver bound
/// there already.
const SERVED: &str = "served";

/// The module.
#[derive(Debug)]
pub struct K3s;

impl Module for K3s {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The resolver's interface answers the pods (`unbound::answer_pods`);
        // the sites' agreement member's account is the module's declaration
        // (its `declare`), which the accounts' composer makes.
        &[systemfile::ID, systemd::ID, unbound::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for K3s {
    /// The sites' agreement member's account, where the machine's image
    /// lays its seat ([`Config::laid_seat`], the condition of
    /// [`sitesgroup::steps`]): the account its units run as, which the
    /// accounts' composer makes (roadmap M3.207).
    fn declare(&self, config: &Config, out: &mut Accounts<'_, '_>) -> Result<(), Error> {
        if config.laid_seat().is_some() {
            account::service(out, &atomos_config::accounts::SITES_MEMBER)?;
        }
        Ok(())
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // The seat of the sites' agreement group, which is never part of a
        // k3s and is laid by this module's step of its own
        // (`crate::sitesgroup`).
        let mut steps = sitesgroup::steps(config)?;
        let Some(cluster) = &config.cluster else {
            return Ok(steps);
        };
        // etcd's data on the pool that holds the member's state, whose
        // record says whether they were made: a member without one the
        // project's coherence refuses (`atomos_config::project`'s cluster),
        // so no step is planned without it -- never a record's act named
        // for no pool, which would answer "not known" at every start.
        let Some(pool) = config.state_holder() else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a member of a cluster without a pool that holds its state, which the \
                          project's coherence refuses: etcd's data and the record of their \
                          making are on that pool"
                    .to_owned(),
            });
        };
        let name = config.name.value.host_name();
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
        .with(FOUNDER, (cluster.founder() == Some(name)).to_string())
        .with(OTHERS, others.join(" "))
        .with(OBJECTS, cluster.objects.as_str())
        .with(POOL, pool.name.value.as_str())
        .laying(BINARY, PATH, 0o755);
        if let Some(address) = config.pods_resolver() {
            // Where the network's own resolver file binds the address: its
            // DNS served here (roadmap M3.172).
            let served = config.networks.iter().any(|network| {
                network.name.value == cluster.network && network.serves(Served::Dns)
            });
            step = step
                .with(PODS_ASK, address)
                .with(SERVED, served.to_string())
                .writes(Place::path(unbound::PODS_FILE));
        }
        for path in [
            PATH,
            SETTINGS,
            PODS_RESOLVER,
            LINKED_DROP_INS,
            NODE_PASSWORD,
            REGISTRIES,
            AUDIT,
            ADMISSION,
            POLICY,
            WORKLOADS,
            WORKLOAD_OBJECTS,
            NODE_PODS,
        ] {
            step = step.writes(Place::path(path));
        }
        step = step.writes(Place::path(table()));
        step = systemd::Keyed::carried(step, config);
        for service in [
            authorities(),
            server(true, &[]),
            tasks(),
            founding_record("data"),
        ] {
            for place in systemd::written_by(&service) {
                step = step.writes(place);
            }
        }
        // The units' lines in the preset, added to the preset as the steps
        // before it left it (Q-106).
        steps.insert(0, systemd::presets::deciding(step));
        Ok(steps)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if sitesgroup::planned(step) {
            return sitesgroup::run(step, build);
        }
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
        let objects = input(OBJECTS)?;

        build.lay(step, BINARY.name)?;

        for (path, contents, because) in files(
            (name, network, address),
            step.inputs.get(PODS_ASK).map(String::as_str),
            objects,
        ) {
            systemfile::install(
                build.image,
                &SystemFile {
                    path: path.to_owned(),
                    contents,
                    because: because.to_owned(),
                },
            )?;
        }
        if let Some(address) = step.inputs.get(PODS_ASK) {
            unbound::answer_pods(
                build,
                &Pods {
                    network: network.clone(),
                    address: pods_ask(address)?,
                    range: POD_PREFIX,
                    served: input(SERVED)? == "true",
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
        let pool = input(POOL)?;
        // Neither starts where the cluster's dataset is not mounted.
        let keyed = systemd::Keyed::declared(step)?;
        let (mut laid, mut k3s) = (authorities(), server(founder, &others));
        laid.keyed = keyed.clone();
        k3s.keyed = keyed;
        systemd::install(build.image, ID, &laid)?;
        systemd::install(build.image, ID, &tasks())?;
        systemd::install(build.image, ID, &founding_record(pool))?;
        systemd::install(build.image, ID, &k3s)
    }
}

/// The member's address its pods ask, as a step names it ([`PODS_ASK`]).
///
/// # Errors
///
/// [`Error::Unsupported`] for a text that is no address, which the planner
/// does not produce.
fn pods_ask(address: &str) -> Result<IpAddr, Error> {
    address.parse().map_err(|_| Error::Unsupported {
        module: ID,
        problem: format!(
            "a step whose {PODS_ASK} {address:?} is no address, which the planner does not \
             produce"
        ),
    })
}

/// The files the module lays for the member `name` of the cluster's
/// `network` at `address`: each with its contents and why -- the pods told
/// of the resolver at `asked`, or of none, and the workloads' `objects`.
fn files(
    (name, network, address): (&str, &str, &str),
    asked: Option<&str>,
    objects: &str,
) -> [(&'static str, String, &'static str); 9] {
    [
        (
            SETTINGS,
            settings(name, network, address),
            "how k3s runs a server of the site's cluster (decision 0148)",
        ),
        (
            PODS_RESOLVER,
            pods_resolver(asked),
            "the resolver the kubelet tells the pods of: the member's own, or none \
             (roadmap M5.245)",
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
            WORKLOADS,
            objects.to_owned(),
            "the objects of the workloads the cluster runs, derived from their lines \
             (roadmap M5.87)",
        ),
        (
            WORKLOAD_OBJECTS,
            workload_objects(),
            "no object written by hand into a workload's namespace (roadmap M5.88, Q-396)",
        ),
        (
            NODE_PODS,
            node_pods(),
            "no pod created by a node of the cluster (decision 0148)",
        ),
    ]
}

/// The unit that lays the cluster's authorities down: as root, which k3s
/// reads them as, with no network, given the cluster's entry by the keyring
/// -- and holding the directory the token and how k3s joins are in, for as
/// long as it is active.
///
/// Started once the vault is open, and once: as every unit the keyring
/// gives a secret, it requires the vault's gate (`atomos-vault-opened.service`,
/// [`systemd::vault_opened`]) and starts after it, and only where the
/// keyring's socket that gives secrets is there; and the cluster's entry is
/// in the machine's vault as the build puts every entry a table names there
/// (`Config::references`), so that the gate is the whole wait. systemd asks
/// the keyring for the entry once, at the start; a keyring that is not there,
/// or that gives nothing, fails the start, said by systemd and by
/// `atomos-node`, and nothing starts it again: a retry would only hide a
/// fault that lasts (D-20261226-1701, D-20261223-0423-2).
fn authorities() -> systemd::Service {
    let mut service = systemd::Service::declared(ProgramManifest {
        kind: Kind::Standing,
        restart: Restart::Never,
        user: User::Root(Root::ClusterAuthorities),
        credentials: vec![(CREDENTIAL.to_owned(), GIVE.to_owned())],
        directories: Directories {
            runtime: vec![RUNTIME.trim_start_matches("/run/").to_owned()],
            ..Directories::default()
        },
        writable: vec![CLUSTER_DATA.to_owned()],
        ..ProgramManifest::new(
            AUTHORITIES_UNIT,
            "Lay the cluster's authorities down where k3s finds them",
        )
        .running(&[PROGRAM, "cluster-authorities"])
        .reaching(Network::None)
    });
    service.mounts = vec![CLUSTER_DATA.to_owned()];
    service
}

/// The pods' group, as the kubelet makes it in k3s's own: what the unit of
/// [`tasks`] watches and reads.
fn pods_group() -> String {
    format!("/sys/fs/cgroup/{PODS_GROUP}")
}

/// The unit that watches the pods' group and says each pod that reaches
/// its bound of tasks by name (decision 0152 as amended 2026-12-28): a user
/// of the moment reaching local sockets alone, reading the pods' groups and
/// the names of their containers' logs, in the agent's layer of the base,
/// so that a workload that holds every task it may still has its pods
/// said. It runs under its `AppArmor` profile, enforced, from its first
/// start (roadmap M4.9; the coordinator's note of 2026-12-30 05:32): the
/// profile its manifest compiles to -- its program, the pods' group and the
/// kubelet's directory of logs read, local sockets for journald's -- is all
/// it does.
fn tasks() -> systemd::Service {
    systemd::Service::declared(ProgramManifest {
        own: Some(&atomos_programs::NODE),
        start: vec![
            "cluster-tasks".to_owned(),
            pods_group(),
            CONTAINER_LOGS.to_owned(),
        ],
        kind: Kind::Exec,
        restart: Restart::Recovering(RECOVERY),
        user: User::Dynamic,
        // Each made by the kubelet, the pods' group at its first start and
        // the logs at the first pod's, after this one.
        readable: vec![format!("-{}", pods_group()), format!("-{CONTAINER_LOGS}")],
        apparmor: Enforcement::Enforced,
        ..ProgramManifest::new(
            TASKS_UNIT,
            "Say each pod of the cluster that reaches its bound of tasks",
        )
        // journald's own socket alone: with no address family at all, an
        // entry reaches the journal as the text of its standard error,
        // without its catalogue's identifier and the pod's fields
        // (measurement 0488).
        .reaching(Network::Unix)
    })
    .in_layer(Layer::Agent)
    .at_boot(
        Stage::MultiUser,
        "each pod that reaches its bound of tasks is said as it does, which nothing asks for",
    )
}

/// How long a start of [`founding_record`] may take: a connection taken,
/// a record read and, once, written.
const FOUNDING_LIMIT: &str = "1min";

/// The pools' act that answers k3s's unit what the record of the pool
/// `pool` holds of etcd's data, k3s's dataset's thing
/// (`atomos_pools_model::datasets::things::founding`; the owner's
/// D-20261225-0413-3): `atomos-pools founding <pool> <dataset>`, started by
/// systemd for a connection at [`founding::SOCKET`] -- a socket of root's
/// alone, which k3s's unit, root's, reaches -- handed the listening socket
/// as its standard input (`Accept=no`), from which it takes every
/// connection waiting by atomos-serving's one accept, answers each on it
/// and ends; the next connection starts it again. Asked `found` where k3s
/// holds no etcd data, it answers whether they were ever made, which alone
/// lets the founder found; told `founded` once k3s is up, it records them made where etcd's
/// member directory is there -- judged by that fact, never by the word, so
/// that it tells no asker from another and reads no process. The one
/// program that reads and writes the record, so that no fact of it is laid
/// anywhere else: atomos-node, k3s's, links no ZFS. As the pool's other
/// acts that write the record, root's ([`Root::Storage`]) in the machine's
/// user namespace, where alone ZFS answers, with the right to administer
/// and `/dev/zfs` alone of the devices, and no socket of its own to open:
/// the listening socket is handed in. After the import and the early key's
/// unit, which give the pool its datasets and write the record before it,
/// one at a time. It runs under its own `AppArmor` profile, enforced
/// (`atomos_config::project::FOUNDING_UNIT` among the claims' `ENFORCED`;
/// D-20261230-0038-3): loaded before its first start by the one loader of
/// every enforced profile (D-20261230-1133), so that it never runs
/// unconfined.
fn founding_record(pool: &str) -> systemd::Service {
    let k3s = dataset(pool, CLUSTER_DATASET);
    let mut program = ProgramManifest::new(
        FOUNDING_UNIT,
        "Answer k3s what this member's pool records of etcd's data",
    )
    .program(
        &atomos_programs::POOLS,
        &[FOUNDING_ACT, pool, &k3s, &founding_member()],
    );
    // etcd's member directory, whose presence alone records the founding:
    // read below k3s's data, which its dataset holds.
    program.readable = vec![CLUSTER_DATA.to_owned()];
    program.kind = Kind::Oneshot;
    program.restart = Restart::Never;
    program.user = User::Root(Root::Storage);
    program.capabilities = vec![Capability::Administer];
    program.devices = vec![Device::Zfs];
    program.network = Network::None;
    program.limits.time = Some(FOUNDING_LIMIT.to_owned());
    program.apparmor = Enforcement::Enforced;
    let mut service = systemd::Service::declared(program).in_layer(Layer::Storage);
    service.listening = Some(Listening {
        path: founding::SOCKET.to_owned(),
        mode: 0o600,
        owner: None,
        framing: Framing::Stream,
    });
    // Started however often callers come: a start answers every caller
    // waiting, and systemd's limit of starts would otherwise close the
    // founding for good after a burst of them, its socket failed with it.
    service.starts = systemd::Starts::Unlimited;
    // After every other writer of the pool's record at a start -- its
    // import, its key units and the device vault's act -- so that one
    // writes it at a time.
    service.after = vec![
        import_unit(pool),
        EARLY_KEY_UNIT.to_owned(),
        key_unit(pool),
        atomos_config::schema::vault::RECORD_UNIT.to_owned(),
    ];
    service
}

/// etcd's member directory on a member, as the founding's act is told it:
/// what atomos-node finds there once k3s founded or joined
/// ([`atomos_node::cluster::ETCD_MEMBER`] below [`CLUSTER_DATA`]).
fn founding_member() -> String {
    format!("{CLUSTER_DATA}/{ETCD_MEMBER}")
}

/// The act of `atomos-pools` that answers k3s's unit
/// (`atomos_pools_model::acts::Act::Founding`).
const FOUNDING_ACT: &str = "founding";

/// k3s's unit: a server of the cluster, asking at every start how it joins
/// -- as the `founder`, or not, the other members at `others`. It requires
/// the authorities and starts after them: with its token, or not at all --
/// where they could not be laid down, its start fails as a dependency's,
/// said, and nothing starts it again by itself; where the cluster's dataset
/// is not mounted -- its key not loaded at this start, the vault or the
/// early key shut --, it is skipped, as they are, by the unit module's rule
/// ([`systemd::Keyed`]; Q-499, attack-r21); and a stop or a start again
/// of theirs is one of k3s's as well (systemd.unit(5), `Requires=`). Once
/// started, the addresses its pods send from -- the member's subnet, as
/// flannel says it -- are written and loaded into the firewall's set
/// ([`atomos_node::pods`]); a start that cannot is a failed one.
///
/// Wanted by `multi-user.target` and waited for by nothing of the
/// machine's start: its start ends once its cluster answers, which takes as
/// long as too few members are there, and the machine's own services --
/// and its boot's assessment after them, `boot-complete.target` -- never
/// wait on another member (Q-623, Q-499). So none of systemd's default
/// dependencies, which would order `multi-user.target` after it
/// (systemd.target(5), "Default Dependencies") -- but the two that end it
/// at a shutdown, and `basic.target`, required and started after
/// ([`systemd::Service::waited_for_by_no_target`]). What needs the cluster
/// waits for k3s by its own order.
fn server(founder: bool, others: &[&str]) -> systemd::Service {
    let mut joining = vec![
        PROGRAM.to_owned(),
        "cluster-join".to_owned(),
        if founder { "founder" } else { "member" }.to_owned(),
    ];
    joining.extend(others.iter().map(|address| (*address).to_owned()));
    let authorities = format!("{AUTHORITIES_UNIT}.service");
    let mut service = systemd::Service::declared(ProgramManifest {
        kind: Kind::Notify,
        restart: Restart::Recovering(RECOVERY),
        user: User::Root(Root::ContainerHost),
        start_before: vec![joining],
        start_after: vec![
            // etcd up: its data recorded made in the pool's record, so that
            // a loss of them is never taken for a cluster never founded.
            vec![PROGRAM.to_owned(), "cluster-founded".to_owned()],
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
        // Its start ends once its cluster answers (decision 0148).
        start_patience: Some(Patience::ItsReadiness),
        // A file for every container's every socket and log it holds open,
        // as k3s's own unit says.
        limits: Limits {
            files: Some(CONTAINER_HOST_FILES),
            ..Limits::default()
        },
        // The agent's weight to the kernel's killer, not the workload's:
        // its kubelet weighs k3s's own process itself (`oom-score-adj` in
        // its settings), but containerd, which k3s starts before that,
        // keeps the unit's -- 500 in a guest, before every pod; at the
        // agent's, the runtime stands with its agent, between the pods and
        // the base (decision 0152 §5 as amended 2026-12-27).
        oom_score_adjust: Some(AGENT_OOM_SCORE_ADJUST),
        ..ProgramManifest::new(UNIT, "Run k3s, a server of the site's cluster")
            .running(&[PATH, "server"])
            .reaching(Network::Internet)
            .excepted(Exception::ContainerHost)
    })
    .at_boot(
        Stage::MultiUser,
        "a server of the site's cluster, which its members and workloads reach at any time",
    );
    service.mounts = vec![CLUSTER_DATA.to_owned()];
    // The record's act asked before k3s starts and told once it is up:
    // its socket listening, or k3s's own program says it was not reached.
    let founding = format!("{FOUNDING_UNIT}.socket");
    service.requires = vec![authorities.clone(), founding.clone()];
    service.after = vec![
        authorities,
        founding,
        "network-online.target".to_owned(),
        "nftables.service".to_owned(),
    ];
    service.wants = vec!["network-online.target".to_owned()];
    // Waited for by no target: none of systemd's default dependencies,
    // which would order `multi-user.target` after it and so after
    // `network-online.target` (systemd.target(5)).
    service.waited_for_by_no_target()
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
    // k3s's own memory, its measured share, kept from the pods (decision
    // 0148, measurement 0136); and the weight its kubelet gives its own
    // process to the kernel's killer, above the base's and below every
    // pod's (decision 0152 §5 as amended 2026-12-27) -- and its kube-proxy,
    // which runs in the same process and gives it its own default, -999,
    // as it starts, a second before the kubelet in a guest; and `atomos-node`
    // adds its tasks to it at every start, a share of the workload's bound
    // (decision 0152).
    let kube_reserved = K3S.share(1);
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
         resolv-conf: {PODS_RESOLVER}\n\
         token-file: {TOKEN}\n\
         write-kubeconfig: {K3S_KUBECONFIG}\n\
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
         \x20 - flex-volume-plugin-dir={VOLUME_PLUGINS}\n\
         kube-scheduler-arg:\n\
         \x20 - profiling=false\n\
         etcd-arg:\n\
         \x20 - tls-min-version=TLS1.3\n\
         kubelet-arg:\n\
         \x20 - tls-min-version=VersionTLS13\n\
         \x20 - streaming-connection-idle-timeout=5m\n\
         \x20 - cgroup-root={PODS_ROOT}\n\
         \x20 - volume-plugin-dir={VOLUME_PLUGINS}\n\
         \x20 - kube-reserved=memory={kube_reserved}\n\
         \x20 - oom-score-adj={AGENT_OOM_SCORE_ADJUST}\n\
         kube-proxy-arg:\n\
         \x20 - oom-score-adj={AGENT_OOM_SCORE_ADJUST}\n"
    );
    out
}

/// The resolver file the kubelet tells the pods of ([`PODS_RESOLVER`]):
/// the member's own resolver at `address`, or -- with none -- no name
/// server, so that a pod asks nobody rather than a resolver the member
/// does not ask itself. A pod is told the file's name servers alone, as the
/// kubelet reads them: one, and no other to fall back to when it does not
/// answer.
#[must_use]
pub fn pods_resolver(address: Option<&str>) -> String {
    match address {
        Some(address) => format!(
            "# This member's own resolver, on its address on the cluster's network, which\n\
             # asks as the machine asks, and nobody else.\n\
             nameserver {address}\n"
        ),
        None => "# Nobody: this member runs no resolver of its own, and a pod is given no other\n\
                 # machine's.\n"
            .to_owned(),
    }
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
/// make a namespace may name it as they please. `KubeVirt`'s comes with
/// its operator (roadmap M11), excepted by the identity of its installer
/// -- `request.userInfo` of the operator's service account in a match
/// condition -- never by a namespace's name; CDI is not installed
/// (D-20261230-1710), so none is excepted for it. `kube-system` is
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

/// The policy that keeps every object written by hand out of a workload's
/// namespace (roadmap M5.88; research `platform-services.md` §7.1; Q-396),
/// built from the kinds atomos's applier writes and the requesters that
/// may write them ([`atomos_config::workload::admission`]), and bound to
/// refuse. A workload's namespace is one [`MANAGED_BY`] marks as atomos's:
/// a create, an update or a delete of such a namespace -- through its
/// `status` and `finalize` too, which carry its labels -- or of an object of
/// a kind the applier writes inside one, by any requester not on the list
/// is refused with the requester and the object named. A rule that names a
/// resource matches none of its subresources, so a controller's `status`
/// and `scale`, `eviction`, `ephemeralcontainers`, `exec` and `log` are
/// never asked; nor is any kind the applier does not write -- the Pods and
/// `ReplicaSets` controllers derive among them. An expression the API
/// server cannot evaluate refuses (`failurePolicy: Fail`).
fn workload_objects() -> String {
    let mut out = format!(
        "# A workload's namespace is one labelled {MANAGED_BY}: {MANAGER}.\n\
         # Such a namespace -- its {} too -- and every\n\
         # object of these kinds in one:\n",
        NAMESPACE_SUBRESOURCES.join(" and ")
    );
    kinds_said(&mut out);
    out.push_str("# is created, updated and deleted by these alone:\n");
    requesters_said(&mut out);
    out.push_str(
        "# Every other subresource (a controller's status and scale, binding,\n\
         # eviction, ephemeralcontainers, exec, log) and every other kind --\n\
         # a Pod, a Job, a ReplicaSet -- are not asked.\n\
         apiVersion: admissionregistration.k8s.io/v1\n\
         kind: ValidatingAdmissionPolicy\n\
         metadata:\n",
    );
    let _ = writeln!(out, "  name: {ADMISSION_POLICY}");
    out.push_str(
        "spec:\n\
         \x20 failurePolicy: Fail\n\
         \x20 matchConstraints:\n\
         \x20   resourceRules:\n",
    );
    resource_rules(&mut out);
    requesters_excepted(&mut out);
    let marks = |object: &str| {
        format!(
            "({object} != null && has({object}.metadata.labels) &&\n        \
             '{MANAGED_BY}' in {object}.metadata.labels &&\n        \
             {object}.metadata.labels['{MANAGED_BY}'] == '{MANAGER}')"
        )
    };
    let _ = write!(
        out,
        "  variables:\n\
         \x20   - name: workloads\n\
         \x20     expression: >-\n\
         \x20       request.resource.resource == 'namespaces' ?\n\
         \x20       {} ||\n\
         \x20       {} :\n\
         \x20       {}\n",
        marks("object"),
        marks("oldObject"),
        marks("namespaceObject")
    );
    let _ = write!(
        out,
        "  validations:\n\
         \x20   - expression: '!variables.workloads'\n\
         \x20     messageExpression: >-\n\
         \x20       request.userInfo.username + ' may not ' + request.operation + ' ' +\n\
         \x20       request.resource.resource +\n\
         \x20       (has(request.subResource) && request.subResource != '' ?\n\
         \x20       '/' + request.subResource : '') + ' ' +\n\
         \x20       (request.resource.resource == 'namespaces' || request.namespace == '' ? '' :\n\
         \x20       request.namespace + '/') + request.name +\n\
         \x20       \": {REFUSAL}\"\n\
         \x20     reason: Forbidden\n\
         ---\n\
         apiVersion: admissionregistration.k8s.io/v1\n\
         kind: ValidatingAdmissionPolicyBinding\n\
         metadata:\n",
    );
    let _ = write!(
        out,
        "  name: {ADMISSION_POLICY}\n\
         spec:\n\
         \x20 policyName: {ADMISSION_POLICY}\n\
         \x20 validationActions: [Deny]\n"
    );
    out
}

/// The policy that refuses every pod a node of the cluster asks to create
/// (decision 0148, "What one member's root holds"; attack-r65-1), bound to
/// refuse. Under `NodeRestriction` the one pod a node may create is a
/// mirror pod -- bound to itself, owned by its own `Node`, in any namespace
/// and with any labels -- whose status it then says; a Service's endpoints
/// take it for a copy of whichever workload's labels it carries, and a
/// disruption budget counts it (measured on k3s v1.37.4+k3s1, 2027-01-01).
/// atomos runs no static pod, so no node has a pod of its own to say. A
/// node is told by its user name alone ([`NODE_USER_PREFIX`]): the one
/// form Kubernetes gives a node's rights to. A rule that names a resource
/// matches none of its subresources, so what a node says of the pods
/// bound to it -- `status`, `eviction` -- is not asked. What else a node
/// writes about itself, and who believes it: the module's page, "What a
/// node writes about itself".
fn node_pods() -> String {
    format!(
        "# atomos runs no static pod, so the one pod a node may create -- a mirror\n\
         # pod, bound to itself -- would be its word alone about a workload, which a\n\
         # Service's endpoints would take for a copy of it. What a node says of the\n\
         # pods bound to it -- their status, their eviction -- is a subresource,\n\
         # and is not asked.\n\
         apiVersion: admissionregistration.k8s.io/v1\n\
         kind: ValidatingAdmissionPolicy\n\
         metadata:\n\
         \x20 name: {NODE_PODS_POLICY}\n\
         spec:\n\
         \x20 failurePolicy: Fail\n\
         \x20 matchConstraints:\n\
         \x20   resourceRules:\n\
         \x20     - apiGroups: [\"\"]\n\
         \x20       apiVersions: [v1]\n\
         \x20       operations: [CREATE]\n\
         \x20       resources: [pods]\n\
         \x20 validations:\n\
         \x20   - expression: \"!request.userInfo.username.startsWith('{NODE_USER_PREFIX}')\"\n\
         \x20     messageExpression: >-\n\
         \x20       request.userInfo.username + ' may not CREATE pods ' + request.namespace +\n\
         \x20       '/' + request.name + \": {NODE_PODS_REFUSAL}\"\n\
         \x20     reason: Forbidden\n\
         ---\n\
         apiVersion: admissionregistration.k8s.io/v1\n\
         kind: ValidatingAdmissionPolicyBinding\n\
         metadata:\n\
         \x20 name: {NODE_PODS_POLICY}\n\
         spec:\n\
         \x20 policyName: {NODE_PODS_POLICY}\n\
         \x20 validationActions: [Deny]\n"
    )
}

/// Each kind the applier writes said in the policy's comment, by its
/// name.
fn kinds_said(out: &mut String) {
    let kinds: Vec<&str> = Applied::ALL.iter().map(|applied| applied.kind()).collect();
    let mut line = String::from("#  ");
    for kind in kinds {
        if line.len() + kind.len() + 2 > 72 {
            out.push_str(line.trim_end_matches(','));
            out.push_str(",\n");
            line = String::from("#  ");
        }
        let _ = write!(line, " {kind},");
    }
    out.push_str(line.trim_end_matches(','));
    out.push('\n');
}

/// Each requester of the list said in the policy's comment, with its
/// reason.
fn requesters_said(out: &mut String) {
    for requester in REQUESTERS {
        let who = match requester.identity {
            Identity::User(name) => name.to_owned(),
            Identity::Group(name) => format!("every member of {name}"),
        };
        let _ = writeln!(out, "#   {who}: {}.", requester.because);
    }
}

/// A rule of the policy for each API group the applier writes in, naming
/// its resources -- and of a namespace the subresources that carry its
/// labels, which a rule names apart.
fn resource_rules(out: &mut String) {
    let mut groups: Vec<&str> = Vec::new();
    for applied in Applied::ALL {
        if !groups.contains(&applied.group()) {
            groups.push(applied.group());
        }
    }
    for group in groups {
        let resources: Vec<String> = Applied::ALL
            .iter()
            .filter(|applied| applied.group() == group)
            .flat_map(|applied| {
                let subresources: &[&str] = if *applied == Applied::Namespace {
                    &NAMESPACE_SUBRESOURCES
                } else {
                    &[]
                };
                std::iter::once(applied.resource().to_owned()).chain(
                    subresources
                        .iter()
                        .map(|subresource| format!("{}/{subresource}", applied.resource())),
                )
            })
            .collect();
        let _ = write!(
            out,
            "      - apiGroups: [\"{group}\"]\n\
             \x20       apiVersions: [\"*\"]\n\
             \x20       operations: [CREATE, UPDATE, DELETE]\n\
             \x20       resources: [{}]\n",
            resources.join(", ")
        );
    }
}

/// The condition that leaves every requester of the list out of the
/// policy's match: a user by its name, a group by its membership with a
/// credential no pod holds.
fn requesters_excepted(out: &mut String) {
    let named: Vec<String> = REQUESTERS
        .iter()
        .map(|requester| match requester.identity {
            Identity::User(name) => format!("request.userInfo.username != '{name}'"),
            Identity::Group(name) => format!(
                "!(has(request.userInfo.groups) && '{name}' in request.userInfo.groups &&\n        \
                 !(has(request.userInfo.extra) && '{POD_BOUND}' in request.userInfo.extra))"
            ),
        })
        .collect();
    let _ = write!(
        out,
        "  matchConditions:\n\
         \x20   - name: not-a-named-requester\n\
         \x20     expression: >-\n\
         \x20       {}\n",
        named.join(" &&\n        ")
    );
}

#[cfg(test)]
mod tests {
    use core::net::IpAddr;

    use super::{
        AUTHORITIES_UNIT, BINARY, Exception, FOUNDING_UNIT, RECOVERY, Restart, SETTINGS, SHA256,
        SIZE, VERSION, authorities, pods_ask, pods_resolver, server, settings,
    };

    /// Requirement: decision 0148 as amended 2026-12-27 (D-20261226-1701,
    /// Q-623) -- k3s starts with its authorities laid down or not at all,
    /// they are laid down once the vault is open and once, k3s alone is
    /// started again (its crash, a member not answering yet), and nothing
    /// of the machine's start waits for it. Technique: the declared units,
    /// founder and member alike, each relation by itself. Oracle:
    /// systemd.unit(5) (`Requires=`, `After=`), systemd.target(5)
    /// ("Default Dependencies": a target is ordered after what it wants
    /// unless that has `DefaultDependencies=no`) and systemd.service(5)
    /// (`Restart=`).
    #[test]
    fn k3s_requires_its_authorities_laid_once_the_vault_is_open_and_no_start_waits_for_it() {
        let laid = authorities();
        assert_eq!(laid.program.restart, Restart::Never);
        // The vault's gate is the whole wait: no order of its own.
        assert!(laid.after.is_empty(), "{:?}", laid.after);
        assert!(crate::systemd::needs_the_vault(
            laid.program
                .credentials
                .iter()
                .map(|(name, source)| (name.as_str(), source.as_str())),
            &laid.program.optional_credentials,
            false,
        ));
        assert!(laid.activation.is_on_demand(), "{:?}", laid.activation);
        let unit = format!("{AUTHORITIES_UNIT}.service");
        let founding = format!("{FOUNDING_UNIT}.socket");
        for (founder, others) in [(true, &["10.9.1.12"][..]), (false, &[])] {
            let k3s = server(founder, others);
            assert_eq!(
                k3s.requires,
                ["basic.target", unit.as_str(), founding.as_str()]
            );
            assert_eq!(
                k3s.after,
                [
                    "basic.target",
                    unit.as_str(),
                    founding.as_str(),
                    "network-online.target",
                    "nftables.service"
                ]
            );
            assert_eq!(k3s.wants, ["network-online.target"]);
            // No condition of its own: the unit module's rule skips it where
            // the cluster's dataset is not mounted.
            assert_eq!(k3s.conditions, Vec::new());
            assert_eq!(k3s.program.restart, Restart::Recovering(RECOVERY));
            assert_eq!(k3s.activation.wanted_by(), ["multi-user.target"]);
            assert_eq!(k3s.ordering, crate::systemd::Ordering::Unwaited);
        }
    }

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
            assert_eq!(service.program.exception, Some(Exception::ContainerHost));
            assert_eq!(
                format!("{}.service", service.program.name),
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
        // Named in the bill as the release of its publisher's repository it
        // is (REQ-SEC-281), and what it carries unread said there.
        assert_eq!(
            (BINARY.version, BINARY.purl),
            (Some(VERSION), Some("pkg:github/k3s-io/k3s"))
        );
        assert!(
            BINARY
                .carried
                .is_some_and(|carried| carried.contains("runc")
                    && carried.ends_with("carried, not inventoried (M24.74)"))
        );
    }

    /// Verifies: REQ-UNBOUND-17. Technique: partition. Oracle: specification.
    ///
    /// The pods' resolver file names the member's own resolver alone where
    /// it runs one -- no second to fall back to -- and no name server where
    /// it runs none.
    #[test]
    fn the_pods_resolver_file_names_the_member_s_own_resolver_alone_or_none() {
        let named = |file: &str| -> Vec<String> {
            file.lines()
                .filter(|line| line.starts_with("nameserver"))
                .map(str::to_owned)
                .collect()
        };
        assert_eq!(
            named(&pods_resolver(Some("10.9.1.12"))),
            ["nameserver 10.9.1.12"]
        );
        assert_eq!(named(&pods_resolver(None)), Vec::<String>::new());
        assert!(
            pods_resolver(None)
                .lines()
                .all(|line| line.starts_with("# "))
        );
    }

    /// The member's address a step names for its pods is read as one, and
    /// a step whose text is none is refused, naming it. Technique:
    /// partition -- an address, a text that is none. Oracle: the planner
    /// names the member's address on the cluster's network
    /// (`Config::pods_resolver`).
    #[test]
    fn the_address_a_step_names_for_the_pods_is_read_or_refused() {
        assert_eq!(
            pods_ask("10.9.1.12").ok(),
            Some(IpAddr::from([10, 9, 1, 12]))
        );
        let said = pods_ask("node2").expect_err("no address").to_string();
        assert!(
            said.contains("a step whose pods_ask \"node2\" is no address"),
            "{said}"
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
            // The pods told of atomos's resolver file, never one k3s's
            // agent writes itself (roadmap M5.245).
            "resolv-conf: /etc/rancher/k3s/resolv.conf\n",
            "  - audit-policy-file=/etc/rancher/k3s/audit-policy.yaml\n",
            // etcd, as the API server and the kubelet, at TLS 1.3 alone.
            "etcd-arg:\n  - tls-min-version=TLS1.3\n",
            "  - tls-min-version=VersionTLS13\n",
            // Every pod below the base, in k3s's own control group in the
            // workload's slice, and k3s's own measured need kept from them
            // (decision 0152, measurement 0136, roadmap M11.22).
            "  - cgroup-root=/workload.slice/k3s.service\n",
            "  - kube-reserved=memory=876609536\n",
        ] {
            assert!(written.contains(line), "{line:?} in {SETTINGS}:\n{written}");
        }
    }

    /// Verifies: REQ-BOOT-223. Requirement: the kubelet, and the kube-proxy
    /// in the same process, give k3s's own process a weight to the kernel's
    /// killer above the base's and below every pod's, not their default
    /// -999, which a guest showed tied it with the base (the coordinator's
    /// ruling of 2026-12-27). Technique: the
    /// settings read back, beside the weights' bounds. Oracle: the
    /// kubelet's `--oom-score-adj` and `pkg/kubelet/qos/policy.go`: -997
    /// for a Guaranteed pod, -998 for a pod's infrastructure container.
    #[test]
    fn the_kubelet_weighs_its_agent_above_the_base_and_below_every_pod() {
        use atomos_config::layers::{AGENT_OOM_SCORE_ADJUST, BASE_OOM_SCORE_ADJUST};
        let written = settings("node2", "lan", "192.168.10.12");
        for block in [
            "  - kube-reserved=memory=876609536\n  - oom-score-adj=-998\nkube-proxy-arg:\n",
            "kube-proxy-arg:\n  - oom-score-adj=-998\n",
        ] {
            assert!(written.contains(block), "{block:?} in:\n{written}");
        }
        assert_eq!(
            (BASE_OOM_SCORE_ADJUST, AGENT_OOM_SCORE_ADJUST),
            (-999, -998)
        );
    }
}
