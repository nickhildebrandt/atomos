// SPDX-License-Identifier: Apache-2.0

//! What a member of a site's cluster does before k3s starts on it (roadmap
//! M5.1, decision 0148), in two steps, each of a unit of its own:
//!
//! - **The cluster's authorities laid down** ([`lay_down`], `atomos-node
//!   cluster-authorities`): the entry of the project's vault the keyring
//!   gives as the unit's credential -- the token, the five authorities and
//!   the service accounts' key -- read ([`Cluster::read`]) and written where
//!   k3s finds its own, under `server/tls` of its data, before its first
//!   start; and the token where k3s reads it. A file there already is held
//!   to the vault's, never written over: an authority k3s signed with is the
//!   cluster's, and one that is not the vault's is said and stops the start.
//!   No network: the unit that reads the credential reaches nothing.
//! - **How it joins** ([`joining`], `atomos-node cluster-join`): with
//!   etcd's data of its own, it starts from them; without, it joins the
//!   first other member whose API server answers -- verified by the
//!   cluster's own servers' authority, so that nothing else is taken for
//!   one -- and where none does, the founder, and no other member, founds
//!   the cluster. What k3s is told is a file of its configuration's
//!   drop-ins ([`JOINED`]); and the policies the image ships -- the one
//!   that holds every namespace's Pod Security labels to the restricted
//!   standard ([`POLICY`]), the one that keeps every object written by
//!   hand out of a workload's namespace ([`WORKLOAD_OBJECTS`]), and the one
//!   that refuses every pod a node asks to create ([`NODE_PODS`]) -- are
//!   laid among the manifests k3s applies at its start, on k3s's dataset,
//!   which the image cannot reach -- and beside them the objects of the
//!   workloads the cluster runs ([`WORKLOADS`]), derived from their lines
//!   as the image was built (roadmap M5.87). Run in k3s's own unit, which
//!   reaches the network and holds no credential.
//!
//! A cluster is founded once (the owner's D-20261225-0413-3): its member's
//! pool records etcd's data, planned with k3s's dataset and recorded made
//! once k3s's etcd is up ([`founded`]), in the record the pools' program
//! alone reads and writes
//! ([`atomos_pools_model::datasets::things::founding`]), asked over its
//! socket. A member without etcd's data founds the cluster only where its
//! record holds them planned -- never founded, never joined -- and it is
//! the founder; one whose data were made and are gone joins a member that
//! answers, and where none does holds k3s, said with the ways back
//! ([`Error::Lost`]), never founding a cluster anew on empty data.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_cryptography::secret::equal_held;
use atomos_cryptography::tls::revocation::Checked;
use atomos_pki::authority::{Cluster, ClusterFile};
use atomos_pools_model::datasets::things::founding::{self, Answer, Question};
use atomos_secret::Bytes;
use atomos_syscall_process::kept::Directory;
use atomos_syscall_process::replacement::{Attributes, Existing, directory_of};

/// Where k3s keeps its data on a member: its own default, on a dataset of
/// the member's pool.
pub const DATA: &str = "/var/lib/rancher/k3s";

/// Below [`DATA`], where k3s finds its authorities.
pub const TLS: &str = "server/tls";

/// Below [`DATA`], the directory etcd keeps a member's data in: there once
/// it has joined or founded a cluster.
pub const ETCD_MEMBER: &str = "server/db/etcd/member";

/// Below [`DATA`], where k3s keeps the password its node is known to the
/// cluster by, which the image links `/etc/rancher/node` to: kept with
/// etcd's data, as a node that comes back with another password is refused
/// by the cluster that knows it.
pub const NODE: &str = "node";

/// The directory the authorities' unit holds while it is active, k3s's
/// token and how it joins in it.
pub const RUNTIME: &str = "/run/atomos-k3s";

/// The token k3s is told to read (`token-file`).
pub const TOKEN: &str = "/run/atomos-k3s/token";

/// The directory of k3s's configuration's drop-ins, as the image links it
/// from beside its configuration: in memory, written at every start.
pub const DROP_INS: &str = "/run/atomos-k3s/config.yaml.d";

/// The drop-in that tells k3s how it joins.
pub const JOINED: &str = "/run/atomos-k3s/config.yaml.d/50-joined.yaml";

/// The drop-in that tells the kubelet what it keeps of the machine for its
/// base ([`crate::kubelet`]).
pub const RESERVED: &str = "/run/atomos-k3s/config.yaml.d/40-reserved.yaml";

/// Where the kernel says what the machine is.
pub const KERNEL: &str = "/proc";

/// The policy the image ships that holds every namespace's Pod Security
/// labels to the restricted standard (decision 0148).
pub const POLICY: &str = "/etc/rancher/k3s/pod-security-labels.yaml";

/// Below [`DATA`], where the policy is laid for k3s to apply at its start:
/// among the manifests its deploy controller applies.
pub const POLICY_MANIFEST: &str = "server/manifests/atomos-pod-security-labels.yaml";

/// The objects of the workloads the cluster runs, as the image ships them:
/// derived from the project's lines (roadmap M5.87), one file, with no
/// object where nothing is declared.
pub const WORKLOADS: &str = "/etc/rancher/k3s/workloads.yaml";

/// Below [`DATA`], where the workloads' objects are laid for k3s to apply
/// at its start: among the manifests its deploy controller applies, the one
/// file every member lays alike, so that an object taken out of it is
/// withdrawn as the file is applied again.
pub const WORKLOADS_MANIFEST: &str = "server/manifests/atomos-workloads.yaml";

/// The policy the image ships that keeps every object written by hand out
/// of a workload's namespace (roadmap M5.88, Q-396).
pub const WORKLOAD_OBJECTS: &str = "/etc/rancher/k3s/workload-objects.yaml";

/// Below [`DATA`], where that policy is laid for k3s to apply at its
/// start: among the manifests its deploy controller applies.
pub const WORKLOAD_OBJECTS_MANIFEST: &str = "server/manifests/atomos-workload-objects.yaml";

/// The policy the image ships that refuses every pod a node asks to create
/// (decision 0148): atomos runs no static pod, so a node has no pod of its
/// own to say.
pub const NODE_PODS: &str = "/etc/rancher/k3s/node-pods.yaml";

/// Below [`DATA`], where that policy is laid for k3s to apply at its
/// start: among the manifests its deploy controller applies.
pub const NODE_PODS_MANIFEST: &str = "server/manifests/atomos-node-pods.yaml";

/// The credential the keyring gives the authorities' unit: the cluster's
/// entry of the project's vault.
pub const CREDENTIAL: &str = "cluster";

/// The port k3s's API server and supervisor answer on.
pub const API_PORT: u16 = 6443;

/// How long a member is waited for to answer: a handshake on the site's
/// network takes milliseconds, and one that has not answered in this is
/// not taken to be there -- the cluster's policy's deadline
/// ([`atomos_http_agent::policy::CLUSTER`]).
pub const ANSWER_WITHIN: Duration = atomos_http_agent::policy::CLUSTER.deadline();

atomos_error::error! {
    /// What could not be done.
    #[derive(Debug)]
    pub enum Error {
        /// The credential is not the cluster's authorities.
        #[error("the cluster's entry of the vault")]
        Unreadable(#[from] atomos_pki::authority::Error),
        /// A file is not what the vault holds.
        #[error(
            "{path} is not the vault's {word}: an authority k3s signed with is the cluster's, and is \
             never written over. The member's data is of another cluster, or the vault's entry was \
             made anew. A cluster's authorities are kept for its life: put back the vault's entry the \
             cluster was made with"
        )]
        Differs {
            /// Where.
            path: String,
            /// Which file of the authorities.
            word: &'static str,
        },
        /// A file could not be read or written.
        #[error("{doing} {path}")]
        File {
            /// What was being done.
            doing: &'static str,
            /// Where.
            path: String,
            /// Why not.
            #[source]
            source: std::io::Error,
        },
        /// No member answers, and this one does not found the cluster.
        #[error(
            "etcd holds no data here, no other member's API server answers, and the cluster is \
             founded by its founder alone: started again until one answers"
        )]
        NobodyAnswers,
        /// etcd's data were made here and are gone, and no member answers.
        #[error(
            "etcd's data of this member were made before -- its pool's record holds them -- and \
             are gone, and no other member's API server answers: the cluster is not founded anew \
             on empty data, which would lose every object and every secret it keeps. k3s is held, \
             and started again until a member answers; everything else on this machine runs. \
             The ways back: start a member that has its data, which this one then joins, or \
             restore the cluster's etcd from its backups: atomos site restore <SITE>, its site's \
             name"
        )]
        Lost,
        /// The record says nothing of etcd's data, and no member answers.
        #[error(
            "etcd holds no data here, no other member's API server answers, and the record of \
             this member's pool says nothing of whether they were ever made ({why}): no cluster \
             is founded on a word nobody gave. k3s is held, and started again until a member \
             answers or the record is read"
        )]
        Unrecorded {
            /// Why the record said nothing.
            why: String,
        },
        /// The record of etcd's data could not be written once k3s was up.
        #[error(
            "k3s's etcd is up, and the record of this member's pool was not told it ({why}): until \
             it is, a loss of etcd's data could not be told from a cluster never founded. k3s's \
             start fails, and the next records it"
        )]
        NotRecorded {
            /// Why not.
            why: String,
        },
        /// The token is not where the authorities' unit lays it.
        #[error(
            "the cluster's token, {path}, is not there: the authorities' unit lays it down before \
             k3s starts, and k3s is started again until it has"
        )]
        NoToken {
            /// Where it is looked for.
            path: String,
        },
        /// The machine's size could not be read for the kubelet.
        #[error("the machine, for what the kubelet keeps of it")]
        Machine(#[from] crate::kubelet::Error),
        /// The servers' authority cannot be trusted by the client that asks.
        #[error("the servers' authority, {path}: {why}")]
        Untrusted {
            /// Where it was read.
            path: String,
            /// Why it cannot be trusted.
            why: String,
        },
    }
}

/// How many files [`lay_down`] wrote, and how many it found as the vault
/// holds them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Laid {
    /// Written, where there was none.
    pub written: usize,
    /// There already, as the vault holds it.
    pub kept: usize,
}

/// The cluster's authorities of `entry` laid down under `data`'s
/// [`TLS`] -- each file where there is none, a key root's alone, a
/// certificate readable -- and its token written into `token`, root's
/// alone, afresh; and the directory of the node's password, [`NODE`],
/// made where it is not there.
///
/// # Errors
///
/// [`Error::Unreadable`] for an entry that is not the authorities,
/// [`Error::Differs`] for a file there that is not the vault's, and
/// [`Error::File`] for one that could not be read or written.
pub fn lay_down(entry: &[u8], data: &Path, token: &Path) -> Result<Laid, Error> {
    let cluster = Cluster::read(entry)?;
    // Where the node's password is kept, root's alone, as k3s makes it.
    made(&data.join(NODE))?;
    let tls = data.join(TLS);
    let mut laid = Laid {
        written: 0,
        kept: 0,
    };
    let mut cleared: Vec<PathBuf> = Vec::new();
    for (file, contents) in cluster.files() {
        let path = tls.join(file.word());
        // Each file is below the directory, [`ClusterFile::word`]'s path.
        let directory = path.parent().unwrap_or(&tls);
        made(directory)?;
        if !cleared.iter().any(|done| done == directory) {
            swept(directory)?;
            cleared.push(directory.to_owned());
        }
        match there(&path, contents.expose_secret().len()) {
            Ok(Some(held)) if equal_held(&held, contents) => laid.kept += 1,
            Ok(Some(_)) => {
                return Err(Error::Differs {
                    path: path.display().to_string(),
                    word: file.word(),
                });
            }
            Ok(None) => {
                durably(&path, contents.expose_secret().as_bytes(), mode(file))?;
                laid.written += 1;
            }
            Err(error) => return Err(failed("reading", &path)(error)),
        }
    }
    written(token, cluster.token().expose_secret().as_bytes(), 0o600)?;
    Ok(laid)
}

/// What lies at `path`, read into secret memory -- a key of the authorities
/// is a secret, compared with the vault's in constant time -- up to a byte
/// past `length`, enough to tell a longer file from the vault's; none
/// where there is no file.
///
/// # Errors
///
/// Where the file cannot be opened or read.
fn there(path: &Path, length: usize) -> Result<Option<Bytes>, std::io::Error> {
    let file = match std::fs::File::open(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        opened => opened?,
    };
    let most = length.saturating_add(1);
    atomos_secret::whole(
        &mut file.take(u64::try_from(most).unwrap_or(u64::MAX)),
        most,
    )
    .map(Some)
}

/// The mode a file of the authorities is written with: a key root's alone,
/// a certificate readable, as k3s writes its own.
fn mode(file: ClusterFile) -> u32 {
    if file.secret() { 0o600 } else { 0o644 }
}

/// The directory `directory` made, with every one above it that is not
/// there, root's alone; one there already is left as it is.
///
/// # Errors
///
/// [`Error::File`] where it cannot be made.
fn made(directory: &Path) -> Result<(), Error> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .map_err(failed("making", directory))
}

/// `contents` written to `path` with `mode`, over what is there: a file in
/// memory, written anew at every start.
fn written(path: &Path, contents: &[u8], mode: u32) -> Result<(), Error> {
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .and_then(|mut file| file.write_all(contents))
        .map_err(failed("writing", path))
}

/// What the name of a file of the authorities begins with while it is
/// written, until it takes its own: the node's own, so that the next start
/// takes away what one a crash stopped left -- a whole copy of a key, on a
/// file system without unnamed files -- and nothing of k3s's.
const STAGING: &str = ".authority-";

/// What a start a crash stopped left under [`STAGING`] in `directory`
/// taken away, through its handle, and the directory synced.
fn swept(directory: &Path) -> Result<(), Error> {
    Directory::handed(directory)
        .and_then(|kept| kept.swept(STAGING))
        .map(drop)
        .map_err(failed("clearing", directory))
}

/// `contents` laid at `path` with `mode` durably, and never over a file
/// there, through the handle of its directory -- a kept place of k3s's,
/// whose path k3s is handed too -- by its one write, the one replacement
/// (CONTRIBUTING.md §5d rule 52): a loss of power leaves either no file or
/// the whole one, never one cut short, which [`lay_down`] would take for
/// another cluster's at every start after.
fn durably(path: &Path, contents: &[u8], mode: u32) -> Result<(), Error> {
    Directory::handed(directory_of(path))
        .and_then(|kept| {
            kept.replace(
                path.file_name().unwrap_or_default(),
                (Attributes::mode(mode), Existing::Refused),
                STAGING,
                |content| content.write_all(contents),
            )
        })
        .map_err(failed("writing", path))
}

/// An [`Error::File`] of `doing` at `path`.
fn failed<'a>(doing: &'static str, path: &'a Path) -> impl Fn(std::io::Error) -> Error + 'a {
    move |source| Error::File {
        doing,
        path: path.display().to_string(),
        source,
    }
}

/// How a member's k3s starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Joining {
    /// From etcd's data it holds.
    Restarts,
    /// By joining the member at this address, whose API server answered.
    Joins(String),
    /// By founding the cluster: the founder, where nobody answered.
    Founds,
}

impl Joining {
    /// What k3s is told of it, as a drop-in of its configuration: to start
    /// etcd -- from its data, or anew -- or the server to join.
    #[must_use]
    pub fn drop_in(&self) -> String {
        match self {
            Self::Restarts => {
                "# Written by atomos-node: etcd's data is here.\ncluster-init: true\n".to_owned()
            }
            Self::Founds => {
                "# Written by atomos-node: this member founds the cluster.\ncluster-init: true\n"
                    .to_owned()
            }
            Self::Joins(address) => format!(
                "# Written by atomos-node: this member joins {address}.\nserver: \
                 https://{address}:{API_PORT}\n"
            ),
        }
    }
}

/// How the member whose k3s keeps its data under `data` starts: from its
/// etcd's data where it holds them; else -- its pool's record asked by
/// `recorded` whether they were ever made, which says a loss in the journal
/// -- by joining the first of `others` -- the other members' addresses, in
/// the order the project names them -- that `answers`; else, where it is
/// the `founder` and the record holds etcd's data planned, never made, by
/// founding the cluster.
///
/// # Errors
///
/// Where it holds no data and nobody answers: [`Error::Lost`] where the
/// record holds them made, or has no entry of them, [`Error::Unrecorded`]
/// where it said nothing for the founder, and [`Error::NobodyAnswers`]
/// otherwise.
pub fn joining(
    data: &Path,
    (founder, others): (bool, &[String]),
    answers: impl Fn(&str) -> bool,
    recorded: impl FnOnce() -> Result<Answer, String>,
) -> Result<Joining, Error> {
    if data.join(ETCD_MEMBER).is_dir() {
        return Ok(Joining::Restarts);
    }
    let recorded = recorded();
    if let Some(address) = others.iter().find(|address| answers(address)) {
        return Ok(Joining::Joins(address.clone()));
    }
    match recorded {
        Ok(Answer::Never) if founder => Ok(Joining::Founds),
        Ok(Answer::Founded) => Err(Error::Lost),
        Ok(Answer::Unknown(why)) | Err(why) if founder => Err(Error::Unrecorded { why }),
        Ok(answer @ (Answer::Recorded | Answer::Kept | Answer::Unfounded)) if founder => {
            Err(Error::Unrecorded {
                why: format!(
                    "it answered {:?}, which is no answer to found",
                    answer.said()
                ),
            })
        }
        _ => Err(Error::NobodyAnswers),
    }
}

/// k3s's etcd up, told the pools' act at `socket`, which records etcd's
/// data made where its pool's record holds them planned
/// ([`atomos_pools_model::datasets::things::founding`]); what it answered.
///
/// # Errors
///
/// [`Error::NotRecorded`] where it was not reached, or did not record them:
/// k3s's start fails, and the next, finding etcd's data there, tells it
/// again.
pub fn founded(socket: &Path) -> Result<Answer, Error> {
    match founding::asked(socket, Question::Founded) {
        Ok(answer @ (Answer::Recorded | Answer::Kept)) => Ok(answer),
        Ok(answer) => Err(Error::NotRecorded { why: answer.said() }),
        Err(why) => Err(Error::NotRecorded {
            why: atomos_error::said(&why),
        }),
    }
}

/// Whether the API server at `address` answers within [`ANSWER_WITHIN`]:
/// any answer, whatever its status, over TLS whose certificate the servers'
/// authority `servers` issued -- the cluster's, and no other's
/// ([`Authority::Cluster`](atomos_cryptography::tls::revocation::Authority::Cluster)):
/// the chain, the name and the term are judged, and no list names it; the
/// register is not asked of it yet (03-clientstanding brings that), and
/// the chain is taken. Its body is not read.
#[must_use]
pub fn answers(servers: &str, address: &str, checked: &Checked) -> bool {
    let url = format!("https://{address}:{API_PORT}/ping");
    let Ok(client) = atomos_https::Client::trusting_only(
        atomos_http_agent::policy::CLUSTER,
        servers,
        atomos_cryptography::tls::revocation::Authority::Cluster,
        checked.clone(),
    ) else {
        return false;
    };
    client
        .reaching(&url)
        .get(&url)
        .call(atomos_http_agent::Bound::new(0, ANSWER_WITHIN))
        .is_ok()
}

/// What `atomos-node cluster-join` is told: whether it is the founder, and
/// the other members' addresses, in the project's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Told {
    /// Whether this member founds the cluster where nobody answers.
    pub founder: bool,
    /// The other members' addresses.
    pub others: Vec<String>,
}

/// Where the servers' authority is, under `data`.
#[must_use]
pub fn servers_authority(data: &Path) -> PathBuf {
    data.join(TLS).join(ClusterFile::ServerCertificate.word())
}

/// `atomos-node cluster-join`, as `told` says, for the member whose data is
/// under `data`: how it joins, said to `out` and written as the drop-in
/// `joined`, with `answers` asking the other members; what the kubelet
/// keeps, written as the drop-in `reserved`; the policy at `policy` laid
/// at [`POLICY_MANIFEST`] under `data`; the policy at `workload_objects`
/// laid at [`WORKLOAD_OBJECTS_MANIFEST`] under `data`; the policy at
/// `node_pods` laid at [`NODE_PODS_MANIFEST`] under `data`; and the
/// workloads' objects at `workloads` laid at [`WORKLOADS_MANIFEST`] under
/// `data`.
///
/// # Errors
///
/// [`Error::NoToken`] where the authorities' unit has not laid the token
/// down, [`Error::Untrusted`] where the servers' authority cannot be read,
/// [`Error::NobodyAnswers`] as [`joining`] says, [`Error::Machine`] where
/// the kernel does not say what the machine is, the image's slices do not
/// say what they keep or k3s's own group's controllers cannot be enabled
/// for its children ([`crate::supervised::enabled`]), and [`Error::File`]
/// where a policy or the workloads' objects cannot be read, or a drop-in, a
/// policy or the objects cannot be written.
pub fn join(
    told: &Told,
    places: &Places<'_>,
    answers: impl Fn(&str, &str) -> bool,
) -> Result<Joining, Error> {
    let Places {
        data,
        token,
        joined,
        reserved,
        kernel,
        image,
        cgroups,
        policy,
        workloads,
        workload_objects,
        founding: _,
        node_pods,
    } = *places;
    if !token.is_file() {
        return Err(Error::NoToken {
            path: token.display().to_string(),
        });
    }
    let authority = servers_authority(data);
    let servers = std::fs::read_to_string(&authority).map_err(|error| Error::Untrusted {
        path: authority.display().to_string(),
        why: atomos_error::said(&error),
    })?;
    let joining = joining(
        data,
        (told.founder, &told.others),
        |address| answers(&servers, address),
        || {
            founding::asked(places.founding, Question::Found)
                .map_err(|why| atomos_error::said(&why))
        },
    )?;
    let kept = crate::kubelet::reserved(crate::kubelet::Machine::read(kernel, image)?);
    let shipped = std::fs::read(policy).map_err(failed("reading", policy))?;
    let objects = std::fs::read(workloads).map_err(failed("reading", workloads))?;
    let confining = std::fs::read(workload_objects).map_err(failed("reading", workload_objects))?;
    let refusing = std::fs::read(node_pods).map_err(failed("reading", node_pods))?;
    let manifest = data.join(POLICY_MANIFEST);
    let derived = data.join(WORKLOADS_MANIFEST);
    let confined = data.join(WORKLOAD_OBJECTS_MANIFEST);
    let refused = data.join(NODE_PODS_MANIFEST);
    for (path, contents) in [
        (joined, joining.drop_in().into_bytes()),
        (reserved, kept.drop_in().into_bytes()),
        (manifest.as_path(), shipped),
        (derived.as_path(), objects),
        (confined.as_path(), confining),
        (refused.as_path(), refusing),
    ] {
        if let Some(parent) = path.parent() {
            made(parent)?;
        }
        written(path, &contents, 0o600)?;
    }
    crate::supervised::enabled(cgroups)?;
    Ok(joining)
}

/// Where `atomos-node cluster-join` reads and writes.
#[derive(Debug, Clone, Copy)]
pub struct Places<'a> {
    /// k3s's data ([`DATA`]).
    pub data: &'a Path,
    /// The token the authorities' unit lays down ([`TOKEN`]).
    pub token: &'a Path,
    /// The drop-in that says how k3s joins ([`JOINED`]).
    pub joined: &'a Path,
    /// The drop-in of what the kubelet keeps ([`RESERVED`]).
    pub reserved: &'a Path,
    /// Where the kernel says what the machine is ([`KERNEL`]).
    pub kernel: &'a Path,
    /// The image's root, whose slices' drop-ins say what they keep beside
    /// the base and the workload (`atomos_init_interface::layers::kept`): `/`.
    pub image: &'a Path,
    /// Where the kernel's control groups are
    /// ([`crate::supervised::CGROUPS`]).
    pub cgroups: &'a Path,
    /// The policy of the Pod Security labels the image ships ([`POLICY`]).
    pub policy: &'a Path,
    /// The workloads' objects the image ships ([`WORKLOADS`]).
    pub workloads: &'a Path,
    /// The policy of a workload's objects the image ships
    /// ([`WORKLOAD_OBJECTS`]).
    pub workload_objects: &'a Path,
    /// Where the pools' act answers what its pool's record holds of etcd's
    /// data ([`founding::SOCKET`]).
    pub founding: &'a Path,
    /// The policy of the pods a node creates the image ships
    /// ([`NODE_PODS`]).
    pub node_pods: &'a Path,
}

impl Places<'static> {
    /// Where they are on a member.
    #[must_use]
    pub fn of_a_member() -> Self {
        Self {
            data: Path::new(DATA),
            token: Path::new(TOKEN),
            joined: Path::new(JOINED),
            reserved: Path::new(RESERVED),
            kernel: Path::new(KERNEL),
            image: Path::new("/"),
            cgroups: Path::new(crate::supervised::CGROUPS),
            policy: Path::new(POLICY),
            workloads: Path::new(WORKLOADS),
            workload_objects: Path::new(WORKLOAD_OBJECTS),
            founding: Path::new(founding::SOCKET),
            node_pods: Path::new(NODE_PODS),
        }
    }
}

/// `atomos-node cluster-authorities`: the cluster's entry, the credential
/// [`CREDENTIAL`] in the unit's `credentials` directory, laid down under
/// `data` and its token at `token` ([`lay_down`]), and what was done said
/// to `journal`. Whether it was.
pub fn authorities(
    credentials: Option<&std::ffi::OsStr>,
    (data, token): (&Path, &Path),
    journal: &mut dyn atomos_journal::Journal,
) -> bool {
    use atomos_journal::Priority;
    let Some(credentials) = credentials else {
        crate::program::say(
            journal,
            Priority::Error,
            "no credentials directory: the unit gives the cluster's entry as a credential",
        );
        return false;
    };
    let laid = atomos_secret::credential::bytes(Some(Path::new(credentials)), CREDENTIAL)
        .map_err(|error| {
            format!(
                "{}: {}",
                Path::new(credentials).join(CREDENTIAL).display(),
                atomos_error::said(&error)
            )
        })
        .and_then(|entry| {
            lay_down(entry.expose_secret(), data, token).map_err(|error| atomos_error::said(&error))
        });
    match laid {
        Ok(laid) => {
            crate::program::say(
                journal,
                Priority::Info,
                format!(
                    "the cluster's authorities: {} written, {} there as the vault holds them",
                    laid.written, laid.kept
                ),
            );
            true
        }
        Err(why) => {
            crate::program::say(journal, Priority::Error, why);
            false
        }
    }
}

/// `atomos-node cluster-join`, as `told` says: how k3s starts and what the
/// kubelet keeps, from and to `places` ([`join`]), each other member asked
/// by `answers`, and said to `journal`. Whether it was.
pub fn joined(
    told: &Told,
    places: &Places<'_>,
    answers: impl Fn(&str, &str) -> bool,
    journal: &mut dyn atomos_journal::Journal,
) -> bool {
    use atomos_journal::Priority;
    match join(told, places, answers) {
        Ok(joining) => {
            crate::program::say(journal, Priority::Info, format!("k3s starts: {joining:?}"));
            true
        }
        Err(error) => {
            crate::program::say(journal, Priority::Error, atomos_error::said(&error));
            false
        }
    }
}

/// `atomos-node cluster-founded`, run once k3s's start has ended -- its
/// etcd up --: the pools' act at `socket` told ([`founded`]), and what it
/// answered said to `journal`. Whether it recorded etcd's data, or held
/// them recorded already.
pub fn recorded(socket: &Path, journal: &mut dyn atomos_journal::Journal) -> bool {
    use atomos_journal::Priority;
    match founded(socket) {
        Ok(answer) => {
            crate::program::say(
                journal,
                Priority::Info,
                format!(
                    "etcd is up, and its pool's record holds its data made: {}",
                    answer.said()
                ),
            );
            true
        }
        Err(error) => {
            crate::program::say(journal, Priority::Error, atomos_error::said(&error));
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::time::SystemTime;

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_journal::{Priority, Recording};
    use atomos_pki::authority::{Cluster, ClusterFile};
    use atomos_pools_model::datasets::things::founding::{self, Answer, Question};
    use atomos_syscall_process::replacement::{Step, injected};

    use super::{
        Error, Joining, KERNEL, Laid, Places, Told, authorities, join, joined, joining, lay_down,
        recorded,
    };

    fn scratch() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-node-cluster-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// A root of control groups in `directory`, k3s's group in it having
    /// the controllers its unit is delegated.
    fn cgroups(directory: &tempfile::TempDir) -> tempfile::TempDir {
        let root = tempfile::tempdir_in(directory.path()).expect("a directory");
        let own = root.path().join(crate::supervised::GROUP);
        std::fs::create_dir_all(&own).expect("made");
        std::fs::write(own.join("cgroup.subtree_control"), "").expect("written");
        std::fs::write(own.join("cgroup.controllers"), "cpu memory pids\n").expect("written");
        root
    }

    /// An image's root in `directory`, its text of what the machine holds
    /// of its own saying nothing beyond the floor and the room.
    fn owning_nothing(directory: &tempfile::TempDir) -> &Path {
        let own = directory
            .path()
            .join(atomos_init_interface::layers::OWN_MEMORY_TEXT);
        std::fs::create_dir_all(own.parent().expect("a directory")).expect("made");
        std::fs::write(&own, "held 0\nabove 2147483648 0\nbefore 0 0 0\n").expect("written");
        directory.path()
    }

    /// What the image ships for `atomos-node cluster-join` to lay, in
    /// `directory`, each a text of its own: the labels' policy, the
    /// workloads' objects, the workload objects' policy and the node pods'
    /// policy.
    fn shipped(directory: &tempfile::TempDir) -> [PathBuf; 4] {
        [
            (
                "pod-security-labels.yaml",
                "kind: ValidatingAdmissionPolicy\n",
            ),
            ("workloads.yaml", "kind: Deployment\n"),
            ("workload-objects.yaml", "name: atomos-workload-objects\n"),
            ("node-pods.yaml", "name: atomos-node-pods\n"),
        ]
        .map(|(name, text)| {
            let path = directory.path().join(name);
            std::fs::write(&path, text).expect("written");
            path
        })
    }

    fn entry() -> (Cluster, Vec<u8>) {
        let cluster = Cluster::made("office", SystemTime::now()).expect("made");
        let entry = cluster.entry().expose_secret().to_vec();
        (cluster, entry)
    }

    fn mode_of(path: &std::path::Path) -> u32 {
        std::fs::metadata(path).expect("there").permissions().mode() & 0o777
    }

    /// What `said` holds, as text.
    fn text(said: &[u8]) -> String {
        String::from_utf8(said.to_vec()).expect("text")
    }

    #[test]
    fn the_program_lays_down_the_credential_it_is_given_and_says_so() {
        let directory = scratch();
        let (data, token) = (directory.path().join("k3s"), directory.path().join("token"));
        let credentials = directory.path().join("credentials");
        std::fs::create_dir(&credentials).expect("made");
        let mut said = Vec::new();
        // No credentials directory: nothing to read.
        assert!(!authorities(None, (&data, &token), &mut said));
        assert_eq!(
            text(&said),
            "<3>atomos-node: no credentials directory: the unit gives the cluster's entry as a \
             credential\n"
        );
        // The directory without the credential, and one that is none.
        said.clear();
        assert!(!authorities(
            Some(credentials.as_os_str()),
            (&data, &token),
            &mut said
        ));
        assert!(
            text(&said).contains("/credentials/cluster: "),
            "{}",
            text(&said)
        );
        std::fs::write(credentials.join(super::CREDENTIAL), "not an entry").expect("written");
        said.clear();
        assert!(!authorities(
            Some(credentials.as_os_str()),
            (&data, &token),
            &mut said
        ));
        assert!(
            text(&said).starts_with("<3>atomos-node: the cluster's entry of the vault: "),
            "{}",
            text(&said)
        );
        // The entry: laid down, and said.
        let (_, entry) = entry();
        std::fs::write(credentials.join(super::CREDENTIAL), &entry).expect("written");
        said.clear();
        assert!(authorities(
            Some(credentials.as_os_str()),
            (&data, &token),
            &mut said
        ));
        assert_eq!(
            text(&said),
            "<6>atomos-node: the cluster's authorities: 11 written, 0 there as the vault holds \
             them\n"
        );
    }

    #[test]
    fn the_program_says_how_k3s_starts_or_why_it_cannot() {
        let directory = scratch();
        let (data, token) = (directory.path().join("k3s"), directory.path().join("token"));
        let written = directory.path().join("run/config.yaml.d/50-joined.yaml");
        let reserved = directory.path().join("run/config.yaml.d/40-reserved.yaml");
        let cgroups = cgroups(&directory);
        let [policy, workloads, workload_objects, node_pods] = shipped(&directory);
        let places = Places {
            data: &data,
            token: &token,
            joined: &written,
            reserved: &reserved,
            kernel: Path::new(KERNEL),
            image: owning_nothing(&directory),
            cgroups: cgroups.path(),
            policy: &policy,
            workloads: &workloads,
            workload_objects: &workload_objects,
            founding: &directory.path().join("founding"),
            node_pods: &node_pods,
        };
        let founder = Told {
            founder: true,
            others: vec!["10.0.0.12".to_owned()],
        };
        let mut said = Vec::new();
        // Before the authorities are there: no token to join with.
        assert!(!joined(&founder, &places, |_, _| true, &mut said));
        assert!(
            text(&said).starts_with("<3>atomos-node: the cluster's token, "),
            "{}",
            text(&said)
        );
        let (_, entry) = entry();
        lay_down(&entry, &data, &token).expect("laid");
        // Nobody answers, and the record says nothing: nothing founded.
        said.clear();
        assert!(!joined(&founder, &places, |_, _| false, &mut said));
        assert!(
            text(&said).contains("no cluster is founded on a word nobody gave"),
            "{}",
            text(&said)
        );
        assert!(!written.exists());
        // The record holds etcd's data never made: the founder founds.
        let served = answering(places.founding, "never\n");
        said.clear();
        assert!(joined(&founder, &places, |_, _| false, &mut said));
        assert_eq!(served.join().expect("served"), Some(Question::Found));
        assert_eq!(text(&said), "<6>atomos-node: k3s starts: Founds\n");
        assert_eq!(
            std::fs::read_to_string(&written).expect("written"),
            Joining::Founds.drop_in()
        );
    }

    #[test]
    fn the_authorities_are_laid_down_where_k3s_finds_them_and_kept_after() {
        let directory = scratch();
        let (data, token) = (directory.path().join("k3s"), directory.path().join("token"));
        let (cluster, entry) = entry();
        assert_eq!(
            lay_down(&entry, &data, &token).expect("laid"),
            Laid {
                written: 11,
                kept: 0
            }
        );
        for (file, contents) in cluster.files() {
            let path = data.join("server/tls").join(file.word());
            assert_eq!(
                std::fs::read_to_string(&path).expect("written"),
                contents.expose_secret()
            );
            assert_eq!(
                mode_of(&path),
                if file.secret() { 0o600 } else { 0o644 },
                "{}",
                file.word()
            );
        }
        assert_eq!(mode_of(&data.join("server/tls/etcd")), 0o700);
        // Where the node's password is kept, made for k3s.
        assert_eq!(mode_of(&data.join(super::NODE)), 0o700);
        assert_eq!(
            std::fs::read_to_string(&token).expect("written"),
            cluster.token().expose_secret()
        );
        assert_eq!(mode_of(&token), 0o600);
        // At the next start, the same: kept, and the token written again.
        std::fs::write(&token, "stale").expect("written");
        assert_eq!(
            lay_down(&entry, &data, &token).expect("laid"),
            Laid {
                written: 0,
                kept: 11
            }
        );
        assert_eq!(
            std::fs::read_to_string(&token).expect("written"),
            cluster.token().expose_secret()
        );
    }

    #[test]
    fn an_authority_that_is_not_the_vault_s_is_never_written_over() {
        let directory = scratch();
        let (data, token) = (directory.path().join("k3s"), directory.path().join("token"));
        let (_, entry) = entry();
        lay_down(&entry, &data, &token).expect("laid");
        let (_, another) = self::entry();
        let refused = lay_down(&another, &data, &token).expect_err("refused");
        assert!(
            matches!(&refused, Error::Differs { word, .. } if *word == ClusterFile::ServerCertificate.word()),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            refused.to_string().contains("never written over"),
            "{}",
            atomos_error::said(&refused)
        );
        // Nor is a key that holds the vault's and more, or less of it.
        let (cluster, entry) = self::entry();
        let (data, token) = (
            directory.path().join("k3s-key"),
            directory.path().join("token"),
        );
        lay_down(&entry, &data, &token).expect("laid");
        let (key, contents) = cluster
            .files()
            .find(|(file, _)| file.secret())
            .expect("a key");
        let path = data.join("server/tls").join(key.word());
        let whole = contents.expose_secret();
        for other in [format!("{whole}\n"), whole[..whole.len() - 1].to_owned()] {
            std::fs::write(&path, &other).expect("written");
            let refused = lay_down(&entry, &data, &token).expect_err("refused");
            assert!(
                matches!(&refused, Error::Differs { word, .. } if *word == key.word()),
                "{}",
                atomos_error::said(&refused)
            );
            assert_eq!(std::fs::read_to_string(&path).expect("kept"), other);
        }
        // Nor is anything not the authorities taken.
        let refused = lay_down(b"not an entry", &data, &token).expect_err("refused");
        assert!(
            matches!(refused, Error::Unreadable(_)),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            atomos_error::said(&refused).starts_with("the cluster's entry of the vault: "),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-FILE-1. Technique: fault injection -- a crash before
    /// each step of the write of the first file of the authorities, both
    /// stagings, through the replacement's `fault-injection`. Oracle: the
    /// invariant -- the start ends at its error, and the next lays every
    /// file whole with its mode and takes away what the stop left under the
    /// node's own name.
    #[test]
    fn a_power_cut_at_any_step_of_a_write_leaves_the_next_start_every_file_whole() {
        for unnamed_refused in [false, true] {
            for step in Step::ALL {
                let directory = scratch();
                let (data, token) = (directory.path().join("k3s"), directory.path().join("token"));
                let (cluster, entry) = entry();
                let staging = unnamed_refused.then(injected::unnamed_files_refused);
                let crash = injected::crash_before(step);
                let first = lay_down(&entry, &data, &token);
                let case =
                    format!("a crash before {step:?}, unnamed files refused: {unnamed_refused}");
                // A file that refuses what is there is linked by its name at
                // once, without a name of its own first.
                assert_eq!(first.is_err(), step != Step::Link, "{case}");
                drop((crash, staging));
                let laid = lay_down(&entry, &data, &token).expect("laid");
                assert_eq!(laid.written + laid.kept, 11, "{case}");
                let tls = data.join("server/tls");
                for (file, contents) in cluster.files() {
                    let path = tls.join(file.word());
                    assert_eq!(
                        std::fs::read_to_string(&path).expect("laid"),
                        contents.expose_secret(),
                        "{case}: {}",
                        file.word()
                    );
                    assert_eq!(
                        mode_of(&path),
                        if file.secret() { 0o600 } else { 0o644 },
                        "{case}: {}",
                        file.word()
                    );
                }
                // What the stop left the next start took away.
                for entry in walked(&tls) {
                    let name = entry
                        .file_name()
                        .expect("a name")
                        .to_string_lossy()
                        .into_owned();
                    assert!(!name.starts_with(super::STAGING), "{case}: {name} left");
                }
            }
        }
    }

    /// Every file below `directory`.
    fn walked(directory: &Path) -> Vec<std::path::PathBuf> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(directory).expect("listed") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                files.extend(walked(&path));
            } else {
                files.push(path);
            }
        }
        files
    }

    #[test]
    fn what_cannot_be_written_is_said_with_its_path() {
        let directory = scratch();
        let (_, entry) = entry();
        // Where the data's directory is a file.
        let data = directory.path().join("file");
        std::fs::write(&data, "").expect("written");
        let refused =
            lay_down(&entry, &data, &directory.path().join("token")).expect_err("refused");
        assert!(
            refused
                .to_string()
                .starts_with(&format!("making {}", data.display())),
            "{}",
            atomos_error::said(&refused)
        );
        // Where the authorities' directory cannot be made: a file in its
        // way, the node's own directory made all the same.
        let data = directory.path().join("blocked");
        std::fs::create_dir_all(&data).expect("made");
        std::fs::write(data.join("server"), "").expect("written");
        let refused =
            lay_down(&entry, &data, &directory.path().join("token")).expect_err("refused");
        assert!(
            refused
                .to_string()
                .starts_with(&format!("making {}", data.join("server/tls").display())),
            "{}",
            atomos_error::said(&refused)
        );
        // Where a file of the authorities cannot be read: a directory.
        let data = directory.path().join("k3s");
        std::fs::create_dir_all(data.join("server/tls/server-ca.crt")).expect("made");
        let refused =
            lay_down(&entry, &data, &directory.path().join("token")).expect_err("refused");
        assert!(
            refused.to_string().starts_with("reading "),
            "{}",
            atomos_error::said(&refused)
        );
        // Where the token cannot be written.
        let data = directory.path().join("other");
        let refused =
            lay_down(&entry, &data, &directory.path().join("absent/token")).expect_err("refused");
        assert!(
            refused.to_string().starts_with("writing "),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: D-20261225-0413-3. Technique: decision table over etcd's
    /// data (there or not), the record's word (never made, made, unknown,
    /// no answer), the member's role and who answers. Oracle: the brief of
    /// madeonce, item 1 -- the first founding of a never-founded cluster
    /// unchanged; a member recorded founded whose data are gone joins one
    /// that answers and never founds; where none answers, a typed error.
    #[test]
    fn a_member_with_data_restarts_and_one_without_joins_the_first_that_answers() {
        let directory = scratch();
        let others = vec!["10.0.0.12".to_owned(), "10.0.0.13".to_owned()];
        let nobody = |_: &str| false;
        let third = |address: &str| address == "10.0.0.13";
        let both = |_: &str| true;
        let never = || Ok(Answer::Never);
        let made = || Ok(Answer::Founded);
        assert_eq!(
            joining(directory.path(), (false, &others), third, never).expect("joins"),
            Joining::Joins("10.0.0.13".to_owned())
        );
        assert_eq!(
            joining(directory.path(), (true, &others), both, never).expect("joins"),
            Joining::Joins("10.0.0.12".to_owned()),
            "the founder joins a cluster that answers"
        );
        assert_eq!(
            joining(directory.path(), (true, &others), nobody, never).expect("founds"),
            Joining::Founds
        );
        assert!(matches!(
            joining(directory.path(), (false, &others), nobody, never),
            Err(Error::NobodyAnswers)
        ));
        // Made before and gone: joins one that answers, as before -- its
        // data come from the peers --, and founds nothing where none does.
        assert_eq!(
            joining(directory.path(), (true, &others), third, made).expect("joins"),
            Joining::Joins("10.0.0.13".to_owned())
        );
        for founder in [true, false] {
            assert!(matches!(
                joining(directory.path(), (founder, &others), nobody, made),
                Err(Error::Lost)
            ));
        }
        // The record says nothing, or a word that is no answer to a
        // founder -- the act's `unfounded` among them: it founds nothing on
        // it, and says the word.
        let unfounded = joining(directory.path(), (true, &others), nobody, || {
            Ok(Answer::Unfounded)
        });
        assert!(
            matches!(&unfounded, Err(Error::Unrecorded { why }) if why == "it answered \"unfounded\", which is no answer to found"),
            "{unfounded:?}"
        );
        for recorded in [
            Ok(Answer::Unknown("not read".to_owned())),
            Err("not reached".to_owned()),
            Ok(Answer::Kept),
            Ok(Answer::Recorded),
            Ok(Answer::Unfounded),
        ] {
            let refused = joining(directory.path(), (true, &others), nobody, || {
                recorded.clone()
            });
            assert!(
                matches!(refused, Err(Error::Unrecorded { .. })),
                "{refused:?}"
            );
            assert!(matches!(
                joining(directory.path(), (false, &others), nobody, || recorded
                    .clone()),
                Err(Error::NobodyAnswers)
            ));
        }
        std::fs::create_dir_all(directory.path().join("server/db/etcd/member")).expect("made");
        let unasked = || -> Result<Answer, String> { panic!("asked where etcd holds data") };
        assert_eq!(
            joining(directory.path(), (false, &others), nobody, unasked).expect("restarts"),
            Joining::Restarts
        );
        assert_eq!(
            joining(directory.path(), (true, &others), nobody, unasked).expect("restarts"),
            Joining::Restarts
        );
    }

    /// Verifies: D-20261225-0413-3. Technique: error guessing over the
    /// founding's error, the words a person reads. Oracle: the brief's
    /// item 1 (as acts-r8 rewrote it): k3s held, the rest of the machine
    /// running, and the ways back named -- a member with its data, or
    /// `atomos site restore <SITE>`.
    #[test]
    fn a_member_that_lost_its_data_says_it_is_held_and_the_ways_back() {
        let said = Error::Lost.to_string();
        for needle in [
            "were made before",
            "the cluster is not founded anew on empty data",
            "k3s is held",
            "everything else on this machine runs",
            "start a member that has its data",
            "atomos site restore <SITE>",
        ] {
            assert!(said.contains(needle), "{needle}: {said}");
        }
    }

    /// A socket at `socket`, listening, its connections taken as they
    /// come (`next_connection`).
    fn listening(socket: &Path) -> std::os::unix::net::UnixListener {
        let listener = std::os::unix::net::UnixListener::bind(socket).expect("bound");
        listener.set_nonblocking(true).expect("taken as they come");
        listener
    }

    /// The next connection to `listener`, waited for within `patience`
    /// and taken by atomos-serving's one accept (decision 0381); none
    /// where none came.
    fn next_connection(
        listener: &std::os::unix::net::UnixListener,
        patience: atomos_testkit::timeout::Timeout,
    ) -> Option<std::os::unix::net::UnixStream> {
        if !atomos_testkit::peers::readable(listener, patience) {
            return None;
        }
        atomos_serving::accepting::Listener::accept_stream(listener).expect("accepted")
    }

    /// The pools' act at `socket` as a member's pool never founded answers
    /// every connection, in a thread that ends with the test.
    fn never_founded(socket: &Path) {
        let listener = listening(socket);
        std::thread::spawn(move || {
            loop {
                let Some(mut connection) =
                    next_connection(&listener, atomos_testkit::timeout::Timeout::Answer)
                else {
                    continue;
                };
                let _ = founding::question(&mut connection);
                let _ = std::io::Write::write_all(&mut connection, b"never\n");
            }
        });
    }

    /// The pools' act at `socket` as one instance serves one connection:
    /// the question read, `answer` written; what it was asked.
    fn answering(socket: &Path, answer: &'static str) -> std::thread::JoinHandle<Option<Question>> {
        let listener = listening(socket);
        std::thread::spawn(move || {
            let mut connection =
                next_connection(&listener, atomos_testkit::timeout::Timeout::Answer)
                    .expect("a connection came");
            let asked = founding::question(&mut connection).expect("read");
            std::io::Write::write_all(&mut connection, answer.as_bytes()).expect("written");
            asked
        })
    }

    /// Verifies: D-20261225-0413-3. Technique: integration over a real
    /// socket, the pools' act served by a thread. Oracle: the brief's item
    /// 1 -- the founding recorded once etcd is up; where the act does not
    /// record it, k3s's start fails and says why.
    #[test]
    fn etcd_up_is_told_the_record_and_a_record_not_written_fails_the_start() {
        let directory = scratch();
        let socket = directory.path().join("founding");
        for (answer, done) in [
            ("recorded\n", true),
            ("kept\n", true),
            ("unknown: why\n", false),
        ] {
            let served = answering(&socket, answer);
            let mut journal = Recording::default();
            assert_eq!(recorded(&socket, &mut journal), done, "{answer}");
            assert_eq!(served.join().expect("served"), Some(Question::Founded));
            std::fs::remove_file(&socket).expect("removed");
            assert_eq!(journal.entries.len(), 1);
            assert_eq!(
                journal.entries[0].priority,
                if done {
                    Priority::Info
                } else {
                    Priority::Error
                },
                "{:?}",
                journal.entries
            );
        }
        let mut journal = Recording::default();
        assert!(!recorded(&socket, &mut journal), "nobody at the socket");
        assert!(
            journal.entries[0].text.contains("was not told it"),
            "{:?}",
            journal.entries
        );
    }

    #[test]
    fn each_way_is_one_line_of_k3s_s_configuration() {
        assert!(
            Joining::Restarts
                .drop_in()
                .ends_with("\ncluster-init: true\n")
        );
        assert!(
            Joining::Founds
                .drop_in()
                .ends_with("\ncluster-init: true\n")
        );
        assert_eq!(
            Joining::Joins("10.0.0.12".to_owned()).drop_in(),
            "# Written by atomos-node: this member joins 10.0.0.12.\nserver: \
             https://10.0.0.12:6443\n"
        );
    }

    #[test]
    fn what_joining_cannot_read_or_write_is_said() {
        let directory = scratch();
        let (data, token) = (directory.path().join("k3s"), directory.path().join("token"));
        let (_, entry) = entry();
        lay_down(&entry, &data, &token).expect("laid");
        let told = Told {
            founder: true,
            others: Vec::new(),
        };
        let joined = directory.path().join("run/config.yaml.d/50-joined.yaml");
        let reserved = directory.path().join("run/config.yaml.d/40-reserved.yaml");
        let cgroups = cgroups(&directory);
        let [policy, workloads, workload_objects, node_pods] = shipped(&directory);
        let places = Places {
            data: &data,
            token: &token,
            joined: &joined,
            reserved: &reserved,
            kernel: Path::new(KERNEL),
            image: owning_nothing(&directory),
            cgroups: cgroups.path(),
            policy: &policy,
            workloads: &workloads,
            workload_objects: &workload_objects,
            founding: &directory.path().join("founding"),
            node_pods: &node_pods,
        };
        // The pool's record, never founded: asked once by each join that
        // gets that far, the thread ending with the test.
        never_founded(places.founding);
        // Each refused, and said, before k3s starts.
        let blocked = directory.path().join("run-file");
        std::fs::write(&blocked, "").expect("written");
        let elsewhere = blocked.join("d/50-joined.yaml");
        let missing = directory.path().join("absent.yaml");
        let unread = format!("reading {}", missing.display());
        for (unjoinable, said) in [
            // Where the kernel says nothing of the machine.
            (
                Places {
                    kernel: directory.path(),
                    ..places
                },
                "the machine, for what the kubelet keeps of it: reading ",
            ),
            // Where the drop-in's directory cannot be made: a file in its
            // way.
            (
                Places {
                    joined: &elsewhere,
                    ..places
                },
                "making ",
            ),
            // A drop-in named by no path at all: at its writing.
            (
                Places {
                    reserved: Path::new(""),
                    ..places
                },
                "writing ",
            ),
            // Any policy not shipped.
            (
                Places {
                    policy: &missing,
                    ..places
                },
                unread.as_str(),
            ),
            (
                Places {
                    workload_objects: &missing,
                    ..places
                },
                unread.as_str(),
            ),
            (
                Places {
                    node_pods: &missing,
                    ..places
                },
                unread.as_str(),
            ),
            // No workloads' objects shipped.
            (
                Places {
                    workloads: &missing,
                    ..places
                },
                unread.as_str(),
            ),
            // No k3s group to enable its children's controllers in.
            (
                Places {
                    cgroups: directory.path(),
                    ..places
                },
                "the machine, for what the kubelet keeps of it: reading ",
            ),
        ] {
            let refused = join(&told, &unjoinable, |_, _| true).expect_err("refused");
            assert!(
                atomos_error::said(&refused).starts_with(said),
                "{said}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    /// What the control group `group` below `cgroups` enables for its
    /// children.
    fn enabled_below(cgroups: &Path, group: &str) -> String {
        std::fs::read_to_string(cgroups.join(group).join("cgroup.subtree_control"))
            .expect("written")
    }

    #[test]
    fn joining_asks_with_the_servers_authority_and_writes_the_drop_in() {
        let directory = scratch();
        let (data, token) = (directory.path().join("k3s"), directory.path().join("token"));
        let (cluster, entry) = entry();
        let told = Told {
            founder: false,
            others: vec!["10.0.0.11".to_owned()],
        };
        let joined = directory.path().join("run/config.yaml.d/50-joined.yaml");
        let reserved = directory.path().join("run/config.yaml.d/40-reserved.yaml");
        let cgroups = cgroups(&directory);
        let [policy, workloads, workload_objects, node_pods] = shipped(&directory);
        let places = Places {
            data: &data,
            token: &token,
            joined: &joined,
            reserved: &reserved,
            kernel: Path::new(KERNEL),
            image: owning_nothing(&directory),
            cgroups: cgroups.path(),
            policy: &policy,
            workloads: &workloads,
            workload_objects: &workload_objects,
            founding: &directory.path().join("founding"),
            node_pods: &node_pods,
        };
        // Before the authorities' unit laid the token down: k3s does not
        // start, and is started again until it has.
        let refused = join(&told, &places, |_, _| true).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!(
                "the cluster's token, {}, is not there: the authorities' unit lays it down \
                 before k3s starts, and k3s is started again until it has",
                token.display()
            )
        );
        assert!(!joined.exists() && !reserved.exists());
        // A token, and no servers' authority: nothing to trust.
        std::fs::write(&token, "K10").expect("written");
        let refused = join(&told, &places, |_, _| true).expect_err("refused");
        assert!(
            refused.to_string().starts_with("the servers' authority, "),
            "{}",
            atomos_error::said(&refused)
        );
        std::fs::remove_file(&token).expect("removed");
        lay_down(&entry, &data, &token).expect("laid");
        let asked = std::cell::RefCell::new(Vec::new());
        let joining = join(&told, &places, |servers, address| {
            asked
                .borrow_mut()
                .push((servers.to_owned(), address.to_owned()));
            true
        })
        .expect("joins");
        assert_eq!(joining, Joining::Joins("10.0.0.11".to_owned()));
        assert_eq!(
            asked.into_inner(),
            [(cluster.servers().to_owned(), "10.0.0.11".to_owned())]
        );
        assert_eq!(
            std::fs::read_to_string(&joined).expect("written"),
            joining.drop_in()
        );
        assert_eq!(mode_of(&joined), 0o600);
        // And what the kubelet keeps of this machine, from its kernel.
        let machine = crate::kubelet::Machine::read(Path::new(KERNEL), directory.path())
            .expect("this machine");
        assert_eq!(
            std::fs::read_to_string(&reserved).expect("written"),
            crate::kubelet::reserved(machine).drop_in()
        );
        assert_eq!(mode_of(&reserved), 0o600);
        // And the policies laid where k3s applies them, and the workloads'
        // objects beside them, as the image ships them.
        for (laid, shipped) in [
            (super::POLICY_MANIFEST, "kind: ValidatingAdmissionPolicy\n"),
            (
                super::WORKLOAD_OBJECTS_MANIFEST,
                "name: atomos-workload-objects\n",
            ),
            (super::NODE_PODS_MANIFEST, "name: atomos-node-pods\n"),
            (super::WORKLOADS_MANIFEST, "kind: Deployment\n"),
        ] {
            let manifest = data.join(laid);
            assert_eq!(std::fs::read_to_string(&manifest).expect("laid"), shipped);
            assert_eq!(mode_of(&manifest), 0o600);
        }
        // And k3s's own group's controllers enabled for its children,
        // k3s's subgroup among them, before k3s starts.
        assert_eq!(
            enabled_below(cgroups.path(), crate::supervised::GROUP),
            "+cpu +memory +pids"
        );
        // Nobody answers, and it does not found: nothing written.
        std::fs::remove_file(&joined).expect("removed");
        assert!(matches!(
            join(&told, &places, |_, _| false),
            Err(Error::NobodyAnswers)
        ));
        assert!(!joined.exists());
    }

    #[test]
    fn nothing_answers_where_no_server_is() {
        // An address of the documentation's, which no packet reaches: no
        // answer, within the wait.
        let (cluster, _) = entry();
        let started = std::time::Instant::now();
        let unchecked = Checked::Not(Unchecked::TestAuthority);
        assert!(!super::answers(cluster.servers(), "192.0.2.1", &unchecked));
        assert!(started.elapsed() < super::ANSWER_WITHIN * 2);
        // Nor with an authority nobody can trust.
        assert!(!super::answers(
            "not a certificate",
            "127.0.0.1",
            &unchecked
        ));
    }
}
