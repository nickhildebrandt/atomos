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
//!   drop-ins ([`JOINED`]); and the policy the image ships that holds every
//!   namespace's Pod Security labels to the restricted standard
//!   ([`POLICY`]) is laid among the manifests k3s applies at its start,
//!   on k3s's dataset, which the image cannot reach. Run in k3s's own
//!   unit, which reaches the network and holds no credential.
//!
//! What is left: a founder whose data was lost while every other member is
//! down founds a cluster anew, beside the one the others still hold -- a
//! double fault, said in the decision, which a member answering whether it
//! holds data at all (the cluster-secrets design, §4.9) would close.

use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_vault::authority::{Cluster, ClusterFile};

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

/// The holder of guard Leases' certificate and key (decision 0127), as the
/// authorities' unit issues them at its start and the holder's unit is
/// given them: root's alone, in memory.
pub const HOLDER_CLIENT: &str = "/run/atomos-k3s/holder.pem";

/// The environment variable the authorities' unit is told the member's
/// name in: the node's name, which the holder's certificate is issued for.
/// Never an argument: a node may be called `node1`, which a check of the
/// image's commands reads as an interpreter's name.
pub const MEMBER: &str = "ATOMOS_MEMBER";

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

/// The policies the image ships for the guard Leases of the volumes atomos
/// replicates (decision 0127): what may write one, its generation token,
/// and who holds one -- the roles of the holders of guard Leases, and the
/// admission policies a write of one is held to.
pub const GUARD_POLICY: &str = "/etc/rancher/k3s/guard-leases.yaml";

/// Below [`DATA`], where the guard Leases' policies are laid for k3s to
/// apply at its start, beside [`POLICY_MANIFEST`].
pub const GUARD_MANIFEST: &str = "server/manifests/atomos-guard-leases.yaml";

/// The credential the keyring gives the authorities' unit: the cluster's
/// entry of the project's vault.
pub const CREDENTIAL: &str = "cluster";

/// The port k3s's API server and supervisor answer on.
pub const API_PORT: u16 = 6443;

/// How long a member is waited for to answer: a handshake on the site's
/// network takes milliseconds, and one that has not answered in this is
/// not taken to be there.
pub const ANSWER_WITHIN: Duration = Duration::from_secs(3);

/// What could not be done.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The credential is not the cluster's authorities.
    #[error("the cluster's entry of the vault")]
    Unreadable(#[from] atomos_vault::authority::Error),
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
        source: std::io::Error,
    },
    /// No member answers, and this one does not found the cluster.
    #[error(
        "etcd holds no data here, no other member's API server answers, and the cluster is \
         founded by its founder alone: started again until one answers"
    )]
    NobodyAnswers,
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
    for (file, contents) in cluster.files() {
        let path = tls.join(file.word());
        // Each file is below the directory, [`ClusterFile::word`]'s path.
        made(path.parent().unwrap_or(&tls))?;
        let contents = contents.expose_secret().as_bytes();
        match std::fs::read(&path) {
            Ok(held) if held == contents => laid.kept += 1,
            Ok(_) => {
                return Err(Error::Differs {
                    path: path.display().to_string(),
                    word: file.word(),
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                durably(&path, contents, mode(file))?;
                laid.written += 1;
            }
            Err(error) => return Err(failed("reading", &path)(error)),
        }
    }
    written(token, cluster.token().expose_secret().as_bytes(), 0o600)?;
    Ok(laid)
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

/// `contents` laid at `path` with `mode` durably, and never over a file
/// there: written whole beside it as [`BESIDE`] and synced, then linked
/// into place -- link(2) refuses a name that is taken -- and the directory
/// synced. A loss of power leaves either no file or the whole one, never
/// one cut short, which [`lay_down`] would take for another cluster's at
/// every start after.
fn durably(path: &Path, contents: &[u8], mode: u32) -> Result<(), Error> {
    let mut beside = path.as_os_str().to_owned();
    beside.push(BESIDE);
    let beside = PathBuf::from(beside);
    // One a start that lost its power left is taken away first: a new
    // file is made with `mode`, where one there would keep its own.
    match std::fs::remove_file(&beside) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    }
    .and_then(|()| {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&beside)
    })
    .and_then(|mut file| {
        file.write_all(contents)?;
        file.sync_all()
    })
    .and_then(|()| std::fs::hard_link(&beside, path))
    .and_then(|()| std::fs::remove_file(&beside))
    .and_then(|()| {
        path.parent().map_or(Ok(()), |directory| {
            std::fs::File::open(directory)?.sync_all()
        })
    })
    .map_err(failed("writing", path))
}

/// What a file of the authorities is written as beside its place, before
/// it is linked there.
const BESIDE: &str = ".new";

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
/// etcd's data where it holds them; else by joining the first of `others`
/// -- the other members' addresses, in the order the project names them --
/// that `answers`; else, where it is the `founder`, by founding the
/// cluster.
///
/// # Errors
///
/// [`Error::NobodyAnswers`] where it holds no data, nobody answers and it
/// is not the founder.
pub fn joining(
    data: &Path,
    founder: bool,
    others: &[String],
    answers: impl Fn(&str) -> bool,
) -> Result<Joining, Error> {
    if data.join(ETCD_MEMBER).is_dir() {
        return Ok(Joining::Restarts);
    }
    if let Some(address) = others.iter().find(|address| answers(address)) {
        return Ok(Joining::Joins(address.clone()));
    }
    if founder {
        return Ok(Joining::Founds);
    }
    Err(Error::NobodyAnswers)
}

/// Whether the API server at `address` answers within [`ANSWER_WITHIN`]:
/// any answer over TLS whose certificate the servers' authority `servers`
/// issued -- the cluster's, and no other's.
#[must_use]
pub fn answers(servers: &str, address: &str) -> bool {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(ANSWER_WITHIN))
        .http_status_as_error(false);
    let Ok(agent) = atomos_https::agent_trusting_only(config, servers) else {
        return false;
    };
    agent
        .get(&format!("https://{address}:{API_PORT}/ping"))
        .call()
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

/// The words after `cluster-join`: `founder` or `member`, then each other
/// member's IPv4 address. None for anything else.
#[must_use]
pub fn told(words: &[String]) -> Option<Told> {
    let (first, others) = words.split_first()?;
    let founder = match first.as_str() {
        "founder" => true,
        "member" => false,
        _ => return None,
    };
    others
        .iter()
        .all(|address| address.parse::<std::net::Ipv4Addr>().is_ok())
        .then(|| Told {
            founder,
            others: others.to_vec(),
        })
}

/// Where the servers' authority is, under `data`.
#[must_use]
pub fn servers_authority(data: &Path) -> PathBuf {
    data.join(TLS).join(ClusterFile::ServerCertificate.word())
}

/// `atomos-node cluster-join`, as `told` says, for the member whose data is
/// under `data`: how it joins, said to `out` and written as the drop-in
/// `joined`, with `answers` asking the other members; what the kubelet
/// keeps, written as the drop-in `reserved`; and the policy at `policy`
/// laid at [`POLICY_MANIFEST`] under `data`, the guard Leases' at `guards`
/// at [`GUARD_MANIFEST`].
///
/// # Errors
///
/// [`Error::NoToken`] where the authorities' unit has not laid the token
/// down, [`Error::Untrusted`] where the servers' authority cannot be read,
/// [`Error::NobodyAnswers`] as [`joining`] says, [`Error::Machine`] where
/// the kernel does not say what the machine is or the kubelet's
/// controllers cannot be enabled for it ([`crate::kubelet::delegated`]),
/// and [`Error::File`] where the policy cannot be read or a drop-in or the
/// policy cannot be written.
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
        cgroups,
        policy,
        guards,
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
    let joining = joining(data, told.founder, &told.others, |address| {
        answers(&servers, address)
    })?;
    let kept = crate::kubelet::reserved(crate::kubelet::Machine::read(kernel)?);
    let shipped = std::fs::read(policy).map_err(failed("reading", policy))?;
    let guarding = std::fs::read(guards).map_err(failed("reading", guards))?;
    let manifest = data.join(POLICY_MANIFEST);
    let guard_manifest = data.join(GUARD_MANIFEST);
    for (path, contents) in [
        (joined, joining.drop_in().into_bytes()),
        (reserved, kept.drop_in().into_bytes()),
        (manifest.as_path(), shipped),
        (guard_manifest.as_path(), guarding),
    ] {
        if let Some(parent) = path.parent() {
            made(parent)?;
        }
        written(path, &contents, 0o600)?;
    }
    crate::kubelet::delegated(cgroups)?;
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
    /// Where the kernel's control groups are
    /// ([`crate::kubelet::CGROUPS`]).
    pub cgroups: &'a Path,
    /// The policy the image ships ([`POLICY`]).
    pub policy: &'a Path,
    /// The guard Leases' policies the image ships ([`GUARD_POLICY`]).
    pub guards: &'a Path,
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
            cgroups: Path::new(crate::kubelet::CGROUPS),
            policy: Path::new(POLICY),
            guards: Path::new(GUARD_POLICY),
        }
    }
}

/// `atomos-node cluster-authorities`, told the member's name ([`MEMBER`]):
/// the cluster's entry, the
/// credential [`CREDENTIAL`] in the unit's `credentials` directory, laid
/// down under `data` and its token at `token` ([`lay_down`]); the
/// certificate of the holder of guard Leases on `machine` issued of it
/// and written to `holder`, root's alone ([`atomos_holder::guard::USER`]);
/// and what was done said to `journal`. Whether it was.
pub fn authorities(
    credentials: Option<&std::ffi::OsStr>,
    (data, token, holder): (&Path, &Path, &Path),
    machine: &str,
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
            let laid = lay_down(entry.expose_secret(), data, token).map_err(said())?;
            let issued = Cluster::read(entry.expose_secret())
                .and_then(|cluster| {
                    cluster.user(
                        &format!("{}{machine}", atomos_holder::guard::USER),
                        std::time::SystemTime::now(),
                    )
                })
                .map_err(said())?;
            written(holder, issued.expose_secret().as_bytes(), 0o600).map_err(said())?;
            Ok(laid)
        });
    match laid {
        Ok(laid) => {
            crate::program::say(
                journal,
                Priority::Info,
                format!(
                    "the cluster's authorities: {} written, {} there as the vault holds them; \
                     the holder's certificate issued",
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

/// What makes of an error the line said of it: made before the call
/// whose error it maps, on that call's line.
fn said<E: std::error::Error>() -> impl FnOnce(E) -> String {
    |error| atomos_error::said(&error)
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

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    use std::time::SystemTime;

    use atomos_vault::authority::{Cluster, ClusterFile};

    use super::{
        Error, Joining, KERNEL, Laid, Places, Told, authorities, join, joined, joining, lay_down,
        told,
    };

    fn scratch() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-node-cluster-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// A root of control groups in `directory`, its kernel having the
    /// kubelet's controllers, and the workload's slice in it.
    fn cgroups(directory: &tempfile::TempDir) -> tempfile::TempDir {
        let root = tempfile::tempdir_in(directory.path()).expect("a directory");
        let slice = root.path().join(crate::kubelet::SLICE);
        std::fs::create_dir(&slice).expect("made");
        for group in [root.path(), slice.as_path()] {
            std::fs::write(group.join("cgroup.subtree_control"), "").expect("written");
        }
        std::fs::write(
            root.path().join("cgroup.controllers"),
            "cpuset cpu io memory hugetlb pids\n",
        )
        .expect("written");
        root
    }

    fn entry() -> (Cluster, Vec<u8>) {
        let cluster = Cluster::made("office", SystemTime::now()).expect("made");
        let entry = cluster.entry().expose_secret().clone();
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
        let holder = directory.path().join("holder.pem");
        assert!(!authorities(
            None,
            (&data, &token, &holder),
            "alpha",
            &mut said
        ));
        assert_eq!(
            text(&said),
            "<3>atomos-node: no credentials directory: the unit gives the cluster's entry as a \
             credential\n"
        );
        // The directory without the credential, and one that is none.
        said.clear();
        assert!(!authorities(
            Some(credentials.as_os_str()),
            (&data, &token, &holder),
            "alpha",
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
            (&data, &token, &holder),
            "alpha",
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
            (&data, &token, &holder),
            "alpha",
            &mut said
        ));
        assert_eq!(
            text(&said),
            "<6>atomos-node: the cluster's authorities: 11 written, 0 there as the vault holds \
             them; the holder's certificate issued\n"
        );
        // The holder's certificate, named for the member, and its key:
        // root's alone.
        assert_eq!(mode_of(&holder), 0o600);
        let pem = std::fs::read(&holder).expect("written");
        let certificate =
            atomos_cryptography::certificate::Certificate::read_pem(&pem).expect("a certificate");
        assert_eq!(
            certificate.subject_common_name().as_deref(),
            Some("atomos:holder:alpha")
        );
        // Where it cannot be written: said, and a failure.
        said.clear();
        assert!(!authorities(
            Some(credentials.as_os_str()),
            (&data, &token, &directory.path().join("none/holder.pem")),
            "alpha",
            &mut said
        ));
        assert!(
            text(&said).starts_with("<3>atomos-node: writing "),
            "{}",
            text(&said)
        );
    }

    #[test]
    fn the_program_says_how_k3s_starts_or_why_it_cannot() {
        let directory = scratch();
        let (data, token) = (directory.path().join("k3s"), directory.path().join("token"));
        let written = directory.path().join("run/config.yaml.d/50-joined.yaml");
        let reserved = directory.path().join("run/config.yaml.d/40-reserved.yaml");
        let cgroups = cgroups(&directory);
        let policy = directory.path().join("pod-security-labels.yaml");
        std::fs::write(&policy, "kind: ValidatingAdmissionPolicy\n").expect("written");
        let guards = directory.path().join("guard-leases.yaml");
        std::fs::write(&guards, "kind: ClusterRole\n").expect("written");
        let places = Places {
            data: &data,
            token: &token,
            joined: &written,
            reserved: &reserved,
            kernel: Path::new(KERNEL),
            cgroups: cgroups.path(),
            policy: &policy,
            guards: &guards,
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
        said.clear();
        assert!(joined(&founder, &places, |_, _| false, &mut said));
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

    #[test]
    fn a_file_cut_short_by_a_lost_power_is_laid_whole_and_nothing_is_left_beside() {
        let directory = scratch();
        let (data, token) = (directory.path().join("k3s"), directory.path().join("token"));
        let (cluster, entry) = entry();
        // What a start that lost its power while writing left: a key cut
        // short beside its place, never in it.
        let tls = data.join("server/tls");
        std::fs::create_dir_all(&tls).expect("made");
        // Readable, as a file there keeps its mode: the key laid is root's
        // alone all the same.
        std::fs::write(tls.join("server-ca.key.new"), "-----BEGIN").expect("written");
        std::fs::set_permissions(
            tls.join("server-ca.key.new"),
            std::fs::Permissions::from_mode(0o644),
        )
        .expect("readable");
        assert_eq!(
            lay_down(&entry, &data, &token).expect("laid"),
            Laid {
                written: 11,
                kept: 0
            }
        );
        for (file, contents) in cluster.files() {
            let path = tls.join(file.word());
            assert_eq!(
                std::fs::read_to_string(&path).expect("laid"),
                contents.expose_secret(),
                "{}",
                file.word()
            );
            assert_eq!(
                mode_of(&path),
                if file.secret() { 0o600 } else { 0o644 },
                "{}",
                file.word()
            );
            let mut beside = path.into_os_string();
            beside.push(".new");
            assert!(!std::path::Path::new(&beside).exists(), "{beside:?}");
        }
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

    #[test]
    fn a_member_with_data_restarts_and_one_without_joins_the_first_that_answers() {
        let directory = scratch();
        let others = vec!["10.0.0.12".to_owned(), "10.0.0.13".to_owned()];
        let nobody = |_: &str| false;
        let third = |address: &str| address == "10.0.0.13";
        let both = |_: &str| true;
        assert_eq!(
            joining(directory.path(), false, &others, third).expect("joins"),
            Joining::Joins("10.0.0.13".to_owned())
        );
        assert_eq!(
            joining(directory.path(), true, &others, both).expect("joins"),
            Joining::Joins("10.0.0.12".to_owned()),
            "the founder joins a cluster that answers"
        );
        assert_eq!(
            joining(directory.path(), true, &others, nobody).expect("founds"),
            Joining::Founds
        );
        assert!(matches!(
            joining(directory.path(), false, &others, nobody),
            Err(Error::NobodyAnswers)
        ));
        std::fs::create_dir_all(directory.path().join("server/db/etcd/member")).expect("made");
        assert_eq!(
            joining(directory.path(), false, &others, nobody).expect("restarts"),
            Joining::Restarts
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
    fn the_words_are_founder_or_member_and_addresses() {
        let words =
            |text: &str| -> Vec<String> { text.split_whitespace().map(str::to_owned).collect() };
        assert_eq!(
            told(&words("founder 10.0.0.12 10.0.0.13")),
            Some(Told {
                founder: true,
                others: words("10.0.0.12 10.0.0.13")
            })
        );
        assert_eq!(
            told(&words("member")),
            Some(Told {
                founder: false,
                others: Vec::new()
            })
        );
        for refused in ["", "voter 10.0.0.1", "member node2", "founder 10.0.0.1 ::1"] {
            assert_eq!(told(&words(refused)), None, "{refused:?}");
        }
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
        let policy = directory.path().join("pod-security-labels.yaml");
        std::fs::write(&policy, "kind: ValidatingAdmissionPolicy\n").expect("written");
        let guards = directory.path().join("guard-leases.yaml");
        std::fs::write(&guards, "kind: ClusterRole\n").expect("written");
        let places = Places {
            data: &data,
            token: &token,
            joined: &joined,
            reserved: &reserved,
            kernel: Path::new(KERNEL),
            cgroups: cgroups.path(),
            policy: &policy,
            guards: &guards,
        };
        // Where the kernel says nothing of the machine: refused, said.
        let refused = join(
            &told,
            &Places {
                kernel: directory.path(),
                ..places
            },
            |_, _| true,
        )
        .expect_err("refused");
        assert!(
            atomos_error::said(&refused).starts_with(
                "the machine, for what the kubelet keeps \
                                                        of it: reading "
            ),
            "{}",
            atomos_error::said(&refused)
        );
        // Where the drop-in's directory cannot be made: a file in its way.
        let blocked = directory.path().join("run-file");
        std::fs::write(&blocked, "").expect("written");
        let elsewhere = blocked.join("d/50-joined.yaml");
        let refused = join(
            &told,
            &Places {
                joined: &elsewhere,
                ..places
            },
            |_, _| true,
        )
        .expect_err("refused");
        assert!(
            refused.to_string().starts_with("making "),
            "{}",
            atomos_error::said(&refused)
        );
        // A drop-in named by no path at all: refused at its writing.
        let refused = join(
            &told,
            &Places {
                reserved: Path::new(""),
                ..places
            },
            |_, _| true,
        )
        .expect_err("refused");
        assert!(
            refused.to_string().starts_with("writing "),
            "{}",
            atomos_error::said(&refused)
        );
        // No workload's slice to enable the kubelet's controllers in:
        // refused, said, before k3s starts.
        let refused = join(
            &told,
            &Places {
                cgroups: directory.path(),
                ..places
            },
            |_, _| true,
        )
        .expect_err("refused");
        assert!(
            atomos_error::said(&refused)
                .starts_with("the machine, for what the kubelet keeps of it: reading "),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn a_policy_the_image_does_not_ship_is_said_before_k3s_starts() {
        let directory = scratch();
        let (data, token) = (directory.path().join("k3s"), directory.path().join("token"));
        let (_, entry) = entry();
        lay_down(&entry, &data, &token).expect("laid");
        let told = Told {
            founder: true,
            others: Vec::new(),
        };
        let (joined, reserved) = (
            directory.path().join("run/config.yaml.d/50-joined.yaml"),
            directory.path().join("run/config.yaml.d/40-reserved.yaml"),
        );
        let cgroups = cgroups(&directory);
        let policy = directory.path().join("pod-security-labels.yaml");
        std::fs::write(&policy, "kind: ValidatingAdmissionPolicy\n").expect("written");
        let guards = directory.path().join("guard-leases.yaml");
        std::fs::write(&guards, "kind: ClusterRole\n").expect("written");
        let places = Places {
            data: &data,
            token: &token,
            joined: &joined,
            reserved: &reserved,
            kernel: Path::new(KERNEL),
            cgroups: cgroups.path(),
            policy: &policy,
            guards: &guards,
        };
        // No policy shipped, or no guard Leases' policies: refused, said,
        // before k3s starts.
        let missing = directory.path().join("absent.yaml");
        for shipped in [
            Places {
                policy: &missing,
                ..places
            },
            Places {
                guards: &missing,
                ..places
            },
        ] {
            let refused = join(&told, &shipped, |_, _| true).expect_err("refused");
            assert_eq!(
                refused.to_string(),
                format!("reading {}", missing.display())
            );
        }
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
        let policy = directory.path().join("pod-security-labels.yaml");
        std::fs::write(&policy, "kind: ValidatingAdmissionPolicy\n").expect("written");
        let guards = directory.path().join("guard-leases.yaml");
        std::fs::write(&guards, "kind: ClusterRole\n").expect("written");
        let places = Places {
            data: &data,
            token: &token,
            joined: &joined,
            reserved: &reserved,
            kernel: Path::new(KERNEL),
            cgroups: cgroups.path(),
            policy: &policy,
            guards: &guards,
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
        let machine = crate::kubelet::Machine::read(Path::new(KERNEL)).expect("this machine");
        assert_eq!(
            std::fs::read_to_string(&reserved).expect("written"),
            crate::kubelet::reserved(machine).drop_in()
        );
        assert_eq!(mode_of(&reserved), 0o600);
        // And the policy laid where k3s applies it, as the image ships it.
        let manifest = data.join(super::POLICY_MANIFEST);
        assert_eq!(
            std::fs::read_to_string(&manifest).expect("laid"),
            "kind: ValidatingAdmissionPolicy\n"
        );
        assert_eq!(mode_of(&manifest), 0o600);
        let guarding = data.join(super::GUARD_MANIFEST);
        assert_eq!(
            std::fs::read_to_string(&guarding).expect("laid"),
            "kind: ClusterRole\n"
        );
        assert_eq!(mode_of(&guarding), 0o600);
        // And the kubelet's controllers enabled down to the pods' slice.
        assert_eq!(
            std::fs::read_to_string(
                cgroups
                    .path()
                    .join(crate::kubelet::SLICE)
                    .join("cgroup.subtree_control")
            )
            .expect("written"),
            "+cpu +cpuset +hugetlb +memory +pids"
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
        assert!(!super::answers(cluster.servers(), "192.0.2.1"));
        assert!(started.elapsed() < super::ANSWER_WITHIN * 2);
        // Nor with an authority nobody can trust.
        assert!(!super::answers("not a certificate", "127.0.0.1"));
    }
}
