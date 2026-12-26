// SPDX-License-Identifier: Apache-2.0

//! The holding process, the fence and the unit's stop, run as their units
//! run them, against an API of the test's own that answers as the API
//! server does: a Lease that names the machine confirmed, held and renewed,
//! its pod released and recorded; the API gone, the belief run out and the
//! pod fenced, its record taken away; the fence answering its socket's
//! owner alone; and the unit's stop fencing every pod recorded.

use std::collections::VecDeque;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_holder::fence::{Pods, Reply, Request, Unanswered};
use atomos_holder::held::{Ask, Holder};
use atomos_holder::program::{
    self, Answered, Api, Fence, FenceSocket, Fencing, World, answered, serve_fence, stop,
};
use atomos_journal::Priority;
use atomos_journal::notify::Supervisor;
use atomos_kubernetes::pod::Uid;
use atomos_kubernetes::status::Refusal;
use atomos_replication::timing::{Drift, Timing};
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;
use serde_json::{Value, json};

const UID: &str = "7c9d1e5a-0b6f-4c3a-9a51-2f7e0c1d2b3a";

/// A timing whose spans a test waits through in a second or so: sound, and
/// a renewal every 300 ms.
const QUICK: Timing = Timing {
    duration: Duration::from_millis(1_500),
    renewal: Duration::from_millis(300),
    holder_margin: Duration::from_millis(50),
    successor_margin: Duration::from_millis(50),
    watchdog: Duration::from_millis(200),
    drift: Drift::STANDARD,
};

/// What the test's API holds and heard.
#[derive(Debug)]
struct Held {
    /// The Lease's version, raised with every write.
    version: u64,
    /// The Lease's holder and transitions.
    spec: Value,
    /// Whether it answers at all.
    answering: bool,
    /// The pod's gates.
    gated: bool,
    /// Every request, as `<method> <path>`.
    heard: Vec<String>,
}

/// An API of the test's own: one guard Lease, one pod.
#[derive(Debug, Clone)]
struct TestApi {
    held: Arc<Mutex<Held>>,
    told: Sender<String>,
}

impl TestApi {
    fn new(holder: Option<&str>) -> (Self, Receiver<String>) {
        let (told, hear) = mpsc::channel();
        (
            Self {
                held: Arc::new(Mutex::new(Held {
                    version: 5,
                    spec: json!({"holderIdentity": holder, "leaseTransitions": 1}),
                    answering: true,
                    gated: true,
                    heard: Vec::new(),
                })),
                told,
            },
            hear,
        )
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lease(held: &Held) -> Value {
        json!({
            "kind": "Lease", "apiVersion": "coordination.k8s.io/v1",
            "metadata": {"name": "db", "namespace": "shop", "resourceVersion": held.version.to_string(),
                         "labels": {"atomos.dev/guard": ""},
                         "annotations": {"atomos.dev/machines": "node1,node2", "atomos.dev/pod": "db-0"}},
            "spec": held.spec,
        })
    }

    fn pod(held: &Held) -> Value {
        let gates = if held.gated {
            json!([{"name": "atomos.dev/holder"}])
        } else {
            json!([])
        };
        json!({
            "kind": "Pod", "apiVersion": "v1",
            "metadata": {"name": "db-0", "namespace": "shop", "uid": UID, "resourceVersion": "3"},
            "spec": {"schedulingGates": gates, "nodeName": if held.gated { Value::Null } else { json!("node1") }},
        })
    }

    fn unanswered() -> atomos_kubernetes::Error {
        atomos_kubernetes::Error::Unanswered(atomos_https::Failure::Other("the test's API is away"))
    }
}

impl Api for TestApi {
    fn get(&self, path: &str) -> Result<Vec<u8>, atomos_kubernetes::Error> {
        let mut held = self.held();
        held.heard.push(format!("GET {path}"));
        let _ = self.told.send(format!("GET {path}"));
        if !held.answering {
            return Err(Self::unanswered());
        }
        let body = match path {
            "/apis/coordination.k8s.io/v1/leases?labelSelector=atomos.dev%2Fguard" => {
                let mut lease = Self::lease(&held);
                if let Some(members) = lease.as_object_mut() {
                    members.remove("kind");
                    members.remove("apiVersion");
                }
                json!({"kind": "LeaseList", "apiVersion": "coordination.k8s.io/v1",
                       "metadata": {"resourceVersion": "1"}, "items": [lease]})
            }
            "/api/v1/namespaces/shop/pods/db-0" => Self::pod(&held),
            _ => {
                return Err(atomos_kubernetes::Error::Refused(Refusal::of_code(404)));
            }
        };
        Ok(body.to_string().into_bytes())
    }

    fn replace(&self, path: &str, body: &[u8]) -> Result<Vec<u8>, atomos_kubernetes::Error> {
        let mut held = self.held();
        held.heard.push(format!("PUT {path}"));
        let _ = self.told.send(format!("PUT {path}"));
        if !held.answering {
            return Err(Self::unanswered());
        }
        // A write refused by the server's fault, or forbidden by its rules.
        for (refused, code, reason) in [
            ("failing", 500, "InternalError"),
            ("forbidden", 403, "Forbidden"),
        ] {
            if path.ends_with(&format!("/leases/{refused}")) {
                return Err(atomos_kubernetes::Error::Refused(Refusal {
                    code,
                    reason: reason.to_owned(),
                    message: String::new(),
                }));
            }
        }
        let written: Value = serde_json::from_slice(body).expect("JSON");
        if path.ends_with("/pods/db-0") {
            held.gated = false;
            return Ok(body.to_vec());
        }
        if written["metadata"]["resourceVersion"] != json!(held.version.to_string()) {
            return Err(atomos_kubernetes::Error::Refused(Refusal {
                code: 409,
                reason: "Conflict".to_owned(),
                message: "the object has been modified".to_owned(),
            }));
        }
        held.version += 1;
        held.spec = written["spec"].clone();
        Ok(Self::lease(&held).to_string().into_bytes())
    }
}

/// A fence of the test's: each request told, answered as set.
struct TestFence {
    told: Sender<Request>,
    answers: VecDeque<Result<Reply, Unanswered>>,
}

impl Fence for TestFence {
    fn ask(&mut self, request: &Request) -> Result<Reply, Unanswered> {
        let _ = self.told.send(request.clone());
        self.answers.pop_front().unwrap_or(match request {
            Request::Fence { .. } => Ok(Reply::Stopped),
            Request::Thaw(_) => Ok(Reply::Thawed),
        })
    }
}

/// systemd, as a test hears it.
struct TestSupervisor {
    told: Sender<String>,
}

impl Supervisor for TestSupervisor {
    fn tell(&mut self, state: &str) {
        let _ = self.told.send(state.to_owned());
    }

    fn watchdog(&self) -> Option<Duration> {
        Some(QUICK.watchdog)
    }
}

/// The first of `heard` that `wanted` takes, within the test's patience.
fn heard<T: std::fmt::Debug>(heard: &Receiver<T>, wanted: impl Fn(&T) -> bool) -> T {
    loop {
        let item = heard
            .recv_timeout(Timeout::Answer.duration())
            .expect("heard in time");
        if wanted(&item) {
            return item;
        }
    }
}

fn uid() -> Uid {
    Uid::read(UID).expect("a uid")
}

/// Verifies: REQ-REPLICATION-15. Technique: scenario. Oracle: specification.
#[test]
fn a_lease_naming_the_machine_is_held_renewed_and_released_and_fenced_once_the_api_is_gone() {
    let directory = tempfile::tempdir().expect("a directory");
    let guarded = directory.path().join("guarded");
    let (api, requests) = TestApi::new(Some("node1"));
    let (fenced, fence_requests) = mpsc::channel();
    let (told, said_to_systemd) = mpsc::channel();
    let (stop_end, stop) = std::os::unix::net::UnixStream::pair().expect("a pair");
    let held = Arc::clone(&api.held);
    let holding = {
        let guarded = guarded.clone();
        std::thread::spawn(move || {
            let lines = Arc::new(Mutex::new(Vec::<(Priority, String)>::new()));
            let said = Arc::clone(&lines);
            let mut journal = move |priority: Priority, text: &str| {
                said.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((priority, text.to_owned()));
            };
            let exit = program::hold(
                Holder::new("node1", QUICK),
                api,
                &OwnedFd::from(stop),
                &mut World {
                    fence: &mut TestFence {
                        told: fenced,
                        answers: VecDeque::new(),
                    },
                    supervisor: &mut TestSupervisor { told },
                    guarded: &guarded,
                    journal: &mut journal,
                },
            );
            let lines = lines.lock().unwrap_or_else(PoisonError::into_inner).clone();
            (exit, lines)
        })
    };
    assert_eq!(heard(&said_to_systemd, |_| true), "READY=1");
    // Sealed, confirmed by a write, promoted: the pod thawed, recorded and
    // released to node1.
    heard(&requests, |request| {
        request.starts_with("PUT /apis/coordination.k8s.io")
    });
    assert_eq!(heard(&fence_requests, |_| true), Request::Thaw(uid()));
    heard(&requests, |request| {
        request == "PUT /api/v1/namespaces/shop/pods/db-0"
    });
    // Recorded with the pod's path, for the next run to read it by.
    assert_eq!(
        std::fs::read_to_string(guarded.join(UID)).expect("recorded"),
        "/api/v1/namespaces/shop/pods/db-0"
    );
    // Renewed by its timing, the watchdog pinged.
    let version = held.lock().unwrap_or_else(PoisonError::into_inner).version;
    heard(&requests, |request| {
        request.starts_with("PUT /apis/coordination.k8s.io")
    });
    heard(&said_to_systemd, |state| state == "WATCHDOG=1");
    assert!(held.lock().unwrap_or_else(PoisonError::into_inner).version > version);
    assert_eq!(
        held.lock().unwrap_or_else(PoisonError::into_inner).spec["holderIdentity"],
        "node1"
    );
    // The API gone: the belief runs out, and the pod is fenced -- its
    // record taken away once the fence says it stopped.
    held.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .answering = false;
    let Request::Fence { uids, .. } = heard(&fence_requests, |request| {
        matches!(request, Request::Fence { .. })
    }) else {
        panic!("no fence");
    };
    assert_eq!(uids, [uid()]);
    heard(&said_to_systemd, |state| state == "WATCHDOG=1");
    // Its word to stop.
    (&stop_end).write_all(b"stop").expect("told to stop");
    let (exit, lines) = holding.join().expect("the holding thread");
    assert_eq!(exit, ExitCode::SUCCESS);
    assert!(!guarded.join(UID).exists());
    assert!(
        lines
            .iter()
            .any(|(priority, text)| *priority == Priority::Notice
                && text == "shop/db is held by node1 in generation 0.1"),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|(priority, text)| *priority == Priority::Warning
                && text.starts_with("shop/db is held no more by node1")),
        "{lines:?}"
    );
}

/// Verifies: REQ-REPLICATION-15. Technique: partition. Oracle: specification.
#[test]
fn each_ask_is_made_of_the_api_and_answered_as_it_came() {
    let (api, _requests) = TestApi::new(None);
    let key = ("shop".to_owned(), "db".to_owned(), String::new());
    let Answered::Leases(Ok(leases)) = answered(Ask::Leases, &api) else {
        panic!("no Leases");
    };
    assert_eq!(leases.len(), 1);
    let Answered::Pod {
        read: Ok(Some(pod)),
        ..
    } = answered(
        Ask::Pod {
            key: key.clone(),
            path: "/api/v1/namespaces/shop/pods/db-0".to_owned(),
        },
        &api,
    )
    else {
        panic!("no pod");
    };
    assert_eq!(pod.uid, uid());
    // A pod the API has not: none.
    let Answered::Pod { read: Ok(None), .. } = answered(
        Ask::Pod {
            key: key.clone(),
            path: "/api/v1/namespaces/shop/pods/gone".to_owned(),
        },
        &api,
    ) else {
        panic!("a pod");
    };
    // A node the API has not: why.
    let Answered::Node {
        read: Err(why),
        name,
    } = answered(
        Ask::Node {
            name: "node9".to_owned(),
        },
        &api,
    )
    else {
        panic!("a node");
    };
    assert_eq!(
        (name.as_str(), why.as_str()),
        ("node9", "the API server refused: HTTP 404")
    );
    // A write over another version: refused.
    let mut lease = TestApi::lease(&api.held());
    lease["metadata"]["resourceVersion"] = json!("4");
    let write = Ask::Write {
        key: key.clone(),
        sent: atomos_replication::clock::Moment::default(),
        path: "/apis/coordination.k8s.io/v1/namespaces/shop/leases/db".to_owned(),
        body: lease.to_string().into_bytes(),
    };
    let Answered::Written {
        read: Err(true), ..
    } = answered(write.clone(), &api)
    else {
        panic!("written");
    };
    // The API gone: every ask said so.
    api.held().answering = false;
    assert!(matches!(
        answered(Ask::Leases, &api),
        Answered::Leases(Err(_))
    ));
    assert!(matches!(
        answered(write, &api),
        Answered::Written {
            read: Err(false),
            ..
        }
    ));
    assert!(matches!(
        answered(
            Ask::Pod {
                key: key.clone(),
                path: "/api/v1/namespaces/shop/pods/db-0".to_owned()
            },
            &api
        ),
        Answered::Pod { read: Err(_), .. }
    ));
    assert!(matches!(
        answered(
            Ask::Release {
                key,
                path: "/api/v1/namespaces/shop/pods/db-0".to_owned(),
                body: Vec::new()
            },
            &api
        ),
        Answered::Released { read: Err(_), .. }
    ));
}

/// Verifies: REQ-REPLICATION-15. Technique: partition. Oracle: specification
/// (`Answer::Conflict` is a write surely not made, `Answer::Lost` one not
/// known made).
#[test]
fn a_write_the_server_failed_is_lost_and_one_its_rules_forbid_is_rejected() {
    let (api, _requests) = TestApi::new(None);
    let key = ("shop".to_owned(), "db".to_owned(), String::new());
    let lease = TestApi::lease(&api.held());
    // A write the server failed is not known made or not: lost, no
    // conflict; one its rules forbid is surely not made.
    for (name, rejected) in [("failing", false), ("forbidden", true)] {
        let Answered::Written {
            read: Err(said), ..
        } = answered(
            Ask::Write {
                key: key.clone(),
                sent: atomos_replication::clock::Moment::default(),
                path: format!("/apis/coordination.k8s.io/v1/namespaces/shop/leases/{name}"),
                body: lease.to_string().into_bytes(),
            },
            &api,
        )
        else {
            panic!("{name} written");
        };
        assert_eq!(said, rejected, "{name}");
    }
    // A pod not there yet when it was fenced, read where it was, and the
    // holder told: not one it fences, so nothing is done.
    let read = answered(
        Ask::Lingering {
            uid: uid(),
            path: "/api/v1/namespaces/shop/pods/db-0".to_owned(),
        },
        &api,
    );
    assert!(
        matches!(&read, Answered::Lingering { uid: asked, read: Ok(Some(pod)) }
            if *asked == uid() && pod.uid == uid()),
        "{read:?}"
    );
    let mut holder = Holder::new("node1", QUICK);
    assert_eq!(
        program::handed(
            &mut holder,
            read,
            (
                atomos_replication::clock::Moment::default(),
                jiff::Timestamp::UNIX_EPOCH
            )
        ),
        []
    );
}

/// What the fence did for one connection: its exit code.
type Served = Receiver<ExitCode>;

/// The fence as systemd runs it, at `path`: every connection accepted, and
/// the fence started for it alone -- over the pods below `root`, answering
/// `owner`, its resets and journal lines sent to `resets` and `said`.
fn accepting(
    path: &Path,
    answering: impl Fn(u32) -> u32 + Send + 'static,
    root: &Path,
    resets: Sender<()>,
    said: Sender<(Priority, String)>,
) -> (Served, u32) {
    let listener = UnixListener::bind(path).expect("bound");
    let owned = program::owner(path).expect("its owner");
    let root = root.to_owned();
    let (served_told, served) = mpsc::channel();
    std::thread::spawn(move || {
        let start = std::time::Instant::now();
        for connection in listener.incoming() {
            let Ok(connection) = connection else {
                return;
            };
            let resets = resets.clone();
            let said = said.clone();
            let code = serve_fence(
                &connection,
                answering(owned),
                &mut Fencing {
                    pods: &Pods::new(&root),
                    margin: Duration::from_millis(20),
                    clock: &mut || start.elapsed(),
                    reset: &mut || {
                        let _ = resets.send(());
                        Errno::PERM
                    },
                    journal: &mut |priority, text| {
                        let _ = said.send((priority, text.to_owned()));
                    },
                },
            );
            if served_told.send(code).is_err() {
                return;
            }
        }
    });
    (served, owned)
}

/// Verifies: REQ-REPLICATION-22. Technique: state-transition. Oracle: specification.
#[test]
fn the_fence_answers_its_socket_s_owner_and_resets_a_kill_it_cannot_confirm() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("workload-kubepods.slice");
    let group = root
        .join("workload-kubepods-besteffort.slice")
        .join(format!(
            "workload-kubepods-besteffort-pod{}.slice",
            uid().escaped()
        ));
    std::fs::create_dir_all(&group).expect("made");
    for (file, content) in [
        ("cgroup.freeze", "0"),
        ("cgroup.kill", ""),
        ("cgroup.events", "populated 1\n"),
    ] {
        std::fs::write(group.join(file), content).expect("written");
    }
    let path = directory.path().join("fence");
    assert!(program::owner(&group.join("cgroup.kill")).is_err());
    let (reset_told, resets) = mpsc::channel();
    let (said_told, said) = mpsc::channel::<(Priority, String)>();
    let (served, _) = accepting(&path, |owner| owner, &root, reset_told, said_told);
    let mut fence = FenceSocket::new(&path, Timeout::Answer.duration());
    // Thawed, then fenced: populated, never confirmed -- the machine reset,
    // and its refusal answered.
    assert!(matches!(
        fence.ask(&Request::Thaw(uid())),
        Ok(Reply::Thawed)
    ));
    let fence_of = |uids: Vec<Uid>| Request::Fence {
        uids,
        deadline: program::boot_clock()
            .uptime()
            .saturating_add(Duration::from_millis(20)),
    };
    assert!(matches!(
        fence.ask(&fence_of(vec![uid()])),
        Ok(Reply::Unconfirmed)
    ));
    resets
        .recv_timeout(Timeout::Answer.duration())
        .expect("reset");
    let (priority, text) = heard(&said, |_| true);
    assert_eq!(priority, Priority::Emergency);
    assert!(text.contains("was not confirmed"), "{text}");
    // Emptied: confirmed.
    std::fs::write(group.join("cgroup.events"), "populated 0\n").expect("written");
    assert!(matches!(
        fence.ask(&fence_of(vec![uid()])),
        Ok(Reply::Stopped)
    ));
    // A pod with no group beside it: not there yet.
    let absent = Uid::read("00000000-0000-0000-0000-000000000005").expect("a uid");
    assert!(matches!(
        fence.ask(&fence_of(vec![uid(), absent])),
        Ok(Reply::Absent)
    ));
    assert_eq!(
        std::fs::read_to_string(group.join("cgroup.freeze")).expect("read"),
        "1"
    );
    // A group that cannot be thawed: refused, and said.
    std::fs::remove_file(group.join("cgroup.freeze")).expect("removed");
    std::fs::create_dir(group.join("cgroup.freeze")).expect("made");
    assert!(matches!(
        fence.ask(&Request::Thaw(uid())),
        Ok(Reply::Refused)
    ));
    // A record that is no request: refused.
    assert_eq!(raw(&path, b"X", true).expect("answered"), b"R");
    // Only the kill it could not confirm, its reset refused, failed.
    let codes: Vec<ExitCode> = (0..6).map(|_| heard(&served, |_| true)).collect();
    assert_eq!(
        codes,
        [
            ExitCode::SUCCESS,
            ExitCode::FAILURE,
            ExitCode::SUCCESS,
            ExitCode::SUCCESS,
            ExitCode::SUCCESS,
            ExitCode::SUCCESS
        ]
    );
    // A connection gone before its answer: the answer not sent, said, and
    // no failure.
    drop(raw(&path, &Request::Thaw(uid()).written(), false));
    assert_eq!(heard(&served, |_| true), ExitCode::SUCCESS);
    let (priority, text) = heard(&said, |(_, text)| text.starts_with("the reply"));
    assert_eq!(priority, Priority::Warning, "{text}");
}

/// Verifies: REQ-REPLICATION-22. Technique: partition. Oracle: specification.
#[test]
fn a_connection_from_another_than_the_socket_s_owner_is_closed_unanswered() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("fence");
    let (resets, _) = mpsc::channel();
    let (said_told, said) = mpsc::channel::<(Priority, String)>();
    let (served, owner) = accepting(
        &path,
        |owner| owner.wrapping_add(1),
        Path::new("/nonexistent"),
        resets,
        said_told,
    );
    // Closed unanswered: nothing comes back, or the connection is reset
    // with the record unread.
    let answer = raw(
        &path,
        &Request::Fence {
            uids: vec![uid()],
            deadline: Duration::ZERO,
        }
        .written(),
        true,
    );
    assert!(
        answer.as_ref().is_ok_and(Vec::is_empty)
            || answer
                .as_ref()
                .is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionReset),
        "{answer:?}"
    );
    // Said, and no failure: the fence did nothing it is for.
    assert_eq!(heard(&served, |_| true), ExitCode::SUCCESS);
    let (priority, text) = heard(&said, |_| true);
    assert_eq!(priority, Priority::Warning);
    assert!(
        text.ends_with(&format!(
            "not the socket's owner {}, is closed unanswered",
            owner.wrapping_add(1)
        )),
        "{text}"
    );
}

/// Verifies: REQ-REPLICATION-22. Technique: boundary. Oracle: specification.
#[test]
fn a_request_that_does_not_come_whole_in_the_fence_s_time_is_refused() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("fence");
    let (resets, _) = mpsc::channel();
    let (said_told, said) = mpsc::channel::<(Priority, String)>();
    let (served, _) = accepting(
        &path,
        |owner| owner,
        Path::new("/nonexistent"),
        resets,
        said_told,
    );
    // Connected, and never an end said: past the fence's time, refused.
    let connection = UnixStream::connect(&path).expect("connected");
    let mut reply = Vec::new();
    Uninterrupted::new(&connection, Timeout::Answer.duration())
        .read_to_end(&mut reply)
        .expect("read");
    assert_eq!(reply, b"R");
    assert_eq!(heard(&served, |_| true), ExitCode::SUCCESS);
    let (priority, text) = heard(&said, |_| true);
    assert_eq!(priority, Priority::Warning);
    assert!(text.starts_with("no request came whole"), "{text}");
}

/// Verifies: REQ-REPLICATION-22. Technique: partition. Oracle: specification.
#[test]
fn a_fence_that_is_not_there_says_nothing_or_answers_no_reply_is_no_reply() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("fence");
    let request = Request::Thaw(uid());
    // Nobody listening.
    let error = FenceSocket::new(&path, Timeout::Answer.duration())
        .ask(&request)
        .expect_err("unreached");
    assert!(
        matches!(error, Unanswered::Unreached(_)),
        "{}",
        atomos_error::said(&error)
    );
    // One that takes the connection and never answers, then one that
    // answers what is no reply.
    let listener = UnixListener::bind(&path).expect("bound");
    let answering = std::thread::spawn(move || {
        let (silent, _) = listener.accept().expect("accepted");
        let (mut wrong, _) = listener.accept().expect("accepted");
        drop(silent);
        let mut request = Vec::new();
        wrong.read_to_end(&mut request).expect("read");
        wrong.write_all(b"X").expect("written");
        request
    });
    let error = FenceSocket::new(&path, Duration::from_millis(50))
        .ask(&request)
        .expect_err("silent");
    assert!(
        matches!(error, Unanswered::Late(within) if within == Duration::from_millis(50)),
        "{}",
        atomos_error::said(&error)
    );
    let error = FenceSocket::new(&path, Timeout::Answer.duration())
        .ask(&request)
        .expect_err("no reply");
    assert!(
        matches!(error, Unanswered::Unreadable(_)),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(answering.join().expect("the thread"), request.written());
}

/// `record` sent to the fence at `path`: where `waited`, its end said and
/// what came back -- nothing, or a reset, where the fence closed the
/// connection unanswered; else the connection closed at once, before the
/// fence can have read to its end.
fn raw(path: &Path, record: &[u8], waited: bool) -> std::io::Result<Vec<u8>> {
    let mut connection = UnixStream::connect(path).expect("connected");
    connection.write_all(record).expect("sent");
    if !waited {
        return Ok(Vec::new());
    }
    connection
        .shutdown(std::net::Shutdown::Write)
        .expect("ended");
    let mut reply = Vec::new();
    Uninterrupted::new(&connection, Timeout::Answer.duration()).read_to_end(&mut reply)?;
    Ok(reply)
}

/// Verifies: REQ-REPLICATION-18. Technique: partition. Oracle: specification.
#[test]
fn the_unit_s_stop_fences_every_pod_recorded_as_guarded() {
    let directory = tempfile::tempdir().expect("a directory");
    let guarded = directory.path().join("guarded");
    let (told, requests) = mpsc::channel();
    let mut lines = Vec::new();
    let mut journal = |priority: Priority, text: &str| lines.push((priority, text.to_owned()));
    // Nothing recorded, the directory not even made: nothing to do.
    let mut fence = TestFence {
        told: told.clone(),
        answers: VecDeque::new(),
    };
    let deadline = Duration::from_secs(4_000);
    assert_eq!(
        stop(&guarded, &mut fence, deadline, &mut journal),
        ExitCode::SUCCESS
    );
    assert!(requests.try_recv().is_err());
    // Two pods recorded, and a file that names none.
    std::fs::create_dir(&guarded).expect("made");
    let other = "00000000-0000-0000-0000-000000000001";
    for name in [UID, other, "not-a-pod"] {
        std::fs::write(guarded.join(name), "").expect("written");
    }
    assert_eq!(
        stop(&guarded, &mut fence, deadline, &mut journal),
        ExitCode::SUCCESS
    );
    // Each kill confirmed by the deadline the stop was given.
    let Ok(Request::Fence {
        mut uids,
        deadline: asked,
    }) = requests.try_recv()
    else {
        panic!("no fence");
    };
    uids.sort();
    assert_eq!(uids, [Uid::read(other).expect("a uid"), uid()]);
    assert_eq!(asked, deadline);
    // Pods not there yet: no failure, and their records kept for the next
    // run to fence again.
    let mut absent = TestFence {
        told: told.clone(),
        answers: VecDeque::from([Ok(Reply::Absent)]),
    };
    assert_eq!(
        stop(&guarded, &mut absent, deadline, &mut journal),
        ExitCode::SUCCESS
    );
    assert!(guarded.join(UID).exists());
    // The fence not answering: a failure of the unit's stop, said.
    let mut silent = TestFence {
        told,
        answers: VecDeque::from([Err(Unanswered::Late(Duration::from_secs(1)))]),
    };
    assert_eq!(
        stop(&guarded, &mut silent, deadline, &mut journal),
        ExitCode::FAILURE
    );
    // A directory that cannot be listed: said, a failure.
    let file = directory.path().join("a-file");
    std::fs::write(&file, "").expect("written");
    assert_eq!(
        stop(&file, &mut silent, deadline, &mut journal),
        ExitCode::FAILURE
    );
    drop(journal);
    assert!(
        lines
            .iter()
            .any(|(priority, _)| *priority == Priority::Critical)
    );
    assert!(
        lines
            .iter()
            .any(|(priority, text)| *priority == Priority::Notice && text.contains("not there yet")),
        "{lines:?}"
    );
}

/// Verifies: REQ-REPLICATION-17. Technique: boundary. Oracle: specification.
#[test]
fn a_fence_holds_its_kill_to_the_asker_s_deadline_and_not_to_its_own_start() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().join("workload-kubepods.slice");
    let group = root.join(format!("workload-kubepods-pod{}.slice", uid().escaped()));
    std::fs::create_dir_all(&group).expect("made");
    for (file, content) in [
        ("cgroup.freeze", "0"),
        ("cgroup.kill", ""),
        ("cgroup.events", "populated 1\n"),
    ] {
        std::fs::write(group.join(file), content).expect("written");
    }
    let (asking, served) = UnixStream::pair().expect("a pair");
    let owner = atomos_peer::User::of(&served)
        .map(atomos_peer::User::uid)
        .expect("the peer");
    // The fence starts at 10 s of its clock, a minute its own margin: the
    // asker's deadline, 50 ms on, is what it waits for, and no longer.
    (&asking)
        .write_all(
            &Request::Fence {
                uids: vec![uid()],
                deadline: Duration::from_millis(10_050),
            }
            .written(),
        )
        .expect("sent");
    asking.shutdown(std::net::Shutdown::Write).expect("ended");
    let start = std::time::Instant::now();
    let (mut resets, mut lines) = (0, Vec::new());
    let code = serve_fence(
        &served,
        owner,
        &mut Fencing {
            pods: &Pods::new(&root),
            margin: Duration::from_secs(60),
            clock: &mut || Duration::from_secs(10).saturating_add(start.elapsed()),
            reset: &mut || {
                resets += 1;
                Errno::PERM
            },
            journal: &mut |priority: Priority, text: &str| lines.push((priority, text.to_owned())),
        },
    );
    assert!(
        start.elapsed() < Duration::from_secs(30),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(code, ExitCode::FAILURE);
    assert_eq!(resets, 1);
    assert!(
        lines[0]
            .1
            .contains("was not confirmed by 10.05s of the boot clock"),
        "{lines:?}"
    );
    // The fence's end of the connection closed, as its process's is.
    drop(served);
    let mut reply = Vec::new();
    (&asking).read_to_end(&mut reply).expect("read");
    assert_eq!(Reply::read(&reply), Ok(Reply::Unconfirmed));
}

/// Verifies: REQ-REPLICATION-17. Technique: scenario. Oracle: specification.
#[test]
fn what_a_run_before_recorded_is_fenced_again_from_the_start() {
    let directory = tempfile::tempdir().expect("a directory");
    let guarded = directory.path().join("guarded");
    std::fs::create_dir(&guarded).expect("made");
    std::fs::write(guarded.join(UID), "/api/v1/namespaces/shop/pods/db-0").expect("written");
    // A file that names no pod, and a record that cannot be read: the
    // one left, the other fenced with no path known.
    std::fs::write(guarded.join("not-a-pod"), "").expect("written");
    let unread = "00000000-0000-0000-0000-000000000007";
    std::fs::create_dir(guarded.join(unread)).expect("made");
    let (api, _requests) = TestApi::new(None);
    let (fenced, fence_requests) = mpsc::channel();
    let (told, said_to_systemd) = mpsc::channel();
    let (stop_end, stop) = UnixStream::pair().expect("a pair");
    let holding = std::thread::spawn(move || {
        program::hold(
            Holder::new("node1", QUICK),
            api,
            &OwnedFd::from(stop),
            &mut World {
                fence: &mut TestFence {
                    told: fenced,
                    answers: VecDeque::new(),
                },
                supervisor: &mut TestSupervisor { told },
                guarded: &guarded,
                journal: &mut |_: Priority, _: &str| {},
            },
        )
    });
    assert_eq!(heard(&said_to_systemd, |_| true), "READY=1");
    let Request::Fence { mut uids, .. } = heard(&fence_requests, |_| true) else {
        panic!("no fence");
    };
    uids.sort();
    assert_eq!(uids, [Uid::read(unread).expect("a uid"), uid()]);
    (&stop_end).write_all(b"stop").expect("told to stop");
    assert_eq!(holding.join().expect("the thread"), ExitCode::SUCCESS);
}

/// An API of the test's that answers every request at a path with what
/// `answer` makes of the path.
struct Canned(fn(&str) -> Vec<u8>);

impl Api for Canned {
    fn get(&self, path: &str) -> Result<Vec<u8>, atomos_kubernetes::Error> {
        Ok((self.0)(path))
    }

    fn replace(&self, path: &str, _body: &[u8]) -> Result<Vec<u8>, atomos_kubernetes::Error> {
        Ok((self.0)(path))
    }
}

/// What the canned API answers at `path`: a body by the path's last word.
fn canned(path: &str) -> Vec<u8> {
    let pod = json!({"kind": "Pod", "apiVersion": "v1",
                     "metadata": {"name": "db-0", "namespace": "shop", "uid": UID, "resourceVersion": "3"},
                     "spec": {"schedulingGates": []}});
    let body = match path.rsplit('/').next().unwrap_or_default() {
        "two" => {
            json!({"kind": "PodList", "apiVersion": "v1", "metadata": {}, "items": [pod, pod]})
        }
        "lease" => json!({"kind": "Lease", "apiVersion": "coordination.k8s.io/v1",
                          "metadata": {"name": "db", "namespace": "shop", "resourceVersion": "1"}}),
        "node1" => json!({"kind": "Node", "apiVersion": "v1",
                          "metadata": {"name": "node1", "resourceVersion": "1"},
                          "spec": {"taints": []},
                          "status": {"conditions": [{"type": "Ready", "status": "True"}]}}),
        "" => json!({"kind": "NodeList", "apiVersion": "v1", "metadata": {}, "items": []}),
        _ => return b"{".to_vec(),
    };
    body.to_string().into_bytes()
}

/// Verifies: REQ-REPLICATION-15. Technique: partition. Oracle: specification.
#[test]
fn an_answer_that_is_no_one_pod_or_no_node_is_said_and_a_node_read_is_handed_on() {
    let api = Canned(canned);
    let key = ("shop".to_owned(), "db".to_owned(), String::new());
    let pod = |path: &str| {
        let Answered::Pod { read, .. } = answered(
            Ask::Pod {
                key: key.clone(),
                path: path.to_owned(),
            },
            &api,
        ) else {
            panic!("no pod's answer");
        };
        read
    };
    assert!(pod("/api/v1/namespaces/shop/pods/garbled").is_err());
    assert_eq!(
        pod("/api/v1/namespaces/shop/pods/two").expect_err("two"),
        "2 objects where one pod was asked for"
    );
    assert!(pod("/api/v1/namespaces/shop/pods/lease").is_err());
    let node = |name: &str| {
        let Answered::Node { read, .. } = answered(
            Ask::Node {
                name: name.to_owned(),
            },
            &api,
        ) else {
            panic!("no node's answer");
        };
        read
    };
    assert!(node("garbled").is_err());
    // A list of none, as a path that ends in the collection answers.
    let Answered::Node { read, .. } = answered(
        Ask::Node {
            name: String::new(),
        },
        &api,
    ) else {
        panic!("no node's answer");
    };
    assert_eq!(read.expect_err("none"), "no node was answered");
    let read = node("node1");
    assert!(read.is_ok());
    // A node read changes what the holder believes of it, and asks nothing.
    let mut holder = Holder::new("node1", QUICK);
    assert_eq!(
        program::handed(
            &mut holder,
            Answered::Node {
                name: "node1".to_owned(),
                read,
            },
            (
                atomos_replication::clock::Moment::default(),
                jiff::Timestamp::UNIX_EPOCH
            ),
        ),
        []
    );
    // A release answered by the API: done.
    assert!(matches!(
        answered(
            Ask::Release {
                key,
                path: "/api/v1/namespaces/shop/pods/lease".to_owned(),
                body: Vec::new()
            },
            &api
        ),
        Answered::Released { read: Ok(()), .. }
    ));
}

/// The holder run against the test's API -- a Lease naming node1, its pod
/// gated -- the fence answering `answers` first, its pods recorded under
/// `guarded`, until its journal says a line `awaited` takes: every line it
/// said by its stop.
fn held_until(
    guarded: &Path,
    answers: VecDeque<Result<Reply, Unanswered>>,
    awaited: impl Fn(&str) -> bool,
) -> Vec<(Priority, String)> {
    let (api, _requests) = TestApi::new(Some("node1"));
    let (fenced, _fence_requests) = mpsc::channel();
    let (told, _said_to_systemd) = mpsc::channel();
    let (said_told, said) = mpsc::channel::<(Priority, String)>();
    let (stop_end, stop) = UnixStream::pair().expect("a pair");
    let guarded = guarded.to_owned();
    let holding = std::thread::spawn(move || {
        program::hold(
            Holder::new("node1", QUICK),
            api,
            &OwnedFd::from(stop),
            &mut World {
                fence: &mut TestFence {
                    told: fenced,
                    answers,
                },
                supervisor: &mut TestSupervisor { told },
                guarded: &guarded,
                journal: &mut |priority: Priority, text: &str| {
                    let _ = said_told.send((priority, text.to_owned()));
                },
            },
        )
    });
    let mut lines = Vec::new();
    loop {
        let line = said
            .recv_timeout(Timeout::Answer.duration())
            .expect("said in time");
        let found = awaited(&line.1);
        lines.push(line);
        if found {
            break;
        }
    }
    (&stop_end).write_all(b"stop").expect("told to stop");
    assert_eq!(
        holding.join().expect("the holding thread"),
        ExitCode::SUCCESS
    );
    lines.extend(said.try_iter());
    lines
}

/// Verifies: REQ-REPLICATION-15. Technique: scenario. Oracle: specification.
#[test]
fn a_pod_the_fence_will_not_thaw_is_said_and_one_not_recorded_is_neither_thawed_nor_released() {
    let directory = tempfile::tempdir().expect("a directory");
    // The fence refuses the thaw: said, and the holder goes on.
    let lines = held_until(
        &directory.path().join("guarded"),
        VecDeque::from([Ok(Reply::Refused)]),
        |text| text.contains("could not be thawed"),
    );
    assert!(
        lines
            .iter()
            .any(|(priority, text)| *priority == Priority::Warning
                && text
                    == &format!("the pod {UID} could not be thawed: the fence answered Refused")),
        "{lines:?}"
    );
    // Where pods are recorded is under a file: the pod not recorded, said,
    // and neither thawed nor released.
    let file = directory.path().join("a-file");
    std::fs::write(&file, "").expect("written");
    let lines = held_until(&file.join("guarded"), VecDeque::new(), |text| {
        text.contains("could not be recorded as guarded")
    });
    assert!(
        lines
            .iter()
            .any(|(priority, text)| *priority == Priority::Error
                && text.starts_with(&format!("the pod {UID} could not be recorded as guarded"))),
        "{lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|(_, text)| text.contains("is released to")),
        "{lines:?}"
    );
}

/// Verifies: REQ-REPLICATION-15. Technique: scenario. Oracle: specification.
#[test]
fn a_word_to_stop_that_cannot_be_watched_ends_the_holder_with_why() {
    let directory = tempfile::tempdir().expect("a directory");
    let file = directory.path().join("a-file");
    std::fs::write(&file, "").expect("written");
    let (api, _requests) = TestApi::new(None);
    let (fenced, _fence_requests) = mpsc::channel();
    let (told, _said_to_systemd) = mpsc::channel();
    let mut lines = Vec::new();
    let mut journal = |priority: Priority, text: &str| lines.push((priority, text.to_owned()));
    let mut fence = TestFence {
        told: fenced,
        answers: VecDeque::new(),
    };
    let mut supervisor = TestSupervisor { told };
    let guarded = directory.path().join("guarded");
    let mut world = World {
        fence: &mut fence,
        supervisor: &mut supervisor,
        guarded: &guarded,
        journal: &mut journal,
    };
    assert!(format!("{world:?}").contains("guarded"));
    // epoll(7) watches no regular file.
    let stop = std::fs::File::open(&file).expect("opened");
    assert_eq!(
        program::hold(Holder::new("node1", QUICK), api, &stop, &mut world),
        ExitCode::FAILURE
    );
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].0, Priority::Error);
    assert!(
        lines[0]
            .1
            .starts_with("a descriptor could not be watched: "),
        "{lines:?}"
    );
}

/// Verifies: REQ-REPLICATION-22. Technique: partition. Oracle: specification.
#[test]
fn a_fence_that_drops_the_request_unread_is_a_broken_connection() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("fence");
    let listener = UnixListener::bind(&path).expect("bound");
    let dropping = std::thread::spawn(move || {
        let (mut connection, _) = listener.accept().expect("accepted");
        // One byte read, the rest left: the kernel resets the connection.
        let mut first = [0_u8; 1];
        connection.read_exact(&mut first).expect("read");
    });
    let error = FenceSocket::new(&path, Timeout::Answer.duration())
        .ask(&Request::Thaw(uid()))
        .expect_err("broken");
    dropping.join().expect("the thread");
    assert!(
        matches!(error, Unanswered::Broken(_)),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-REPLICATION-22. Technique: partition. Oracle: specification.
#[test]
fn the_fence_as_its_unit_runs_it_answers_the_connection_it_is_handed_on_its_owner_s_socket() {
    let directory = tempfile::tempdir().expect("a directory");
    let socket = directory.path().join("fence");
    let mut lines = Vec::new();
    let mut journal = |priority: Priority, text: &str| lines.push((priority, text.to_owned()));
    let (served, asking) = UnixStream::pair().expect("a pair");
    // No socket: whom it answers is not known.
    assert_eq!(
        program::fence_main(&socket, directory.path(), served.as_fd(), &mut journal),
        ExitCode::FAILURE
    );
    // The socket there, the test's own: a pod with no group thawed.
    let _listener = UnixListener::bind(&socket).expect("bound");
    (&asking)
        .write_all(&Request::Thaw(uid()).written())
        .expect("sent");
    asking.shutdown(std::net::Shutdown::Write).expect("ended");
    assert_eq!(
        program::fence_main(&socket, directory.path(), served.as_fd(), &mut journal),
        ExitCode::SUCCESS
    );
    drop(served);
    let mut reply = Vec::new();
    (&asking).read_to_end(&mut reply).expect("read");
    assert!(
        matches!(Reply::read(&reply), Ok(Reply::Thawed)),
        "{reply:?}"
    );
    let fencing = Fencing {
        pods: &Pods::new(directory.path()),
        margin: Duration::from_millis(20),
        clock: &mut || Duration::ZERO,
        reset: &mut || Errno::PERM,
        journal: &mut journal,
    };
    assert!(format!("{fencing:?}").contains("margin"));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0]
            .1
            .starts_with("the fence's socket's owner is not known: "),
        "{lines:?}"
    );
}

/// Verifies: REQ-KUBERNETES-1. Technique: partition. Oracle: specification.
#[test]
fn the_holder_as_its_unit_runs_it_without_a_client_its_credentials_make_says_why() {
    let directory = tempfile::tempdir().expect("a directory");
    let now = std::time::SystemTime::now();
    let issued = atomos_vault::authority::Cluster::made("lab", now)
        .and_then(|cluster| cluster.user("atomos:holder:node1", now))
        .expect("the holder's certificate");
    // Each run on a thread of its own: the word to stop is blocked in the
    // thread that holds. What it said, the one line.
    let said = |credentials: Option<std::path::PathBuf>| {
        std::thread::spawn(move || {
            let mut lines = Vec::new();
            let code = program::hold_main(
                "https://localhost:1/",
                credentials.as_deref(),
                &mut |priority: Priority, text: &str| lines.push((priority, text.to_owned())),
            );
            assert_eq!(code, ExitCode::FAILURE);
            assert_eq!(lines.len(), 1, "{lines:?}");
            lines.remove(0).1
        })
        .join()
        .expect("the thread")
    };
    // No credentials at all.
    assert!(said(None).starts_with(
        "no client of the API server: its credential \"authority\" could not be read: "
    ));
    // A certificate that is none.
    std::fs::write(directory.path().join("authority"), "no certificate").expect("written");
    std::fs::write(directory.path().join("client"), "no certificate").expect("written");
    assert!(
        said(Some(directory.path().to_owned()))
            .starts_with("no client of the API server: its certificate does not read: ")
    );
    // Its own certificate, and an authority that is none: no client.
    std::fs::write(directory.path().join("client"), issued.expose_secret()).expect("written");
    assert!(said(Some(directory.path().to_owned())).starts_with("no client of the API server: "));
}

/// Verifies: REQ-KUBERNETES-1. Technique: partition. Oracle: specification.
#[test]
fn the_api_asked_through_the_client_says_a_server_that_is_not_there() {
    let now = std::time::SystemTime::now();
    let authority = atomos_vault::authority::Root::made("lab", "localhost", now)
        .and_then(|root| root.certificate())
        .expect("an authority");
    let issued = atomos_vault::authority::Cluster::made("lab", now)
        .and_then(|cluster| cluster.user("atomos:holder:node1", now))
        .expect("the holder's certificate");
    let pem = atomos_secret::bytes(issued.expose_secret().as_bytes());
    let certified =
        atomos_cryptography::tls::Certified::read(pem.expose_secret(), &pem).expect("certified");
    let client = atomos_kubernetes::Client::new(
        "https://localhost:1/",
        &authority,
        &certified,
        program::ANSWERED_WITHIN,
    )
    .expect("a client");
    // Nobody listens on port 1: each ask is unanswered.
    assert!(Api::get(&client, "/api").is_err());
    assert!(Api::replace(&client, "/api", b"{}").is_err());
}
