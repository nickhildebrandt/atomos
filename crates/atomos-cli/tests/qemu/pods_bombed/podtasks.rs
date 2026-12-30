// SPDX-License-Identifier: Apache-2.0

//! The program of the QEMU test `pods_bombed` (roadmap M5.273 (a), decision
//! 0152 as amended 2026-12-28): one static program, which the test builds
//! with `rustc` alone, and hands the member twice --
//! as the command of its two tests of the operator's own, run by the test
//! daemon as root, and as the one file of a container image the command
//! imports into k3s's containerd, every pod's program and its pause image.
//! No image is pulled: the member asks no registry.
//!
//! In a pod: `hold` holds its task and does nothing; `bomb` starts
//! children that hold until it is refused, says its first refusal on its
//! standard output, and asks again each time one of its children ends --
//! which none does, so it holds every task it was given; `serve` says the
//! port the kernel gave it and answers each TCP connection there with `ok`
//! once it started a child that ends at once, or with `refused` and why.
//!
//! On the member: `bounded` starts a server pod, then two bombs at once,
//! waits for each bomb's first refusal, and holds where both bombs are at
//! their own bound, the server answers, the API server is ready, and a
//! third pod still starts and answers, and the watch's entry of the first
//! bomb is in the journal with its message's identifier and its fields.
//! `unbounded` is its breaker: the
//! same with the kubelet's bound of a pod taken away and one bomb, which
//! holds where the server is refused its child while the API server is
//! still ready -- the pods' group full, k3s's own kept. Each lays and takes
//! away what it changes, and ends 0 where it holds, 1 where it does not and
//! 2 where it could not ask. Every wait is k3s's start's or kubectl's,
//! the latter bounded by its `--timeout` or `--request-timeout`, and the
//! whole by the test's `timeout`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Instant;

/// The image the archive is tagged as, every pod's.
const IMAGE: &str = "atomos.test/podtasks:1";
/// k3s's program.
const K3S: &str = "/usr/bin/k3s";
/// The drop-in of k3s's configuration that names the pause image.
const PAUSE: &str = "/run/atomos-k3s/config.yaml.d/95-podtasks-pause.yaml";
/// The breaker's drop-in, after `atomos-node`'s: a pod's bound taken away.
const UNBOUNDED: &str = "/run/atomos-k3s/config.yaml.d/95-podtasks-unbounded.yaml";
/// The pods' group, as the kubelet makes it in k3s's own with the
/// control-group file system's driver.
const PODS: &str = "/sys/fs/cgroup/workload.slice/k3s.service/kubepods";
/// What `serve` says first, before its port.
const SERVING: &str = "serving on port ";
/// What `bomb` says at its first refusal.
const REFUSED: &str = "refused first after ";

/// An error of the standard library's input and output, said by its kind
/// and the kernel's number: every error this program meets is one, made
/// by the standard library from a system call's answer, with no cause
/// under it. The program is built of its one file, so the workspace's
/// `atomos_error::said` cannot be linked.
fn io_said(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(number) => format!("{} (os error {number})", error.kind()),
        None => error.kind().to_string(),
    }
}

fn main() -> ExitCode {
    let mode = std::env::args().nth(1).unwrap_or_default();
    match mode.as_str() {
        "hold" => loop {
            std::thread::park();
        },
        "exit" => ExitCode::SUCCESS,
        "bomb" => bomb(),
        "serve" => serve(),
        "bounded" | "unbounded" => {
            let unbounded = mode == "unbounded";
            // The archive beside the program, as each test lays both.
            let archive = format!("{}.tar", std::env::args().next().unwrap_or_default());
            let asked =
                laid_for_the_pods(&archive, unbounded).and_then(|()| bombs_asked(unbounded));
            let taken = taken_away_from_the_pods();
            match (asked, taken) {
                (Ok(true), Ok(())) => {
                    println!("held");
                    ExitCode::SUCCESS
                }
                (Ok(false), Ok(())) => {
                    println!("did not hold");
                    ExitCode::from(1)
                }
                (Err(why), _) | (_, Err(why)) => {
                    println!("could not ask: {why}");
                    ExitCode::from(2)
                }
            }
        }
        _ => {
            println!("no such mode: {mode:?}");
            ExitCode::from(2)
        }
    }
}

/// Children that hold, started until refused; the first refusal said, and
/// asked again each time a child ends.
fn bomb() -> ExitCode {
    let mut held = Vec::new();
    let mut said = false;
    loop {
        match Command::new("/podtasks").arg("hold").spawn() {
            Ok(child) => held.push(child),
            Err(error) => {
                if !said {
                    println!("{REFUSED}{} children: {}", held.len(), io_said(&error));
                    said = true;
                }
                if held.is_empty() {
                    return ExitCode::from(1);
                }
                let _ = held.remove(0).wait();
            }
        }
    }
}

/// Each connection answered once a child was started, or refused.
fn serve() -> ExitCode {
    let listener = match TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], 0))) {
        Ok(listener) => listener,
        Err(error) => {
            println!("no port: {}", io_said(&error));
            return ExitCode::from(2);
        }
    };
    match listener.local_addr() {
        Ok(address) => println!("{SERVING}{}", address.port()),
        Err(error) => {
            println!("no port: {}", io_said(&error));
            return ExitCode::from(2);
        }
    }
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let said = match Command::new("/podtasks").arg("exit").status() {
            Ok(status) if status.success() => "ok\n".to_owned(),
            Ok(status) => format!("ended {status}\n"),
            Err(error) => format!("refused {}\n", io_said(&error)),
        };
        let _ = stream.write_all(said.as_bytes());
    }
    ExitCode::SUCCESS
}

/// A command's standard output where it ended well, else why not.
fn command_said(program: &str, words: &[&str], input: Option<&str>) -> Result<String, String> {
    let mut command = Command::new(program);
    command
        .args(words)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| format!("{program} {words:?}: {}", io_said(&error)))?;
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        stdin
            .write_all(text.as_bytes())
            .map_err(|error| format!("{program} {words:?}'s input: {}", io_said(&error)))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|error| format!("{program} {words:?}: {}", io_said(&error)))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "{program} {words:?} {}: {}{}",
            out.status,
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// k3s's `kubectl`, each request bounded.
fn kubectl(words: &[&str], input: Option<&str>) -> Result<String, String> {
    let mut all = vec!["kubectl", "--request-timeout=60s"];
    all.extend_from_slice(words);
    command_said(K3S, &all, input)
}

/// k3s started again with what is laid now, and its node ready.
fn k3s_restarted() -> Result<(), String> {
    command_said("/usr/bin/systemctl", &["restart", "k3s.service"], None)?;
    kubectl(
        &[
            "wait",
            "--for=condition=Ready",
            "node",
            "--all",
            "--timeout=180s",
        ],
        None,
    )
    .map(|_| ())
}

/// k3s started where it is not yet, the image imported from `archive`, the
/// pause image laid, and with `unbounded` a pod's bound taken away; k3s
/// started again, and what its kubelet says of the pods' bounds.
fn laid_for_the_pods(archive: &str, unbounded: bool) -> Result<(), String> {
    // k3s, which no start of the machine waits for, started and ready as
    // its unit says it (`Type=notify`): its containerd is there to import
    // into, where the test may run before k3s has started.
    command_said("/usr/bin/systemctl", &["start", "k3s.service"], None)?;
    command_said(
        K3S,
        &["ctr", "-n", "k8s.io", "images", "import", archive],
        None,
    )?;
    std::fs::write(PAUSE, format!("pause-image: {IMAGE}\n"))
        .map_err(|error| format!("{PAUSE}: {}", io_said(&error)))?;
    if unbounded {
        std::fs::write(UNBOUNDED, "kubelet-arg+:\n  - pod-max-pids=-1\n")
            .map_err(|error| format!("{UNBOUNDED}: {}", io_said(&error)))?;
    }
    k3s_restarted()?;
    let node = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map_err(|error| format!("the machine's name: {}", io_said(&error)))?;
    let configuration = kubectl(
        &[
            "get",
            "--raw",
            &format!("/api/v1/nodes/{}/proxy/configz", node.trim()),
        ],
        None,
    )?;
    println!(
        "the kubelet: {}",
        configuration
            .split(',')
            .filter(|field| field.contains("podPidsLimit") || field.contains("maxPods"))
            .collect::<Vec<_>>()
            .join(",")
    );
    Ok(())
}

/// The pods deleted, the drop-ins taken away and k3s started again as it
/// was.
fn taken_away_from_the_pods() -> Result<(), String> {
    let deleted = kubectl(
        &["delete", "pod", "--all", "--wait=true", "--timeout=180s"],
        None,
    );
    for laid in [UNBOUNDED, PAUSE] {
        match std::fs::remove_file(laid) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("{laid}: {}", io_said(&error)));
            }
            _ => {}
        }
    }
    deleted.and_then(|_| k3s_restarted())
}

/// A pod of the image running `mode`, as a person's pod runs: as nobody,
/// every capability dropped, no token.
fn pod_manifest(name: &str, mode: &str) -> String {
    format!(
        "apiVersion: v1\nkind: Pod\nmetadata: {{name: {name}, namespace: default}}\nspec:\n  \
         automountServiceAccountToken: false\n  securityContext: {{runAsNonRoot: true, \
         runAsUser: 65534, runAsGroup: 65534, seccompProfile: {{type: RuntimeDefault}}}}\n  \
         containers:\n  - name: {name}\n    image: {IMAGE}\n    imagePullPolicy: Never\n    \
         command: [/podtasks, {mode}]\n    securityContext: {{allowPrivilegeEscalation: \
         false, capabilities: {{drop: [ALL]}}}}\n---\n"
    )
}

/// The pods started at once, each waited for until it is ready.
fn pods_ready(pods: &[(&str, &str)]) -> Result<(), String> {
    let manifest: String = pods
        .iter()
        .map(|(name, mode)| pod_manifest(name, mode))
        .collect();
    kubectl(&["apply", "-f", "-"], Some(&manifest))?;
    let mut words = vec!["wait", "--for=condition=Ready", "--timeout=180s"];
    let named: Vec<String> = pods.iter().map(|(name, _)| format!("pod/{name}")).collect();
    words.extend(named.iter().map(String::as_str));
    kubectl(&words, None).map(|_| ())
}

/// The first line of the pod `name`'s log that begins with `begins`,
/// followed for two minutes at most.
fn first_line(name: &str, begins: &str) -> Result<String, String> {
    let mut child = Command::new(K3S)
        .args([
            "kubectl",
            "logs",
            "--follow",
            "--request-timeout=120s",
            name,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("{name}'s log: {}", io_said(&error)))?;
    let found = child.stdout.take().and_then(|out| {
        BufReader::new(out)
            .lines()
            .map_while(Result::ok)
            .find(|line| line.starts_with(begins))
    });
    let _ = child.kill();
    let _ = child.wait();
    found.ok_or_else(|| format!("{name} said no line beginning {begins:?} within two minutes"))
}

/// The group of the pod `name`, found by its identifier.
fn pod_group(name: &str) -> Result<PathBuf, String> {
    let uid = kubectl(
        &["get", "pod", name, "-o", "jsonpath={.metadata.uid}"],
        None,
    )?;
    let named = format!("pod{}", uid.trim());
    let mut looked = vec![PathBuf::from(PODS)];
    while let Some(directory) = looked.pop() {
        let entries = std::fs::read_dir(&directory)
            .map_err(|error| format!("{}: {}", directory.display(), io_said(&error)))?;
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if path
                .file_name()
                .is_some_and(|file| file.to_string_lossy() == named)
            {
                return Ok(path);
            }
            looked.push(path);
        }
    }
    Err(format!("no group of {name} under {PODS}"))
}

/// A file of a group, trimmed.
fn group_line(group: &Path, file: &str) -> Result<String, String> {
    std::fs::read_to_string(group.join(file))
        .map(|text| text.trim().to_owned())
        .map_err(|error| format!("{}: {}", group.join(file).display(), io_said(&error)))
}

/// What the pod `name`'s server answers, once, at the port it said.
fn served_answer(name: &str) -> Result<String, String> {
    let line = first_line(name, SERVING)?;
    let port: u16 = line
        .trim_start_matches(SERVING)
        .parse()
        .map_err(|_| format!("{name} said no port: {line:?}"))?;
    let address = kubectl(
        &["get", "pod", name, "-o", "jsonpath={.status.podIP}"],
        None,
    )?;
    let address: IpAddr = address
        .trim()
        .parse()
        .map_err(|_| format!("{name}'s address is no address: {address:?}"))?;
    let mut stream = TcpStream::connect(SocketAddr::new(address, port))
        .map_err(|error| format!("{name} at {address}:{port}: {}", io_said(&error)))?;
    let mut said = String::new();
    stream
        .read_to_string(&mut said)
        .map_err(|error| format!("{name}'s answer: {}", io_said(&error)))?;
    Ok(said.trim().to_owned())
}

/// Whether the API server says it is ready.
fn api_ready() -> bool {
    let begun = Instant::now();
    let said = kubectl(&["get", "--raw", "/readyz"], None);
    println!(
        "the API server: {said:?} in {} ms",
        begun.elapsed().as_millis()
    );
    said.is_ok_and(|text| text.trim() == "ok")
}

/// The bombs at their bounds, and what the rest answers; `unbounded`
/// asks for the breaker's red, with one bomb, which takes every task the
/// pods' group holds.
fn bombs_asked(unbounded: bool) -> Result<bool, String> {
    pods_ready(&[("server", "serve")])?;
    let bombs: &[&str] = if unbounded {
        &["bomb-a"]
    } else {
        &["bomb-a", "bomb-b"]
    };
    let started: Vec<(&str, &str)> = bombs.iter().map(|bomb| (*bomb, "bomb")).collect();
    pods_ready(&started)?;
    let mut held = true;
    for &bomb in bombs {
        let said = first_line(bomb, REFUSED)?;
        let group = pod_group(bomb)?;
        let (most, current, events) = (
            group_line(&group, "pids.max")?,
            group_line(&group, "pids.current")?,
            group_line(&group, "pids.events")?,
        );
        println!("{bomb}: {said}; pids.max {most}, pids.current {current}, {events:?}");
        if !unbounded {
            // At its own bound, refused there.
            held &= most != "max" && current == most;
            held &= events
                .lines()
                .any(|line| line.strip_prefix("max ").is_some_and(|count| count != "0"));
        }
    }
    let slice = Path::new(PODS);
    println!(
        "the pods' group: pids.max {}, pids.current {}",
        group_line(slice, "pids.max")?,
        group_line(slice, "pids.current")?
    );
    let answers: Vec<String> = (0..3)
        .map(|_| served_answer("server").unwrap_or_else(|why| why))
        .collect();
    println!("the server: {answers:?}");
    let ready = api_ready();
    if unbounded {
        // The pods' group full: the server is refused its child, and k3s,
        // its own kept, answers.
        return Ok(ready && answers.iter().all(|said| said.starts_with("refused")));
    }
    held &= answers.iter().all(|said| said == "ok");
    held &= ready;
    // A third pod still starts, and answers.
    match pods_ready(&[("third", "serve")]).and_then(|()| served_answer("third")) {
        Ok(said) => {
            println!("the third pod: {said}");
            held &= said == "ok";
        }
        Err(why) => {
            println!("the third pod: {why}");
            held = false;
        }
    }
    // The watch's entry of the first bomb, in the journal by its message's
    // identifier and its fields, as the manual finds it, and holding the
    // pod's own: a line of text alone, with no fields, is not.
    match watch_entry("bomb-a") {
        Ok(entry) => {
            let field = |name: &str| {
                entry
                    .lines()
                    .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
                    .unwrap_or_default()
                    .to_owned()
            };
            println!(
                "the watch's entry: {} (ATOMOS_POD_NAME={}, ATOMOS_POD_NAMESPACE={}, \
                 ATOMOS_POD_UID={})",
                field("MESSAGE"),
                field("ATOMOS_POD_NAME"),
                field("ATOMOS_POD_NAMESPACE"),
                field("ATOMOS_POD_UID")
            );
            held &= field("ATOMOS_POD_NAME") == "bomb-a"
                && field("ATOMOS_POD_NAMESPACE") == "default"
                && !field("ATOMOS_POD_UID").is_empty();
        }
        Err(why) => {
            println!("the watch's entry: {why}");
            held = false;
        }
    }
    Ok(held)
}

/// The identifier of the catalogue's `pod-tasks-bounded`, which the watch
/// writes its entry under.
const POD_TASKS_BOUNDED: &str = "0df982d503c34f99911f780af2af6792";

/// Every entry the watch wrote of the pod `name` in the default namespace,
/// found by its message's identifier and its fields alone, each field a
/// line as journald exports it (`--output=export`): once journald has
/// stored every entry sent to it before (`--sync`), minutes after the
/// pod's first refusal. journald keeps these fields only of an entry sent
/// to its native socket, never of a line of the unit's standard error: a
/// profile that refused the watch that socket leaves nothing here.
fn watch_entry(name: &str) -> Result<String, String> {
    command_said("/usr/bin/journalctl", &["--sync"], None)?;
    command_said(
        "/usr/bin/journalctl",
        &[
            "--boot",
            "--unit=atomos-pod-tasks.service",
            &format!("MESSAGE_ID={POD_TASKS_BOUNDED}"),
            &format!("ATOMOS_POD_NAME={name}"),
            "ATOMOS_POD_NAMESPACE=default",
            "--output=export",
        ],
        None,
    )
}
