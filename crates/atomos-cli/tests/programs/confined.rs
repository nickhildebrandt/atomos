// SPDX-License-Identifier: Apache-2.0

//! The program of the QEMU test
//! `enforced::a_member_s_pod_runs_under_containerd_s_profile_and_nothing_else_loads_one`
//! (roadmap M4.9, measurement 0400's follow-up): one static program, which
//! the test builds with `rustc` alone and hands a member of a cluster
//! twice -- as the command of a test of the operator's own, which the test
//! daemon runs as root, and as the one file of a container image that
//! command imports into k3s's containerd, its pod's program and its pause
//! image. No image is pulled: the member asks no registry.
//!
//! In a pod: `hold` says the label its process runs under, as the kernel
//! gives it in `/proc/self/attr/current`, and holds.
//!
//! On the member: `confined <k3s> <archive> <drop-ins> <policy> <profile>...`
//! imports the image of `<archive>` into k3s's containerd, names it the
//! pause image in a drop-in of k3s's settings under `<drop-ins>`, starts
//! k3s again, and starts a pod of the image that asks for `AppArmor`'s
//! `RuntimeDefault`, as nobody with every capability dropped; once the pod
//! is ready it reads what the pod said and `<policy>`, the kernel's list of
//! the profiles it holds. It holds where the pod's label is containerd's
//! profile in enforce mode and the kernel holds that profile and each
//! `<profile>` -- the image's enforced ones -- in enforce mode and nothing
//! else: no program but the enforced profiles' one loader and containerd ran
//! the parser. A `<profile>` that is empty, or named twice, is no list to
//! judge by: refused, named. Its judge of the kernel's list, `held_exactly`,
//! is broken by its own tests over fixed lists -- one held beyond, one
//! lacking, as the test's list once lacked the device vault's two, which
//! the member loads since they joined the enforced units --, which the QEMU
//! target builds with `rustc --test` and runs (`enforced::tests`). It takes
//! away what it laid, and ends 0 where it holds, 1 where it does not and 2
//! where it could not ask. Every wait is
//! kubectl_asked's or systemd's, bounded by its `--timeout`, its
//! `--request-timeout` or the unit's own, and the whole by the test's
//! `timeout`.

use std::io::Write;
use std::process::{Command, ExitCode, Stdio};

/// The image the archive is tagged as: the pod's, and the pause image.
const IMAGE: &str = "atomos.test/confined:1";
/// The pod's name, in the namespace `default`.
const POD: &str = "confined";
/// The drop-in of k3s's settings that names the pause image, in the
/// directory the command is given.
const PAUSE: &str = "95-confined-pause.yaml";
/// The profile containerd gives every container it confines (measurement
/// 0400): the label the pod's process is to run under, enforcing.
const CONTAINERD: &str = "cri-containerd.apparmor.d";

/// An error of the standard library's input and output, said by its kind
/// and the kernel's number: the program is built of its one file, so the
/// workspace's `atomos_error::said` cannot be linked.
fn error_said(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(number) => format!("{} (os error {number})", error.kind()),
        None => error.kind().to_string(),
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.as_slice() {
        [mode] if mode == "hold" => {
            match std::fs::read_to_string("/proc/self/attr/current") {
                Ok(label) => println!("{}", label.trim_end_matches(['\n', '\0'])),
                Err(error) => println!("no label read: {}", error_said(&error)),
            }
            let _ = std::io::stdout().flush();
            loop {
                std::thread::park();
            }
        }
        [mode, k3s, archive, drop_ins, policy, enforced @ ..] if mode == "confined" => {
            let pause = format!("{drop_ins}/{PAUSE}");
            let asked = image_imported(k3s, archive, drop_ins, &pause)
                .and_then(|()| pod_confined(k3s, policy, enforced));
            let taken = pod_and_pause_taken_away(k3s, &pause);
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
            println!("no such use: {arguments:?}");
            ExitCode::from(2)
        }
    }
}

/// A command's standard output where it ended well, else why not.
fn run_and_said(program: &str, words: &[&str], input: Option<&str>) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(words)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{program} {words:?}: {}", error_said(&error)))?;
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        stdin
            .write_all(text.as_bytes())
            .map_err(|error| format!("{program} {words:?}'s input: {}", error_said(&error)))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|error| format!("{program} {words:?}: {}", error_said(&error)))?;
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

/// k3s's `kubectl_asked`, each request bounded.
fn kubectl_asked(k3s: &str, words: &[&str], input: Option<&str>) -> Result<String, String> {
    let mut all = vec!["kubectl", "--request-timeout=60s"];
    all.extend_from_slice(words);
    run_and_said(k3s, &all, input)
}

/// k3s started again with what is laid now -- systemd waits for its
/// readiness -- and its node ready.
fn k3s_ready_again(k3s: &str) -> Result<(), String> {
    run_and_said("/usr/bin/systemctl", &["restart", "k3s.service"], None)?;
    kubectl_asked(
        k3s,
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

/// The image of `archive` imported, `pause` laid naming it, and k3s
/// started again.
fn image_imported(k3s: &str, archive: &str, drop_ins: &str, pause: &str) -> Result<(), String> {
    run_and_said(
        k3s,
        &["ctr", "-n", "k8s.io", "images", "import", archive],
        None,
    )?;
    std::fs::create_dir_all(drop_ins)
        .map_err(|error| format!("{drop_ins}: {}", error_said(&error)))?;
    std::fs::write(pause, format!("pause-image: {IMAGE}\n"))
        .map_err(|error| format!("{pause}: {}", error_said(&error)))?;
    k3s_ready_again(k3s)
}

/// The pod deleted, `pause` taken away and k3s started again as it was.
fn pod_and_pause_taken_away(k3s: &str, pause: &str) -> Result<(), String> {
    let deleted = kubectl_asked(
        k3s,
        &[
            "delete",
            "pod",
            POD,
            "--ignore-not-found",
            "--wait=true",
            "--timeout=180s",
        ],
        None,
    );
    match std::fs::remove_file(pause) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("{pause}: {}", error_said(&error)));
        }
        _ => {}
    }
    deleted.and_then(|_| k3s_ready_again(k3s))
}

/// The pod of the image holding, as a person's pod runs -- as nobody, every
/// capability dropped, no token -- asking for `AppArmor`'s and seccomp's
/// `RuntimeDefault`.
fn restricted_pod() -> String {
    format!(
        "apiVersion: v1\nkind: Pod\nmetadata: {{name: {POD}, namespace: default}}\nspec:\n  \
         automountServiceAccountToken: false\n  securityContext: {{runAsNonRoot: true, \
         runAsUser: 65534, runAsGroup: 65534, seccompProfile: {{type: RuntimeDefault}}, \
         appArmorProfile: {{type: RuntimeDefault}}}}\n  containers:\n  - name: {POD}\n    \
         image: {IMAGE}\n    imagePullPolicy: Never\n    command: [/confined, hold]\n    \
         securityContext: {{allowPrivilegeEscalation: false, capabilities: {{drop: [ALL]}}}}\n"
    )
}

/// The pod started and ready, and whether its label and the kernel's
/// profiles are as they are to be.
fn pod_confined(k3s: &str, policy: &str, enforced: &[String]) -> Result<bool, String> {
    kubectl_asked(k3s, &["apply", "-f", "-"], Some(&restricted_pod()))?;
    kubectl_asked(
        k3s,
        &[
            "wait",
            "--for=condition=Ready",
            "--timeout=180s",
            &format!("pod/{POD}"),
        ],
        None,
    )?;
    let said = kubectl_asked(k3s, &["logs", &format!("pod/{POD}")], None)?;
    let label = said.lines().next().unwrap_or_default().trim().to_owned();
    println!("the pod runs under: {label}");
    let held = held_by_the_kernel(policy)?;
    let wanted = enforcing(enforced.iter().map(String::as_str).chain([CONTAINERD]))?;
    let confined = label == format!("{CONTAINERD} (enforce)");
    if !confined {
        println!("the pod does not run under {CONTAINERD} in enforce mode");
    }
    let exact = match held_exactly(&held, &wanted) {
        Ok(()) => true,
        Err(difference) => {
            println!(
                "the kernel is to hold exactly:\n{}\nit holds beyond that: {:?}; it lacks: {:?}",
                wanted.join("\n"),
                difference.beyond,
                difference.lacking
            );
            false
        }
    };
    Ok(confined && exact)
}

/// What the kernel's list holds that is not wanted, and what is wanted
/// that it does not hold.
#[derive(Debug, PartialEq, Eq)]
struct Difference {
    /// Held, and not wanted.
    beyond: Vec<String>,
    /// Wanted, and not held.
    lacking: Vec<String>,
}

/// The one judge of the profiles a member holds: whether `held` is
/// exactly `wanted`, each a profile and its mode as the kernel's list says
/// them, in the order of their names; how they differ where it is not.
fn held_exactly(held: &[String], wanted: &[String]) -> Result<(), Difference> {
    let difference = Difference {
        beyond: held
            .iter()
            .filter(|profile| !wanted.contains(profile))
            .cloned()
            .collect(),
        lacking: wanted
            .iter()
            .filter(|profile| !held.contains(profile))
            .cloned()
            .collect(),
    };
    if difference.beyond.is_empty() && difference.lacking.is_empty() {
        Ok(())
    } else {
        Err(difference)
    }
}

/// The profiles the kernel's list `policy` holds, each with its mode as the
/// list says it (`<profile> (enforce)`), in the order of their names.
fn held_by_the_kernel(policy: &str) -> Result<Vec<String>, String> {
    let listed = std::fs::read_to_string(policy)
        .map_err(|error| format!("{policy}: {}", error_said(&error)))?;
    println!("the kernel holds:\n{}", listed.trim_end());
    let mut held: Vec<String> = listed
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    held.sort();
    Ok(held)
}

/// `profiles` in enforce mode, as the kernel's list says them, in the
/// order of their names; or why they are no list to judge by: a name that
/// is empty, or one named twice, said.
fn enforcing<'a>(profiles: impl IntoIterator<Item = &'a str>) -> Result<Vec<String>, String> {
    let mut enforcing = Vec::new();
    for profile in profiles {
        if profile.trim().is_empty() {
            return Err(format!("an empty profile among those to enforce: {profile:?}"));
        }
        let said = format!("{profile} (enforce)");
        if enforcing.contains(&said) {
            return Err(format!("the profile {profile} named twice among those to enforce"));
        }
        enforcing.push(said);
    }
    enforcing.sort();
    Ok(enforcing)
}

#[cfg(test)]
mod tests {
    //! The judge of the kernel's list, and the list it judges by, over
    //! fixed lists: built by the QEMU target with `rustc --test` and run
    //! there (`enforced::tests`), as the program has no crate of its own.

    use super::{CONTAINERD, Difference, enforcing, held_exactly};

    /// `profiles`, each in enforce mode as the kernel's list says it.
    fn listed(profiles: &[&str]) -> Vec<String> {
        profiles
            .iter()
            .map(|profile| format!("{profile} (enforce)"))
            .collect()
    }

    /// Verifies: STD-SEC-38, M4.9 (the review of tracereds, finding 1).
    /// Technique: decision table over the kernel's list against the one
    /// wanted: exact, one held beyond, one lacking, both, one in complain
    /// mode. Oracle: specification (the claim: the kernel holds exactly
    /// containerd's profile and the enforced ones, each enforcing).
    ///
    /// The judge holds a list that is exactly the one wanted and no other:
    /// a profile loaded that the list lacks -- the red of a list written by
    /// hand that left out the device vault's two -- is said beyond, one
    /// wanted and not loaded lacking, and one loaded in complain mode both.
    #[test]
    fn the_kernel_s_list_holds_only_where_it_is_exactly_the_one_wanted() {
        let wanted = listed(&["atomos-zfs-arc", CONTAINERD]);
        let mut held = wanted.clone();
        held.sort();
        assert_eq!(held_exactly(&held, &wanted), Ok(()));
        let beyond = listed(&["atomos-device-vault-kept", "atomos-zfs-arc", CONTAINERD]);
        assert_eq!(
            held_exactly(&beyond, &wanted),
            Err(Difference {
                beyond: listed(&["atomos-device-vault-kept"]),
                lacking: Vec::new(),
            })
        );
        let lacking = listed(&[CONTAINERD]);
        assert_eq!(
            held_exactly(&lacking, &wanted),
            Err(Difference {
                beyond: Vec::new(),
                lacking: listed(&["atomos-zfs-arc"]),
            })
        );
        let complain = vec![
            "atomos-zfs-arc (complain)".to_owned(),
            format!("{CONTAINERD} (enforce)"),
        ];
        assert_eq!(
            held_exactly(&complain, &wanted),
            Err(Difference {
                beyond: vec!["atomos-zfs-arc (complain)".to_owned()],
                lacking: listed(&["atomos-zfs-arc"]),
            })
        );
    }

    /// Verifies: STD-SEC-38, M4.9 (the review of tracereds, finding 5).
    /// Technique: partition over the names handed: distinct, one empty,
    /// one of spaces, one twice. Oracle: specification.
    ///
    /// The list judged by is every name handed, enforcing, in the order of
    /// their names; an empty name or one named twice is refused, said --
    /// never passed over, which would judge by another list than the one
    /// handed.
    #[test]
    fn a_list_to_judge_by_with_an_empty_or_a_repeated_name_is_refused() {
        assert_eq!(
            enforcing(["b", "a"]),
            Ok(vec!["a (enforce)".to_owned(), "b (enforce)".to_owned()])
        );
        for (names, begins) in [
            (vec!["a", ""], "an empty profile among those to enforce"),
            (vec![" ", "a"], "an empty profile among those to enforce"),
            (vec!["a", "b", "a"], "the profile a named twice"),
        ] {
            let why = enforcing(names.iter().copied()).expect_err("refused");
            assert!(why.starts_with(begins), "{names:?}: {why}");
        }
    }
}
