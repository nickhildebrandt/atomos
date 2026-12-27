// SPDX-License-Identifier: Apache-2.0

//! A sealing of the host key to the TPM run step by step on an ESP and an
//! `/etc/ssh` of the test's own, cut after any step, as a stop or a power
//! cut ends it.

use std::path::PathBuf;

/// The key a sealing seals, as the test writes it.
pub(super) const NEW: &str = "new";
/// The key sealed before it.
pub(super) const OLD: &str = "old";

/// The sealing unit's steps after its key is sealed, each as the words it
/// runs: `/bin/sh -c` and its script, or a program and its arguments.
pub(super) fn sealing_steps(seal: &str) -> Vec<Vec<String>> {
    seal.lines()
        .filter_map(|line| line.strip_prefix("ExecStartPost="))
        .map(|step| match step.strip_prefix("/bin/sh -c \"") {
            Some(script) => vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                script.trim_end_matches('"').to_owned(),
            ],
            None => step.split(' ').map(str::to_owned).collect(),
        })
        .collect()
}

/// Whether a sealing whose key replaces [`OLD`], with nothing set aside,
/// cut after each of `steps` in turn, leaves a sealed key, [`OLD`] or
/// [`NEW`], and nothing but [`OLD`] whole set aside: the first cut that
/// does not, said.
pub(super) fn cut_anywhere_keeps_a_key(steps: &[Vec<String>]) -> Result<(), String> {
    for cut in 0..=steps.len() {
        let run = SealingRun::new(Some(OLD), None);
        run.through(steps, cut);
        match run.read("host.tpm").as_deref() {
            Some(OLD | NEW) => {}
            None => return Err(format!("no sealed key after a cut after step {cut}")),
            Some(other) => return Err(format!("{other:?} sealed after a cut after step {cut}")),
        }
        if !matches!(run.read("host.old").as_deref(), None | Some(OLD)) {
            return Err(format!("a part set aside after a cut after step {cut}"));
        }
    }
    Ok(())
}

/// An ESP and an `/etc/ssh` of the test's own, as a sealing finds them once
/// `systemd-creds` sealed [`NEW`]: the key sealed before, and the one set
/// aside, where there are.
pub(super) struct SealingRun {
    directory: tempfile::TempDir,
}

impl SealingRun {
    pub(super) fn new(sealed: Option<&str>, aside: Option<&str>) -> Self {
        let directory = tempfile::Builder::new()
            .prefix("atomos-ssh-sealing-")
            .tempdir()
            .expect("a directory of the test's own");
        let run = Self { directory };
        std::fs::create_dir_all(run.esp()).expect("an ESP");
        std::fs::create_dir_all(run.etc()).expect("an /etc/ssh");
        std::fs::write(run.esp().join("host.new"), NEW).expect("sealed");
        std::fs::write(run.etc().join("ssh_host_ed25519_key.pub"), "public").expect("made");
        for (name, content) in [("host.tpm", sealed), ("host.old", aside)] {
            if let Some(content) = content {
                std::fs::write(run.esp().join(name), content).expect("written");
            }
        }
        run
    }

    fn esp(&self) -> PathBuf {
        self.directory.path().join("esp")
    }

    fn etc(&self) -> PathBuf {
        self.directory.path().join("etc")
    }

    /// The first `count` of `steps` run, each as the unit runs it, on this
    /// run's ESP and `/etc/ssh`.
    pub(super) fn through(&self, steps: &[Vec<String>], count: usize) {
        let (esp, etc) = (
            self.esp().display().to_string(),
            self.etc().display().to_string(),
        );
        for step in &steps[..count] {
            let words: Vec<String> = step
                .iter()
                .map(|word| {
                    word.replace("/efi/EFI/atomos/ssh", &esp)
                        .replace("/etc/ssh", &etc)
                })
                .collect();
            let status = atomos_testkit::run::command(&words[0])
                .args(&words[1..])
                .status()
                .expect("the step runs");
            assert!(status.success(), "{words:?}");
        }
    }

    pub(super) fn read(&self, name: &str) -> Option<String> {
        std::fs::read_to_string(self.esp().join(name)).ok()
    }
}
