// SPDX-License-Identifier: Apache-2.0

//! Debian's package index of one release, fetched for an oracle alone and
//! asked there: what a name is, what it depends on, and what apt installs
//! for a set of names on a machine with nothing.

/// Where the index is fetched from: Debian's own redirector.
pub(crate) const ARCHIVE: &str = "http://deb.debian.org/debian";

/// Debian's package index of one release, fetched by apt into a directory of
/// the test's own and asked there: apt's answer, with none of the build
/// machine's state in it.
pub(crate) struct Index {
    root: tempfile::TempDir,
}

impl Index {
    /// The index of `suite` -- every component, as the build draws on them
    /// -- fetched from `archive`, a mirror of Debian's, and verified
    /// against Debian's keyring.
    pub(crate) fn fetched(archive: &str, suite: &str) -> Self {
        let root = tempfile::Builder::new()
            .prefix("atomos-index-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let keyring = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../atomos-engine/data/debian-archive-keyring.pgp");
        for directory in ["state/lists/partial", "cache/archives/partial", "parts"] {
            std::fs::create_dir_all(root.path().join(directory)).expect("apt's directories");
        }
        // No package installed: what [`Self::installed`] resolves onto.
        std::fs::write(root.path().join("state/status"), "").expect("an empty status");
        std::fs::write(
            root.path().join("sources.list"),
            format!(
                "deb [signed-by={}] {archive} {suite} main contrib non-free non-free-firmware\n",
                keyring.display()
            ),
        )
        .expect("the source");
        let index = Self { root };
        // apt ends 0 where an index file could not be fetched, or was
        // fetched and refused -- a hash that does not match the release's
        // while a mirror syncs -- and goes on without it: the names it holds
        // would then read as no packages. `--error-on=any` (apt 2.1.16, and
        // trixie's 3.0) makes every such warning an error, so an index cut
        // short fails here, with apt's reason, and never as names missing.
        let fetched = index.run("apt-get", &["update", "--error-on=any"]);
        assert!(
            fetched.status.success(),
            "apt could not fetch {suite}'s index: {}{}",
            String::from_utf8_lossy(&fetched.stdout),
            String::from_utf8_lossy(&fetched.stderr)
        );
        index
    }

    /// What apt installs for `names` -- package names or apt's patterns --
    /// onto a machine with nothing installed, recommends left out as the
    /// build leaves them (§15.5): each package's name.
    pub(crate) fn installed(&self, names: &[&str]) -> std::collections::BTreeSet<String> {
        let mut arguments = vec!["-s", "--no-install-recommends", "install"];
        arguments.extend_from_slice(names);
        let resolved = self.run("apt-get", &arguments);
        let said = String::from_utf8_lossy(&resolved.stdout);
        assert!(
            resolved.status.success(),
            "apt resolves {names:?}: {said}{}",
            String::from_utf8_lossy(&resolved.stderr)
        );
        said.lines()
            .filter_map(|line| line.strip_prefix("Inst "))
            .filter_map(|line| line.split(' ').next())
            .map(str::to_owned)
            .collect()
    }

    /// What `field` of the package `name`'s record says, if it says it.
    pub(crate) fn field(&self, name: &str, field: &str) -> Option<String> {
        let record = self.ask(&["show", "--no-all-versions", name]);
        String::from_utf8_lossy(&record.stdout)
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{field}: ")).map(str::to_owned))
    }

    /// What `field` of each package of `names` says, by its name, in one
    /// question: a package whose record does not say it is left out.
    pub(crate) fn fields(
        &self,
        names: &[&str],
        field: &str,
    ) -> std::collections::BTreeMap<String, String> {
        let mut arguments = vec!["show", "--no-all-versions"];
        arguments.extend_from_slice(names);
        let records = self.ask(&arguments);
        let prefix = format!("{field}: ");
        String::from_utf8_lossy(&records.stdout)
            .split("\n\n")
            .filter_map(|record| {
                let name = record
                    .lines()
                    .find_map(|line| line.strip_prefix("Package: "))?;
                let value = record.lines().find_map(|line| line.strip_prefix(&prefix))?;
                Some((name.to_owned(), value.to_owned()))
            })
            .collect()
    }

    /// `apt-cache`, asked of this index alone.
    pub(crate) fn ask(&self, arguments: &[&str]) -> std::process::Output {
        self.run("apt-cache", arguments)
    }

    fn run(&self, program: &str, arguments: &[&str]) -> std::process::Output {
        let at = |directory: &str| self.root.path().join(directory).display().to_string();
        let user = std::env::var("USER").unwrap_or_else(|_| "root".to_owned());
        let options = [
            format!("Dir::State={}", at("state")),
            // Its own empty record of what is installed, never the build
            // machine's: dpkg's path is absolute, outside `Dir::State`.
            format!("Dir::State::status={}", at("state/status")),
            format!("Dir::Cache={}", at("cache")),
            format!("Dir::Etc::SourceList={}", at("sources.list")),
            format!("Dir::Etc::SourceParts={}", at("parts")),
            format!("Dir::Etc::Preferences={}", at("preferences")),
            format!("Dir::Etc::PreferencesParts={}", at("parts")),
            "Debug::NoLocking=1".to_owned(),
            format!("APT::Sandbox::User={user}"),
            "Acquire::Languages=none".to_owned(),
        ];
        let mut command = atomos_testkit::run::command(program);
        // apt's reason in the words a log reader searches for.
        command.env("LC_ALL", "C");
        for option in &options {
            command.args(["-o", option]);
        }
        command
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{program} runs: {}", atomos_error::said(&error)))
    }
}
