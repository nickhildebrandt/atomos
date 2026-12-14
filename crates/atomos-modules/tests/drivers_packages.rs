// SPDX-License-Identifier: Apache-2.0

//! Every package a driver category names is one Debian has, and none of them
//! binds the machine to the X server: asked of Debian's own index.
//!
//! Behind the `network` feature: it fetches the index from Debian's archive.

#![cfg(feature = "network")]

/// The one thing this file cannot answer on its own: a name in a list is a name
/// somebody typed, and a typo in one is a build that fails after it has already
/// laid a root and installed half of a system. So the names are
/// asked of a real package index — §7's rule, and the same reason `nft --check`
/// is asked about a ruleset.
///
/// The index is fetched for this test alone, of the release every image is
/// built from (§12c), and checked against Debian's archive keyring, which
/// the engine keeps in its `data/` (§5d rule 7): never the build machine's own, which is whatever release it
/// runs and whatever it last fetched -- the test laptop had fetched nothing,
/// and every name read as missing.
#[test]
#[ignore = "an oracle: needs apt and the network, and the mechanism stage runs it"]
fn every_package_a_category_names_is_a_package_debian_has() {
    use atomos_config::schema::hardware::Hardware;

    let suite = atomos_config::debian::RELEASE;
    let index = Index::fetched(suite);

    let every = [
        Hardware::AmdGraphics,
        Hardware::IntelGraphics,
        Hardware::NvidiaGraphics,
        Hardware::Audio,
        Hardware::Wifi,
    ];
    let names = atomos_modules::drivers::packages(&every);
    assert!(names.len() > 20, "the categories name more than {names:?}");

    let mut missing = Vec::new();
    for name in &names {
        let found = index.ask(&["show", name]);
        // A record with a version in it, rather than only a successful exit:
        // `apt-cache show` is content to print a virtual package's record, and
        // a virtual package is not something apt can install.
        let record = String::from_utf8_lossy(&found.stdout);
        if !found.status.success() || !record.contains("\nVersion: ") {
            missing.push(name.clone());
        }
    }
    assert!(
        missing.is_empty(),
        "on {suite}, these are not packages: {missing:?}"
    );

    // And none of them pulls in the X server, which is §12c's rule asked of
    // Debian's own dependency graph rather than of our list: a Mesa package
    // that started depending on it would be found here rather than shipped.
    let mut binding = Vec::new();
    for name in &names {
        let graph = index.ask(&[
            "depends",
            "--recurse",
            "--no-recommends",
            "--no-suggests",
            "--no-conflicts",
            "--no-breaks",
            "--no-replaces",
            "--no-enhances",
            name,
        ]);
        let graph = String::from_utf8_lossy(&graph.stdout);
        if graph
            .lines()
            .any(|line| line.trim().trim_start_matches("Depends: ") == "xserver-xorg-core")
        {
            binding.push(name.clone());
        }
    }
    assert!(
        binding.is_empty(),
        "on {suite}, these bind the machine to the X server: {binding:?}"
    );
}

/// Debian's package index of one release, fetched by apt into a directory of
/// the test's own and asked there: apt's answer, with none of the build
/// machine's state in it.
struct Index {
    root: tempfile::TempDir,
}

impl Index {
    /// The index of `suite` -- every component the driver categories draw
    /// on -- fetched from Debian's archive and verified against its keyring.
    fn fetched(suite: &str) -> Self {
        let root = tempfile::Builder::new()
            .prefix("atomos-drivers-index-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let keyring = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../atomos-engine/data/debian-archive-keyring.pgp");
        for directory in ["state/lists/partial", "cache/archives/partial", "parts"] {
            std::fs::create_dir_all(root.path().join(directory)).expect("apt's directories");
        }
        std::fs::write(
            root.path().join("sources.list"),
            format!(
                "deb [signed-by={}] http://deb.debian.org/debian {suite} main contrib non-free \
                 non-free-firmware\n",
                keyring.display()
            ),
        )
        .expect("the source");
        let index = Self { root };
        let fetched = index.run("apt-get", &["update"]);
        assert!(
            fetched.status.success(),
            "apt could not fetch {suite}'s index: {}",
            String::from_utf8_lossy(&fetched.stderr)
        );
        index
    }

    /// `apt-cache`, asked of this index alone.
    fn ask(&self, arguments: &[&str]) -> std::process::Output {
        self.run("apt-cache", arguments)
    }

    fn run(&self, program: &str, arguments: &[&str]) -> std::process::Output {
        let at = |directory: &str| self.root.path().join(directory).display().to_string();
        let user = std::env::var("USER").unwrap_or_else(|_| "root".to_owned());
        let options = [
            format!("Dir::State={}", at("state")),
            format!("Dir::Cache={}", at("cache")),
            format!("Dir::Etc::SourceList={}", at("sources.list")),
            format!("Dir::Etc::SourceParts={}", at("parts")),
            format!("Dir::Etc::Preferences={}", at("preferences")),
            format!("Dir::Etc::PreferencesParts={}", at("parts")),
            "Debug::NoLocking=1".to_owned(),
            format!("APT::Sandbox::User={user}"),
            "Acquire::Languages=none".to_owned(),
        ];
        let mut command = std::process::Command::new(program);
        for option in &options {
            command.args(["-o", option]);
        }
        command
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{program} runs: {}", atomos_journal::said(&error)))
    }
}
