// SPDX-License-Identifier: Apache-2.0

//! The containers module (Q-142, Q-177): what it writes for a machine's
//! containers and pods, held to golden files, and the Quadlet files read by
//! Podman's own generator. That a machine runs its containers from the store
//! a build writes is the virtual machine's to show
//! (`a_machine_runs_its_containers_from_the_images_its_build_baked`).

use std::path::PathBuf;
use std::process::Command;

mod base;

/// A machine with a container on a network of containers and a pod with one
/// in it, their images `whoami` and `wiki`.
fn boxes(whoami: &str, wiki: &str) -> String {
    format!(
        "name: gw\ndomain: office.example.com\nnetworks:\n  - name: lan\n    role: \
         provider\n    vlan: 10\n    address: 192.168.10.1/24\n  - name: pods\n    role: \
         provider\n    address: 10.88.0.1/24\n  - name: wan\n    role: consumer\n    \
         address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, \
         149.112.112.112]\nvault:\n  unlock: passphrase\ncontainers:\n  - name: whoami\n    \
         image: {whoami}\n    network: pods\n    port: 80\n    reachable_from: [lan]\n  - \
         name: wikiweb\n    image: {wiki}\n    pod: wiki\npods:\n  - name: wiki\n    \
         network: pods\n    port: 80\n    reachable_from: [lan]\n"
    )
}

/// A cache of the test's own, where its images are kept.
struct Kept(PathBuf);

impl Kept {
    fn new(name: &str) -> Self {
        let at =
            std::env::temp_dir().join(format!("atomos-containers-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at);
        Self(at)
    }

    fn cache(&self) -> atomos_engine::store::Cache {
        atomos_engine::store::Cache::at(&self.0).expect("a usable cache")
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn golden() {
    let kept = Kept::new("golden");
    let cache = kept.cache();
    let source = boxes(
        &base::kept_image(&cache, "whoami"),
        &base::kept_image(&cache, "wiki"),
    );
    base::built_with_images(&source, &cache).golden("containers", "containers/boxes");
}

#[test]
fn a_container_that_uses_a_database_has_an_account_at_the_id_it_runs_as() {
    // Its image runs as `serve`, whom the image's /etc/passwd gives 1001:
    // the machine's account of the container's name has the first id of its
    // range and 1001 more, which PostgreSQL's peer names the role it is
    // given. Its unit is handed the socket and told where its database is.
    let kept = Kept::new("accounts");
    let cache = kept.cache();
    let image = base::kept_image_as(
        &cache,
        "notes",
        "serve:serve",
        Some("root:x:0:0:root:/root:/bin/sh\nserve:x:1001:1001::/srv:/sbin/nologin\n"),
    );
    let source = format!(
        "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
         address: 192.168.10.1/24\n  - name: pods\n    role: provider\n    address: \
         10.88.0.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\npostgres:\n  \
         databases:\n    - name: notes\ncontainers:\n  - name: jotter\n    image: \
         {image}\n    network: pods\n    databases:\n      - name: notes\n"
    );
    let built = base::built_with_images(&source, &cache);
    let first = atomos_config::schema::containers::first_id("jotter");
    let passwd =
        String::from_utf8_lossy(built.image.read("/etc/passwd").expect("accounts")).into_owned();
    let wanted = format!("jotter:x:{}:{}:", first + 1001, first + 1001);
    assert!(
        passwd.lines().any(|line| line.starts_with(&wanted)),
        "{wanted} in:\n{passwd}"
    );
    let unit = String::from_utf8_lossy(
        built
            .image
            .read("/etc/containers/systemd/jotter.container")
            .expect("its Quadlet file"),
    )
    .into_owned();
    for line in [
        "Wants=atomos-postgresql-databases.service",
        "After=atomos-postgresql-databases.service",
        "Volume=/run/postgresql:/run/postgresql:ro",
        "Environment=DATABASE_URL=postgresql://jotter@localhost/notes?host=/run/postgresql",
        "Environment=PGUSER=jotter",
    ] {
        assert!(unit.lines().any(|held| held == line), "{line} in:\n{unit}");
    }
}

#[test]
#[should_panic(expected = "run as one id")]
fn two_containers_of_one_pod_that_run_as_one_id_are_not_given_one_account() {
    // One range, one id: PostgreSQL would take the two for one role.
    let kept = Kept::new("one-id");
    let cache = kept.cache();
    let image = base::kept_image(&cache, "notes");
    let source = format!(
        "name: gw\nnetworks:\n  - name: lan\n    role: provider\n    vlan: 10\n    \
         address: 192.168.10.1/24\n  - name: pods\n    role: provider\n    address: \
         10.88.0.1/24\n  - name: wan\n    role: consumer\n    address: dhcp\n    public: true\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\npostgres:\n  \
         databases:\n    - name: notes\ncontainers:\n  - name: jotter\n    image: \
         {image}\n    pod: desk\n    databases:\n      - name: notes\n  - name: scribe\n    \
         image: {image}\n    pod: desk\n    databases:\n      - name: notes\npods:\n  - \
         name: desk\n    network: pods\n"
    );
    base::built_with_images(&source, &cache);
}

#[test]
fn an_image_is_named_as_the_build_fetches_it() {
    // The configuration names an image as a unit asks Podman for it; the
    // build names it so in the store. One rule, held equal.
    let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    for written in [
        "redis".to_owned(),
        "redis:7-alpine".to_owned(),
        "library/redis:7".to_owned(),
        "docker.io/redis".to_owned(),
        "index.docker.io/traefik/whoami:v1.10".to_owned(),
        "ghcr.io/owner/name:1.2".to_owned(),
        "localhost:5000/base".to_owned(),
        format!("redis@{digest}"),
        format!("ghcr.io/owner/name@{digest}"),
    ] {
        assert_eq!(
            atomos_config::schema::containers::podman_name(&written),
            atomos_oci::Reference::parse(&written)
                .expect("a reference")
                .named(),
            "for {written}"
        );
    }
}

#[test]
#[ignore = "an oracle: needs Podman's Quadlet generator and systemd-analyze, and the mechanism stage runs it"]
fn quadlet_makes_units_systemd_scores_under_their_ceiling() {
    // The Quadlet files the build writes, given to Podman's own generator,
    // which makes the units of them as it does at boot; and each unit, with
    // the drop-in the build writes for it, scored offline: under the ceiling
    // the running machine is held to (`hardening:confined/<unit>`).
    use atomos_config::expectations::CONTAINER_EXPOSURE;
    let kept = Kept::new("quadlet");
    let cache = kept.cache();
    let source = boxes(
        &base::kept_image(&cache, "whoami"),
        &base::kept_image(&cache, "wiki"),
    );
    let built = base::built_with_images(&source, &cache);
    let at = kept.0.join("quadlet");
    let (given, made, root) = (at.join("given"), at.join("made"), at.join("root"));
    for directory in [&given, &made] {
        std::fs::create_dir_all(directory).expect("a directory");
    }
    for (path, entry) in built.image.entries() {
        let (Some(name), atomos_modulekit::rootfs::Content::File(bytes)) =
            (path.strip_prefix("etc/containers/systemd/"), &entry.content)
        else {
            continue;
        };
        std::fs::write(given.join(name), bytes).expect("a Quadlet file");
    }
    let out = Command::new("/usr/libexec/podman/quadlet")
        .arg("-no-kmsg-log")
        .arg(&made)
        .env("QUADLET_UNIT_DIRS", &given)
        .output()
        .expect("the generator runs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let units = root.join("etc/systemd/system");
    std::fs::create_dir_all(&units).expect("a directory");
    let program = root.join("usr/bin/podman");
    std::fs::create_dir_all(program.parent().expect("a directory")).expect("a directory");
    std::fs::write(&program, b"").expect("the program the units name");
    for unit in ["whoami.service", "wikiweb.service", "wiki-pod.service"] {
        std::fs::copy(made.join(unit), units.join(unit))
            .unwrap_or_else(|error| panic!("the generator made {unit}: {error}"));
        let dropped = format!("etc/systemd/system/{unit}.d/90-atomos-hardening.conf");
        let drop_in = built
            .image
            .read(&format!("/{dropped}"))
            .expect("the drop-in");
        std::fs::create_dir_all(units.join(format!("{unit}.d"))).expect("a directory");
        std::fs::write(root.join(&dropped), drop_in).expect("the drop-in");
        let out = Command::new("systemd-analyze")
            .arg("security")
            .arg("--offline=true")
            .arg(format!("--root={}", root.display()))
            .arg(format!("--threshold={CONTAINER_EXPOSURE}"))
            .arg(unit)
            .env("LANG", "C")
            .output()
            .expect("systemd-analyze runs");
        let said = String::from_utf8_lossy(&out.stdout);
        let score = said
            .lines()
            .find(|line| line.contains("Overall exposure level"))
            .unwrap_or_else(|| panic!("no overall level for {unit} in:\n{said}"));
        assert!(
            out.status.success(),
            "{unit} over {CONTAINER_EXPOSURE}: {score}"
        );
    }
}
