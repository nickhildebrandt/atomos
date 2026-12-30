// SPDX-License-Identifier: Apache-2.0

//! The acceptance tests' fixtures as the tests change them before they build
//! them: each change a named function here, which the test that builds the
//! form calls and `tests/validate.rs` validates in seconds ([`FORMS`]) -- so
//! that a form a rule refuses fails at stage 2, not at stage 3 (M0.58's
//! review, M5). And the fixtures whose tests build them with no
//! administrator.

use std::path::{Path, PathBuf};

use super::administrator::{Acknowledged, acknowledging};
use super::guarding::{ALLOWANCE, NARROWED, NARROWED_ACKNOWLEDGED, POOL, collection, tests};

/// `text`, a fixture's, with `from` -- which it holds exactly once -- in
/// place of `to`. A fixture changed under a test fails the test here, by
/// name, rather than leaving it to test a machine it never described: stage
/// 3 at 0ee0371e found a backup's second dataset never made, its anchor
/// indented as the fixture no longer was.
pub(crate) fn edited(text: &str, from: &str, to: &str) -> String {
    assert_eq!(
        text.matches(from).count(),
        1,
        "the fixture does not hold {from:?} exactly once:\n{text}"
    );
    text.replacen(from, to, 1)
}

/// The fixtures, by their directory under `data/machines` and the name
/// their project gives itself, that their tests build with no administrator
/// admitted -- each with what it is: validated as they are alone. One list,
/// `data/built-without-an-administrator.tsv`, which atomos-config's tests
/// read too. The acceptance tests' `admitted` refuses a project of these
/// names but where [`FORMS`] holds a form of the fixture, which is
/// validated admitted: a test of one that starts admitting an administrator
/// is told to take it off that list or to name the form it builds.
pub(crate) fn built_without_an_administrator() -> Vec<(&'static str, &'static str, &'static str)> {
    /// The list's rows: a fixture's directory, its project's name, and
    /// what it is.
    const UNADMINISTERED: atomos_tsv::Form<3> =
        atomos_tsv::Form::new(["fixture", "project", "why"]);
    UNADMINISTERED
        .rows(include_str!(
            "../../data/built-without-an-administrator.tsv"
        ))
        .map(|row| {
            let [fixture, project, why] = row
                .unwrap_or_else(|refused| {
                    panic!(
                        "data/built-without-an-administrator.tsv: {}",
                        atomos_error::said(&refused)
                    )
                })
                .values;
            (fixture, project, why)
        })
        .collect()
}

/// A change of a fixture's file, of its text.
pub(crate) type Change = fn(&str) -> String;

/// What a form's project is given before it is checked or built, beside the
/// changes of its files: in the project's directory, `project`, what the
/// test makes there -- a program the project brings, built from its source
/// -- and, by `store`, each secret its vault is to hold, an entry and its
/// value, stored as the administrator the test admitted.
pub(crate) type Given = fn(project: &Path, store: &dyn Fn(&str, &str));

/// A fixture as a test changes it before it builds it, with an administrator
/// admitted: what [`FORMS`] lists.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Form {
    /// The form, as a test calls it.
    pub(crate) name: &'static str,
    /// Its fixture, by its directory under `data/machines`.
    pub(crate) fixture: &'static str,
    /// The machine's file it changes, by its name, and the change of its
    /// text.
    pub(crate) machine: Option<(&'static str, Change)>,
    /// The change of its project's file, where it changes that.
    pub(crate) project: Option<Change>,
    /// What its machine raises and the test acknowledges, after the
    /// changes: written by [`acknowledging`] as the findings raised say it.
    pub(crate) acknowledges: &'static [Acknowledged],
    /// What its project is given before it is checked or built, where it
    /// is given anything ([`Given`]).
    pub(crate) given: Option<Given>,
}

/// Every fixture as a test changes it before it builds it.
pub(crate) const FORMS: [Form; 23] = [
    OBSERVED,
    Form {
        name: "kept, its pool encrypted",
        fixture: "kept",
        machine: Some(("kept.atomos.yaml", kept_encrypted)),
        project: None,
        acknowledges: &[],
        given: None,
    },
    Form {
        name: "kept, its vault opened by a passphrase typed",
        fixture: "kept",
        machine: Some(("kept.atomos.yaml", unlocked_by_a_passphrase)),
        project: Some(with_no_machine_sealed),
        acknowledges: &[],
        given: None,
    },
    Form {
        name: "the gateway, with its WireGuard access",
        fixture: "gateway",
        machine: None,
        project: Some(gateway_project_with_wireguard),
        acknowledges: &[],
        given: None,
    },
    Form {
        name: "the guarding gateway",
        fixture: "gateway",
        machine: Some(("gateway.atomos.yaml", guarding_gateway)),
        project: Some(guarding_project),
        acknowledges: &[],
        given: None,
    },
    Form {
        name: "the guarding gateway on a pool",
        fixture: "gateway",
        machine: Some(("gateway.atomos.yaml", gateway_on_a_pool)),
        project: Some(allowing_project),
        acknowledges: ON_A_POOL,
        given: None,
    },
    Form {
        name: "the neighbours' router on a pool",
        fixture: "neighbours",
        machine: Some(("router.atomos.yaml", kept_on_a_pool)),
        project: None,
        acknowledges: ON_A_POOL,
        given: None,
    },
    Form {
        name: "the flipped machine, taking pushed versions",
        fixture: "flipped",
        machine: Some(("flipped.atomos.yaml", flipped_pushed)),
        project: Some(flipped_project_wired),
        acknowledges: SEALED_ACKNOWLEDGES,
        given: None,
    },
    Form {
        name: "the flipped machine with a desktop for ada",
        fixture: "flipped",
        machine: Some(("flipped.atomos.yaml", flipped_desktop_of_the_example)),
        project: Some(flipped_project_of_a_desktop),
        acknowledges: ROOT_READS_THE_DESKTOP,
        given: None,
    },
    Form {
        name: "the bounded machine, of a project with administrators",
        fixture: "bounded",
        machine: Some(("bounded.atomos.yaml", bounded_updated_by_stick)),
        project: None,
        acknowledges: BY_STICK,
        given: None,
    },
    Form {
        name: "the member, taking pushed versions",
        fixture: "member",
        machine: None,
        project: None,
        acknowledges: &[],
        given: None,
    },
    Form {
        name: "the member, ten of its buckets taken out",
        fixture: "member",
        machine: None,
        project: Some(member_taking_out_ten),
        acknowledges: &[],
        given: None,
    },
    Form {
        name: "the member, eleven of its buckets taken out",
        fixture: "member",
        machine: None,
        project: Some(member_taking_out_eleven),
        acknowledges: &[],
        given: None,
    },
    Form {
        name: "the backed-up files machine, administered on a network of its own",
        fixture: "backup",
        machine: Some(("files.atomos.yaml", files_administered)),
        project: Some(backed_up_administered),
        acknowledges: ROOT_READS_FILES,
        given: None,
    },
    Form {
        name: "the backed-up keeper, its vault opened by its TPM",
        fixture: "backup",
        machine: Some(("keeper.atomos.yaml", keeper_opened_by_its_tpm)),
        project: Some(backed_up_administered),
        acknowledges: SEALED_ACKNOWLEDGES,
        given: None,
    },
    POOLED_SERVING,
    POOLED_TUNNELLED,
    Form {
        name: "the flipped machine, a service keeping its data on a pool",
        fixture: "flipped",
        machine: Some(("flipped.atomos.yaml", flipped_keeping)),
        project: Some(flipped_project_planed),
        acknowledges: KEEPING_ON_A_POOL,
        given: None,
    },
    Form {
        name: "the flipped machine's version after, the service's data kept",
        fixture: "flipped",
        machine: Some(("flipped.atomos.yaml", flipped_kept)),
        project: Some(flipped_project_planed),
        acknowledges: KEEPING_ON_A_POOL,
        given: None,
    },
    PROVIDING,
    SKEWED_BESIDE,
    Form {
        name: "the flipped machine, a person's home on a pool and her file written",
        fixture: "flipped",
        machine: Some(("flipped.atomos.yaml", flipped_home_written)),
        project: Some(flipped_project_wired),
        acknowledges: HOME_ON_A_POOL,
        given: None,
    },
    Form {
        name: "the flipped machine's version after, a newcomer written apart beside her",
        fixture: "flipped",
        machine: Some(("flipped.atomos.yaml", flipped_home_kept)),
        project: Some(flipped_project_wired),
        acknowledges: HOME_ON_A_POOL,
        given: None,
    },
];

/// The pooled machine made a router: a network it provides, tagged on its
/// card, of a project with a domain and no plane, which a network served
/// does not ask (D-20261229-2348-3) -- the resolver, the DHCP server and the
/// time server on it beside the rest (roadmap M4.9's trace).
pub(crate) const PROVIDING: Form = Form {
    name: "the pooled machine, providing a network",
    fixture: "pooled",
    machine: Some(("pooled.atomos.yaml", pooled_providing)),
    project: Some(pooled_project_providing),
    acknowledges: &[Acknowledged {
        warning: "pool-without-integrity",
        because: "the hypervisor keeps the virtual disk on redundant storage",
    }],
    given: None,
};

/// The skewed machine beside its way out (Q-330; finding acts-r5-1, the
/// study leasewayout): on two networks that are no way out and serving a
/// third, of a project with a domain, its Management Plane on the machine
/// and every free threat feed, as a managed project that resolves upstream
/// writes them (Q-511, decision 0089).
pub(crate) const SKEWED_BESIDE: Form = Form {
    name: "skewed, beside networks that are no way out and serving lan",
    fixture: "skewed",
    machine: Some(("skewed.atomos.yaml", skewed_beside_its_way_out)),
    project: Some(skewed_project_beside),
    acknowledges: &[
        Acknowledged {
            warning: "state-in-memory",
            because: "a test machine, started for its claims and thrown away with all it handed \
                      out",
        },
        STAGED_BY_THE_TEST,
        ESCROWED_NOWHERE,
    ],
    given: None,
};

/// [`SKEWED_BESIDE`]'s machine: on `storage` and `public` by DHCP and on
/// `lan`, which it serves, each on a card of its own, after its own
/// networks; the resolvers it forwards to; its vault, which keeps the
/// project's CA a served network's machine is issued by, opened by its
/// TPM, which its test acknowledges as [`SEALED_ACKNOWLEDGES`] says; the
/// network a pushed version arrives on, the one it serves,
/// as a project with administrators signs its versions (decision 0098);
/// and its line of sleep taken out, as a machine that serves a
/// network never sleeps (Q-518).
pub(crate) fn skewed_beside_its_way_out(machine: &str) -> String {
    let awake = machine
        .lines()
        .filter(|line| !line.starts_with("sleep: "))
        .fold(String::new(), |mut awake, line| {
            awake.push_str(line);
            awake.push('\n');
            awake
        });
    edited(
        &awake,
        "keyboard:",
        "  - network: storage\n    role: consumer\n    address: dhcp\n    socket: \
         pci-0000:00:11.0\n    tagged: false\n  - network: public\n    role: consumer\n    \
         address: dhcp\n    socket: pci-0000:00:12.0\n    tagged: false\n  - network: lan\n    \
         role: provider\n    socket: pci-0000:00:13.0\n    tagged: false\ndns:\n  upstream: \
         [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: tpm\n\
         updates: { reachable_from: [lan] }\nkeyboard:",
    )
}

/// [`SKEWED_BESIDE`]'s project: after its way out, `storage`, numbered
/// privately, `public`, numbered from public space with its range written
/// -- RFC 2544's, of no private block --, and `lan` with its range, VLAN
/// and pool of addresses; its domain, its Management Plane on the machine
/// and every free threat feed.
pub(crate) fn skewed_project_beside(project: &str) -> String {
    let declared = edited(
        &edited(
            project,
            "\nname: skewed\n",
            "\nname: skewed\ndomain: home.arpa\n",
        ),
        "    internet: outbound\n",
        "    internet: outbound\n  - name: storage\n    internet: none\n  - name: public\n    \
         internet: none\n    range: 198.19.2.0/24\n  - name: lan\n    range: 192.168.60.0/24\n    \
         vlan: 60\n    dhcp: 192.168.60.100-192.168.60.200\n",
    );
    format!("{declared}plane: skewed\nthreats:\n  - feed: feodo\n  - feed: drop\n")
}

/// [`PROVIDING`]'s machine: `private` provided, tagged on the card `lan` is
/// on; and its line of sleep taken out, as a machine that provides a network
/// never sleeps, which follows and is not written (Q-518).
pub(crate) fn pooled_providing(machine: &str) -> String {
    let awake = machine
        .lines()
        .filter(|line| !line.starts_with("sleep: "))
        .fold(String::new(), |mut awake, line| {
            awake.push_str(line);
            awake.push('\n');
            awake
        });
    edited(
        &awake,
        "    tagged: false\n",
        "    tagged: false\n  - network: private\n    role: provider\n    socket: \
         pci-0000:00:10.0\n    tagged: true\n",
    )
}

/// [`PROVIDING`]'s project: its domain, which a machine that serves a
/// network needs (Q-278), and `private` with its range, VLAN and pool of
/// addresses.
pub(crate) fn pooled_project_providing(project: &str) -> String {
    let lan = "  - name: lan\n    internet: none\n";
    edited(
        &edited(
            project,
            "\nname: pooled\n",
            "\nname: pooled\ndomain: home.arpa\n",
        ),
        lan,
        &format!(
            "{lan}  - name: private\n    internet: none\n    range: 192.168.10.0/24\n    \
             vlan: 10\n    dhcp: 192.168.10.100-192.168.10.200\n"
        ),
    )
}

/// The project's own services the pooled machine serves (M3.22): each but
/// the last a probe of the devices its words open, running coreutils' `dd`
/// once against a device file -- one the test makes or loads after the
/// boot, or the TPM's resource manager, which no service is given --
/// opening it and nothing more (`count=0`) -- and so failing at the boot,
/// its file not yet there or refused it, and started again by the test;
/// and `keeper`, which runs on, whose sandbox the test writes into as its
/// account.
///
/// - `chip-owned`, granted `gpio`, opens `/dev/gpiochip0`, the group
///   `atomos-gpio`'s, `0660`, as udev's rule gives a GPIO chip.
/// - `chip-unowned`, granted `serial` alone, opens the same file: its
///   group refuses it.
/// - `chip-unallowed`, granted `serial` alone, opens `/dev/gpiochip1`,
///   everybody's, `0666`: the device policy refuses it.
/// - `listener`, granted `microphone`, reads a sound card's capture.
/// - `player`, granted `audio`, reads the same capture: its group refuses it.
/// - `player-out`, granted `audio`, writes the card's playback.
/// - `tpm-unowned`, granted `serial` alone -- no word grants the TPM (Q-193
///   as amended by D-20261229-2152-8) -- opens the TPM's resource manager,
///   `/dev/tpmrm0`, the group `tss`'s: its group refuses it.
/// - `tpm-unallowed`, granted `serial` alone, opens `/dev/tpmrm-everybody`,
///   the resource manager's own number made everybody's: the device policy
///   refuses it.
pub(crate) const NATIVE_SERVICES: &str = "
services:
  - name: chip-owned
    command: [/usr/bin/dd, if=/dev/gpiochip0, of=/dev/null, count=0]
    devices: [gpio]
  - name: chip-unowned
    command: [/usr/bin/dd, if=/dev/gpiochip0, of=/dev/null, count=0]
    devices: [serial]
  - name: chip-unallowed
    command: [/usr/bin/dd, if=/dev/gpiochip1, of=/dev/null, count=0]
    devices: [serial]
  - name: listener
    command: [/usr/bin/dd, if=/dev/snd/pcmC0D0c, of=/dev/null, count=0]
    devices: [microphone]
  - name: player
    command: [/usr/bin/dd, if=/dev/snd/pcmC0D0c, of=/dev/null, count=0]
    devices: [audio]
  - name: player-out
    command: [/usr/bin/dd, if=/dev/zero, of=/dev/snd/pcmC0D0p, count=0]
    devices: [audio]
  - name: tpm-unowned
    command: [/usr/bin/dd, if=/dev/tpmrm0, of=/dev/null, count=0]
    devices: [serial]
  - name: tpm-unallowed
    command: [/usr/bin/dd, if=/dev/tpmrm-everybody, of=/dev/null, count=0]
    devices: [serial]
  - name: keeper
    command: [/usr/bin/sleep, infinity]
";

/// The line of a fixture that lets the machine sleep: a machine that runs
/// a service of the project's never does (Q-518), and the line follows
/// from the services, so it is not written.
const SLEEPS: &str = "sleep: allowed  # lid, keys and idle time may suspend it; a machine that \
                      provides anything never sleeps (derived)\n";

/// The pooled machine serving the project's own services
/// ([`pooled_serving`]), its project managed with its plane there.
pub(crate) const POOLED_SERVING: Form = Form {
    name: "the pooled machine, serving the project's own services",
    fixture: "pooled",
    machine: Some(("pooled.atomos.yaml", pooled_serving)),
    project: Some(pooled_project_planed),
    acknowledges: SERVING_ON_A_POOL,
    given: None,
};

/// The pooled machine running a tunnel its project brings itself
/// ([`pooled_tunnelled`]), its project managed with its plane there: the
/// program built by the test from its source and placed by `files`, its
/// secret stored in the project's vault ([`tunnel_given`]).
pub(crate) const POOLED_TUNNELLED: Form = Form {
    name: "the pooled machine, running a tunnel its project brings itself",
    fixture: "pooled",
    machine: Some(("pooled.atomos.yaml", pooled_tunnelled)),
    project: Some(pooled_project_planed),
    acknowledges: TUNNELLING_ON_A_POOL,
    given: Some(tunnel_given),
};

/// The tunnel of the owner's F2 as a project brings it (roadmap M3.242,
/// M3.193): its own program, placed by `files` under `/opt` where its unit
/// executes native code from; `CAP_NET_ADMIN` and the tunnel's device and
/// nothing more; its key from the vault, as a credential; and the node key
/// its program makes at its first start under `/etc/tunnel`, kept in its
/// state directory.
const TUNNELLED: &str = "files:
  - from: tunnel
    to: /opt/tunnel/bin/tunnel
    mode: \"0755\"
services:
  - name: tunnel
    command: [/opt/tunnel/bin/tunnel]
    capabilities: [CAP_NET_ADMIN]
    devices: [tun]
    credentials:
      - name: auth-key
        secret: vault:tunnel-auth-key
    state:
      - file: /etc/tunnel/node.key
";

/// The vault's entry of the tunnel's key, and the key: a test's, which its
/// test knows only by how long it is.
pub(crate) const TUNNEL_SECRET: (&str, &str) =
    ("tunnel-auth-key", "the key a test of the tunnel gives it");

/// The pooled machine running [`TUNNELLED`], never asleep.
pub(crate) fn pooled_tunnelled(fixture: &str) -> String {
    format!("{}{TUNNELLED}", edited(fixture, SLEEPS, ""))
}

/// What [`pooled_tunnelled`] raises, and why its test builds it anyway.
const TUNNELLING_ON_A_POOL: &[Acknowledged] = &[
    Acknowledged {
        warning: "pool-without-integrity",
        because: "the hypervisor keeps the virtual disk on redundant storage",
    },
    Acknowledged {
        warning: "application-without-tests",
        because: "the tunnel's own test is the test of its grants, which asks what it holds",
    },
    Acknowledged {
        warning: "service-granted",
        because: "the tunnel is granted what a tunnel needs, which its test holds it to alone",
    },
];

/// [`POOLED_TUNNELLED`]'s project given its tunnel: the program, built by
/// the toolchain that built the test from its one source of the standard
/// library alone, static, into the project beside its machine's file,
/// where `files` takes it from; and its key, stored in the vault.
///
/// # Panics
///
/// Where the toolchain does not build it.
pub(crate) fn tunnel_given(project: &Path, store: &dyn Fn(&str, &str)) {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/programs/tunnel.rs");
    let built = atomos_testkit::run::command("rustc")
        .args([
            "--edition",
            "2024",
            "-D",
            "warnings",
            "-C",
            "target-feature=+crt-static",
            "-C",
            "panic=abort",
            "-o",
        ])
        .arg(project.join("tunnel"))
        .arg(&source)
        .output()
        .expect("rustc runs: the test was built by it");
    assert!(
        built.status.success(),
        "the tunnel's program: {}",
        String::from_utf8_lossy(&built.stderr)
    );
    store(TUNNEL_SECRET.0, TUNNEL_SECRET.1);
}

/// What a pool of one disk raises once its machine serves a service of the
/// project's, which the risk analysis holds to a redundant pool, and to a
/// test of each service's behaviour, and why the tests build it anyway.
const SERVING_ON_A_POOL: &[Acknowledged] = &[
    Acknowledged {
        warning: "pool-without-integrity",
        because: "the hypervisor keeps the virtual disk on redundant storage",
    },
    Acknowledged {
        warning: "application-without-tests",
        because: "each probes the devices its words open, which the test of the natives asks",
    },
    Acknowledged {
        warning: "service-granted",
        because: "each probe is granted the devices whose locks the test of the natives asks of",
    },
];

/// The pooled machine serving [`NATIVE_SERVICES`], never asleep.
pub(crate) fn pooled_serving(fixture: &str) -> String {
    format!("{}{NATIVE_SERVICES}", edited(fixture, SLEEPS, ""))
}

/// The flipped machine's pool, the pooled machine's: one disk, the
/// installer's, holding the slots and the pool.
const KEEPING_POOL: &str =
    "pools:\n  - name: data\n    capacity: 2GiB\n    disks: 1\nfile_cache: 50%\n";

/// `project` with its plane on `machine`, said to be asked by `why`: a
/// project whose machine offers a service of its own or serves a VPN access
/// is managed, and its one atomos Management Plane runs on the one machine
/// it writes (Q-511, Q-621).
pub(crate) fn planed(project: &str, machine: &str, why: &str) -> String {
    format!("{project}plane: {machine}  # {why} makes the project a managed one\n")
}

/// The pooled machine's project, its plane on it: [`pooled_serving`]'s.
pub(crate) fn pooled_project_planed(project: &str) -> String {
    planed(project, "pooled", "a service of its own")
}

/// The flipped machine's project, declaring [`WIRED`]'s network, its plane
/// on it: [`flipped_keeping`]'s and [`flipped_kept`]'s.
pub(crate) fn flipped_project_planed(project: &str) -> String {
    planed(
        &flipped_project_wired(project),
        "flipped",
        "a service of its own",
    )
}

/// What [`flipped_keeping`] and [`flipped_kept`] raise, and why their test
/// builds them anyway: their pool and their service, and the vault their
/// TPM opens ([`SEALED_ACKNOWLEDGES`]).
pub(crate) const KEEPING_ON_A_POOL: &[Acknowledged] = &[
    Acknowledged {
        warning: "pool-without-integrity",
        because: "the hypervisor keeps the virtual disk on redundant storage",
    },
    Acknowledged {
        warning: "data-without-backup",
        because: "the test's disk is thrown away with the test",
    },
    Acknowledged {
        warning: "application-without-tests",
        because: "keeper makes a file in what it keeps, which the test of the flip reads",
    },
    STAGED_BY_THE_TEST,
    ESCROWED_NOWHERE,
];

/// The flipped machine taking pushed versions ([`flipped_pushed`]) on a
/// pool, its service `keeper` making a file in what it keeps as it starts:
/// `flock` opens, and so creates, the file it locks, then runs `sleep`
/// under the lock.
pub(crate) fn flipped_keeping(fixture: &str) -> String {
    format!(
        "{}{KEEPING_POOL}services:\n  - name: keeper\n    command: [/usr/bin/flock, \
         /etc/keeper/made-by-the-version-before, /usr/bin/flock, \
         /var/lib/keeper/written-by-the-version-before, /usr/bin/sleep, infinity]\n{KEEPER_STATE}",
        flipped_pushed(&edited(fixture, SLEEPS, ""))
    )
}

/// What `keeper`'s program makes at its first start outside its state
/// directory (D-26): a file under `/etc/keeper`, which the image links to
/// its place in the state directory, in the version before and after.
const KEEPER_STATE: &str = "    state:\n      - file: /etc/keeper/made-by-the-version-before\n";

/// [`flipped_keeping`]'s version after: `keeper` makes nothing, and the
/// project's test asks that the file the version before made is there.
pub(crate) fn flipped_kept(fixture: &str) -> String {
    format!(
        "{}{KEEPING_POOL}services:\n  - name: keeper\n    command: [/usr/bin/sleep, \
         infinity]\n{KEEPER_STATE}tests:\n  - name: kept-through-the-update\n    command: \
         [/usr/bin/test, -f, /var/lib/keeper/written-by-the-version-before]\n  - name: \
         made-through-the-update\n    command: [/usr/bin/test, -f, \
         /etc/keeper/made-by-the-version-before]\n",
        flipped_pushed(&edited(fixture, SLEEPS, ""))
    )
}

/// `ada`, a person, as the flipped machine declares her for her home on its
/// pool ([`HOME_POOL`]).
const ADA: &str = "users:\n  - name: ada\n    shell: /bin/bash\n    service: false\n";

/// The flipped machine's pool, whose one dataset is `ada`'s home: what
/// outlives every version pushed to the machine (Q-125, amended
/// 2026-12-24; D-20261229-1348: a home lies on a pool). Not encrypted: a
/// home on an encrypted pool stays root's until roadmap M6.39 gives it to
/// its person after the key (`unbuilt-encrypted-home`), and the test asks
/// her file of her.
const HOME_POOL: &str = "pools:\n  - name: data\n    capacity: 2GiB\n    disks: 1\n    datasets:\n      \
                         - name: ada\n        path: /home/ada\nfile_cache: 50%\n";

/// What [`flipped_home_written`] and [`flipped_home_kept`] raise, and why
/// their test builds them anyway: their pool, and the vault their TPM
/// opens ([`SEALED_ACKNOWLEDGES`]).
pub(crate) const HOME_ON_A_POOL: &[Acknowledged] = &[
    Acknowledged {
        warning: "data-without-backup",
        because: "the test's disk is thrown away with the test",
    },
    STAGED_BY_THE_TEST,
    ESCROWED_NOWHERE,
];

/// The flipped machine taking pushed versions ([`flipped_pushed`]), `ada`'s
/// home a dataset of its pool ([`HOME_POOL`]), and the project's test that
/// writes a file of hers there, as her: the version before a newcomer is
/// added.
pub(crate) fn flipped_home_written(fixture: &str) -> String {
    format!(
        "{}{ADA}{HOME_POOL}tests:\n  - name: written-by-ada\n    command: [/usr/sbin/runuser, \
         -u, ada, --, /usr/bin/touch, /home/ada/kept]\n",
        flipped_pushed(fixture)
    )
}

/// [`flipped_home_written`]'s version after: `aabdo`, whose name leads to
/// `ada`'s id, written apart with the id the refusal proposes, and the
/// project's tests that the file the version before wrote is still `ada`'s,
/// not his, and closed to him: `test -r` asks the kernel whether he may read
/// it, as `cat` would, and a file of hers he could read fails it.
pub(crate) fn flipped_home_kept(fixture: &str) -> String {
    format!(
        "{}{ADA}  - name: aabdo\n    shell: /bin/bash\n    service: false\n    uid: 36399\n\
         {HOME_POOL}tests:\n  - name: kept-by-ada\n    command: [/usr/sbin/runuser, -u, ada, --, \
         /usr/bin/test, -O, /home/ada/kept]\n  - name: not-aabdo-s\n    command: \
         [/usr/sbin/runuser, -u, aabdo, --, /usr/bin/test, \"!\", -O, /home/ada/kept]\n  \
         - name: closed-to-aabdo\n    command: [/usr/sbin/runuser, -u, aabdo, --, /usr/bin/test, \
         \"!\", -r, /home/ada/kept]\n",
        flipped_pushed(fixture)
    )
}

/// The project in `project`, copied from its fixture, changed as `form`
/// changes it -- its machine's file, its project's -- and what its machine
/// then raises acknowledged as the form says, as a test builds it that
/// gives its project nothing ([`Form::given`] none; `tests/validate.rs`
/// forms every form by its own, what it is given given too).
pub(crate) fn formed(project: &Path, form: &Form) {
    if let Some((machine, change)) = form.machine {
        let file = project.join(machine);
        let text = std::fs::read_to_string(&file).expect("the machine");
        std::fs::write(&file, change(&text)).expect("the machine, changed");
    }
    if let Some(change) = form.project {
        let file = project.join(atomos_config::project::FILE);
        let text = std::fs::read_to_string(&file).expect("the project");
        std::fs::write(&file, change(&text)).expect("the project, changed");
    }
    match form.machine {
        Some((machine, _)) => acknowledging(project, machine, form.acknowledges),
        None => assert!(
            form.acknowledges.is_empty(),
            "{}: what it acknowledges is of no machine's file",
            form.name
        ),
    }
}

/// The long run's router (`data/machines/behind`), its time service
/// observed (measurement 0401): its project and its router as they are, the
/// desk among the machines it lists, never booted beside it, and a network
/// besides, `admin`, which the internet is not on, that root logs in from
/// by the key its build made, to read what the time service says and holds.
pub(crate) const OBSERVED: Form = Form {
    name: "the long run's router, its time service observed",
    fixture: "behind",
    machine: Some(("router.atomos.yaml", observed_router)),
    project: Some(observed_project),
    acknowledges: OBSERVED_ACKNOWLEDGES,
    given: None,
};

/// The last of the long run's networks, after which [`OBSERVED`] declares
/// its own.
const BEHIND_LAN: &str = "    dhcp: 192.168.31.100-192.168.31.200\n";

/// The long run's project with the network root logs in from.
fn observed_project(project: &str) -> String {
    edited(
        project,
        BEHIND_LAN,
        &format!("{BEHIND_LAN}\n  - name: admin\n    internet: none\n"),
    )
}

/// The long run's router's card on the network it provides, after which
/// [`OBSERVED`]'s router has a card on `admin`.
const BEHIND_ROUTER_LAN: &str =
    "  - network: lan\n    role: provider\n    socket: \"52:54:00:00:33:02\"\n    tagged: false\n";

/// The address of the router's card on `admin`.
pub(crate) const OBSERVED_ADMIN: &str = "52:54:00:00:33:03";

/// The long run's router with a card on `admin`, root reaching it there by
/// the key its build makes, and the time service's detail raised until a
/// month on (decision 0352): its synchronising process says every answer as
/// measured and every frequency correction into the diagnostic record, which
/// the test reads.
fn observed_router(router: &str) -> String {
    let carded = edited(
        router,
        BEHIND_ROUTER_LAN,
        &format!(
            "{BEHIND_ROUTER_LAN}  - network: admin\n    socket: \"{OBSERVED_ADMIN}\"\n    \
             tagged: false\n"
        ),
    );
    let reached = edited(
        &carded,
        "\ndns:\n",
        "\nssh:\n  reachable_from: [admin]\n  users:\n    - user: root\n      keys: \
         [generate]\n\ndns:\n",
    );
    format!(
        "{reached}diagnostics:\n  debug: [time]\n  expires: {}\n",
        atomos_vault::administrator::Day::of(std::time::SystemTime::now()).days_later(30)
    )
}

/// What [`OBSERVED`]'s router raises, and why it is built anyway.
const OBSERVED_ACKNOWLEDGES: &[Acknowledged] = &[Acknowledged {
    warning: "root-over-ssh",
    because: "the test reads the time service as root, with the key its build made",
}];

/// The kept machine with its pool encrypted (Q-128): the early key its
/// first start makes, and the rest by the key its vault derives.
pub(crate) fn kept_encrypted(fixture: &str) -> String {
    edited(
        fixture,
        "    disks: 1\n",
        "    disks: 1\n    encrypted: true\n",
    )
}

/// A machine's fixture whose vault its TPM opens, its vault opened by a
/// passphrase typed at its console instead: without its acknowledgement of
/// `unbuilt-tpm-staging`, which holds the build on the TPM's way alone and
/// is said without holding it on the passphrase's -- an acknowledgement
/// that answers nothing is refused (decision 0154). Its project's file
/// acknowledges `unlock-key-without-escrow` for it still, which
/// [`with_no_machine_sealed`] takes out.
pub(crate) fn unlocked_by_a_passphrase(fixture: &str) -> String {
    withdrawn(
        &edited(fixture, "unlock: tpm\n", "unlock: passphrase\n"),
        "unbuilt-tpm-staging",
    )
}

/// `project`, a fixture's project's file, once no machine of it is one its
/// TPM opens: without its acknowledgement of `unlock-key-without-escrow`,
/// which nothing raises there then -- an acknowledgement of the project's
/// that no machine answers is refused (decision 0154).
pub(crate) fn with_no_machine_sealed(project: &str) -> String {
    withdrawn(project, "unlock-key-without-escrow")
}

/// The gateway's `WireGuard` access beside the private network's wire
/// (Q-132), a camera whose address the wire answers for, which only a host
/// on the wire can ask -- the private network's tunnel, which its project
/// declares with it.
const GATEWAY_WIREGUARD: &str = "    vpn:\n      peers:\n        - name: camera-lobby\n          \
                                 tunnel: split\n          address: 192.168.10.30\n          key: \
                                 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n";

/// The gateway's project with its `WireGuard` access on the private network
/// ([`GATEWAY_WIREGUARD`]): a VPN access, which makes the project a managed
/// one, so its plane is written, on the gateway, its one machine (Q-511,
/// Q-621).
pub(crate) fn gateway_project_with_wireguard(project: &str) -> String {
    let private = "  - name: private\n";
    planed(
        &edited(project, private, &format!("{private}{GATEWAY_WIREGUARD}")),
        "gateway",
        "a VPN access",
    )
}

/// The gateway as it ships, the tests of the threat protection added and a
/// page narrowed to countries, acknowledged where the internet reaches it
/// ([`super::guarding`]); its project lets a name through
/// ([`guarding_project`]).
pub(crate) fn guarding_gateway(shipped: &str) -> String {
    let tested = edited(shipped, "\ntests:\n", &format!("\ntests:\n{}", tests()));
    let acknowledged = edited(
        &tested,
        "\nacknowledge:\n",
        &format!("\nacknowledge:\n{NARROWED_ACKNOWLEDGED}"),
    );
    format!("{acknowledged}{NARROWED}")
}

/// The gateway's project with a name let through ([`ALLOWANCE`]): the
/// project's `allowances`, the one place a name is let through for the
/// resolver of every machine of it.
pub(crate) fn allowing_project(project: &str) -> String {
    edited(project, "\nthreats:\n", &format!("\n{ALLOWANCE}threats:\n"))
}

/// The guarding gateway's project: a name let through ([`allowing_project`]),
/// and its organisation's TAXII 2.1 collection first among its threats
/// (roadmap M5.175), fetched with the credentials its vault holds; and its
/// plane on the gateway, as the page [`guarding_gateway`] serves is a service
/// of its own (Q-511, Q-621).
pub(crate) fn guarding_project(project: &str) -> String {
    planed(
        &edited(
            &allowing_project(project),
            "\nthreats:\n",
            &format!("\nthreats:\n{}", collection()),
        ),
        "gateway",
        "the page, a service of its own,",
    )
}

/// The gateway as it ships on a pool its services keep their state on
/// ([`kept_on_a_pool`]); its project lets a name through
/// ([`allowing_project`]).
pub(crate) fn gateway_on_a_pool(shipped: &str) -> String {
    kept_on_a_pool(shipped)
}

/// `machine`, which acknowledges its state in memory, on a pool its
/// services keep that state on (decision 0094) -- so that its state in
/// memory is acknowledged no more, an acknowledgement nothing answers being
/// refused (decision 0154) -- and the share of its memory its file cache
/// may take written, as every machine with a pool writes it. What the pool
/// raises, its test acknowledges ([`ON_A_POOL`]). The neighbours' router is
/// built so: the project's test reboots it while the prober holds a lease
/// of it, which a router in memory forgets.
pub(crate) fn kept_on_a_pool(machine: &str) -> String {
    let kept = withdrawn(machine, "state-in-memory");
    format!("{kept}\n{POOL}file_cache: 50%\n")
}

/// What [`kept_on_a_pool`] raises, and why its test builds it anyway.
pub(crate) const ON_A_POOL: &[Acknowledged] = &[
    Acknowledged {
        warning: "pool-without-integrity",
        because: "the hypervisor keeps the virtual disk on redundant storage",
    },
    Acknowledged {
        warning: "data-without-backup",
        because: "a test's machine, whose kept state nobody restores",
    },
];

/// `text`, a machine's or a project's file, without its acknowledgement of
/// the finding `id`: the item -- which it holds exactly once -- with every line
/// indented beneath it, whatever its subject, digest or reason say; and the
/// list's key with it where the item was its only one.
fn withdrawn(text: &str, id: &str) -> String {
    let item = format!("  - warning: {id}\n");
    assert_eq!(
        text.matches(&item).count(),
        1,
        "the fixture does not acknowledge {id} exactly once:\n{text}"
    );
    let (before, after) = text.split_once(&item).expect("counted once");
    let rest = after
        .split_inclusive('\n')
        .skip_while(|line| line.starts_with("    "))
        .collect::<String>();
    let emptied = before.ends_with("\nacknowledge:\n") && !rest.starts_with("  - ");
    let before = if emptied {
        before.strip_suffix("acknowledge:\n").expect("its key")
    } else {
        before
    };
    format!("{before}{rest}")
}

/// The network a machine that takes pushed versions is on, as its project
/// declares it -- which the internet is not on -- and the machine's
/// attachment to it: a card on QEMU's network, in the slot it names.
const WIRED: (&str, &str) = (
    "networks:\n  - name: lan\n    internet: none\n",
    "networks:\n  - network: lan\n    socket: pci-0000:00:10.0\n    tagged: false\n",
);

/// What a machine that takes pushed versions carries besides: a vault its
/// TPM opens (decision 0258), which gives its receiver the key the project
/// made -- the one `atomos publish` accepts it by (decision 0098) -- and
/// QEMU's network named for the receiver to answer on: nobody of the
/// project runs it, so none is derived. What its vault raises, its test
/// acknowledges ([`SEALED_ACKNOWLEDGES`]).
const VAULTED: &str = "vault:\n  unlock: tpm\nupdates:\n  reachable_from: [lan]\n";

/// The flipped machine taking pushed versions: on [`WIRED`]'s network, with
/// [`VAULTED`]'s vault and receiver.
pub(crate) fn flipped_pushed(fixture: &str) -> String {
    format!("{fixture}{}{VAULTED}", WIRED.1)
}

/// What a machine's vault its TPM opens raises while atomos Setup does not
/// seal it (`unbuilt-tpm-staging`), and why a test builds it anyway.
const STAGED_BY_THE_TEST: Acknowledged = Acknowledged {
    warning: "unbuilt-tpm-staging",
    because: "the test stands in for atomos Setup, which seals the vault at the first start",
};

/// What a machine's vault its TPM opens raises where its project has no
/// recovery key (`unlock-key-without-escrow`), acknowledged in the
/// project's file, and why a test builds it anyway.
const ESCROWED_NOWHERE: Acknowledged = Acknowledged {
    warning: "unlock-key-without-escrow",
    because: "a test's machine keeps nothing past its run, so nothing needs its key back",
};

/// What a machine whose vault its TPM opens raises where a test's form
/// gives it that vault ([`flipped_pushed`], [`keeper_opened_by_its_tpm`]),
/// and why its test builds it anyway -- among them the project's having no
/// recovery key, acknowledged in the project's file. A fixture whose own
/// file opens its vault by the TPM acknowledges both itself.
pub(crate) const SEALED_ACKNOWLEDGES: &[Acknowledged] = &[STAGED_BY_THE_TEST, ESCROWED_NOWHERE];

/// The flipped machine's project, declaring [`WIRED`]'s network.
pub(crate) fn flipped_project_wired(project: &str) -> String {
    format!("{project}{}", WIRED.0)
}

/// The bucket numbered `number`, from 1, of the twelve the member's project
/// keeps its workloads' data in, by its name.
pub(crate) fn member_s_bucket(number: usize) -> String {
    format!("bucket-{number:02}")
}

/// The member's project without ten of its buckets: the hour's limit of
/// one administrator's deletions (decision 0097).
fn member_taking_out_ten(project: &str) -> String {
    member_taking_out(project, 10)
}

/// The member's project without eleven of its buckets: one past the hour's
/// limit of one administrator's deletions (decision 0097).
fn member_taking_out_eleven(project: &str) -> String {
    member_taking_out(project, 11)
}

/// The member's project without the first `taken_out` of its twelve
/// buckets: each a deletion the velocity brake of a member running the
/// version that keeps them counts (decision 0097). As it is where none are.
pub(crate) fn member_taking_out(project: &str, taken_out: usize) -> String {
    (1..=taken_out).fold(project.to_owned(), |project, number| {
        edited(
            &project,
            &format!("  - name: {}\n", member_s_bucket(number)),
            "",
        )
    })
}

/// The network the backed-up project's `files` is administered on, as its
/// project declares it -- QEMU's user network, whose range it is, the
/// internet not behind it -- and `files`' card on it, in a slot of its own
/// beside its card on `lab`.
const ADMINISTERED: (&str, &str) = (
    "  - name: admin\n    range: 10.0.2.0/24\n    internet: none\n",
    "  - network: admin\n    socket: pci-0000:00:11.0\n    tagged: false\n",
);

/// The backed-up project's `files` administered on [`ADMINISTERED`]'s
/// network: the versions its administrator publishes reach its receiver
/// there, and root reaches it there over SSH by a key its build makes --
/// what a test of its restore reads and writes its data by, beside
/// everything the restore itself says (M10.43).
pub(crate) fn files_administered(fixture: &str) -> String {
    let wired = edited(
        fixture,
        "    tagged: false\n\npools:\n",
        &format!("    tagged: false\n{}\npools:\n", ADMINISTERED.1),
    );
    edited(
        &wired,
        "updates:\n  reachable_from: [lab]\n",
        "updates:\n  reachable_from: [admin]\nssh:\n  reachable_from: [admin]\n  users:\n    - \
         user: root\n      keys: [generate]\n",
    )
}

/// The backed-up project, declaring [`ADMINISTERED`]'s network beside
/// `lab`.
pub(crate) fn backed_up_administered(project: &str) -> String {
    edited(
        project,
        "    internet: none\n\nretention:",
        &format!("    internet: none\n{}\nretention:", ADMINISTERED.0),
    )
}

/// The backed-up project's hub, `keeper`, its vault opened by its TPM
/// rather than by a passphrase typed at its console, as `files`' is: what a
/// test that boots it beside `files` builds, each sealed to its own TPM by
/// the test's stand-in for atomos Setup at its first start. What its vault
/// raises, its test acknowledges ([`SEALED_ACKNOWLEDGES`]).
pub(crate) fn keeper_opened_by_its_tpm(fixture: &str) -> String {
    edited(
        fixture,
        "vault:\n  unlock: passphrase\n",
        "vault:\n  unlock: tpm\n",
    )
}

/// What [`files_administered`] raises, and why its test builds it anyway.
pub(crate) const ROOT_READS_FILES: &[Acknowledged] = &[Acknowledged {
    warning: "root-over-ssh",
    because: "the test reads and writes the data a restore puts back as root, with the key its \
              build made",
}];

/// The key the fixtures give `ada` where a test puts one it makes in its
/// place, as `data/machines/bounded` writes it.
pub(crate) const EXAMPLE_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop";

/// The flipped machine taking pushed versions ([`flipped_pushed`]) with a
/// desktop session for `ada`, a person, whose key is `key`
/// ([`its_person`]): her session and inhibitors decide when it restarts
/// (M9.63).
pub(crate) fn flipped_desktop(fixture: &str, key: &str) -> String {
    format!("{}{}", flipped_pushed(fixture), its_person(key))
}

/// What gives a machine a desktop session for `ada`, a person, whose key
/// is `key`: SSH on its network, for her and for root by the key its build
/// makes, which its tests acknowledge ([`ROOT_READS_THE_DESKTOP`]).
pub(crate) fn its_person(key: &str) -> String {
    format!(
        "users:\n  - name: ada\n    shell: /bin/bash\n    service: false\nssh:\n  reachable_from: \
         [lan]\n  users:\n    - user: ada\n      keys:\n        - {key}\n    - user: root\n      \
         keys: [generate]\ndesktop:\n  users: [ada]\n"
    )
}

/// What [`flipped_desktop`] raises, and why its tests build it anyway:
/// root over SSH; as it has no pool, its person's home in memory (decision
/// 0094, D-20261229-1348); ada's session opening at boot with nothing
/// asked ([`SESSION_OPENS_UNASKED`]'s); and the vault its TPM opens
/// ([`SEALED_ACKNOWLEDGES`]).
pub(crate) const ROOT_READS_THE_DESKTOP: &[Acknowledged] = &[
    Acknowledged {
        warning: "root-over-ssh",
        because: "the test logs in as root with the key its build made",
    },
    Acknowledged {
        warning: "state-in-memory",
        because: "a test machine, started for its claims and thrown away with its person's home",
    },
    Acknowledged {
        warning: "session-opens-unasked",
        because: "the test's machine runs in QEMU on the test's host, which nobody else reaches",
    },
    STAGED_BY_THE_TEST,
    ESCROWED_NOWHERE,
];

/// [`flipped_desktop`] with [`EXAMPLE_KEY`]: the form validated for the
/// key a test makes.
fn flipped_desktop_of_the_example(fixture: &str) -> String {
    flipped_desktop(fixture, EXAMPLE_KEY)
}

/// The flipped machine's project wired ([`flipped_project_wired`]) for
/// [`flipped_desktop`]: its desktop's choice of whom it asks where it is
/// written (decisions 0201 and 0274), beaconDB, which asks with no key, as
/// the test is not about where it is.
pub(crate) fn flipped_project_of_a_desktop(project: &str) -> String {
    format!(
        "{}location:\n  lookup: beacondb\n",
        flipped_project_wired(project)
    )
}

/// The bounded machine of a project that admits administrators, whose
/// versions it then takes signed (decision 0098): booted from its first
/// build and pushed none, its vault opened at no boot, so that no receiver
/// runs there and the stick is written, and acknowledged by its test
/// ([`BY_STICK`]), as its one way to a version.
pub(crate) fn bounded_updated_by_stick(fixture: &str) -> String {
    edited(
        fixture,
        "acknowledge:\n",
        "updates: { reachable_from: [] }\nacknowledge:\n",
    )
}

/// What [`bounded_updated_by_stick`] raises, and why its tests build it
/// anyway.
pub(crate) const BY_STICK: &[Acknowledged] = &[Acknowledged {
    warning: "updates-by-stick-alone",
    because: "the test boots the first build and pushes no version to it",
}];

/// What a machine with a desktop session raises -- its person's session
/// opens at boot with nothing asked -- and why the desktop's tests build it
/// anyway: acknowledged by [`acknowledging`] once the machine's file names
/// the person, as `atomos validate` raises it.
pub(crate) const SESSION_OPENS_UNASKED: &[Acknowledged] = &[Acknowledged {
    warning: "session-opens-unasked",
    because: "the test's machine runs in QEMU on the test's host, which nobody else reaches",
}];

/// [`SESSION_OPENS_UNASKED`] acknowledged in the machine's file `file` of
/// the project in `at`: a machine with a desktop session, as the desktop's
/// tests build it.
pub(crate) fn session_acknowledged(at: &Path, file: &str) {
    acknowledging(at, file, SESSION_OPENS_UNASKED);
}

/// The kiosk example: an installed machine that shows one page, the one
/// machine of the lobby's project.
pub(crate) const KIOSK_CONFIGURATION: &str = "../../examples/lobby/kiosk01.atomos.yaml";

/// The socket the kiosk example binds its office to itself, as an image
/// that keeps nothing must (Q-119).
const KIOSK_OFFICE_SOCKET: &str = "    socket: pci-0000:00:03.0\n    tagged: false\n";

/// The kiosk example's file `kiosk` with its office left to the settings
/// it is built with: what the kiosks' tests build, each binding the office
/// to a card of its own machine, where a network bound in both places is
/// refused.
pub(crate) fn office_left_to_the_settings(kiosk: &str) -> String {
    edited(
        kiosk,
        &format!("  - network: office\n{KIOSK_OFFICE_SOCKET}"),
        "  - network: office\n",
    )
}

/// The network the kiosks' tests add to the lobby beside its office: its
/// intranet, which the internet is not behind, where the test's host serves
/// the pages a kiosk shows and root logs in from -- on QEMU's user network,
/// while the office, the network the internet is behind, is a wire to the
/// world the test serves (CONTRIBUTING §7, roadmap M0.118).
pub(crate) const INTRANET: &str = "intranet";

/// A kiosk's address on [`INTRANET`], written: QEMU's user network's first,
/// which a port QEMU forwards reaches, with its network's prefix. Written
/// rather than taken by DHCP, so that QEMU names the kiosk no resolver
/// there, which would ask this host's.
const ON_THE_INTRANET: &str = "10.0.2.15/24";

/// root reaching a machine of the lobby over SSH from its intranet, by a
/// key its build makes: what a kiosk's test reads it by.
pub(crate) const ROOT_OVER_SSH: &str =
    "ssh:\n  reachable_from: [intranet]\n  users:\n    - user: root\n      keys: [generate]\n";

/// What [`ROOT_OVER_SSH`] raises, and why the kiosks' tests build it anyway.
const ROOT_READS_THE_KIOSK: &[Acknowledged] = &[Acknowledged {
    warning: "root-over-ssh",
    because: "the test reads the kiosk as root, with the key its build made",
}];

/// The lobby example's project, written into `at` with its [`INTRANET`]
/// beside its office.
pub(crate) fn the_lobby_with_its_intranet(at: &Path) {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join(KIOSK_CONFIGURATION);
    let project = std::fs::read_to_string(example.with_file_name(atomos_config::project::FILE))
        .expect("the example's project");
    std::fs::write(
        at.join(atomos_config::project::FILE),
        edited(
            &project,
            "    internet: outbound\n",
            &format!("    internet: outbound\n  - name: {INTRANET}\n    internet: none\n"),
        ),
    )
    .expect("the project");
}

/// `kiosk`, the file of a kiosk of the lobby that joins its office, joined
/// to its [`INTRANET`] as well, at [`ON_THE_INTRANET`].
pub(crate) fn on_the_intranet(kiosk: &str) -> String {
    edited(
        kiosk,
        "  - network: office\n",
        &format!("  - network: office\n  - network: {INTRANET}\n    address: {ON_THE_INTRANET}\n"),
    )
}

/// The lobby example's project in `at` with its intranet
/// ([`the_lobby_with_its_intranet`]), and its kiosk's file `kiosk`, joined
/// to it ([`on_the_intranet`]), which root reaches over SSH from there
/// ([`ROOT_OVER_SSH`]), acknowledged ([`ROOT_READS_THE_KIOSK`]): the kiosk
/// a test reads as root. Answers the kiosk's file.
pub(crate) fn lobby_kiosk_reached_as_root(at: &Path, kiosk: &str) -> PathBuf {
    the_lobby_with_its_intranet(at);
    assert!(
        kiosk.contains(ROOT_OVER_SSH),
        "root reaches no kiosk:\n{kiosk}"
    );
    let file = at.join("kiosk01.atomos.yaml");
    std::fs::write(&file, on_the_intranet(kiosk)).expect("the kiosk");
    acknowledging(at, "kiosk01.atomos.yaml", ROOT_READS_THE_KIOSK);
    file
}

/// The settings file of the machine `machine` in the project at `at`,
/// binding each of `networks` to a PCI slot of its own, untagged --
/// `pci-0000:00:10.0`, `pci-0000:00:11.0` and on -- written there as
/// `<machine>.settings.yaml`: what a test validates a machine with
/// (`atomos validate --settings`) whose file leaves its networks to the
/// settings, as its build would be given them (Q-119). Its name, as the
/// project's directory names it.
pub(crate) fn settings_binding_slots(
    at: &std::path::Path,
    machine: &str,
    networks: &[&str],
) -> String {
    use std::fmt::Write as _;
    let mut settings = format!("hostname: {machine}\nnetworks:\n");
    for (slot, network) in (0x10..).zip(networks) {
        let _ = write!(
            settings,
            "  - network: {network}\n    socket: pci-0000:00:{slot:02x}.0\n    tagged: false\n"
        );
    }
    let name = format!("{machine}.settings.yaml");
    std::fs::write(at.join(&name), settings).expect("the machine's settings");
    name
}

/// The network of the `wired` fixture its router goes out by, which the
/// internet reaches into.
pub(crate) const WAY_OUT: &str = "uplink";

/// The `wired` router's cards, by the addresses its settings bind: its way
/// out, and two wires to the client, which it bundles into one bond
/// (Q-116).
pub(crate) const UPLINK_CARD: &str = "52:54:00:00:01:01";

/// The `wired` router's two cards on the wires to the client.
pub(crate) const PRIVATE_CARDS: [&str; 2] = ["52:54:00:00:01:02", "52:54:00:00:01:03"];

/// The settings the `wired` fixture's router is built with: its way out to
/// [`UPLINK_CARD`], and `private` and `guests` to a bond of
/// [`PRIVATE_CARDS`] -- a stateless image whose networks its file leaves to
/// them (Q-119).
pub(crate) fn wired_router_settings() -> String {
    settings_binding(
        "router",
        &PRIVATE_CARDS,
        &[(WAY_OUT, UPLINK_CARD), ("private", "trunk")],
        &[("guests", "trunk")],
    )
}

/// The machines of the fixtures that their tests build with a settings file,
/// by the fixture's directory under `data/machines` and the machine's file,
/// with the settings' text: what `tests/validate.rs` validates each with, as
/// a build of it is given them (`atomos validate --settings`).
pub(crate) fn built_with_settings() -> Vec<(&'static str, &'static str, String)> {
    vec![("wired", "router.atomos.yaml", wired_router_settings())]
}

/// Settings that bundle these cards into a bond called `trunk`, and bind each
/// named network to the card with this address -- or to the bond -- untagged,
/// and each `tagged` one with its VLAN id.
fn settings_binding(
    hostname: &str,
    trunk: &[&str],
    cards: &[(&str, &str)],
    tagged: &[(&str, &str)],
) -> String {
    use std::fmt::Write as _;
    let mut settings = format!("hostname: {hostname}\n");
    if !trunk.is_empty() {
        let _ = write!(
            settings,
            "bonds:\n  - name: trunk\n    mode: lacp\n    sockets: [{}]\n",
            trunk.join(", ")
        );
    }
    settings.push_str("networks:\n");
    let bound = cards
        .iter()
        .map(|binding| (binding, false))
        .chain(tagged.iter().map(|binding| (binding, true)));
    for ((network, socket), tagged) in bound {
        let _ = write!(
            settings,
            "  - network: {network}\n    socket: {socket}\n    tagged: {tagged}\n"
        );
    }
    settings
}
