// SPDX-License-Identifier: Apache-2.0

//! What a machine started by `atomos test` needs of the machine that runs
//! the command, as the requirements of a test machine judge it
//! ([`atomos_engine::host`]): KVM, the files `qemu.rs` starts or reads --
//! QEMU, swtpm and what manufactures a TPM, and the firmware with the
//! variables it starts from -- each with the Debian package that installs
//! it, and a render node of this host's, which a machine's screen draws on
//! in 3D (D-20261226-1715-2). The command says what is missing before it
//! builds anything, and `atomos doctor` judges its test role by the same;
//! a run says at its start which node its machines draw on ([`drawn_on`]).

use std::path::Path;

use anyhow::{Error, anyhow};
use atomos_output::Output;
use atomos_qemu::machine::{Display, QEMU, QEMU_EGL_HEADLESS, QEMU_OPENGL_PACKAGE, QEMU_PACKAGE};
use atomos_qemu::render::{self, RenderNode};
use atomos_qemu::tpm::{SWTPM, SWTPM_LOCALCA, SWTPM_SETUP};
use atomos_qemu::{SECURE_FIRMWARE, VARIABLES};

use super::qemu::{Clock, LongRun};

/// Whether a machine `atomos test` starts draws its screen in 3D, and so
/// needs a render node of this host's: every machine of a project's has a
/// machine's screen ([`Display::OF_A_MACHINE`]); the prober, which nothing
/// shows on, has none, and needs none.
const DRAWS_IN_3D: bool = Display::OF_A_MACHINE.draws_in_3d();

/// The files a machine started here needs, each with the Debian package
/// that installs it: QEMU and the module of the display a machine's screen
/// is drawn through, swtpm -- every machine's TPM (decision 0063) -- and
/// what manufactures it, and the firmware with the variables it starts
/// from.
const NEEDED: [(&str, &str); 7] = [
    (QEMU, QEMU_PACKAGE),
    (QEMU_EGL_HEADLESS, QEMU_OPENGL_PACKAGE),
    (SWTPM, "swtpm"),
    (SWTPM_SETUP, "swtpm-tools"),
    (SWTPM_LOCALCA, "swtpm-tools"),
    (SECURE_FIRMWARE, "ovmf"),
    (VARIABLES, "ovmf"),
];

/// Of `needed`, each file not there, with the package that installs it.
fn absent(needed: &[(&str, &str)]) -> Vec<(String, String)> {
    needed
        .iter()
        .filter(|(file, _)| !Path::new(file).is_file())
        .map(|(file, package)| ((*file).to_owned(), (*package).to_owned()))
        .collect()
}

/// What this machine is as a test machine, as the requirements of a test
/// machine judge it ([`atomos_engine::host`]): how KVM opened, each file of
/// [`NEEDED`] not there, with its package, and, where a machine's screen
/// draws in 3D ([`DRAWS_IN_3D`]), the render node chosen among this host's
/// and how it opened -- not asked where none does.
pub(crate) fn host() -> atomos_engine::host::Found {
    let root = Path::new("/");
    atomos_engine::host::Found {
        kvm: Some(atomos_engine::host::kvm(root)),
        firmware: Some(absent(&NEEDED)),
        render_node: DRAWS_IN_3D.then(|| rendered(root, &render::host()).0),
        ..atomos_engine::host::Found::default()
    }
}

/// Of `nodes`, this host's, the one `atomos test` draws on
/// ([`render::for_atomos_test`]: a GPU's first, vgem's where there is
/// none), and how it opens on the machine whose root is `root`, as
/// `test.render-node` judges it.
fn rendered<'a>(
    root: &Path,
    nodes: &'a [RenderNode],
) -> (atomos_engine::host::Render, Option<&'a RenderNode>) {
    let chosen = render::for_atomos_test(nodes);
    let opened = atomos_engine::host::render_node(
        root,
        chosen.map(|node| (node.path.as_path(), node.driver.as_str())),
    );
    (opened, chosen)
}

/// The render node the machines of a run draw their screens on in 3D,
/// chosen among this host's as [`host`] judges it, and said once, at the
/// run's start, by `display`, the image the run tests: none where no
/// machine's screen draws in 3D ([`DRAWS_IN_3D`]).
///
/// # Errors
///
/// The host has none, or the one chosen does not open -- `test.render-node`
/// short, said as the command says it before it builds anything.
pub(super) fn drawn_on(display: &str, output: &Output) -> Result<Option<RenderNode>, Error> {
    DRAWS_IN_3D
        .then(|| drawn_among(display, output, (Path::new("/"), &render::host())))
        .transpose()
}

/// [`drawn_on`] among `nodes`, on the machine whose root is `root`: the node
/// [`chosen`], said by `output`, or what is short.
fn drawn_among(
    display: &str,
    output: &Output,
    (root, nodes): (&Path, &[RenderNode]),
) -> Result<RenderNode, Error> {
    match chosen(root, nodes) {
        Ok(node) => {
            output.note(&drawing(display, node));
            Ok(node.clone())
        }
        Err(why) => Err(anyhow!(
            "this machine cannot start the machines a test needs:\n  {why}"
        )),
    }
}

/// Of `nodes`, the one the machines draw on, where it opens on the machine
/// whose root is `root`; else `test.render-node` short, with its id and
/// what to do.
fn chosen<'a>(root: &Path, nodes: &'a [RenderNode]) -> Result<&'a RenderNode, String> {
    let (opened, node) = rendered(root, nodes);
    let short = short_of(&atomos_engine::host::Found {
        render_node: Some(opened),
        ..atomos_engine::host::Found::default()
    });
    node.filter(|_| short.is_empty())
        .ok_or_else(|| short.join("; "))
}

/// What a run of `display` says of the render node `node` its machines'
/// screens draw on: which, and where it is vgem's, that this host's
/// processor draws them.
fn drawing(display: &str, node: &RenderNode) -> String {
    if node.is_vgem() {
        format!(
            "{display} and the machines beside it draw their screens in 3D on {node}: this host \
             has no GPU's render node, and its processor draws them, by Mesa's llvmpipe"
        )
    } else {
        format!("{display} and the machines beside it draw their screens in 3D on {node}")
    }
}

/// What is missing for a machine to be started here, in one sentence each,
/// by the requirement's id: the requirements of a test machine the one
/// table holds ([`atomos_engine::host`]) judged short, a clock
/// `ATOMOS_TEST_CLOCK` names that atomos does not know, and a long run
/// `ATOMOS_TEST_LONG_RUN` says nothing atomos knows of; nothing when
/// everything is there. KVM is not needed on QEMU's own clock; a render
/// node is, wherever a machine's screen draws in 3D.
pub(crate) fn missing() -> Vec<String> {
    missing_on(Clock::chosen(), LongRun::chosen())
}

/// What is missing for a machine to be started here on the clock `chosen`,
/// or, where it names none atomos knows, why -- said first, after why the
/// long run `long_run` is none atomos knows, where it is not -- and what is
/// missing on the real clock, which a run then keeps.
fn missing_on(
    chosen: Result<Clock, String>,
    long_run: Result<Option<LongRun>, String>,
) -> Vec<String> {
    let mut missing: Vec<String> = long_run.err().into_iter().collect();
    let clock = chosen.unwrap_or_else(|why| {
        missing.push(why);
        Clock::Real
    });
    let mut found = host();
    found.kvm = found.kvm.filter(|_| clock == Clock::Real);
    missing.extend(short_of(&found));
    missing
}

/// The requirements of a test machine `found` falls short of, each said
/// with its id and what to do.
fn short_of(found: &atomos_engine::host::Found) -> Vec<String> {
    atomos_engine::host::role(atomos_engine::host::Role::Test, found)
        .into_iter()
        .filter_map(|(requirement, outcome)| match outcome {
            atomos_engine::host::Outcome::Short { found } => {
                Some(atomos_engine::host::said(requirement, &found))
            }
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn what_a_machine_needs_and_is_not_there_is_said_with_its_package() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let there = temporary.path().join("qemu");
        std::fs::write(&there, b"").expect("written");
        let gone = temporary.path().join("swtpm");
        let directory = temporary.path().display().to_string();
        let (there, gone) = (there.display().to_string(), gone.display().to_string());
        assert_eq!(
            super::absent(&[
                (&there, atomos_qemu::machine::QEMU_PACKAGE),
                (&gone, "swtpm"),
                // A directory is no program.
                (&directory, "ovmf"),
            ]),
            [(gone, "swtpm".to_owned()), (directory, "ovmf".to_owned()),]
        );
        // QEMU and its display's module, swtpm and what manufactures a
        // TPM, and the firmware with its variables: each said.
        assert_eq!(
            super::NEEDED,
            [
                (
                    atomos_qemu::machine::QEMU,
                    atomos_qemu::machine::QEMU_PACKAGE
                ),
                (
                    atomos_qemu::machine::QEMU_EGL_HEADLESS,
                    atomos_qemu::machine::QEMU_OPENGL_PACKAGE
                ),
                (atomos_qemu::tpm::SWTPM, "swtpm"),
                (atomos_qemu::tpm::SWTPM_SETUP, "swtpm-tools"),
                (atomos_qemu::tpm::SWTPM_LOCALCA, "swtpm-tools"),
                (atomos_qemu::SECURE_FIRMWARE, "ovmf"),
                (atomos_qemu::VARIABLES, "ovmf")
            ]
        );
    }

    /// Requirement: `atomos test` refuses a machine short of a test
    /// machine's requirements by the table's ids, and only those short
    /// (M15.54 B3). Technique: partition -- KVM refused, the firmware
    /// missing, both held, KVM not asked (QEMU's own clock). Oracle: the
    /// requirements table's ids and remedies.
    #[test]
    fn a_test_machine_short_of_a_requirement_is_refused_by_its_id() {
        let refused = atomos_engine::host::Kvm {
            refused: Some("Permission denied (os error 13)".to_owned()),
            virtual_machine: false,
            in_the_group: false,
        };
        let short = super::short_of(&atomos_engine::host::Found {
            kvm: Some(refused),
            firmware: Some(vec![("/usr/bin/swtpm".to_owned(), "swtpm".to_owned())]),
            ..atomos_engine::host::Found::default()
        });
        assert_eq!(short.len(), 2, "{short:?}");
        assert!(
            short[0].starts_with("test.kvm: /dev/kvm cannot be opened (Permission denied"),
            "{short:?}"
        );
        assert!(short[0].ends_with("ATOMOS_TEST_CLOCK=virtual"), "{short:?}");
        assert!(
            short[1].starts_with(
                "test.firmware: /usr/bin/swtpm is not there: Debian's swtpm installs it -- "
            ),
            "{short:?}"
        );
        let held = atomos_engine::host::Found {
            kvm: Some(atomos_engine::host::Kvm {
                refused: None,
                virtual_machine: false,
                in_the_group: true,
            }),
            firmware: Some(Vec::new()),
            ..atomos_engine::host::Found::default()
        };
        assert_eq!(super::short_of(&held), Vec::<String>::new());
        let on_its_own_clock = atomos_engine::host::Found { kvm: None, ..held };
        assert_eq!(super::short_of(&on_its_own_clock), Vec::<String>::new());
    }

    /// A render node of the host's at `/dev/dri/<name>`, bound to `driver`.
    fn node(name: &str, driver: &str) -> atomos_qemu::render::RenderNode {
        atomos_qemu::render::RenderNode {
            path: std::path::Path::new("/dev/dri").join(name),
            driver: driver.to_owned(),
        }
    }

    /// Requirement: `atomos test` of an image with a screen needs a render
    /// node on the host, and says which to load where none is there
    /// (D-20261226-1715-2): its machines draw on a GPU's node where the
    /// host has one, vgem's where it has none, and on no other where the
    /// one chosen does not open. Technique: partition -- none, vgem's
    /// alone, a GPU's and vgem's, the GPU's refused beside vgem's that
    /// opens. Oracle: the requirement `test.render-node`'s id and remedy;
    /// open(2)'s ENOENT.
    #[test]
    fn the_machines_draw_on_a_gpu_s_render_node_first_and_vgem_s_where_there_is_none() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let root = temporary.path();
        // No group file below it: the user in no group.
        std::fs::create_dir_all(root.join("dev/dri")).expect("made");
        let vgem = node("renderD128", "vgem");
        let gpu = node("renderD129", "amdgpu");

        let why = super::chosen(root, &[]).expect_err("none");
        assert!(
            why.starts_with(
                "test.render-node: this host has no render node, neither a GPU's nor vgem's -- \
                 put the user in the group render; where this host has no render node, load \
                 vgem, which Debian builds as a module: `modprobe vgem`"
            ),
            "{why}"
        );

        std::fs::write(root.join("dev/dri/renderD128"), b"").expect("vgem's node");
        assert_eq!(super::chosen(root, std::slice::from_ref(&vgem)), Ok(&vgem));

        // The GPU's node not there: refused, and never vgem's instead.
        let both = [vgem.clone(), gpu.clone()];
        let why = super::chosen(root, &both).expect_err("the GPU's refused");
        assert!(
            why.starts_with(
                "test.render-node: /dev/dri/renderD129 (amdgpu) cannot be opened (No such file \
                 or directory"
            ) && why.contains(
                "; the user is not in the group render -- put the user in the group render;"
            ),
            "{why}"
        );

        std::fs::write(root.join("dev/dri/renderD129"), b"").expect("the GPU's node");
        assert_eq!(super::chosen(root, &both), Ok(&gpu));
    }

    /// Requirement: a run says once, at its start, which render node its
    /// machines draw on, and where it is vgem's, that this host's processor
    /// draws them. Technique: partition -- a GPU's, vgem's. Oracle: the
    /// node's path and driver as the class lists them.
    #[test]
    fn a_run_says_which_render_node_its_machines_draw_on() {
        assert_eq!(
            super::drawing("gw.efi", &node("renderD129", "i915")),
            "gw.efi and the machines beside it draw their screens in 3D on /dev/dri/renderD129 \
             (i915)"
        );
        assert_eq!(
            super::drawing("gw.efi", &node("renderD128", "vgem")),
            "gw.efi and the machines beside it draw their screens in 3D on /dev/dri/renderD128 \
             (vgem): this host has no GPU's render node, and its processor draws them, by Mesa's \
             llvmpipe"
        );
    }

    /// Requirement: a run draws its machines' screens on the node `atomos
    /// test` takes among this host's, or says before it builds anything
    /// what is short. Technique: property, on whichever host runs it -- a
    /// GPU's or vgem's node, or none. Oracle: the choice itself among the
    /// host's nodes ([`super::chosen`]).
    #[test]
    fn a_run_draws_on_the_node_chosen_among_the_host_s_or_says_what_is_short() {
        let output = atomos_output::Output::new(false);
        let said = |error: anyhow::Error| atomos_error::said(error.as_ref());
        let drawn = super::drawn_on("gw.efi", &output).map_err(said);
        let nodes = atomos_qemu::render::host();
        let expected = super::drawn_among("gw.efi", &output, (std::path::Path::new("/"), &nodes));
        assert_eq!(drawn, expected.map(Some).map_err(said));
    }

    /// Requirement: a run draws on the node chosen among the host's, said
    /// once, or refuses with what is short before it builds anything.
    /// Technique: partition -- no node, vgem's that opens. Oracle: the
    /// requirement `test.render-node`'s words; the node itself.
    #[test]
    fn a_run_among_no_node_is_refused_and_among_one_that_opens_draws_on_it() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let root = temporary.path();
        std::fs::create_dir_all(root.join("dev/dri")).expect("made");
        let output = atomos_output::Output::new(false);
        let refused = super::drawn_among("gw.efi", &output, (root, &[])).expect_err("none");
        let refused = atomos_error::said(refused.as_ref());
        assert!(
            refused.starts_with(
                "this machine cannot start the machines a test needs:\n  test.render-node: \
                 this host has no render node"
            ),
            "{refused}"
        );
        let vgem = node("renderD128", "vgem");
        std::fs::write(root.join("dev/dri/renderD128"), b"").expect("vgem's node");
        let drawn = super::drawn_among("gw.efi", &output, (root, std::slice::from_ref(&vgem)));
        assert_eq!(drawn.ok(), Some(vgem));
    }

    /// Requirement: the render node is asked of the host exactly where a
    /// machine `atomos test` starts draws its screen in 3D -- every machine
    /// of a project's does (REQ-TESTIMAGE-13) -- and the doctor's test role
    /// judges it by the same. Technique: property of the one choice of
    /// screen. Oracle: `Display::OF_A_MACHINE`.
    #[test]
    fn the_render_node_is_asked_where_a_machine_s_screen_draws_in_3d() {
        assert_eq!(
            super::host().render_node.is_some(),
            atomos_qemu::machine::Display::OF_A_MACHINE.draws_in_3d()
        );
    }

    /// Requirement: a clock `ATOMOS_TEST_CLOCK` names that atomos does not
    /// know is said first of what is missing, and the machine is judged as
    /// on the real clock, KVM asked. Technique: partition -- an unknown
    /// clock against the real one on the same machine. Oracle: the real
    /// clock's own judgement, whatever this machine holds.
    #[test]
    fn a_clock_atomos_does_not_know_is_said_first_and_the_real_one_judged() {
        let why = "ATOMOS_TEST_CLOCK says \"sundial\": it is `real` or `virtual`";
        let missing = super::missing_on(Err(why.to_owned()), Ok(None));
        assert_eq!(missing.first().map(String::as_str), Some(why));
        assert_eq!(
            missing[1..],
            super::missing_on(Ok(super::Clock::Real), Ok(None)),
            "judged as on the real clock"
        );
    }

    /// Requirement: a long run `ATOMOS_TEST_LONG_RUN` says nothing atomos
    /// knows of is said first of what is missing, before anything is
    /// built (the coordinator's ruling of 2026-12-31 on the eight-hour
    /// router). Technique: partition -- a long run refused, beside a
    /// refused clock and a known one. Oracle: the refusals' order, and
    /// the rest judged as without it.
    #[test]
    fn a_long_run_atomos_does_not_know_is_said_first() {
        let long = "ATOMOS_TEST_LONG_RUN says \"8h\": it is how many hours the long run lives";
        let clock = "ATOMOS_TEST_CLOCK says \"sundial\": it is `real` or `virtual`";
        let both = super::missing_on(Err(clock.to_owned()), Err(long.to_owned()));
        assert_eq!(both[..2], [long.to_owned(), clock.to_owned()]);
        let known = super::missing_on(Ok(super::Clock::Real), Err(long.to_owned()));
        assert_eq!(known.first().map(String::as_str), Some(long));
        assert_eq!(
            known[1..],
            super::missing_on(
                Ok(super::Clock::Real),
                Ok(Some(super::LongRun { hours: 8 }))
            ),
        );
    }
}
