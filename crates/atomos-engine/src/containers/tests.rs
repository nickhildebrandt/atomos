// SPDX-License-Identifier: Apache-2.0

//! The packing of a build's container images, on a cache of a test's own.

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use atomos_modulekit::facility::Made;
use atomos_modulekit::module::Packs;
use atomos_oci::image::{Archive, Layer};
use atomos_oci::layer::{Allowance, Entry, Kind, Present, read_tar_headers};

use super::{Error, Packed, asked};
use crate::deliver;
use crate::store::Cache;

/// The image of a service a module packs: atomos-pools as the program, an
/// argument, as user and group 65532.
const SERVICE: Packs = Packs {
    name: "service",
    program: &atomos_programs::POOLS,
    arguments: &["--serve"],
    user: NonZeroU32::new(65532).expect("not nought"),
    group: 65532,
};

/// An entry of `kind` at `path`, root's, of `mode`.
fn entry(path: &str, kind: Kind, mode: u32) -> Present {
    Present {
        path: path.to_owned(),
        kind,
        mode,
        uid: 0,
        gid: 0,
        xattrs: BTreeMap::new(),
    }
}

/// A base layer as a fixture stands for servicebase's (roadmap M15.132):
/// `/usr` and `/usr/lib` with the C library's loader in it.
fn base() -> Layer {
    Layer::of(&[
        entry("usr", Kind::Directory, 0o755),
        entry("usr/lib", Kind::Directory, 0o755),
        entry(
            "usr/lib/ld-linux-x86-64.so.2",
            Kind::File(b"\x7fELF loader".to_vec()),
            0o755,
        ),
    ])
    .expect("a base layer")
}

/// The programs a build is handed: the service's program, of `bytes`.
fn handed(bytes: &[u8]) -> deliver::Programs {
    deliver::Programs::from([(SERVICE.program.name.to_owned(), bytes.to_vec())])
}

/// A cache in a directory of the test's own.
fn cache() -> (tempfile::TempDir, Cache) {
    let directory = tempfile::tempdir().expect("a directory for the cache");
    let cache = Cache::at(directory.path()).expect("a usable cache");
    (directory, cache)
}

/// Verifies: REQ-CONTAINER-5. Technique: state transition, a build and the
/// build after it. Oracle: specification -- cached as far as can be: an
/// unchanged input packs nothing, and the layout is the same bytes.
#[test]
fn images_packed_once_are_kept_and_the_second_build_packs_nothing() {
    let (_directory, cache) = cache();
    let (base, programs) = (base(), handed(b"\x7fELF pools"));
    let asked = asked(vec![SERVICE], &programs, Some(&base))
        .expect("an image with its program and its base")
        .expect("an image asked");
    let first = asked.packed(&cache).expect("packed");
    let second = asked.packed(&cache).expect("packed");
    assert_eq!((first.made, second.made), (Made::Built, Made::Kept));
    assert_eq!(first.archive, second.archive);
    assert_eq!(
        first,
        Packed {
            made: Made::Built,
            ..second
        }
    );
}

/// Verifies: REQ-CONTAINER-100. Technique: specification-based. Oracle:
/// decision 0371 point 8 -- the base layer and the service's own, which
/// lays the program and nothing the base holds -- read back through
/// atomos-oci's reader.
#[test]
fn an_image_is_the_base_and_a_layer_of_its_program_and_what_the_base_lacks() {
    let (base, programs) = (base(), handed(b"\x7fELF pools"));
    let asked = asked(vec![SERVICE], &programs, Some(&base))
        .expect("an image with its program and its base")
        .expect("an image asked");
    let packed = asked.packed(&Cache::none()).expect("packed");
    let read = atomos_oci::image::read(&packed.archive.bytes).expect("a layout that reads");
    let [image] = &read[..] else {
        panic!("one image");
    };
    assert_eq!(image.name, "service");
    assert_eq!(
        image.configuration.entry_point,
        [SERVICE.program.path, "--serve"]
    );
    assert_eq!(
        (image.configuration.user, image.configuration.group),
        (SERVICE.user, 65532)
    );
    let [(base_digest, _), (_, own)] = &image.layers[..] else {
        panic!("two layers");
    };
    assert_eq!(base_digest, base.digest());
    let path = SERVICE.program.path.trim_start_matches('/');
    let directory = &path[..path.rfind('/').expect("a program in a directory")];
    assert_eq!(
        own,
        &[
            Entry::Present(entry(directory, Kind::Directory, 0o755)),
            Entry::Present(entry(
                path,
                Kind::File(b"\x7fELF pools".to_vec()),
                SERVICE.program.mode()
            )),
        ]
    );
    assert_eq!(
        packed.programs,
        [atomos_hexadecimal::encode(
            atomos_cryptography::digest::content(b"\x7fELF pools")
        )]
    );
    assert_eq!(packed.base, *base.digest());
}

/// Verifies: REQ-CONTAINER-100. Technique: boundary, a base whose tar
/// holds a whiteout. Oracle: the OCI image specification's layers -- a
/// whiteout in the lowest layer removes nothing and holds nothing -- so the
/// image's own layer lays the program's directory, which the base names
/// only by its whiteout.
#[test]
fn a_whiteout_in_the_base_holds_nothing_the_own_layer_lacks() {
    let path = SERVICE.program.path.trim_start_matches('/');
    let directory = &path[..path.rfind('/').expect("a program in a directory")];
    let (parent, name) = (directory.rsplit_once('/')).expect("a directory in a directory");
    let base = Layer::of(&[
        entry("usr", Kind::Directory, 0o755),
        entry(parent, Kind::Directory, 0o755),
        entry(
            &format!("{parent}/.wh.{name}"),
            Kind::File(Vec::new()),
            0o644,
        ),
    ])
    .expect("a base with a whiteout");
    let read = read_tar_headers(base.bytes(), &mut Allowance::whole()).expect("a base that reads");
    assert_eq!(
        read.last(),
        Some(&Entry::Removed {
            path: directory.to_owned()
        })
    );
    let programs = handed(b"\x7fELF pools");
    let packed = (asked(vec![SERVICE], &programs, Some(&base)))
        .expect("an image with its program and its base")
        .expect("an image asked")
        .packed(&Cache::none())
        .expect("packed");
    let own = Layer::of(&[
        entry(directory, Kind::Directory, 0o755),
        entry(
            path,
            Kind::File(b"\x7fELF pools".to_vec()),
            SERVICE.program.mode(),
        ),
    ])
    .expect("the image's own layer");
    assert_eq!(
        packed.archive.images[0].layers,
        [base.digest().clone(), own.digest().clone()]
    );
}

/// Verifies: REQ-CONTAINER-5. Technique: metamorphic, each input changed
/// alone. Oracle: §13 -- a key names everything its result is made of: the
/// same inputs the same key, another program's bytes, place or mode,
/// argument, user, group, name or base another.
#[test]
fn every_input_of_an_image_reaches_its_key() {
    let (base, programs) = (base(), handed(b"a"));
    let key = |images: Vec<Packs>, programs: &deliver::Programs, base: &Layer| {
        asked(images, programs, Some(base))
            .expect("asked")
            .expect("an image")
            .key()
    };
    let same = key(vec![SERVICE], &programs, &base);
    assert_eq!(same, key(vec![SERVICE], &programs, &base));
    let other_base = Layer::of(&[entry("etc", Kind::Directory, 0o755)]).expect("a layer");
    for changed in [
        key(vec![SERVICE], &handed(b"b"), &base),
        key(
            vec![Packs {
                arguments: &[],
                ..SERVICE
            }],
            &programs,
            &base,
        ),
        key(
            vec![Packs {
                user: NonZeroU32::MIN,
                ..SERVICE
            }],
            &programs,
            &base,
        ),
        key(
            vec![Packs {
                group: 0,
                ..SERVICE
            }],
            &programs,
            &base,
        ),
        key(
            vec![Packs {
                name: "other",
                ..SERVICE
            }],
            &programs,
            &base,
        ),
        key(vec![SERVICE], &programs, &other_base),
        key(
            vec![Packs {
                program: &MOVED,
                ..SERVICE
            }],
            &programs,
            &base,
        ),
        key(
            vec![Packs {
                program: &UNDUMPABLE,
                ..SERVICE
            }],
            &programs,
            &base,
        ),
    ] {
        assert_ne!(changed, same);
    }
}

/// The service's program in another place: the same name, the same bytes.
const MOVED: atomos_programs::Program = atomos_programs::Program {
    path: "/usr/libexec/atomos-pools",
    ..atomos_programs::POOLS
};

/// The service's program laid with another mode: the same name, place and
/// bytes.
const UNDUMPABLE: atomos_programs::Program = atomos_programs::Program {
    undumpable: !atomos_programs::POOLS.undumpable,
    ..atomos_programs::POOLS
};

/// Verifies: REQ-CONTAINER-5. Technique: partition. Oracle: specification
/// -- nothing is packed where nothing is asked; an image needs a name of
/// words, its base and its program, and is refused naming what it lacks.
#[test]
fn an_image_without_its_base_or_its_program_is_refused_and_none_asked_is_nothing() {
    let (base, programs) = (base(), handed(b"a"));
    assert!(matches!(asked(Vec::new(), &programs, None), Ok(None)));
    assert!(matches!(
        asked(vec![SERVICE], &programs, None),
        Err(Error::Unbased { image: "service" })
    ));
    for name in ["", "Service", "identity/server", "a--b", "-a", "a-"] {
        let misnamed = Packs { name, ..SERVICE };
        let refused = asked(vec![SERVICE, misnamed], &programs, Some(&base)).err();
        assert!(
            matches!(refused, Some(Error::Misnamed { image }) if image == name),
            "{name:?}: {refused:?}"
        );
    }
    asked(
        vec![Packs {
            name: "identity-2",
            ..SERVICE
        }],
        &programs,
        Some(&base),
    )
    .expect("a name of words and digits");
    let none = deliver::Programs::new();
    let refused = asked(vec![SERVICE], &none, Some(&base)).err();
    assert!(
        matches!(refused, Some(Error::Unhanded { image: "service", program }) if program == SERVICE.program.name),
        "{refused:?}"
    );
}

/// Verifies: REQ-CONTAINER-1. Technique: fault injection, a kept entry that
/// is no layout. Oracle: specification -- what the cache serves is held to
/// what it names, and one that does not hold is made again.
#[test]
fn a_kept_layout_that_does_not_read_is_packed_again() {
    let (_directory, cache) = cache();
    let (base, programs) = (base(), handed(b"a"));
    let asked = asked(vec![SERVICE], &programs, Some(&base))
        .expect("asked")
        .expect("an image");
    cache
        .keep_containers(&asked.key(), b"no layout")
        .expect("kept");
    let packed = asked.packed(&cache).expect("packed");
    assert_eq!(packed.made, Made::Built);
    Archive::read(packed.archive.bytes.clone()).expect("a layout that reads");
}

/// Verifies: REQ-CONTAINER-1. Technique: partition. Oracle: specification
/// -- a build that serves nothing from its cache packs every time.
#[test]
fn a_build_that_serves_nothing_packs_every_time() {
    let (_directory, cache) = cache();
    let (base, programs) = (base(), handed(b"a"));
    let asked = asked(vec![SERVICE], &programs, Some(&base))
        .expect("asked")
        .expect("an image");
    let first = asked.packed(&cache).expect("packed");
    let fresh = cache.fresh();
    let again = asked.packed(&fresh).expect("packed");
    assert_eq!((first.made, again.made), (Made::Built, Made::Built));
    assert_eq!(first.archive, again.archive);
}
