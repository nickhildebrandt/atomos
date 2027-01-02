// SPDX-License-Identifier: Apache-2.0

//! The line's recipes held to their tags' trees (roadmap M24.86): each
//! release's file names its tag's tree and a tag's own archive none, a
//! release beside a recipe's own names one too, each tag names its commit
//! and each commit its tree, and the files a release adds or changes are
//! removed or regenerated before the build.

use atomos_recipe::BASE;
use atomos_recipe::plan::plan;
use atomos_recipe::read;

use super::{line_of, refused_at, util_linux_built_by};

/// `text`, a recipe of the line, with its tag's tree -- the last section
/// of every recipe that names one -- replaced by `tag_tree`.
fn with_tag_tree(text: &str, tag_tree: &str) -> String {
    let at = text.find("\ntag_tree:\n").map_or(text.len(), |at| at + 1);
    format!("{}{tag_tree}", &text[..at])
}

/// A tag's tree pinned, its files `regenerated` by the build.
fn regenerating(regenerated: &str) -> String {
    format!(
        "tag_tree:\n  object: {}\n  commit: {}\n  tree: {}\n  export_tree: {}\n  url: \
         https://example.org/v1.tar.gz\n  content: {}\n  regenerated: [{regenerated}]\n",
        "a".repeat(40),
        "b".repeat(40),
        "c".repeat(40),
        "e".repeat(40),
        "d".repeat(64)
    )
}

/// Where the measurement below reads the line's tag and commit objects.
const TAG_OBJECTS: &str = "ATOMOS_TAG_OBJECTS";

/// Verifies: M24.86. Technique: exhaustive, over every recipe of the line
/// that pins its tag's tree. Oracle: reference (Git: the objects `git
/// cat-file` printed from each project's repository, and git's names of
/// them).
/// The pinning of a recipe's tag's tree: each recipe's tag object names
/// the commit the recipe pins, and the commit the tree it pins, each by
/// git's name of it -- held where a recipe is pinned, the objects fetched
/// from the project's repository into the directory [`TAG_OBJECTS`] names,
/// `<object>.tag` and `<commit>.commit` -- the recipe's own release's and
/// each beside it; nothing where it names none, as in every ordinary run
/// of the tests.
#[test]
#[ignore = "a measurement: run it with --ignored when ATOMOS_TAG_OBJECTS names a directory of \
            the line's tag and commit objects, as git cat-file prints them"]
fn every_recipe_s_tag_names_its_commit_and_the_commit_its_tree() {
    let Some(place) = std::env::var_os(TAG_OBJECTS) else {
        return;
    };
    let place = std::path::Path::new(&place);
    let mut held = Vec::new();
    let mut recipes = atomos_base_line::recipes().expect("the line's recipes");
    recipes.extend(atomos_base_line::toolchain_recipes().expect("the toolchain's recipes"));
    for recipe in recipes {
        // The recipe's own release's tree, and each beside it.
        let trees = std::iter::once(("", recipe.tag_tree.as_ref())).chain(
            (recipe.build.beside().iter())
                .map(|beside| (beside.directory.as_str(), beside.tag_tree.as_ref())),
        );
        for (beside, tree) in trees {
            let Some(pinned) = tree.and_then(|tree| tree.pinned()) else {
                continue;
            };
            let object = |name: String| std::fs::read(place.join(name)).expect("the object");
            let tag =
                (pinned.object != pinned.commit).then(|| object(format!("{}.tag", pinned.object)));
            let commit = object(format!("{}.commit", pinned.commit));
            pinned
                .linked(tag.as_deref(), &commit)
                .unwrap_or_else(|error| {
                    panic!("{} {beside}: {}", recipe.name, atomos_error::said(&error))
                });
            held.push(format!("{} {beside}", recipe.name));
        }
    }
    assert!(!held.is_empty(), "no recipe pins its tag's tree");
}

/// Verifies: M24.116. Technique: exhaustive, over every crate a cargo
/// recipe of the line compiles. Oracle: reference (Git: the objects `git
/// cat-file` printed from each crate's repository, and git's names of
/// them).
/// The pinning of a crate's tree: its release tag's object is the tag its
/// entry names and names the commit pinned -- the one the crate's
/// `.cargo_vcs_info.json` names, which the build holds it to -- and the
/// commit the tree pinned, each by git's name of it; a commit no tag names
/// is linked by itself alone. The objects are read from the directory
/// [`TAG_OBJECTS`] names, as the recipes' are; nothing where it names none,
/// as in every ordinary run of the tests.
#[test]
#[ignore = "a measurement: run it with --ignored when ATOMOS_TAG_OBJECTS names a directory of \
            the crates' tag and commit objects, as git cat-file prints them"]
fn every_crate_s_tag_names_its_commit_and_the_commit_its_tree() {
    use atomos_recipe::tag_tree::CrateTag;
    let Some(place) = std::env::var_os(TAG_OBJECTS) else {
        return;
    };
    let place = std::path::Path::new(&place);
    let object = |name: String| std::fs::read(place.join(name)).expect("the object");
    let mut held = Vec::new();
    for recipe in atomos_base_line::recipes().expect("the line's recipes") {
        let atomos_recipe::system::Build::Cargo(cargo) = &recipe.build else {
            continue;
        };
        for each in cargo.crates() {
            let pinned = &each.tag_tree;
            let commit = object(format!("{}.commit", pinned.commit));
            let linked = match &each.tag {
                CrateTag::Tag(tag) => {
                    let object = (pinned.object != pinned.commit)
                        .then(|| object(format!("{}.tag", pinned.object)));
                    pinned.linked_as(tag.as_str(), object.as_deref(), &commit)
                }
                CrateTag::Untagged(_) => pinned.linked(None, &commit),
            };
            linked.unwrap_or_else(|error| {
                panic!(
                    "{} {} {}: {}",
                    recipe.name,
                    each.name,
                    each.version,
                    atomos_error::said(&error)
                )
            });
            held.push(format!("{} {} {}", recipe.name, each.name, each.version));
        }
    }
    assert!(!held.is_empty(), "no cargo recipe compiles a crate");
}

/// Verifies: M24.116. Technique: exhaustive, over the line's cargo recipes.
/// Oracle: specification (attack-r52-1).
/// Every crate a cargo recipe of the line compiles names its release tag
/// and its repository's tree, pinned, the manifest cargo rewrites trusted
/// by its bytes until M24.116 derives it -- and a recipe whose crate names
/// no tree does not read, saying which crate.
#[test]
fn every_crate_of_the_line_names_its_tag_and_its_tree() {
    use atomos_recipe::tag_tree::{Accounting, CrateTag};
    let mut named = Vec::new();
    for recipe in atomos_base_line::recipes().expect("the line's recipes") {
        let atomos_recipe::system::Build::Cargo(cargo) = &recipe.build else {
            continue;
        };
        for each in cargo.crates() {
            assert!(
                matches!(&each.tag, CrateTag::Tag(_)),
                "{}: {:?}",
                recipe.name,
                each.tag
            );
            assert!(
                matches!(
                    each.tag_tree.accounting("Cargo.toml"),
                    Some(Accounting::Trusted { row, .. }) if row.as_str() == "M24.116"
                ),
                "{} {}",
                recipe.name,
                each.name
            );
            named.push(format!("{} {}", each.name, each.version));
        }
    }
    assert_eq!(named, ["libc 0.2.167", "libc 0.2.172"]);
    let zlib = include_str!("../../data/recipes/zlib-rs.yaml");
    let at = zlib.find("        tag_tree:\n").expect("the crate's tree");
    let end = zlib[at..].find("    library:\n").expect("the library") + at;
    let treeless = format!("{}{}", &zlib[..at], &zlib[end..]);
    let refused = read("zlib-rs", &treeless).expect_err("a crate without its tree");
    assert!(
        atomos_error::said(&refused).contains(
            "libc 0.2.172: a crate a cargo build compiles names its repository's tree (tag_tree)"
        ),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Verifies: M24.86. Technique: partition. Oracle: specification.
/// A file the release adds that the build needs not is removed before the
/// build begins -- whatever the build, a bootstrap's or none -- so that it
/// reaches neither the build nor the image; a recipe that removes nothing
/// has no such step.
#[test]
fn a_file_the_build_needs_not_is_removed_before_the_build_begins() {
    let kbd = include_str!("../../data/recipes/kbd.yaml");
    let removing = |removed: &str| {
        let tag_tree = regenerating("").replace(
            "  regenerated: []\n",
            &format!("  removed:\n    - reason: needed by nothing\n      files: [{removed}]\n"),
        );
        read("kbd", &with_tag_tree(kbd, &tag_tree)).expect("a recipe that removes")
    };
    let recipe = removing("contrib/a.sh, contrib/b.sh");
    let steps = plan(&recipe, &BASE).steps;
    assert_eq!(
        steps[0].to_string(),
        "remove, as the build needs none of them: /source/contrib/a.sh /source/contrib/b.sh"
    );
    let plain = read("kbd", &with_tag_tree(kbd, &regenerating(""))).expect("a recipe");
    assert!(
        plan(&plain, &BASE)
            .steps
            .iter()
            .all(|step| !step.to_string().starts_with("remove")),
    );
}

/// Verifies: M24.86. Technique: partition. Oracle: specification.
/// A recipe whose source is a release's file names its tag's tree -- a
/// signed one, and an unsigned one, whose content nothing but that tree
/// holds beyond the digest taken when it was pinned (D-20261230-0003) --
/// and one whose source is the tag's own archive -- a signed tag -- names
/// none: either way otherwise, the recipe does not read, said where.
#[test]
fn a_release_s_file_names_its_tag_s_tree_and_a_tag_s_own_archive_none() {
    let openssl = include_str!("../../data/recipes/openssl.yaml");
    let lz4 = include_str!("../../data/recipes/lz4.yaml");
    let zlib = include_str!("../../data/recipes/zlib-rs.yaml");
    for (name, text) in [("openssl", openssl), ("lz4", lz4)] {
        let refused = read(name, &with_tag_tree(text, "")).expect_err("no tag tree");
        assert!(
            atomos_error::said(&refused).contains("names its tag's tree (tag_tree)"),
            "{name}: {}",
            atomos_error::said(&refused)
        );
    }
    let refused = read("zlib-rs", &with_tag_tree(zlib, &regenerating("configure")))
        .expect_err("a tag's archive");
    assert!(
        atomos_error::said(&refused).contains("is its tree, and names no tag_tree"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Verifies: M24.86, M24.14. Technique: partition. Oracle: specification;
/// OpenZFS's `autogen.sh` (`autoreconf -fiv`, autogen.sh:4@zfs-2.4.5).
/// A signed tag's archive is built as its tag has it and bootstraps: the
/// recipe names no tag's tree, its plan removes and writes nothing of the
/// release and makes the build anew before configure, so that no file of
/// a `make dist` reaches the build (brief zfsfromtag, attack-r66-1); the
/// same recipe naming a tree, or files the bootstrap would regenerate, is
/// refused.
#[test]
fn a_signed_tag_s_archive_is_bootstrapped_as_its_tag_has_it() {
    let text = include_str!("../../data/recipes/openzfs.yaml");
    let recipe = read("openzfs", text).expect("the recipe");
    assert!(matches!(
        recipe.source.authentication,
        atomos_recipe::source::Authentication::Tag(_)
    ));
    assert!(recipe.tag_tree.is_none());
    let said: Vec<String> = plan(&recipe, &BASE)
        .steps
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        said[0], "run in /source: autoreconf --force --install --verbose",
        "the bootstrap is the first step: {said:?}"
    );
    assert!(
        said[1].starts_with("run in /source: ./configure --prefix=/usr"),
        "{}",
        said[1]
    );
    let refused = read("openzfs", &with_tag_tree(text, &regenerating("configure")))
        .expect_err("a tag's archive naming a tree");
    assert!(
        atomos_error::said(&refused).contains("is its tree, and names no tag_tree"),
        "{}",
        atomos_error::said(&refused)
    );
}

/// Verifies: M24.86. Technique: partition, and the line's own as its
/// oracle. Oracle: specification.
/// A release beside a recipe's own is held to its tag's tree as the
/// recipe's own is: a release's file names one, and one that would
/// regenerate or remove a file is refused, said where -- the release is
/// unpacked as it is; and where a recipe of the line builds the same
/// release file, the release beside names the very tree that recipe names.
#[test]
fn a_release_beside_a_recipe_s_own_names_its_tag_s_tree_as_the_line_s_recipe_of_it() {
    let mut line = atomos_base_line::recipes().expect("the line's recipes");
    line.extend(atomos_base_line::toolchain_recipes().expect("the toolchain's recipes"));
    let mut shared = Vec::new();
    for recipe in &line {
        for beside in recipe.build.beside() {
            if let Some(own) = (line.iter()).find(|other| other.source.pin == beside.source.pin) {
                assert_eq!(
                    beside.tag_tree, own.tag_tree,
                    "{}'s {}",
                    recipe.name, own.name
                );
                shared.push(own.name.to_string());
            }
        }
    }
    assert_eq!(shared, ["gmp", "mpfr"], "GCC's GMP and MPFR are the line's");
    let gcc = include_str!("../../data/recipes/gcc.yaml");
    let start = gcc
        .find("        # Its tag's tree (roadmap M24.86): MPC's")
        .expect("MPC's tag's tree");
    let end = gcc[start..]
        .find("        verified_in: [contrib/download_prerequisites:32")
        .expect("MPC's citation")
        + start;
    let without = format!("{}{}", &gcc[..start], &gcc[end..]);
    let refused = read("gcc", &without).expect_err("no tag's tree beside");
    assert!(
        atomos_error::said(&refused).contains(
            "the release beside it in mpc: a source that is a release's file names its tag's tree"
        ),
        "{}",
        atomos_error::said(&refused)
    );
    let content =
        "          content: fb2143f57eb6c18154be3110a1a17e8ddec80b5fb027bbce60b803babb02bc7e\n";
    for (class, says) in [
        ("          regenerated: [NEWS]\n", "NEWS: a release beside"),
        (
            "          removed:\n            - reason: needed by nothing\n              files: \
             [NEWS]\n",
            "NEWS: a release beside",
        ),
    ] {
        let text = gcc.replacen(content, &format!("{content}{class}"), 1);
        let refused = read("gcc", &text).expect_err(says);
        assert!(
            atomos_error::said(&refused).contains(&format!("the release beside it in mpc: {says}")),
            "{}",
            atomos_error::said(&refused)
        );
    }
}

/// Verifies: M24.86. Technique: partition. Oracle: specification.
/// A file the build regenerates is removed from the release before its
/// bootstrap makes the build anew, so that nothing of the tarball's copy
/// reaches the build; a build that makes nothing anew regenerates nothing,
/// and a recipe that says it would is refused, as is one that regenerates
/// a file its bootstrap writes empty where the release has none.
#[test]
fn a_regenerated_file_is_removed_before_the_bootstrap_makes_it_anew() {
    let switches = "    switches:\n      - enable: widec\n        verified_in: [configure.in:900]\n        \
                    reason: {row: M24.18}\n        define: USE_WIDEC_SUPPORT\n";
    let bootstrapped = util_linux_built_by(&format!(
        "  autotools:\n    bootstrap:\n      verified_in: [autogen.sh:4-5]\n      empty: [NEWS]\n\
         {switches}"
    ));
    let recipe = read(
        "libcap-ng",
        &with_tag_tree(
            &bootstrapped,
            &regenerating("configure, m4/build-to-host.m4"),
        ),
    )
    .expect("a regenerating recipe");
    let said: Vec<String> = plan(&recipe, &BASE)
        .steps
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        &said[..3],
        [
            "remove, as the bootstrap makes them anew: /source/configure \
             /source/m4/build-to-host.m4",
            "create /source/NEWS, empty, where the release has none",
            "run in /source: autoreconf --force --install --verbose",
        ]
    );
    // The same recipe regenerating nothing removes nothing.
    let plain = read(
        "libcap-ng",
        &with_tag_tree(&bootstrapped, &regenerating("")),
    )
    .expect("a recipe regenerating nothing");
    assert!(
        plan(&plain, &BASE).steps[0]
            .to_string()
            .starts_with("create /source/NEWS"),
    );
    let refused = read(
        "libcap-ng",
        &with_tag_tree(&bootstrapped, &regenerating("configure, NEWS")),
    )
    .expect_err("regenerated and written empty");
    assert!(
        atomos_error::said(&refused).contains(
            "NEWS: a file is regenerated where the release has it, and written empty by the \
             bootstrap where the release has none: not both"
        ),
        "{}",
        atomos_error::said(&refused)
    );
    let unbootstrapped = util_linux_built_by(&format!("  autotools:\n{switches}"));
    let text = with_tag_tree(&unbootstrapped, &regenerating("configure"));
    let refused = read("libcap-ng", &text).expect_err("nothing regenerates");
    assert!(
        atomos_error::said(&refused).contains(
            "configure: a file is regenerated by a build that makes its build files anew before \
             it builds"
        ),
        "{}",
        atomos_error::said(&refused)
    );
}

/// The morning after the last day, 2027-03-22, the trust of row M24.87 is
/// granted for (the coordinator's ruling of 2026-12-30 07:00, within the 92
/// days D-20261226-1701 allows a stopgap): from it on, a recipe of the line
/// that still trusts a file by its SHA-256 under the row is red.
const M24_87_ENDS: &str = "2027-03-23T00:00:00Z";

/// Each recipe of `line`, and each release beside one, that trusts a file
/// under row M24.87 at `now`, in seconds since 1970 -- none before
/// [`M24_87_ENDS`], every one that does from it on.
fn trusting_past_its_day(line: &[atomos_recipe::Recipe], now: u64) -> Vec<String> {
    let ends = atomos_recipe::value::Moment::try_from(M24_87_ENDS.to_owned())
        .expect("the day's moment")
        .seconds();
    if now < ends {
        return Vec::new();
    }
    let mut trusting = Vec::new();
    for recipe in line {
        let trees = std::iter::once(("", recipe.tag_tree.as_ref())).chain(
            (recipe.build.beside().iter())
                .map(|beside| (beside.directory.as_str(), beside.tag_tree.as_ref())),
        );
        for (beside, tree) in trees {
            let Some(pinned) = tree.and_then(|tree| tree.pinned()) else {
                continue;
            };
            if pinned
                .trusted
                .iter()
                .any(|group| group.row.as_str() == "M24.87")
            {
                trusting.push(format!("{} {beside}", recipe.name));
            }
        }
    }
    trusting
}

/// Verifies: M24.87. Technique: boundary. Oracle: specification.
/// The trust of a release's generated files under row M24.87 ends on its
/// last day: the line's recipes that trust under it hold to the second
/// before the morning after, and are red from that morning -- the check's
/// own breaker -- and today is before it, or the trusting recipes are
/// named.
#[test]
fn the_trust_of_row_m24_87_ends_on_its_last_day() {
    let mut line = atomos_base_line::recipes().expect("the line's recipes");
    line.extend(atomos_base_line::toolchain_recipes().expect("the toolchain's recipes"));
    let ends = atomos_recipe::value::Moment::try_from(M24_87_ENDS.to_owned())
        .expect("the day's moment")
        .seconds();
    assert_eq!(trusting_past_its_day(&line, ends - 1), Vec::<String>::new());
    let past = trusting_past_its_day(&line, ends);
    for trusting in [
        "mpfr ", "gcc mpfr", "gcc mpc", "xz ", "ffmpeg ", "opus ", "kvazaar ", "lz4 ",
    ] {
        assert_eq!(
            past.iter().any(|named| named == trusting),
            trusting != "lz4 ",
            "{trusting}: {past:?}"
        );
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    assert_eq!(
        trusting_past_its_day(&line, now),
        Vec::<String>::new(),
        "trusted under M24.87 past its last day, 2027-03-22: bootstrap them, or the row is given \
         another day"
    );
}

/// The morning after M24.116's last day, 2027-03-22: the coordinator,
/// 2026-12-31, the same day as M24.87's (D-20261226-1701).
const M24_116_ENDS: &str = "2027-03-23T00:00:00Z";

/// Each crate a cargo recipe of `line` compiles that trusts a file at
/// `now`, in seconds since 1970, under whatever row its `trusted` group
/// names -- M24.116's and M24.87's both end on 2027-03-22 -- as `<recipe>
/// <crate> <version>`: none before [`M24_116_ENDS`], every one that trusts
/// any file from it on.
fn crates_trusting_past_their_day(line: &[atomos_recipe::Recipe], now: u64) -> Vec<String> {
    let ends = atomos_recipe::value::Moment::try_from(M24_116_ENDS.to_owned())
        .expect("the day's moment")
        .seconds();
    if now < ends {
        return Vec::new();
    }
    let mut trusting = Vec::new();
    for recipe in line {
        let atomos_recipe::system::Build::Cargo(cargo) = &recipe.build else {
            continue;
        };
        for each in cargo.crates() {
            if !each.tag_tree.trusted.is_empty() {
                trusting.push(format!("{} {} {}", recipe.name, each.name, each.version));
            }
        }
    }
    trusting
}

/// Verifies: M24.116. Technique: boundary. Oracle: specification
/// (D-20261226-1701; the coordinator's ruling of 2026-12-31 on the
/// linecrates review, decision 1 (a)).
/// The trust of a crate's rewritten manifest under row M24.116 ends on its
/// last day, and so does any trust of a crate's: every `trusted` group of
/// every crate entry of the line, whatever row it names, holds to the
/// second before the morning after, and is red from that morning -- the
/// check's own breaker, also for a crate trusting under another row -- and
/// today is before it, or the trusting crates are named.
#[test]
fn the_trust_of_row_m24_116_ends_on_its_last_day() {
    let mut line = atomos_base_line::recipes().expect("the line's recipes");
    line.extend(atomos_base_line::toolchain_recipes().expect("the toolchain's recipes"));
    let ends = atomos_recipe::value::Moment::try_from(M24_116_ENDS.to_owned())
        .expect("the day's moment")
        .seconds();
    assert_eq!(
        crates_trusting_past_their_day(&line, ends - 1),
        Vec::<String>::new()
    );
    assert_eq!(
        crates_trusting_past_their_day(&line, ends),
        ["libbz2-rs libc 0.2.167", "zlib-rs libc 0.2.172"]
    );
    // A crate trusting under another row than M24.116 is named too.
    let zlib = include_str!("../../data/recipes/zlib-rs.yaml");
    assert_eq!(zlib.matches("row: M24.116").count(), 1);
    let other_row = read("zlib-rs", &zlib.replace("row: M24.116", "row: M24.87"))
        .expect("zlib-rs, its crate trusting under M24.87");
    assert_eq!(
        crates_trusting_past_their_day(&[other_row], ends),
        ["zlib-rs libc 0.2.172"]
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    assert_eq!(
        crates_trusting_past_their_day(&line, now),
        Vec::<String>::new(),
        "a crate trusts a file past its row's last day, 2027-03-22: derive or regenerate it, or \
         its row is given another day"
    );
}

/// Verifies: M24.86. Technique: exhaustive, over every source of the line.
/// Oracle: specification (D-20261230-0003).
/// Every source of the line its project signs nothing for -- a recipe's own
/// and each beside one -- names its tag's tree: pinned, so that its content
/// is held to the tree, or absent with the reason no tree can hold it.
#[test]
fn every_unsigned_source_of_the_line_names_its_tag_s_tree() {
    let mut line = atomos_base_line::recipes().expect("the line's recipes");
    line.extend(atomos_base_line::toolchain_recipes().expect("the toolchain's recipes"));
    let mut unsigned = Vec::new();
    for recipe in &line {
        let sources = std::iter::once((&recipe.source, recipe.tag_tree.as_ref())).chain(
            (recipe.build.beside().iter()).map(|beside| (&beside.source, beside.tag_tree.as_ref())),
        );
        for (source, tree) in sources {
            if matches!(
                source.authentication,
                atomos_recipe::source::Authentication::Unsigned { .. }
            ) {
                assert!(tree.is_some(), "{}: {}", recipe.name, source.url);
                unsigned.push(source.url.file().to_owned());
            }
        }
    }
    assert_eq!(unsigned.len(), 30, "{unsigned:?}");
}

/// Verifies: M24.86. Technique: exhaustive, over every recipe of the line.
/// Oracle: specification (the coordinator's ruling of 2026-12-31).
/// A release whose project keeps no repository is held to a second holder
/// whose key and file of differences the line carries, and its watch reads
/// the holder's listing beside the project's own, so that a nearer holder
/// is seen; no other recipe names a holder's listing.
#[test]
fn a_release_without_a_repository_is_held_and_watched_at_its_second_holder() {
    let mut line = atomos_base_line::recipes().expect("the line's recipes");
    line.extend(atomos_base_line::toolchain_recipes().expect("the toolchain's recipes"));
    let mut held = Vec::new();
    for recipe in &line {
        let holder = recipe.tag_tree.as_ref().and_then(|tree| tree.holder());
        assert_eq!(
            holder.is_some(),
            recipe.watch.holder.is_some(),
            "{}: a holder and its listing come together",
            recipe.name
        );
        if let Some(holder) = holder {
            assert!(atomos_base_line::key(holder.key.file.as_str()).is_some());
            let listed = atomos_base_line::holder(holder.differences.as_str()).expect("carried");
            assert!(
                listed.contains(&format!(
                    "\nholder\t{}\t{}\n",
                    holder.sha256,
                    holder.archive.file()
                )),
                "{}: the file of differences names the holder's archive",
                recipe.name
            );
            held.push(recipe.name.to_string());
        }
    }
    assert_eq!(held, ["giac"]);
}

/// A release whose tag lacks its `configure` is bootstrapped by `autoreconf`
/// after the files automake requires are written empty, a file outside the
/// release refused at its line, and a builddir says only where its release
/// says it (brief recipekinds, item 1: "a bootstrap step (libcap-ng)",
/// "libffi's builddir reconfigure"). Its inputs: example of the form and the
/// partition of files within and outside the release; what decides:
/// libcap-ng 1.0's `autogen.sh`, autoconf-archive's `AX_ENABLE_BUILDDIR`.
///
/// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
/// specification.
#[test]
fn a_bare_tag_is_bootstrapped_within_the_release() {
    let switches = "    switches:\n      - enable: widec\n        verified_in: [configure.in:900]\n        \
                    reason: {row: M24.18}\n        define: USE_WIDEC_SUPPORT\n";
    // A bare tag, bootstrapped in the release.
    let recipe = read(
        "libcap-ng",
        &util_linux_built_by(&format!(
            "  autotools:\n    bootstrap:\n      verified_in: [autogen.sh:4-5]\n      \
             empty: [NEWS, doc/ChangeLog]\n{switches}"
        )),
    )
    .expect("a bootstrapped configure");
    let said: Vec<String> = plan(&recipe, &BASE)
        .steps
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        &said[..3],
        [
            "create /source/NEWS, empty, where the release has none",
            "create /source/doc/ChangeLog, empty, where the release has none",
            "run in /source: autoreconf --force --install --verbose",
        ]
    );
    assert!(
        said[3].starts_with("run in /source: ./configure --prefix=/usr"),
        "{}",
        said[3]
    );
    assert!(
        said[3].contains(" --enable-option-checking=fatal "),
        "{}",
        said[3]
    );
    let refused = read(
        "libcap-ng",
        &util_linux_built_by(&format!(
            "  autotools:\n    bootstrap:\n      verified_in: [autogen.sh:4-5]\n      \
             empty: [../NEWS]\n{switches}"
        )),
    )
    .expect_err("a file outside the release");
    let text = util_linux_built_by(&format!(
        "  autotools:\n    bootstrap:\n      verified_in: [autogen.sh:4-5]\n      \
         empty: [../NEWS]\n{switches}"
    ));
    assert_eq!(
        refused_at(&refused, "one within the release"),
        line_of(&text, "      empty: [../NEWS]")
    );
    // Configured in place, where the release says so: no more.
    let text = util_linux_built_by(&format!(
        "  autotools:\n    builddir:\n      verified_in: [configure.ac:28]\n      in: build\n\
         {switches}"
    ));
    let refused = read("libffi", &text).expect_err("a builddir field of none");
    assert_eq!(
        refused_at(&refused, "unknown field"),
        line_of(&text, "      in: build")
    );
}
