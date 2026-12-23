// SPDX-License-Identifier: Apache-2.0

//! The content of the requests a configuration's tests send (`body`,
//! roadmap M3.150): read from the configuration's files when `atomos test`
//! tests a machine it builds, and handed to the prober with the claims --
//! never put into the image, which carries its claims wherever it goes
//! (Q-146). An image tested on its own carries no content: the prober does
//! not ask such a request, and the report says it among what nobody asked.

use std::path::Path;

use anyhow::anyhow;
use atomos_config::schema::operator_tests::LONGEST_BODY;
use atomos_modulekit::sources::{Error, Source, Sources};
use atomos_test_world::claim::Claim;

/// What the image `uki` carries, as a test of the configuration it was
/// built from has it: its claims' requests filled in ([`filled`]) from
/// `places`, the machine's file and its project's, and the record of what
/// its copies were copied from, read beside the machine's
/// ([`super::sources::recorded`], roadmap M3.227).
///
/// # Errors
///
/// As [`super::carried`], [`filled`] and [`super::sources::recorded`].
pub(super) fn carried(uki: &Path, places: (&Path, &Path)) -> Result<super::Carried, anyhow::Error> {
    let mut carried = super::carried(uki)?;
    filled(&mut carried.claims, places)?;
    carried.sources = super::sources::recorded(&carried.claims, places.0)?;
    Ok(carried)
}

/// `claims`, every page's request with the content of the file it names
/// filled in, in base64 -- inside a claim about work not built yet as well:
/// read relative to the file that names it -- the machine's own, `machine`,
/// or its project's, `project`, for a test the project file writes, which
/// its origin says. A request with no file, or whose content is there
/// already, is left as it is.
///
/// # Errors
///
/// A file that is not there, is no regular file -- a directory, or a link,
/// which no source is followed through -- or holds more than
/// [`LONGEST_BODY`] bytes: said with the claim and the file, before
/// anything is booted. A page's origin that is no origin
/// ([`atomos_config::expectations::Unsaid`]), which names no file.
fn filled(claims: &mut [Claim], (machine, project): (&Path, &Path)) -> Result<(), anyhow::Error> {
    for claim in claims {
        let Some(body) = claim.check.body_mut() else {
            continue;
        };
        if body.content.is_some() {
            continue;
        }
        // Where its origin, read as every origin is, says the test is
        // written: an origin that is none names no file to read beside.
        let beside = if claim
            .origin
            .parse::<atomos_config::expectations::Origin>()
            .map_err(|why| {
                anyhow!(
                    "the claim {} is said at {:?}, {why}",
                    claim.id,
                    claim.origin
                )
            })?
            .in_project()
        {
            project
        } else {
            machine
        };
        let content = read(&Sources::new(directory_of(beside)), &body.from)
            .map_err(|why| anyhow!("the claim {} sends {:?}, and {why}", claim.id, body.from))?;
        body.content = Some(atomos_cryptography::base64::encode(&content));
    }
    Ok(())
}

/// The directory a file is in: `.` for one named without a directory.
fn directory_of(file: &Path) -> &Path {
    match file.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// What `from` holds, read from `sources` as every source of a build is: a
/// regular file of [`LONGEST_BODY`] bytes at most, refused by its size
/// before it is read, a link not followed.
fn read(sources: &Sources, from: &str) -> Result<Vec<u8>, String> {
    match sources.read_at_most(from, LONGEST_BODY) {
        Ok(Source::File { contents, .. }) => Ok(contents),
        Ok(Source::Directory) => Err("it is a directory".to_owned()),
        Ok(Source::Symlink { .. }) => {
            Err("it is a symbolic link, which no source is followed through".to_owned())
        }
        Err(Error::Larger { size, .. }) => Err(format!(
            "it holds {size} bytes, where a request's content is {LONGEST_BODY} at most"
        )),
        Err(error) => Err(atomos_error::said(&error)),
    }
}

#[cfg(test)]
mod tests {
    use super::LONGEST_BODY;

    /// `claims`, a claims file, with its requests filled in as [`super::filled`]
    /// fills them, written again as the build writes it.
    fn filled(
        claims: &str,
        places: (&std::path::Path, &std::path::Path),
    ) -> Result<String, anyhow::Error> {
        let mut claims = crate::testing::tests::claims_of(claims);
        super::filled(&mut claims, places)?;
        Ok(claims
            .iter()
            .map(|claim| {
                atomos_test_world::claim::written(
                    &claim.id,
                    claim.level,
                    &claim.origin,
                    &claim.check,
                )
            })
            .collect())
    }

    /// A page's line as the build writes it (docs/boot/testd.md), from
    /// `origin`, its request's content read from `from`.
    fn page(id: &str, origin: &str, from: &str) -> String {
        format!(
            "tests:{id}\t3\t{origin}\thttp\tlan\tlan\thttp://x/\t201\t10\tPUT\tapplication/json\t\
             {from}\t-\n"
        )
    }

    /// Requirement M3.150 (`body` read relative to the file that names
    /// it, never carried in the image), by equivalence partition: a test of
    /// the machine's own file and one of its project's, each read beside
    /// its own file -- the project's above the machine's, as
    /// `machines.file` may put it -- and one inside a claim about work not
    /// built yet, the bytes in base64 the oracle; a line of no page, one
    /// with no content and one whose content is there already, each left as
    /// it is.
    #[test]
    fn a_request_s_content_is_read_beside_the_file_that_names_it() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let project = temporary.path();
        let machines = project.join("machines");
        std::fs::create_dir_all(machines.join("tests")).expect("a directory");
        std::fs::create_dir_all(project.join("tests")).expect("a directory");
        std::fs::write(machines.join("tests/a.json"), b"machine\xff").expect("written");
        std::fs::write(project.join("tests/a.json"), b"project").expect("written");
        let untouched = "system:hostname\t2\thostname:4:11\tfile-contains\t/etc/hostname\tgw\n\
                         tests:get\t3\ttests.http:9:7\thttp\tlan\tlan\thttp://x/\t200\t10\tGET\t-\t-\t-\n\
                         tests:put\t3\ttests.http:9:7\thttp\tlan\tlan\thttp://x/\t201\t10\tPUT\t\
                         application/json\ta.json\tYQ==\n";
        // A test named as a tunnel network is, on a machine whose vault is
        // sealed: about work not built yet, its page inside.
        let unbuilt = |page: String| page.replacen("\thttp\t", "\tunbuilt\tsealed\thttp\t", 1);
        // One whose page an enforcer refuses on purpose, said before it.
        let provoking = |page: String| {
            page.replacen(
                "\thttp\t",
                "\tunbuilt\tsealed\tprovoking\tseccomp\terrno\tsocket\thttp\t",
                1,
            )
        };
        // One asked once a unit's start is over, said before it.
        let started =
            |page: String| page.replacen("\thttp\t", "\tonce-started\ta.timer\t200\thttp\t", 1);
        let claims = format!(
            "{untouched}{}{}{}{}{}",
            page("own", "tests.http:12:7", "tests/a.json"),
            page(
                "projects",
                "atomos.project.yaml: tests.http:40:7",
                "tests/a.json"
            ),
            unbuilt(page("vpn", "tests.http:20:7", "tests/a.json")),
            provoking(page("wg", "tests.http:30:7", "tests/a.json")),
            started(page("late", "tests.http:50:7", "tests/a.json"))
        );
        let written = filled(
            &claims,
            (
                &machines.join("router.atomos.yaml"),
                &project.join("atomos.project.yaml"),
            ),
        )
        .expect("filled");
        let own = atomos_cryptography::base64::encode(b"machine\xff");
        let projects = atomos_cryptography::base64::encode(b"project");
        assert_eq!(
            written,
            format!(
                "{untouched}{}{}{}{}{}",
                page("own", "tests.http:12:7", "tests/a.json")
                    .replace("\t-\n", &format!("\t{own}\n")),
                page(
                    "projects",
                    "atomos.project.yaml: tests.http:40:7",
                    "tests/a.json"
                )
                .replace("\t-\n", &format!("\t{projects}\n")),
                unbuilt(page("vpn", "tests.http:20:7", "tests/a.json"))
                    .replace("\t-\n", &format!("\t{own}\n")),
                provoking(page("wg", "tests.http:30:7", "tests/a.json"))
                    .replace("\t-\n", &format!("\t{own}\n")),
                started(page("late", "tests.http:50:7", "tests/a.json"))
                    .replace("\t-\n", &format!("\t{own}\n"))
            )
        );
        // A page said at no origin -- a line without its column -- names no
        // file to read beside: refused naming the claim, never read from the
        // machine's directory instead.
        let refused = filled(
            &page(
                "projects",
                "atomos.project.yaml: tests.http:40",
                "tests/a.json",
            ),
            (
                &machines.join("router.atomos.yaml"),
                &project.join("atomos.project.yaml"),
            ),
        )
        .expect_err("no origin");
        let refused = atomos_error::said(refused.as_ref());
        assert!(
            refused.starts_with(
                "the claim tests:projects is said at \"atomos.project.yaml: tests.http:40\", not \
                 an origin"
            ),
            "{refused}"
        );
    }

    /// Equivalence partitions and the size's boundary: a mebibyte is
    /// carried, a byte more is refused, and so is a sparse tebibyte, by its
    /// size before it is read; a directory, a link and a file that is not
    /// there are refused, each naming the claim, the file and why.
    #[test]
    fn what_is_no_file_of_a_mebibyte_at_most_is_refused_naming_the_test() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let longest = usize::try_from(LONGEST_BODY).expect("a size");
        std::fs::write(at.join("longest.json"), vec![b'a'; longest]).expect("written");
        std::fs::write(at.join("longer.json"), vec![b'a'; longest + 1]).expect("written");
        std::fs::create_dir(at.join("folder.json")).expect("a directory");
        std::os::unix::fs::symlink("longest.json", at.join("link.json")).expect("a link");
        // A tebibyte, sparse: refused by its size, never read into memory.
        std::fs::File::create(at.join("huge.json"))
            .expect("created")
            .set_len(1 << 40)
            .expect("a sparse tebibyte");
        let file = at.join("gw.atomos.yaml");
        let asked = |from: &str| filled(&page("put", "tests.http:9:7", from), (&file, &file));
        assert!(asked("longest.json").is_ok());
        for (from, said) in [
            (
                "longer.json",
                "it holds 1048577 bytes, where a request's content is 1048576 at most",
            ),
            (
                "huge.json",
                "it holds 1099511627776 bytes, where a request's content is 1048576 at most",
            ),
            ("folder.json", "it is a directory"),
            ("link.json", "it is a symbolic link"),
            ("missing.json", ""),
        ] {
            let refused = asked(from).expect_err("refused").to_string();
            assert!(
                refused.starts_with(&format!("the claim tests:put sends {from:?}, and {said}")),
                "{refused}"
            );
        }
    }

    /// Equivalence partition of a file's place, the oracle `Path::parent`:
    /// a file in a directory is beside it; one named alone, and the root,
    /// which has no parent, are beside the current directory -- where a
    /// relative name is read from.
    #[test]
    fn a_file_named_without_a_directory_is_read_beside_the_current_one() {
        use std::path::Path;

        assert_eq!(
            super::directory_of(Path::new("machines/gw.atomos.yaml")),
            Path::new("machines")
        );
        assert_eq!(
            super::directory_of(Path::new("gw.atomos.yaml")),
            Path::new(".")
        );
        assert_eq!(super::directory_of(Path::new("/")), Path::new("."));
    }
}
