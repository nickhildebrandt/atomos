// SPDX-License-Identifier: Apache-2.0

//! The line's Go recipe, k3s, planned: each program built offline with its
//! Go alone, its tag, commit and date taken from the release, Go's record
//! and each program's symbols held; and a Go recipe that contradicts
//! itself refused.

use atomos_recipe::BASE;
use atomos_recipe::effective::Format;
use atomos_recipe::plan::{Step, plan};
use atomos_recipe::profile::PROFILE;
use atomos_recipe::{Recipe, read};

use super::{file_of, recipe, switch_blocks};

/// What closes every compile line of an image's recipe: the toolchain's
/// root it compiles against, laid at `/sysroot`, for the line's target --
/// clang's own words for both (`clang --help`).
pub(super) const ROOTED: [&str; 2] = ["--target=x86_64-pc-linux-gnu", "--sysroot=/sysroot"];

/// What a C++ compile line adds after it: the root's C++ library and its
/// headers (libc++'s "Using libc++" page).
pub(super) const CXX: [&str; 3] = [
    "-stdlib=libc++",
    "-stdlib++-isystem",
    "/sysroot/usr/include/c++/v1",
];

/// What a link line adds after it: LLD, and the root's compiler-rt from the
/// resource directory the root holds, beside the unwinder `libgcc_s` names.
pub(super) const LINKED: [&str; 4] = [
    "-fuse-ld=lld",
    "--rtlib=compiler-rt",
    "-resource-dir=/sysroot/usr/lib/clang/23",
    "--unwindlib=libgcc",
];

/// Requirement: a Go recipe builds each program with the profile's flags
/// (`-buildmode=pie`), its tags and the strings its link sets, with the Go
/// of its environment alone (`GOTOOLCHAIN=local`), no person's settings
/// (`GOENV=off`), its modules from where they are laid and held by the
/// release's `go.sum` alone (`GOPROXY=file:///modules`, `GOSUMDB=off`),
/// for the line's level as Go names it (`GOAMD64`); its cgo's C with the
/// C half and the release's definitions after it; what the release lays
/// for its programs to embed laid first; Go's record of every program
/// captured and held; and the files it ships taken from where the build
/// left them (brief k3srecipe, item 2; D-20261224-0014). Technique:
/// example of the line's Go recipe, and it varied. Oracle: the go
/// command's documentation (`go help environment`, `go help build`) and
/// k3s's own `scripts/build`.
#[test]
fn a_go_recipe_builds_each_program_offline_with_its_go_alone() {
    let k3s = recipe("k3s");
    let planned = plan(&k3s, &BASE);
    let variable = |name: &str| {
        planned
            .environment
            .iter()
            .find(|(of, _)| of == name)
            .map_or_else(|| panic!("{name}"), |(_, value)| value.clone())
    };
    for (name, value) in [
        ("CC", "clang"),
        ("CGO_ENABLED", "1"),
        ("GOOS", "linux"),
        ("GOARCH", "amd64"),
        ("GOAMD64", "v3"),
        ("GOTOOLCHAIN", "local"),
        ("GOENV", "off"),
        ("GOPROXY", "file:///modules"),
        ("GOSUMDB", "off"),
        ("GOPATH", "/build/go"),
        ("GOCACHE", "/build/go-cache"),
        ("GOFLAGS", "-modcacherw"),
    ] {
        assert_eq!(variable(name), value, "{name}");
    }
    // The go command's own release flag for its C, which setting the
    // variable would otherwise drop, then the profile's C half.
    // Each closed by the toolchain's root it compiles against.
    let compile: Vec<String> = [format!("-march={}", BASE.baseline.word()), "-O2".to_owned()]
        .into_iter()
        .chain(PROFILE.compile.iter().map(|flag| (*flag).to_owned()))
        .chain(ROOTED.map(str::to_owned))
        .collect();
    assert_eq!(
        variable("CGO_CXXFLAGS"),
        format!("{} {}", compile.join(" "), CXX.join(" "))
    );
    let c = variable("CGO_CFLAGS");
    assert!(c.starts_with(&compile.join(" ")), "{c}");
    assert!(c.ends_with(" -DSQLITE_WITHOUT_ZONEMALLOC"), "{c}");
    assert_eq!(c.matches("-DSQLITE_").count(), 18, "{c}");
    assert_eq!(
        variable("CGO_LDFLAGS"),
        format!(
            "{} {} {}",
            PROFILE.link.join(" "),
            ROOTED.join(" "),
            LINKED.join(" ")
        )
    );
    let runs: Vec<&Vec<String>> = planned
        .steps
        .iter()
        .filter_map(|step| match step {
            Step::Run { directory, command } => {
                assert_eq!(directory, "/source");
                Some(command)
            }
            _ => None,
        })
        .collect();
    assert_eq!(runs[0], &["cp", "-R", "manifests/.", "pkg/deploy/embed"]);
    let built = runs[1];
    assert_eq!(
        built[..4],
        ["go", "build", "-buildmode=pie", "-buildvcs=false"]
    );
    let tags = built
        .iter()
        .find_map(|word| word.strip_prefix("-tags="))
        .expect("the tags");
    assert!(tags.split(',').any(|tag| tag == "no_cri_dockerd"), "{tags}");
    assert!(!tags.split(',').any(|tag| tag == "cgo"), "{tags}");
    let linked = built
        .iter()
        .find_map(|word| word.strip_prefix("-ldflags="))
        .expect("the strings the link sets");
    assert!(
        linked.starts_with("-X github.com/k3s-io/k3s/pkg/version.Version=v1.37.4+k3s1 "),
        "{linked}"
    );
    assert_eq!(linked.matches("-X ").count(), 17, "{linked}");
    assert_eq!(built[built.len() - 3..], ["-o", "bin/k3s", "./cmd/server"]);
    let shipped: Vec<String> = planned
        .steps
        .iter()
        .filter(|step| matches!(step, Step::Install { .. } | Step::Link { .. }))
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        shipped,
        [
            "install /source/bin/k3s as /destination/usr/bin/k3s 0755",
            "link /destination/usr/bin/containerd -> k3s"
        ]
    );
}

/// Requirement: what k3s's own build reads from its git checkout -- the
/// tag, the commit and the date its link sets -- is the recipe's own tag
/// and its source's commit and date, said once: a bump of the pin that
/// changes them changes every string of them, and a part the source does
/// not name is refused (k3srecipe review, finding 2). Technique: the line's
/// recipe bumped as M24.12 would bump it, and its source's commit taken
/// away. Oracle: k3s's `scripts/build:23-35` and `scripts/version.sh:94`.
#[test]
fn a_go_recipe_takes_its_tag_commit_and_date_from_the_release() {
    // The strings of the release's tag, commit and date, as the plan's
    // build sets them.
    let names = [
        "github.com/k3s-io/k3s/pkg/version.Version",
        "github.com/k3s-io/k3s/pkg/version.GitCommit",
        "k8s.io/client-go/pkg/version.gitVersion",
        "k8s.io/client-go/pkg/version.gitCommit",
        "k8s.io/client-go/pkg/version.buildDate",
        "k8s.io/component-base/version.gitVersion",
        "k8s.io/component-base/version.gitCommit",
        "k8s.io/component-base/version.buildDate",
        "github.com/cloudnativelabs/kube-router/v2/pkg/version.BuildDate",
    ];
    let linked = |recipe: &Recipe| -> Vec<String> {
        let planned = plan(recipe, &BASE);
        let flags = planned
            .steps
            .iter()
            .find_map(|step| match step {
                Step::Run { command, .. } => command
                    .iter()
                    .find_map(|word| word.strip_prefix("-ldflags=")),
                _ => None,
            })
            .expect("the strings the link sets");
        let sets: Vec<&str> = flags.split("-X ").map(str::trim_end).collect();
        names
            .iter()
            .map(|name| {
                sets.iter()
                    .find(|set| {
                        set.strip_prefix(name)
                            .is_some_and(|rest| rest.starts_with('='))
                    })
                    .map_or_else(|| panic!("{name}"), |set| (*set).to_owned())
            })
            .collect()
    };
    let text = include_str!("../../data/recipes/k3s.yaml");
    assert_eq!(
        linked(&recipe("k3s")),
        [
            "github.com/k3s-io/k3s/pkg/version.Version=v1.37.4+k3s1",
            "github.com/k3s-io/k3s/pkg/version.GitCommit=75430119",
            "k8s.io/client-go/pkg/version.gitVersion=v1.37.4+k3s1",
            "k8s.io/client-go/pkg/version.gitCommit=7543011913203918f19d4049d8cc58ab42d67605",
            "k8s.io/client-go/pkg/version.buildDate=2026-12-10T20:42:59Z",
            "k8s.io/component-base/version.gitVersion=v1.37.4+k3s1",
            "k8s.io/component-base/version.gitCommit=7543011913203918f19d4049d8cc58ab42d67605",
            "k8s.io/component-base/version.buildDate=2026-12-10T20:42:59Z",
            "github.com/cloudnativelabs/kube-router/v2/pkg/version.BuildDate=2026-12-10T20:42:59Z",
        ]
    );
    let bumped = text
        .replace("tag: v1.37.4+k3s1\n", "tag: v1.37.5+k3s1\n")
        .replace(
            "revision: 7543011913203918f19d4049d8cc58ab42d67605\n",
            "revision: 0123456789abcdef0123456789abcdef01234567\n",
        )
        .replace(
            "date: \"2026-12-10T20:42:59Z\"\n",
            "date: \"2027-01-14T09:00:00Z\"\n",
        );
    let bumped = atomos_recipe::read("k3s", &bumped).expect("the bumped recipe");
    assert_eq!(
        linked(&bumped),
        [
            "github.com/k3s-io/k3s/pkg/version.Version=v1.37.5+k3s1",
            "github.com/k3s-io/k3s/pkg/version.GitCommit=01234567",
            "k8s.io/client-go/pkg/version.gitVersion=v1.37.5+k3s1",
            "k8s.io/client-go/pkg/version.gitCommit=0123456789abcdef0123456789abcdef01234567",
            "k8s.io/client-go/pkg/version.buildDate=2027-01-14T09:00:00Z",
            "k8s.io/component-base/version.gitVersion=v1.37.5+k3s1",
            "k8s.io/component-base/version.gitCommit=0123456789abcdef0123456789abcdef01234567",
            "k8s.io/component-base/version.buildDate=2027-01-14T09:00:00Z",
            "github.com/cloudnativelabs/kube-router/v2/pkg/version.BuildDate=2027-01-14T09:00:00Z",
        ]
    );
    for (taken, says) in [
        (
            "  revision: 7543011913203918f19d4049d8cc58ab42d67605\n",
            "set: github.com/k3s-io/k3s/pkg/version.GitCommit takes the release's commit, which \
             its recipe's source does not name",
        ),
        (
            "  date: \"2026-12-10T20:42:59Z\"\n",
            "set: k8s.io/client-go/pkg/version.buildDate takes the release's date, which its \
             recipe's source does not name",
        ),
    ] {
        let refused =
            atomos_recipe::read("k3s", &text.replace(taken, "")).expect_err("a part unsaid");
        let said = atomos_error::said(&refused);
        assert!(said.contains(says), "{said}");
    }
}

/// Requirement: a Go recipe's plan captures Go's record of its build and
/// what `go tool nm` prints of each program, and holds the record to its
/// switches and every string the link sets to a variable of a program --
/// Go's linker ignores a string that names none, and Go's record shows
/// `-ldflags` as given (brief k3srecipe, item 2; the self-review's first
/// finding). Technique: example of the line's Go recipe. Oracle: `go help
/// version` (`-m`) and `go doc cmd/nm`.
#[test]
fn a_go_recipe_holds_its_record_and_each_program_s_symbols() {
    let planned = plan(&recipe("k3s"), &BASE);
    let captured: Vec<(Vec<String>, String)> = planned
        .steps
        .iter()
        .filter_map(|step| match step {
            Step::Capture { command, into, .. } => Some((command.clone(), into.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        captured,
        [
            (
                ["go", "version", "-m", "bin/k3s"]
                    .map(str::to_owned)
                    .to_vec(),
                "/effective/go-build-information".to_owned()
            ),
            (
                ["go", "tool", "nm", "bin/k3s"].map(str::to_owned).to_vec(),
                "/effective/go-symbols-k3s".to_owned()
            ),
        ]
    );
    let effective = planned.effective.as_ref().expect("Go's record is read");
    assert_eq!(effective.format, Format::Go);
    assert_eq!(effective.symbols, ["/effective/go-symbols-k3s"]);
    let hold = planned
        .steps
        .iter()
        .find(|step| matches!(step, Step::Hold { .. }))
        .expect("a hold")
        .to_string();
    assert!(
        hold.contains(", and /effective/go-symbols-k3s, the symbols, to every string the link sets naming a variable"),
        "{hold}"
    );
}

/// Requirement: a Go recipe that turns cgo off compiles no C -- no C
/// flags, and Go's default, which the host's C compiler decides, never
/// taken -- and one that names its main module's directory builds and
/// installs there (brief k3srecipe, item 2). Technique: example, the
/// line's k3s recipe varied. Oracle: `go help environment` (`CGO_ENABLED`).
#[test]
fn a_go_recipe_without_cgo_compiles_no_c_and_builds_in_its_directory() {
    let k3s = recipe("k3s");
    let text = file_of(&k3s);
    let without = text
        .replace("      - enable: cgo\n", "      - disable: cgo\n")
        .replace(
            &text[text.find("    definitions:\n").expect("definitions")
                ..text.find("    switches:\n").expect("switches")],
            "",
        )
        .replace("    programs:\n", "    directory: cmd\n    programs:\n");
    let without = plan(&read("k3s", &without).expect("a recipe"), &BASE);
    assert!(
        without
            .environment
            .contains(&("CGO_ENABLED".to_owned(), "0".to_owned()))
    );
    assert!(
        !without
            .environment
            .iter()
            .any(|(name, _)| name.starts_with("CGO_") && name != "CGO_ENABLED")
    );
    assert!(without.steps.iter().any(|step| matches!(
        step,
        Step::Run { directory, .. } if directory == "/source/cmd"
    )));
    assert!(without.steps.iter().any(|step| matches!(
        step,
        Step::Install { from, .. } if from == "/source/cmd/bin/k3s"
    )));
    // With cgo and nothing else -- no definitions, no tag, no string --
    // its C takes the profile's flags alone, and its build no -tags and no
    // -ldflags.
    let lines: Vec<&str> = text.lines().collect();
    let mut bare = String::new();
    let blocks = switch_blocks(&text);
    for (at, line) in lines.iter().enumerate() {
        let dropped = blocks
            .iter()
            .any(|&(from, to)| (from..to).contains(&at) && lines[from] != "      - enable: cgo");
        if !dropped {
            bare.push_str(line);
            bare.push('\n');
        }
    }
    let bare = bare.replace(
        &text[text.find("    definitions:\n").expect("definitions")
            ..text.find("    switches:\n").expect("switches")],
        "",
    );
    let bare = plan(&read("k3s", &bare).expect("a recipe"), &BASE);
    let variable = |name: &str| {
        bare.environment
            .iter()
            .find(|(of, _)| of == name)
            .map(|(_, value)| value.clone())
    };
    assert_eq!(
        variable("CGO_CFLAGS").map(|c| format!("{c} {}", CXX.join(" "))),
        variable("CGO_CXXFLAGS")
    );
    let built = bare
        .steps
        .iter()
        .find_map(|step| match step {
            Step::Run { command, .. } if command[..2] == ["go", "build"] => Some(command.clone()),
            _ => None,
        })
        .expect("the build");
    assert!(
        !built
            .iter()
            .any(|word| word.starts_with("-tags=") || word.starts_with("-ldflags=")),
        "{built:?}"
    );
}

/// Requirement: a Go recipe is refused where it contradicts itself: a
/// file it installs with no `from` saying where its build left it, and a
/// directory of its build installed whole. Technique: breakers of the
/// line's own recipes. Oracle: the module's rules.
#[test]
fn a_go_recipe_that_contradicts_itself_is_refused_at_its_line() {
    let k3s = include_str!("../../data/recipes/k3s.yaml");
    for (name, text, says) in [
        // Go installs nothing itself either: each file says where its build
        // left it, and no directory of its build is installed whole.
        (
            "k3s",
            k3s.replace("      from: bin/k3s\n", ""),
            "which install nothing themselves",
        ),
        (
            "k3s",
            format!("{k3s}    - directory: /usr/share/k3s\n"),
            "install nothing themselves",
        ),
    ] {
        let refused = read(name, &text).expect_err(says);
        let said = atomos_error::said(&refused);
        assert!(said.contains(says), "{says}: {said}");
    }
}
