// SPDX-License-Identifier: Apache-2.0

//! The line's Go recipe, k3s, planned: each program built offline with its
//! Go alone, its check, its tag, commit and date taken from the release,
//! Go's record and each program's symbols held; and a Go recipe that
//! contradicts itself refused.

use std::fmt::Write as _;

use atomos_base_line::BASE;
use atomos_recipe::effective::Format;
use atomos_recipe::plan::{Step, plan};
use atomos_recipe::profile::PROFILE;
use atomos_recipe::{Recipe, read};

use super::{file_of, keys, recipe, switch_blocks};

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
    let compile: Vec<String> = [format!("-march={}", BASE.baseline.word()), "-O2".to_owned()]
        .into_iter()
        .chain(PROFILE.compile.iter().map(|flag| (*flag).to_owned()))
        .collect();
    assert_eq!(variable("CGO_CXXFLAGS"), compile.join(" "));
    let c = variable("CGO_CFLAGS");
    assert!(c.starts_with(&compile.join(" ")), "{c}");
    assert!(c.ends_with(" -DSQLITE_WITHOUT_ZONEMALLOC"), "{c}");
    assert_eq!(c.matches("-DSQLITE_").count(), 18, "{c}");
    assert_eq!(variable("CGO_LDFLAGS"), PROFILE.link.join(" "));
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

/// Requirement: k3s's check runs its unit tests of every package below
/// `pkg` but the seven measured not to pass where a build runs, each named
/// with its reason, so that a package k3s adds later is tested by itself;
/// built with the build's own tags, apart from the build, once it is held
/// and installed ([`atomos_recipe::plan::Plan::check`]; the coordinator's
/// ruling on M24.74, item 5).
/// Technique: example of the line's Go recipe, and it varied (a Go recipe
/// with no tags). Oracle: the ruling, and `go help test`, `go help list`.
#[test]
fn k3s_s_check_tests_every_package_below_pkg_but_seven() {
    let k3s = recipe("k3s");
    let atomos_recipe::system::Check::Go(tests) = &k3s.check else {
        panic!("{}", k3s.check);
    };
    assert_eq!(tests.packages.as_str(), "./pkg/...");
    let excepted: Vec<&str> = tests
        .except
        .iter()
        .map(|exception| exception.package.as_str())
        .collect();
    assert_eq!(
        excepted,
        [
            "agent/loadbalancer",
            "clientaccess",
            "daemons/control",
            "etcd",
            "etcd/s3",
            "etcd/store",
            "flock"
        ]
        .map(|package| format!("github.com/k3s-io/k3s/pkg/{package}"))
    );
    let planned = plan(&k3s, &BASE);
    assert!(
        planned
            .steps
            .iter()
            .any(|step| matches!(step, Step::Hold { .. }))
    );
    let [
        Step::GoTests {
            directory,
            list,
            test,
            except,
        },
    ] = &planned.check[..]
    else {
        panic!("{:?}", planned.check);
    };
    assert_eq!(directory, "/source");
    // Built as the program is: the profile's flags (those before
    // -buildvcs=false) and the build's tags; listed with the tags.
    let built = planned
        .steps
        .iter()
        .find_map(|step| match step {
            Step::Run { command, .. } if command[..2] == ["go", "build"] => Some(command),
            _ => None,
        })
        .expect("the build");
    let flags = built
        .iter()
        .skip(2)
        .take_while(|word| *word != "-buildvcs=false");
    let tags = built
        .iter()
        .find(|word| word.starts_with("-tags="))
        .expect("the build's tags");
    assert_eq!(flags.clone().collect::<Vec<_>>(), ["-buildmode=pie"]);
    assert_eq!(list, &["go", "list", tags, "./pkg/..."]);
    let expected: Vec<&String> = flags.chain([tags]).collect();
    assert_eq!(test[..2], ["go", "test"]);
    assert_eq!(test.iter().skip(2).collect::<Vec<_>>(), expected);
    assert_eq!(except, &excepted);
    // A Go recipe that enables no tag tests with none: each tag's switch,
    // its line and the two after it, taken away.
    let mut left = 0;
    let mut untagged = String::new();
    for line in include_str!("../../data/recipes/k3s.yaml").lines() {
        if left > 0 {
            left -= 1;
        } else if line.starts_with("      - enable: ") && line != "      - enable: cgo" {
            left = 2;
        } else {
            writeln!(untagged, "{line}").expect("written");
        }
    }
    let planned = plan(&read("k3s", &untagged).expect("a recipe"), &BASE);
    let tested = planned
        .check
        .iter()
        .find_map(|step| match step {
            Step::GoTests { list, test, .. } => Some((list.clone(), test.clone())),
            _ => None,
        })
        .expect("the tests");
    assert_eq!(tested.0, ["go", "list", "./pkg/..."]);
    assert_eq!(tested.1, ["go", "test", "-buildmode=pie"]);
    // Tests that leave nothing out are said without a list.
    let every = Step::GoTests {
        directory: "/source".to_owned(),
        list: ["go", "list", "./..."].map(str::to_owned).to_vec(),
        test: ["go", "test"].map(str::to_owned).to_vec(),
        except: Vec::new(),
    };
    assert_eq!(
        every.to_string(),
        "test in /source: go test with each package go list ./... prints"
    );
}

/// Requirement: the reason a package is left out of Go's tests is the
/// review's text, not the build's: it changes no recipe's key; an
/// exception taken away, which tests one more package, does (the key's
/// rule: its every command, and not its reasons). Technique: the line's Go
/// recipe varied. Oracle: `Keyed::check`'s documentation (the check's key
/// of its own).
#[test]
fn an_exception_s_reason_changes_no_key_and_an_exception_taken_away_does() {
    let text = include_str!("../../data/recipes/k3s.yaml");
    let key = |text: &str| keys(&read("k3s", text).expect("a recipe"));
    let reasoned = text.replace("network is unreachable", "no network");
    assert_ne!(reasoned, text);
    assert_eq!(key(&reasoned), key(text));
    let flock = "      - package: github.com/k3s-io/k3s/pkg/flock\n";
    let fewer = text.replace(flock, "").replace(
        "        reason: \"Test_UnitFlock reads",
        "#        reason: \"Test_UnitFlock reads",
    );
    assert_ne!(key(&fewer).1, key(text).1);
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
            "date: 2026-12-10T20:42:59Z\n",
            "date: 2027-01-14T09:00:00Z\n",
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
            "  date: 2026-12-10T20:42:59Z\n",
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
    assert_eq!(variable("CGO_CFLAGS"), variable("CGO_CXXFLAGS"));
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
/// file it installs with no `from` saying where its build left it, a
/// directory of its build installed whole, and Go's tests as the check of
/// another kind's build. Technique: breakers of the line's own recipes.
/// Oracle: the module's rules.
#[test]
fn a_go_recipe_that_contradicts_itself_is_refused_at_its_line() {
    let openssl = include_str!("../../data/recipes/openssl.yaml");
    let k3s = include_str!("../../data/recipes/k3s.yaml");
    for (name, text, says) in [
        // Go installs nothing itself either: each file says where its build
        // left it, and no directory of its build is installed whole.
        (
            "k3s",
            k3s.replace("      from: bin/k3s\n", ""),
            "only there",
        ),
        (
            "k3s",
            format!("{k3s}    - directory: /usr/share/k3s\n"),
            "install nothing themselves",
        ),
        // Go's tests are a Go build's check alone.
        (
            "openssl",
            openssl.replace("  command: [make, test]\n", "  go:\n    packages: ./...\n"),
            "go's tests are the check of a go build alone, and this build is make's",
        ),
    ] {
        let refused = read(name, &text).expect_err(says);
        let said = atomos_error::said(&refused);
        assert!(said.contains(says), "{says}: {said}");
    }
}
