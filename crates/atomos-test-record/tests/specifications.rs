// SPDX-License-Identifier: Apache-2.0

//! The readers held to each format's own examples, through the readers' one
//! entry, as the test daemon hands it a person's report: TAP 14's
//! examples of a whole document and of its escapes, CTRF 0.4's example
//! reports, and JUnit documents in the shapes Ant's schema, pytest,
//! Playwright, Surefire and go-junit-report write.

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_test_record::Status;
use atomos_test_record::suite::{Case, Format, Report};

/// A case of `name`, `outcome`, `message` and `duration`.
fn case(name: &str, outcome: Status, message: &str, duration: Option<Duration>) -> Case {
    Case {
        name: name.to_owned(),
        outcome,
        message: message.to_owned(),
        duration,
    }
}

/// `document` read, in `format`.
fn read(document: &[u8], format: Format) -> Report {
    let report = atomos_test_record::suite::read(document).expect("a report");
    assert_eq!(report.format, format);
    report
}

/// The directory of CTRF's vendored examples: atomos-report-oracles', the
/// tree's one copy of them, pinned there by their hashes.
fn examples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../atomos-report-oracles/data/ctrf")
}

/// Verifies: decision 0277 §5 (TAP 14 read for its points). Technique:
/// scenario. Oracle: specification (TAP 14's example of a whole document,
/// "TAP14 Format").
#[test]
fn tap_14_s_example_of_a_whole_document_is_read() {
    let example = "TAP version 14\n1..4\nok 1 - Input file opened\n\
        not ok 2 - First line of the input valid\n  ---\n  message: 'First line invalid'\n  \
        severity: fail\n  data:\n    got: 'Flirble'\n    expect: 'Fnible'\n  ...\n\
        ok 3 - Read the rest of the file\n\
        not ok 4 - Summarized correctly # TODO Not written yet\n  ---\n  message: \"Can't \
        make summary yet\"\n  severity: todo\n  ...\n";
    let report = read(example.as_bytes(), Format::Tap);
    assert_eq!(
        report.cases,
        [
            case("Input file opened", Status::Passed, "", None),
            case(
                "First line of the input valid",
                Status::Failed,
                "First line invalid",
                None
            ),
            case("Read the rest of the file", Status::Passed, "", None),
            case(
                "Summarized correctly",
                Status::Skipped,
                "todo: Not written yet",
                None
            ),
        ]
    );
    assert_eq!(report.incomplete, None);
}

/// Verifies: decision 0277 §5 (a description's escapes undone, and no
/// directive read from an escaped `#`). Technique: syntax. Oracle:
/// specification (TAP 14's example of escaping, "Escaping").
#[test]
fn tap_14_s_example_of_escaping_is_read() {
    let example = "TAP version 14\nok 1 - hello \\# \\\\ world # TODO escape \\# characters \
        with \\\\\nok 2 - must not be skipped test \\# SKIP\nok 3 - hello \\\\\\# todo\n1..3\n";
    let report = read(example.as_bytes(), Format::Tap);
    assert_eq!(
        report.cases,
        [
            case(
                "hello # \\ world",
                Status::Passed,
                "todo: escape # characters with \\",
                None
            ),
            case("must not be skipped test # SKIP", Status::Passed, "", None),
            case("hello \\# todo", Status::Passed, "", None),
        ]
    );
    assert_eq!(report.incomplete, None);
}

/// Verifies: decision 0277 §5 (node:test's TAP read, its subtests its
/// summary points' and its durations read). Technique: scenario. Oracle:
/// specification (node:test's TAP reporter, TAP 13 with YAML blocks).
#[test]
fn node_test_s_report_is_read_with_its_durations() {
    let report = "TAP version 13\n# Subtest: login\n    # Subtest: accepts a password\n    \
        ok 1 - accepts a password\n      ---\n      duration_ms: 0.4\n      ...\n    1..1\n\
        ok 1 - login\n  ---\n  duration_ms: 1.25\n  type: 'suite'\n  ...\n\
        # Subtest: refuses nobody\nnot ok 2 - refuses nobody\n  ---\n  duration_ms: 2\n  \
        location: '/home/a/test.js:9:1'\n  failureType: 'testCodeFailure'\n  error: |-\n    \
        Expected values to be strictly equal:\n    \n    1 !== 2\n  code: 'ERR_ASSERTION'\n  \
        name: 'AssertionError'\n  expected: 2\n  actual: 1\n  operator: 'strictEqual'\n  \
        stack: |-\n    TestContext.<anonymous> (file:///home/a/test.js:10:10)\n  ...\n1..2\n\
        # tests 3\n# suites 1\n# pass 2\n# fail 1\n# duration_ms 12.5\n";
    assert_eq!(
        read(report.as_bytes(), Format::Tap).cases,
        [
            case(
                "login",
                Status::Passed,
                "",
                Some(Duration::from_micros(1250))
            ),
            case(
                "refuses nobody",
                Status::Failed,
                "Expected values to be strictly equal:\n\n1 !== 2",
                Some(Duration::from_millis(2))
            ),
        ]
    );
}

/// Verifies: decision 0277 §5 (CTRF's vendored examples are the files
/// CTRF published). Technique: scenario. Oracle: specification (the
/// hashes pinned beside them).
#[test]
fn ctrf_s_examples_are_the_files_ctrf_published() {
    let sums = std::fs::read_to_string(examples().join("SHA256SUMS")).expect("vendored");
    let mut pinned = Vec::new();
    for line in sums.lines() {
        let (sum, name) = line.split_once("  ").expect("a sum and a name");
        let bytes = std::fs::read(examples().join(name)).expect("vendored");
        assert_eq!(
            hex::encode(atomos_cryptography::digest::content(&bytes)),
            sum,
            "{name}"
        );
        pinned.push(name);
    }
    // The three reports the readers are held to here, among the stream's
    // examples the oracles read beside them.
    for read in [
        "comprehensive.json",
        "minimal.json",
        "with-diagnostics.json",
    ] {
        assert!(pinned.contains(&read), "{read} is not pinned");
    }
}

/// Verifies: decision 0277 §5 (a CTRF report read for its tests).
/// Technique: scenario. Oracle: specification (CTRF 0.4's example
/// reports, `examples/`).
#[test]
fn ctrf_s_example_reports_are_read() {
    let example = |name: &str| {
        let bytes = std::fs::read(examples().join(name)).expect("vendored");
        let report = read(&bytes, Format::Ctrf);
        assert_eq!(report.incomplete, None, "{name}");
        report.cases
    };
    assert_eq!(
        example("minimal.json"),
        [case(
            "should pass",
            Status::Passed,
            "",
            Some(Duration::from_millis(100))
        )]
    );
    assert_eq!(
        example("with-diagnostics.json"),
        [case(
            "should render homepage",
            Status::Failed,
            "Expected element to be visible",
            Some(Duration::from_secs(5))
        )]
    );
    assert_eq!(
        example("comprehensive.json"),
        [
            case(
                "user can login",
                Status::Passed,
                "",
                Some(Duration::from_millis(3500))
            ),
            case(
                "user can checkout",
                Status::Passed,
                "",
                Some(Duration::from_millis(5200))
            ),
            case(
                "admin dashboard loads",
                Status::Failed,
                "Two dashboard assertions failed",
                Some(Duration::from_secs(8))
            ),
        ]
    );
}

/// Verifies: decision 0277 §5 (a JUnit report in the shape Ant's schema
/// gives it). Technique: scenario. Oracle: specification (Ant's
/// `JUnit.xsd`: `testsuites`, `testsuite` with `properties`, `testcase`
/// with `failure` and `error`, `system-out` and `system-err`).
#[test]
fn a_junit_report_of_ant_s_schema_is_read() {
    let report = br#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites>
  <testsuite name="org.example.CalculatorTest" package="org.example" id="0"
      hostname="build" timestamp="2026-12-24T10:00:00" tests="3" failures="1" errors="1"
      time="0.042">
    <properties>
      <property name="java.version" value="21"/>
    </properties>
    <testcase classname="org.example.CalculatorTest" name="adds" time="0.001"/>
    <testcase classname="org.example.CalculatorTest" name="divides" time="0.020">
      <failure message="expected:&lt;2&gt; but was:&lt;3&gt;" type="junit.framework.AssertionFailedError">junit.framework.AssertionFailedError: expected:&lt;2&gt; but was:&lt;3&gt;
	at org.example.CalculatorTest.divides(CalculatorTest.java:17)</failure>
    </testcase>
    <testcase classname="org.example.CalculatorTest" name="overflows" time="0.021">
      <error type="java.lang.ArithmeticException">java.lang.ArithmeticException: / by zero
	at org.example.Calculator.divide(Calculator.java:9)</error>
    </testcase>
    <system-out><![CDATA[started]]></system-out>
    <system-err><![CDATA[]]></system-err>
  </testsuite>
</testsuites>
"#;
    let report = read(report, Format::Junit);
    assert_eq!(
        report.cases,
        [
            case(
                "org.example.CalculatorTest.adds",
                Status::Passed,
                "",
                Some(Duration::from_millis(1))
            ),
            case(
                "org.example.CalculatorTest.divides",
                Status::Failed,
                "expected:<2> but was:<3>",
                Some(Duration::from_millis(20))
            ),
            case(
                "org.example.CalculatorTest.overflows",
                Status::Failed,
                "error: java.lang.ArithmeticException: / by zero",
                Some(Duration::from_millis(21))
            ),
        ]
    );
    assert_eq!(report.incomplete, None);
}

/// Verifies: decision 0277 §5 (pytest's JUnit XML read). Technique:
/// scenario. Oracle: specification (pytest's `--junitxml`, its xunit2
/// family: one `testsuite` in `testsuites`).
#[test]
fn pytest_s_junit_report_is_read() {
    let report = br#"<?xml version="1.0" encoding="utf-8"?><testsuites name="pytest tests"><testsuite name="pytest" errors="0" failures="1" skipped="1" tests="3" time="0.512" timestamp="2026-12-24T10:00:00.000000+00:00" hostname="machine"><testcase classname="tests.test_api" name="test_health" time="0.103" /><testcase classname="tests.test_api" name="test_login[admin]" time="0.201"><failure message="AssertionError: assert 401 == 200&#10; +  where 401 = &lt;Response [401]&gt;.status_code">def test_login(role):
&gt;       assert response.status_code == 200
E       AssertionError: assert 401 == 200

tests/test_api.py:12: AssertionError</failure></testcase><testcase classname="tests.test_api" name="test_export" time="0.000"><skipped type="pytest.skip" message="needs S3">/srv/tests/test_api.py:20: needs S3</skipped></testcase></testsuite></testsuites>"#;
    assert_eq!(
        read(report, Format::Junit).cases,
        [
            case(
                "tests.test_api.test_health",
                Status::Passed,
                "",
                Some(Duration::from_millis(103))
            ),
            case(
                "tests.test_api.test_login[admin]",
                Status::Failed,
                "AssertionError: assert 401 == 200\n +  where 401 = <Response [401]>.status_code",
                Some(Duration::from_millis(201))
            ),
            case(
                "tests.test_api.test_export",
                Status::Skipped,
                "needs S3",
                Some(Duration::ZERO)
            ),
        ]
    );
}

/// Verifies: decision 0277 §5 (Playwright's JUnit XML read). Technique:
/// scenario. Oracle: specification (Playwright's `junit` reporter: a
/// suite a file, its cases named by their titles).
#[test]
fn playwright_s_junit_report_is_read() {
    let report = br#"<testsuites id="" name="" tests="2" failures="1" skipped="0" errors="0" time="4.2">
<testsuite name="login.spec.ts" timestamp="2026-12-24T10:00:00.000Z" hostname="chromium" tests="2" failures="1" skipped="0" time="3.9" errors="0">
<testcase name="login &#8250; shows the form" classname="login.spec.ts" time="1.1">
</testcase>
<testcase name="login &#8250; signs in" classname="login.spec.ts" time="2.8">
<failure message="login.spec.ts:12:5 signs in" type="FAILURE">
<![CDATA[  [chromium] &#8250; login.spec.ts:12:5 &#8250; login &#8250; signs in

    Error: expect(page).toHaveURL(expected) failed
]]>
</failure>
<system-out>
<![CDATA[
[[ATTACHMENT|test-results/login-signs-in/trace.zip]]
]]>
</system-out>
</testcase>
</testsuite>
</testsuites>"#;
    assert_eq!(
        read(report, Format::Junit).cases,
        [
            case(
                "login.spec.ts.login \u{203a} shows the form",
                Status::Passed,
                "",
                Some(Duration::from_millis(1100))
            ),
            case(
                "login.spec.ts.login \u{203a} signs in",
                Status::Failed,
                "login.spec.ts:12:5 signs in",
                Some(Duration::from_millis(2800))
            ),
        ]
    );
}

/// Verifies: decision 0277 §5 (Surefire's report of reruns and
/// go-junit-report's of packages read). Technique: scenario. Oracle:
/// specification (Surefire's `rerunFailingTestsCount` report;
/// go-junit-report's suites a package).
#[test]
fn surefire_s_and_go_junit_report_s_reports_are_read() {
    let surefire = br#"<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="a.FlakyTest" time="1.5" tests="2" errors="0" skipped="0" failures="0" flakes="1">
  <testcase name="sometimes" classname="a.FlakyTest" time="0.5">
    <flakyFailure message="timing" type="java.lang.AssertionError"><stackTrace>at a</stackTrace></flakyFailure>
  </testcase>
  <testcase name="always" classname="a.FlakyTest" time="1">
    <failure message="broken" type="java.lang.AssertionError"/>
    <rerunFailure message="broken again" type="java.lang.AssertionError"/>
  </testcase>
</testsuite>"#;
    assert_eq!(
        read(surefire, Format::Junit).cases,
        [
            case(
                "a.FlakyTest.sometimes",
                Status::Passed,
                "",
                Some(Duration::from_millis(500))
            ),
            case(
                "a.FlakyTest.always",
                Status::Failed,
                "broken",
                Some(Duration::from_secs(1))
            ),
        ]
    );
    let go = br#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites tests="2" failures="1">
	<testsuite name="example.org/service" tests="2" failures="1" errors="0" id="0" hostname="h" time="0.010" timestamp="2026-12-24T10:00:00Z">
		<properties><property name="go.version" value="go1.25"></property></properties>
		<testcase name="TestServe" classname="example.org/service" time="0.000"></testcase>
		<testcase name="TestRefuse" classname="example.org/service" time="0.010"><failure message="Failed"><![CDATA[    service_test.go:21: got 200]]></failure></testcase>
	</testsuite>
</testsuites>"#;
    assert_eq!(
        read(go, Format::Junit).cases,
        [
            case(
                "example.org/service.TestServe",
                Status::Passed,
                "",
                Some(Duration::ZERO)
            ),
            case(
                "example.org/service.TestRefuse",
                Status::Failed,
                "Failed",
                Some(Duration::from_millis(10))
            ),
        ]
    );
}
