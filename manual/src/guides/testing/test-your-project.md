---
type: how-to
area: testing
---

# Test your project

Test every machine of a project, write the reports a continuous integration
service or an agent reads, find the claim that failed and the line it was
declared on, and run the test again.

## Before you begin

- A project whose machines build: `atomos validate` passes, and the build
  machine has QEMU, OVMF, swtpm and KVM, which `atomos test` names where one
  is missing.
- What a claim is, and the tests a project adds of its own, are explained in
  [expectations and claims](../../concepts/expectations-and-claims.md) and
  [write tests of your own](write-tests-of-your-own.md).

## Test every machine

Run `atomos test` in the project's directory. It builds each machine, boots
it beside the other machines of the project and the prober, asks every
claim from inside the machine and from every network, disturbs it, and
breaks each claim that held to show that it can fail. Each answer is a line
of its own as it arrives, and a summary ends each machine's test.

A test of one machine is `atomos test <machine>.atomos.yaml`. A run that is
to be short leaves out what it need not do with `--leave-out`: `breaking`,
`disturbing`, one disturbance by its word, or claims by their ids.

## Run your own suites

Your own suites run on a machine of the project's test world alone, never
on the machines that ship, so that their images carry none of the suites'
tools. The suite is a program compiled of its own -- a Go suite built with
`go test -c`, a Rust test binary -- handed to that machine as the test's
file: its image, like every image, carries no interpreter's scripts, so
pytest, Playwright and bats are refused when it is built, until the owner
decides whether an image nothing delivers may. Write
`target: test_world` in that machine's file; `atomos test` builds and boots
it beside the others, and nothing ever delivers it. In the project file,
name it as the machine that asks a test, with `by`. Give that test your
compiled suite in `files`, the `command` that runs it -- for example
`[/srv/suite/wiki.test, -report, /var/tmp/wiki.xml]` -- and, in `report`,
the file the suite writes, here `/var/tmp/wiki.xml`; a `timeout` bounds the
whole run. A report that holds no case says nothing was asked: the test is
not asked, neither passed nor failed.

The report may be JUnit's XML, CTRF or TAP; atomos reads it by what the
file is. Each case of it becomes a result of its own in the record --
`tests:wiki-suite/<case>` for a test named `wiki-suite` -- with its
outcome, message and time, so that the
reports below say which case failed, not only that the suite did.

## Write the reports

Give `--report` for each report the run is to write, a format and a file:

- `--report ctrf=report.ctrf.json`, for a service that reads the Common Test
  Report Format, and for an agent.
- `--report junit=report.junit.xml`, for a service that reads JUnit's XML.
- `--report tap=report.tap`, for a TAP reader.
- `--report events=report.events.jsonl`, the events as they happen, for
  whoever follows the run while it runs.

All of them are written whether the test passed or not, from one record of
the run. A test in CTRF looks like this one, of a project's own test that
port 23 is closed on the router's LAN, as a run wrote it (its project in
`<dir>`):

```text
{
  "duration": 2053,
  "extra": {
    "de.ts13.atomos.test": {
      "asked_by": "prober",
      "claim": "tests:no-telnet-on-lan",
      "evidence": [],
      "from": "lan",
      "kind": "port-closed",
      "machine": "router",
      "measures": [],
      "phase": "first",
      "place": {
        "column": 11,
        "field": "tests.port",
        "file": "<dir>/neighbours/atomos.project.yaml",
        "line": 44
      },
      "requirements": [],
      "rerun": "atomos test '<dir>/neighbours/router.atomos.yaml'",
      "verdict": "held",
      "whose": "project"
    }
  },
  "filePath": "<dir>/neighbours/atomos.project.yaml",
  "line": 44,
  "name": "tests:no-telnet-on-lan",
  "parameters": {
    "phase": "first"
  },
  "rawStatus": "held",
  "status": "passed",
  "suite": [
    "router",
    "tests"
  ],
  "testId": "router/tests:no-telnet-on-lan"
}
```

What each field and each verdict means, in each format, is explained in
[the test record and its reports](../../concepts/the-test-record.md).

## Read what failed

A claim that did not hold is a test whose `status` is `failed`. Its
`filePath`, `line` and, for the project's own tests, the column under
`extra` say where it was declared; its `message` says why; its
`assertionFailures` say the value expected and the one found, where its
kind has them; its `attachments` name the files kept: the machine's serial
console and the frames of each card. The run's directory holding them is
kept only when something failed.

## Run it again

Change what the reason points at, and run the command the entry's `rerun`
names: `atomos test` of the machine, which asks every claim again. One
claim cannot be asked alone yet.

## Verify

The run ends with `Test passed` for each machine, the command exits with 0,
and the CTRF report's summary counts no failed test.

## Related

- [The test record and its reports](../../concepts/the-test-record.md)
- [Write tests of your own](write-tests-of-your-own.md)
- [Work on a project as an agent](work-as-an-agent.md)
