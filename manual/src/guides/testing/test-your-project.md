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
  [write tests of your own](write-tests-of-your-own.md). What a test does
  to a machine, and the world it stands up around it, is explained in [how
  a machine is tested](../../concepts/how-a-machine-is-tested.md).

## Test every machine

Run `atomos test` in the project's directory. It builds each machine once,
and asks for the passphrase of your administrator key once for all of them.
Then it boots each machine beside the other machines of the project and the
prober, asks every claim from inside the machine and from every network,
disturbs it, and breaks each claim that held to show that it can fail. Each
answer is a line of its own as it arrives, and a summary ends each
machine's test. A machine that fails does not keep the others from being
tested.

A test of one machine is `atomos test <machine>.atomos.yaml`, or `atomos
test <machine>` by its name in the project's directory; the other machines
are still built and booted beside it. A run that is to be short leaves out
what it need not do with `--leave-out`: `breaking`, `disturbing`, one
disturbance by its word, or claims by their ids. A `--leave-out` that
matches none of the machine's claims is refused, so a mistyped id does not
pass unnoticed.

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
  "duration": 2030,
  "extra": {
    "de.ts13.atomos.test": {
      "asked_by": "prober",
      "from": "lan",
      "id": "tests:no-telnet-on-lan",
      "kind": "port-closed",
      "machine": "router",
      "outcome": "held",
      "phase": "first",
      "place": {
        "column": 11,
        "field": "tests.port",
        "file": "<dir>/neighbours/atomos.project.yaml",
        "line": 36
      },
      "rerun": "atomos test '<dir>/neighbours/router.atomos.yaml'",
      "whose": "project"
    }
  },
  "filePath": "<dir>/neighbours/atomos.project.yaml",
  "line": 36,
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

What each field and each outcome means, in each format, is explained in
[the test record and its reports](../../concepts/the-test-record.md).

## Read what failed

A claim that did not hold is a test whose `status` is `failed`. Its
`filePath`, `line` and, for the project's own tests, the column under
`extra` say where it was declared; its `message` says why; its
`assertionFailures` say the value expected and the one found, where its
kind has them; its `attachments` name the files kept: the machine's serial
console and the frames of each card. The run's directory holding them is
kept only when something failed, under `test/` in the cache, and the
command, which exits with 1, says where. The frames are `card<N>.pcap`
files, which any tool that reads pcap files opens.

## Run it again

Change what the reason points at, and run the command the entry's `rerun`
names: `atomos test` of the machine, which asks every claim again. One
claim cannot be asked alone yet.

## Verify

The run ends with `Test passed` for each machine, the command exits with 0,
and the CTRF report's summary counts no failed test.

## Related

- [The test record and its reports](../../concepts/the-test-record.md)
- [How a machine is tested](../../concepts/how-a-machine-is-tested.md)
- [Write tests of your own](write-tests-of-your-own.md)
- [Work on a project as an agent](work-as-an-agent.md)
