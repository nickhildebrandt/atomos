---
type: how-to
area: testing
---

# Work on a project as an agent

Change an atomos project as an agent -- a program that edits the project's
files and runs `atomos` on a person's behalf -- by one loop: validate, test
with reports a program reads, read the places and evidence of what failed,
change, and test again. And keep the limits that leave the project's
decisions with its people.

## Before you begin

- The project's files, and an atomos that can build and test them: see
  [test your project](test-your-project.md).
- What the reports hold is explained in [the test record and its
  reports](../../concepts/the-test-record.md).

## Follow the loop and keep the limits

Every project `atomos init` makes holds the loop and the limits in its
`AGENTS.md`, the file at the project's root an agent reads first. This is
that file, as every project has it:

```text
{{#include ../../../listings/get-started/first-image/AGENTS.md}}
```

[The test record and its reports](../../concepts/the-test-record.md) says
what each field of the CTRF file and the event stream holds. Why an
acknowledgement is the administrators' alone is explained in [acknowledge a
warning](../projects/acknowledge-a-warning.md).

## Verify

`atomos validate` passes, `atomos test` ends with `Test passed` for every
machine, and the change holds no new `acknowledge` entry, no test removed
or weakened, and no publication.

## Related

- [Test your project](test-your-project.md)
- [The test record and its reports](../../concepts/the-test-record.md)
- [Write tests of your own](write-tests-of-your-own.md)
