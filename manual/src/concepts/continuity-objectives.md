---
type: explanation
area: projects
---

# Continuity objectives in a project

Business continuity management weighs an outage by when the people who
need a service work: an hour down at night costs an office less than an
hour at nine in the morning. A project says that once, for each of its
sites. This page explains the field and how it is read where it is not
written.

This page builds on [Continuity objectives](../foundations/availability/continuity-objectives.md),
which explains the four terms of ISO 22300, and on
[the configuration language](the-configuration-language.md), whose
classes of field decide what absence means.

## The field

A site says when its people work, in `hours`: `monday-friday 07:00-19:00,
saturday 08:00-12:00`, or `always`:

```yaml
{{#include ../../listings/projects/continuity-objectives/atomos.project.yaml}}
```

An outage counts in hours within them, which the recommendations of a
later part of the continuity model weigh. `atomos validate` prints a
site's hours with the line they are written on and the share of the week
they hold.

## What is not written

A site's `hours`, absent, are assumed to be `always`, and `atomos
validate` says so: assuming closing hours would make an outage at night
look free.

## Caveats

- **Stated is not achieved.** This part reads what a project states. What
  the project can achieve -- the recovery time and point its servers,
  sites and measured restores reach -- and what atomos recommends or warns
  of come with the next parts of the continuity model.

## Related

- [Continuity objectives](../foundations/availability/continuity-objectives.md),
  the four terms and where they come from
- [Copies and the planned move](copies-and-the-planned-move.md), what each kind
  of data achieves
- [Backups](backups.md), the copy a recovery point rests on
