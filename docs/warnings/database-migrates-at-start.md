# database-migrates-at-start

**A workload migrates its database itself, as the database's owner.** ·
Category: security · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

A workload writes `migrations: { at_start: true }`: its application changes
its database's schema itself when it starts, rather than a command atomos
runs as the migrator before each new version rolls out (DAS-1401,
[database access](../database/access.md)). It is raised at that line, about
the workload, which the acknowledgement names as its `subject`.

## Why it is held

atomos keeps three roles per application: the owner, the migrator that
changes the schema, and the runtime that reads and writes rows. An
application that migrates when it starts needs the right to change the
schema in every copy, all the time: its pods act as the owner, a flaw in it
reaches the schema rather than the rows, and every change of version is
exclusive -- one copy at a time, with a snapshot first -- so that two
versions never migrate against each other (DAS-1404).

## What to do

Where the image has a migration command -- most frameworks do, `rails
db:migrate`, `manage.py migrate`, `flask db upgrade` -- write it:

```yaml
workloads:
  - name: shop
    migrations: { command: [bin/rails, db:migrate] }
```

Where it migrates only at its start, acknowledge it in the project's file
with the reason:

```yaml
acknowledge:
  - warning: database-migrates-at-start
    subject: search
    digest: <the digest its refusal says>
    because: the image migrates only at its start, and its maker offers no command
```
