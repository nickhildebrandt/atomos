---
type: how-to
area: services
listing: services/office-intranet
---

# Expose a service

Run a program as a service of the project's, and make it reachable from
the networks you name and from no other. This page serves the office's
intranet pages, from the intranet server of [Create a project and add
machines](../projects/create-a-project.md), to the staff's network.

## Before you begin

- A project whose machine is to run the service, on the networks the
  service is to answer on, as [Define networks and
  VLANs](../networking/define-networks-and-vlans.md) describes.
- The program, and the protocol it answers in: here Debian's
  web server, nginx, which speaks HTTP. [Run a Debian
  service](run-a-debian-service.md) is about running a program from
  Debian's packages.
- Why a machine answers nothing that its configuration does not open is
  explained in [Closed by default](../../concepts/closed-by-default.md).

## Add the service

A machine's `services` block lists the services it runs. Each says what it
runs, what it speaks and from where it is reached. The intranet server's:

```yaml
{{#include ../../../listings/services/office-intranet/intranet.atomos.yaml}}
```

The service's entry says this:

- `name` names the service: its unit, `intranet.service`, the account it
  runs as, and the directories it may write, `/run/intranet` and
  `/var/lib/intranet`.
- `package` is the Debian package that brings the program. Without it, the
  program is one the image has already.
- `command` is the program and its arguments, as a list: no shell reads
  it. It runs in the foreground, and what it writes to standard error goes
  to the journal.
- `speaks` names the protocols it answers in, here `http`;
  each protocol's standard gives its port, 80. A program that listens on
  another port says it after a slash, `http/8080`.
- `reachable_from` names the networks it answers on: here `staff` alone.
- `reads` names what it reads beyond the system's own files: the pages.

The pages and nginx's own configuration come from beside the machine's
file, through `files`: the configuration, `intranet.conf`, which `files`
puts where the service's `command` reads it, `/etc/intranet/nginx.conf`,

```text
{{#include ../../../listings/services/office-intranet/intranet.conf}}
```

and the start page, `pages/index.html`:

```text
{{#include ../../../listings/services/office-intranet/pages/index.html}}
```

## Decide from where it is reached

What a service speaks opens nothing by itself: the firewall opens its port
on each network `reachable_from` names, and on no other. Here the staff
reach the pages and the administrators' network does not, though the
machine is on it too.

A network the internet reaches into, named in `reachable_from`, makes the
service public. For a service that speaks what belongs on the internet --
HTTPS, mail -- that is all. For one that speaks what does not -- a
database, DNS, an administration interface -- or what atomos cannot judge,
`atomos validate` raises the warning `reached-from-the-internet`, which holds
the build until the configuration acknowledges it.

A port is the machine's for one thing: a service on a port another service,
SSH or atomos's own uses, on any network, is refused.

## Test what it answers

atomos's own claims show that the service runs, is confined, and is
reached where it is declared and nowhere else -- never what it answers. On
a machine that keeps data, a service of the project's that no test asks
anything of raises the warning `application-without-tests`. The `tests`
block of the machine's file asks the start page from `staff`, as a person
there asks it, and holds it to what the page says. [Write tests of your
own](../testing/write-tests-of-your-own.md) shows every kind of test.

## Verify

Ask `atomos validate` for the claims the configuration now implies:

```console
$ atomos validate intranet --expectations
...
│ tests:intranet-staff-tcp-80      Four   tests.http:[..] [..]
│ services:enabled/intranet        Two    services.name:[..] [..]
│ services:running/intranet        Three  services.name:[..] [..]
│ services:command/intranet        Two    services.command:[..] [..]
│ services:confined/intranet       Three  services.name:[..] [..]
│ services:package/intranet        Two    services.package:[..] [..]
│ services:reads/intranet/srv/pages [..]
│                                  Two    services.reads:[..] [..]
│ services:reachable/intranet/staff/tcp/80 [..]
│                                  Four   services.reachable_from:[..] [..]
│ services:unreachable/intranet/admin/tcp/80 [..]
│                                  Four   services.speaks:[..] [..]
...
```

Among them, the claims that `atomos test` asks of the running machine from
another machine, which it starts beside it on each network: that the
service's port answers from `staff` at the machine's address there, that
it does not answer from `admin`, that its unit runs confined, and your
test of its start page. [Test your
project](../testing/test-your-project.md) runs them.

## Related

- [Closed by default](../../concepts/closed-by-default.md)
- [Run a Debian service](run-a-debian-service.md)
- [Write tests of your own](../testing/write-tests-of-your-own.md)
- [Acknowledge a warning](../projects/acknowledge-a-warning.md)
- `atomos validate`
- `atomos test`
