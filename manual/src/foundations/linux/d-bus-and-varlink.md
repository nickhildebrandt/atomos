---
type: explanation
---

# D-Bus and Varlink

The programs of a Linux system constantly ask each other for things: a
desktop asks the login manager for the screen, a network manager asks the
keyring for a password, a tool asks the service manager to restart a unit.
They need a way to send each other typed requests, to know reliably who is
asking, and to be told when something changes. This page explains the local
transport underneath, Unix domain sockets, and the two protocols built on
them that Linux systems use: D-Bus, a message bus, and Varlink, a plain
connection to one service.

This page builds on
[The kernel, processes and files](kernel-processes-and-files.md) and
[Users, permissions and capabilities](users-and-permissions.md).

## Unix domain sockets

A **Unix domain socket** connects two processes on the same machine through
the kernel. It is reached by a path in the file system, such as
`/run/dbus/system_bus_socket`, so file permissions decide who may connect at
all. Two of its properties make it the basis of every secure local protocol:

- **The kernel says who is on the other end.** The option `SO_PEERCRED`
  returns the process ID, user and group of the peer as the kernel knows
  them, which the peer cannot forge. Since Linux 6.5, `SO_PEERPIDFD` returns
  a *pidfd*, a handle to the peer process that cannot be confused with a
  later process that reuses its number.
- **It can carry open files.** A message may carry file descriptors, which
  arrive in the receiver as its own open descriptors. A service can hand a
  client a device it opened, or a client hand a service a file it may read,
  without either needing a path the other can open.

A socket carries bytes. What the bytes mean is the protocol's: D-Bus and
Varlink are two answers.

## D-Bus

**D-Bus**, a freedesktop.org project begun in 2002 and stable since its
version 1.0 of 2006, is a *message bus*: every
program connects to one *broker*, the bus, and the broker routes messages
between them. A machine has one **system bus**, for system services, and
each logged-in person a **session bus** of their own.

{{#diagram bus-and-direct-calls}}

### Names, objects and interfaces

Every connection gets a *unique name* from the bus, such as `:1.42`, which
is never reused while the bus runs. A service also asks for a *well-known
name* that clients address it by, `org.freedesktop.login1` for systemd's
login manager. Within a connection, a service exposes **objects** at paths,
`/org/freedesktop/login1/session/_32`, and each object implements
**interfaces**, `org.freedesktop.login1.Session`, made of:

- **methods**, which a client calls and which return a reply or an error;
- **signals**, which the service broadcasts and which reach every connection
  that asked for them by a *match rule*;
- **properties**, values read and written through the standard interface
  `org.freedesktop.DBus.Properties`.

### Messages and types

A message has a header -- its kind, its serial number, the path, interface,
member and destination -- and a body of typed values. D-Bus has a compact
binary encoding and a type system written as *signatures*: `s` a string,
`u` an unsigned 32-bit integer, `o` an object path, `h` a file descriptor,
`a{sv}` a dictionary from strings to values of any type. The bus checks
every message against the specification before it routes it.

### Who may do what

A client authenticates to the bus when it connects, normally by the SASL
mechanism `EXTERNAL`: it claims a UID, and the bus checks the claim against
what the kernel reports for the socket. The system bus then applies a
**policy**, written as XML files per service, that says which users may own
which names and send which messages. A service that receives a call asks
the bus for the caller's credentials and decides itself, often by asking
**polkit**, the policy service for privileged actions.

The bus also starts services on demand: a message to a well-known name
nobody owns yet makes the bus, or systemd for it, start the service that
provides it, called *activation*.

## Varlink

**Varlink**, defined in 2017 and taken up by systemd, keeps what is good
about calling a service and leaves out the bus. A client connects directly
to the service's own socket, such as `/run/systemd/userdb/io.systemd.Multiplexer`,
and sends **JSON** objects, each ended by a NUL byte:

```text
{"method":"io.systemd.UserDatabase.GetUserRecord",
 "parameters":{"userName":"alice","service":"io.systemd.Multiplexer"}}
```

The service answers with `parameters` or an `error`. Each service describes
itself in an **interface definition**: the methods, their typed input and
output, and the errors, in a short language a program can check messages
against. Two flags shape the exchange: `oneway`, for a call that wants no
answer, and `more`, for a call answered by a stream of replies, which
replaces the signals of a bus with a subscription the client holds open.

The differences from D-Bus follow from having no broker. There is no global
name space and no routing; the service learns who is calling straight from
the kernel, by `SO_PEERCRED`; a slow client slows only its own connection;
and the service is usable in early boot, before any bus is running, which is
why systemd uses Varlink for its own interfaces.

| | D-Bus | Varlink |
| --- | --- | --- |
| Topology | all programs through one broker | a client to one service |
| Encoding | binary, typed by signatures | JSON, typed by an interface definition |
| Notifications | signals, by match rules | a call with `more`, a stream of replies |
| Caller identity | the bus reports it | the socket reports it |
| Available | once the bus runs | as soon as the service's socket exists |

## Caveats

- **The broker sees everything.** Every message on a bus passes one program,
  which must parse untrusted input from every client at once and enforce
  every policy correctly. A flaw in it is a flaw in every service on the
  bus.
- **Policy is spread out.** Who may call what on the system bus is decided by
  the bus's XML files, by polkit's rules and by each service's own checks
  together. A gap in any of the three is an opening.
- **Unique names are not identities.** A service that remembers a caller by
  its process ID can be fooled when that process ends and another takes the
  number; the bus's unique name or a pidfd is the reliable handle.
- **Signals can be forged by anyone who can send.** A client must accept a
  signal only from the unique name that owns the service, or it can be fed
  false events by another client.
- **Messages can be large and deep.** The specification allows a message of
  128 MiB and nesting up to 64 levels; a parser that does not hold to the
  limits, or that decodes everything it receives, can be made to use far
  more memory than the bytes it was sent.
- **Varlink has no broker to enforce anything.** Every Varlink service must
  check its callers itself, and a service that forgets to has no policy
  layer to catch it.

## Where atomos uses it

- atomos's own programs speak D-Bus through one crate of atomos's own,
  `atomos-dbus`: its codec holds every message to the limits the reference
  bus applies, decodes a body only when it is read, and has no `unsafe`
  code. The keyring that answers NetworkManager's questions for secrets runs
  on it.
- The compositor of the atomos Desktop asks systemd's login manager over
  D-Bus for every screen and input device it uses, and holds no right to any
  device itself; it takes a signal only from the name that owns the login
  manager. [The atomos Desktop](../../desktop/index.md) describes the apps
  that run on it.
- A D-Bus broker of atomos's own, replacing `dbus-daemon` on the system and
  session buses, is decided and planned.
- The interface of the atomos network manager is planned on a Varlink of atomos's own, with `more` for its stream of
  changes; through it the desktop and tools read and request, and change no
  configuration.

## Specifications

- [D-Bus Specification](https://dbus.freedesktop.org/doc/dbus-specification.html),
  freedesktop.org
- [Varlink](https://varlink.org/), the protocol and its interface
  definition language
- [unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html), Unix domain
  sockets, `SO_PEERCRED` and passing descriptors
- [org.freedesktop.login1(5)](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.login1.html),
  the login manager's D-Bus interface
- [polkit(8)](https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html),
  the authorisation manager
- [RFC 4422](https://www.rfc-editor.org/rfc/rfc4422), *Simple Authentication
  and Security Layer (SASL)*, whose `EXTERNAL` mechanism D-Bus uses

## Related

- [Services and systemd](services-and-systemd.md), which starts the services
  a bus activates
- [Isolating a process](isolating-a-process.md), why a socket to a privileged
  service is part of a sandbox's boundary
- [Graphics and Wayland](graphics-and-wayland.md), another protocol over a
  Unix socket
