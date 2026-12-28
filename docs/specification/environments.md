# Specification: development environments

ENV is a person's development environments: a Debian stable userland laid
by atomos's bootstrapper and run as it is, entered as root by the id map,
beside a system nobody changes in place ([decision
0298](../decisions/0298-development-environments.md)). Each requirement is
written once, with a stable identifier that is never reused (decision 0259:
the test strategy's specification, a page per area), and a test names the
requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-ENV-<n>`.

The requirements belong to one of the environments' two components
(0298, section 2), which their carriers' rows name:

- **The base**, on any image that names the component -- a router, a
  server, an embedded machine, a desktop: REQ-ENV-1 to REQ-ENV-21,
  REQ-ENV-23 and REQ-ENV-29 to REQ-ENV-34.
- **The desktop part**, on an image that also carries the desktop:
  REQ-ENV-22, REQ-ENV-24 to REQ-ENV-28 and REQ-ENV-35.

Nothing of it is built yet: each requirement is in force and not met until
the roadmap row that carries it. The draft labels the study `envbriefsfinal`
and the queued briefs use map to these ids: E1 is REQ-ENV-1, E2 REQ-ENV-2,
E3 REQ-ENV-5, E4 REQ-ENV-7 and REQ-ENV-34, E5 REQ-ENV-23 and REQ-ENV-24,
E6 REQ-ENV-25, E7 REQ-ENV-19, REQ-ENV-28 and REQ-ENV-29, E9 REQ-ENV-26,
E10 REQ-ENV-21 and REQ-ENV-22, E11 REQ-ENV-27, E13 REQ-ENV-12, E14
REQ-ENV-17, E15 REQ-ENV-18, E16 REQ-ENV-20 and E17 REQ-ENV-15; E8 (a
revert verb) and E12 (atomos's own `xdg-open`) were withdrawn before they
had an id.

REQ-ENV-35's partitions, which its tests take each: a file in the
machine's `/tmp` with a namesake in the environment's `/tmp`, a file on a
dataset the environment does not see, a file in the person's home, and a
file under `/run/media`.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-ENV-1 | When an environment has been created and started and nothing has been run in it, its tree shall hold exactly the files of the root atomos's bootstrapper laid from Debian stable's `Required` variant at the archive state the release pins. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | functional.correctness | major | test: metamorphic |
| REQ-ENV-2 | The host credentials of every process of an environment shall be the person's own uid or an id of the person's range, never another account's id and never 0. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.201 | security.integrity | critical | test: partition, property |
| REQ-ENV-3 | When a person enters an environment or runs a command in it without `--unprivileged`, `atomos-environment` shall run the command as uid 0 of the environment's user namespace, which is the person's own uid on the machine, with no password and no administrative right on the machine. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | functional.correctness | major | test: partition, scenario |
| REQ-ENV-4 | When `--unprivileged` is given, `atomos-environment` shall run the command in a nested user namespace under the person's own uid number, with no capability. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | functional.correctness | major | test: partition |
| REQ-ENV-5 | Every file that the environment's root or an `--unprivileged` program creates in the person's home shall belong to the person's uid on the machine. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | functional.correctness | major | test: partition |
| REQ-ENV-6 | If a process of uid 0 asks to create, start or enter an environment, then `atomos-environment` and the environments' privileged service shall refuse it, naming the decisions the refusal follows. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | security.integrity | critical | test: partition |
| REQ-ENV-7 | When a process enters an environment, the entered process shall keep its caller's no_new_privs, seccomp filter and Landlock domain. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | security.integrity | critical | test: partition |
| REQ-ENV-8 | The environments' privileged service shall start an environment only as the system manager's unit `atomos-environment-<uid>-<name>.service` with `User=<uid>` in `user-<uid>-app.slice`, bound to `user-runtime-dir@<uid>.service` and delegated, whose one command is the environment's init. | [0298](../decisions/0298-development-environments.md); CONTRIBUTING §3 | in force; not met until M3.201 | security.integrity | critical | test: partition |
| REQ-ENV-9 | The environments' privileged service shall run only while it answers a request, one instance a connection. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.201 | functional.correctness | major | test: scenario |
| REQ-ENV-10 | The environments' privileged service shall give each person one range of 65 536 ids from systemd's container range, the same at each request and overlapping no other range the machine allocates. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.201 | security.integrity | critical | test: property, boundary |
| REQ-ENV-11 | If an environment's name is not a word of `[a-z][a-z0-9-]{0,30}`, then `atomos-environment` and the environments' privileged service shall refuse it before either makes anything. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | security.integrity | critical | test: syntax, boundary, property |
| REQ-ENV-12 | While an environment's tree does not persist, `atomos-environment` shall say first, at `create`, `enter` and `list`, that the tree ends at `stop`, at the person's last logout and at shutdown. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | safety.hazard-warning | major | test: state-transition |
| REQ-ENV-13 | Where the machine has a data pool, an environment's tree shall persist across `stop`, the person's logout and a restart of the machine. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.203 | reliability.recoverability | critical | test: state-transition, scenario |
| REQ-ENV-14 | While a program runs in an environment, its four XDG base directories (`XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`) shall be the environment's own, beneath `~/.local/share/atomos/environments/<name>/` in the person's home. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | functional.correctness | major | test: partition |
| REQ-ENV-15 | The name resolution of a program in an environment shall be the machine's resolver's, `localhost` resolving to `127.0.0.1` and `::1`. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | functional.correctness | major | test: scenario |
| REQ-ENV-16 | Where the image carries the project's trust anchors, an environment shall see them, read-only, at `/run/atomos/trust-anchors/`. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | functional.completeness | major | test: partition |
| REQ-ENV-17 | The firewall shall open to other devices, in every network the machine is on, exactly the sockets that an environment's processes listen on beyond loopback. | [0298](../decisions/0298-development-environments.md); Q-595 | in force; not met until M3.204 | security.confidentiality | critical | test: partition, state-transition |
| REQ-ENV-18 | `atomos-environment` shall create, enter, run in, stop and remove an environment on an image without a display, over SSH and on the console. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | functional.completeness | major | test: scenario |
| REQ-ENV-19 | When an environment is removed without `--with-data`, atomos's record of it and every file atomos made for it shall be gone, but for the environment's base directories in the person's home. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | functional.correctness | major | test: state-transition, metamorphic |
| REQ-ENV-20 | If an application's process asks the system manager to place a process in an environment's unit, then the application's confinement shall refuse the call. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | security.authenticity | critical | test: partition, scenario |
| REQ-ENV-21 | An image shall carry the environments' base exactly when its configuration names the component. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | functional.correctness | major | test: combinatorial |
| REQ-ENV-22 | An image shall carry the environments' desktop part exactly when its configuration names the component and the image carries the desktop. | [0298](../decisions/0298-development-environments.md) | in force; not met until M22.245 | functional.correctness | major | test: combinatorial |
| REQ-ENV-23 | `atomos-peer` shall judge a process anywhere beneath an environment's unit as the subject `environment:<name>` of the unit's person, before `terminal:<tab>` (*amended 2026-12-28*, roadmap M22.237: `terminal:<tab>` took the place of `program:<path>`, which is gone). | [0298](../decisions/0298-development-environments.md); [0274](../decisions/0274-one-permission-model-one-store-two-ways-to-grant.md), amended 2026-12-24 | in force; not met until M3.202 | security.authenticity | critical | test: partition |
| REQ-ENV-24 | Every mediator of the permission model shall judge a process of an environment by the subject `environment:<name>` alone. | [0298](../decisions/0298-development-environments.md); [0274](../decisions/0274-one-permission-model-one-store-two-ways-to-grant.md), amended 2026-12-24; [0227](../decisions/0227-the-portal-front-end-is-atomos-s-own.md), amended 2026-12-24 | in force; not met until M22.248 | security.authenticity | critical | test: partition |
| REQ-ENV-25 | If an environment exports a desktop entry whose id an entry of the image has, then the launcher shall show the image's entry and not the export. | [0298](../decisions/0298-development-environments.md); [0238](../decisions/0238-apps-are-launched-by-d-bus-activation.md), amended 2026-12-24 | in force; not met until M22.246 | security.authenticity | major | test: partition |
| REQ-ENV-26 | The compositor shall offer an environment's Wayland client the public globals alone. | [0298](../decisions/0298-development-environments.md) | in force; not met until M22.245 | security.confidentiality | critical | test: partition |
| REQ-ENV-27 | A device node shall be present in an environment only while the device is granted to that environment. | [0298](../decisions/0298-development-environments.md) | in force; not met until M22.249 | security.confidentiality | critical | test: state-transition |
| REQ-ENV-28 | When an environment is removed, its exports and the permission answers given to it shall be gone. | [0298](../decisions/0298-development-environments.md) | in force; not met until M22.246 | functional.correctness | major | test: state-transition |
| REQ-ENV-29 | When an environment is removed with `--with-data`, `atomos-environment` shall remove its base directories too, removing each link there and never what the link names. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | security.integrity | critical | test: state-transition, fault-injection |
| REQ-ENV-30 | If a request asks the environments' privileged service to map a process outside the caller's own environment unit, or a user namespace that is not the caller's or has a map already, then the service shall refuse it. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.201 | security.integrity | critical | test: partition |
| REQ-ENV-31 | When the environment's init has entered its tree, it shall hold no descriptor of a host file system. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | security.integrity | critical | test: partition |
| REQ-ENV-32 | While a process runs in an environment, it shall be able to create a user namespace nested in the environment's. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | functional.completeness | major | test: scenario |
| REQ-ENV-33 | When a persistent environment is started again after a `stop`, its tree shall hold exactly the files it held when it stopped. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.203 | reliability.recoverability | critical | test: metamorphic, state-transition |
| REQ-ENV-34 | When a process enters an environment, the system manager shall have placed it in the environment's unit before the person's command runs. | [0298](../decisions/0298-development-environments.md) | in force; not met until M3.202 | security.authenticity | critical | test: partition, scenario |
| REQ-ENV-35 | When the portal hands a process of an environment a file (a chosen file, a link's target), the portal shall hand the file's own path only where that path, resolved inside the environment's mount namespace, reaches a file of the same device and inode as the file the portal holds, and the document store's path otherwise. | [0298](../decisions/0298-development-environments.md); [0227](../decisions/0227-the-portal-front-end-is-atomos-s-own.md), amended 2026-12-24 | in force; not met until M22.248 | functional.correctness | critical | test: partition |
