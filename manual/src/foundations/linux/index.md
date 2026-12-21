---
type: overview
---

# Linux from the ground up

What an operating system is and how Linux runs one: the kernel and the
programs it runs, the distribution the programs come from, the service
manager that starts them, who each of them acts as and how far it is
confined, how programs talk to each other and to the screen, and the idea of
describing a machine rather than setting it up by hand. Every atomos machine
is a Linux system made of Debian's packages, so the rest of the manual builds
on these pages.

| Page | What it explains |
| --- | --- |
| [The kernel, processes and files](kernel-processes-and-files.md) | kernel and user space, system calls, processes, the file tree and mounting |
| [Distributions and packages](distributions-and-packages.md) | what a distribution does, Debian's releases and packages, and how the archive proves a package |
| [Services and systemd](services-and-systemd.md) | units, how a boot is ordered, the life of a service, and the journal |
| [Users, permissions and capabilities](users-and-permissions.md) | users and groups, file permissions, root, capabilities and least privilege |
| [Isolating a process](isolating-a-process.md) | namespaces, control groups, seccomp, Landlock, and the sandbox of a service |
| [D-Bus and Varlink](d-bus-and-varlink.md) | Unix domain sockets, the message bus, and calls straight to a service |
| [Graphics and Wayland](graphics-and-wayland.md) | the kernel's interface to the screen, Wayland compositors and kiosks |
| [Declarative configuration](declarative-configuration.md) | saying what instead of how, and convergence, replacement and reconciliation |
