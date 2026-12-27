# unbuilt-network-sockets

**A network without a socket does not come up.** · Category: not built yet ·
Kind: [operational](README.md#four-kinds) -- recorded and shown, never
acknowledged: it is about one build, which was given no machine's settings,
not about the configuration.

## What it says

A network has no `socket:`, and the build was given no machine's settings
that name its socket.

## Why it warns

Which socket a network is on is the machine's settings': `--settings` gives
them to a build, which binds the network in the image it builds. A build
given none binds the network to nothing, and in the image it builds the
network does not come up. `atomos install --settings` builds the image with
the settings it installs, so its network comes up. The project's medium is
another matter: `atomos installer write` puts each machine's built image
and its settings on the medium, and atomos Setup writes the settings onto
the machine's ESP, but the machine's start does not read a network from
them yet -- the network's plan rendered from the settings on the ESP at the
start is roadmap M8.2, not built. So a machine installed from the medium
has its network only where its build was given the same settings. The
configuration is right to leave the socket out -- it is the machine's
hardware, not its described state -- so the finding is about the build run
alone, and the record keeps it.

Nor can the switches the network reaches be known until its socket is
bound: the risk analysis claims no single switch of it, and holds no build
for it ([`single-switch`](single-switch.md#what-it-says)); the finding
says so.

## What to do

Install with `atomos install --settings`, which builds with them; for the
medium, build each machine with `--settings` for its wiring and give
`atomos installer write --settings <machine>=<file>` the same file.
Nothing is acknowledged: a build given the settings ends it.
