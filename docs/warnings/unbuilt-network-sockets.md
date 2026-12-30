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

`atomos installer write` says it again before it writes anything, for each
machine the medium carries whose build's record keeps it and whose
settings bind a network its build left without a socket: it names the
machine, each such network with the socket the settings name, and the
build that binds them -- or, where a build given those settings refuses
them, what it refuses (the coordinator's ruling on realuse-r3-1,
2026-12-29). Which networks the build left is judged by the configuration
as it stands: the record keeps no digest of the configuration it was built
from, so a configuration changed since the build is judged as it is now.
Installed from that medium, the machine comes up without those networks.
The medium is still written: the finding is operational, and the build is
the one to mend.

## What to do

Install with `atomos install --settings`, which builds with them; for the
medium, build each machine with `--settings` for its wiring and give
`atomos installer write --settings <machine>=<file>` the same file.
Nothing is acknowledged: a build given the settings ends it.
