# Specification: the sound graph's clock

The requirements of the sound stack's clock as the media module sets it
(roadmap M22.86; D-20261224-0540, the owner's "the sound stack rock solid"
and less battery; [measurement
0447](../measurements/0447-the-sound-graph-s-clock-and-silence.md)): the
rate PipeWire's graph runs at, the quantum a client is given, and the
silence that wakes nothing. Each row is written as [the specification's
README](README.md) says; this page's ids are `REQ-SOUND-<n>`. A fault here
is heard, or costs battery, and is recovered by the next stream, so every
requirement here is major (decision 0259, section 6).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-SOUND-1 | Where a machine carries the sound stack, PipeWire's graph shall run at 48 kHz, open every card at that rate alone -- a stream at another rate resampled, the card never stopped and set up again for it -- and run at a quantum of 1024 frames where no client asks for another, as PipeWire reads its configuration with every drop-in merged. | roadmap M22.86, amended 2026-12-27; [0447](../measurements/0447-the-sound-graph-s-clock-and-silence.md) | in force | functional | major | test: partition, scenario |
| REQ-SOUND-2 | When a client asks for a latency below the graph's default quantum, the sound graph shall run at a quantum no larger than the client asked or than the graph's least quantum, whichever is larger, for as long as the client plays. | roadmap M22.86, amended 2026-12-27; [0447](../measurements/0447-the-sound-graph-s-clock-and-silence.md) | in force | functional | major | test: scenario, boundary |
| REQ-SOUND-3 | When no stream has played or recorded through a card for 5 s, the sound stack shall suspend the card's node and close its stream, and while it stays silent no thread of PipeWire, its session policy (`atomos-media-policy`) or the PulseAudio server shall be woken -- none over 10 s, in the desktop session on its test machine. | roadmap M22.86, amended 2026-12-27; [0332](../decisions/0332-atomos-pipewire-the-one-native-protocol-client.md) (amended 2026-12-29, D-20261229-1411); [0447](../measurements/0447-the-sound-graph-s-clock-and-silence.md) | in force | performance.resource-utilisation | major | test: scenario, boundary |
| REQ-SOUND-4 | While a stream plays through a card, PipeWire's data loop -- the threads that run the graph's cycles -- shall wake of its own accord no more than once a cycle at the quantum the stream is given, or at the default quantum where that is smaller: some 47 times a second at 48 kHz where no client asks for less, which is the graph's cycles and no cap on PipeWire's process, whose main thread wakes about as often again while a client plays. | roadmap M22.86, amended 2026-12-27; [0447](../measurements/0447-the-sound-graph-s-clock-and-silence.md) | in force | performance.resource-utilisation | major | test: scenario, boundary |
