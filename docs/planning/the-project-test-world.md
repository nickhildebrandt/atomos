# The project's test world — the plan

`atomos test` of a project boots its machines together, on the wires its
networks are, with the prober on each of them, and asks every machine's
claims and the claims between machines
([projects](projects.md#testing-a-project)). Today a test is one image and
the prober, each wire a point-to-point socket between the two
([the prober](the-prober.md)). This page is how it grows into several
machines, in the order it is built.

## The switch

Two machines and the prober on one network are three cards on one wire, and
QEMU's socket networks join two ends and no more. So the test runs a
**switch** of its own on each segment, in the command's own process, as it
runs a PPPoE provider: one datagram socket per card, a thread per port; it
learns which port a source address came in on, sends a frame for a known
address to that port alone, floods broadcast, multicast and frames for an
unknown address to every other port, and never sends a frame back where it
came from. A VLAN tag is part of the frame it passes as it is: a trunk is a
segment like any other, each machine tagging what it sends.

A switch rather than a hub, because a test that floods every frame to every
card tests machines that see each other's unicast traffic, which no switched
network does; and a learning one, because that is the switch on a desk.

Every wire of the machine under test runs through one (M3.175): a segment's
where other machines share it, a switch of two ports where only the prober is
beside it, and, where a provider stands on the wire, one whose far port is
patched into the provider's own end. So every wired segment the machine is on
has a link the test can degrade -- a WLAN's air is not one yet (M3.187): the `delay` and `loss` disturbances hold or lose
each frame a port sends on, by a published profile, while every claim is
asked ([a degraded link](../../manual/src/concepts/how-a-machine-is-tested.md#a-degraded-link)).

## Segments

A segment is one broadcast domain: the cards that are on the same wire.
Each machine's wires come from its bindings, as one machine's do today --
one per socket, with the networks the socket carries, tagged or not -- and
the wires of all the machines are put on segments by **the network a wire
carries untagged**: every machine's wire carrying `private` untagged is on
the `private` segment, with whatever it carries tagged. A wire carrying
tagged networks only is on the segment of those networks together. The
prober has one card on each segment and stands on each network the segment
carries, as it does on a wire today.

Two machines whose wires disagree -- `private` untagged on one and tagged on
the other's trunk, a VLAN on one segment and on another elsewhere -- are a
world a switch can be configured for and a hub cannot be; they are refused
with what each machine says, until a segment can be told its ports' modes.

## In the order it is built

1. **The switch**, with tests that play the cards: flooding, learning, no
   echo, tags passed. Built.
2. **The segments of a project**: every single machine's wires from its
   bindings, the segments they make, the refusals; every card's hardware
   address drawn beside the others', never one twice. Built.
3. **`atomos test <project>`**: every single machine built, booted on its
   segments with the prober on each, and every machine's claims asked as one
   machine's are today -- the prober asking from each network what it asks
   of the one image now.
   First as each machine's own test with the project around it: the
   machine under test and the prober as today, and the project's other
   machines booted beside it on the segments they share, through the
   switch -- so that nothing asked of one machine now is asked less, and a
   machine is asked with its project there. On a network another machine
   provides, the prober does not serve: it is told which networks those
   are (`provided`, handed beside the networks), takes its lease from the
   provider as a client does, and learns the address of the machine under
   test by its name from the provider's resolver, which the project's
   derivation answers it with. Built, for single machines on networks of
   their own making: the neighbours project -- a router and a desk on its
   network -- passes, every claim of each held with the other beside it
   (`atomos_test_boots_a_project_s_machines_beside_each_other`). The apart
   project -- a router whose network's clients it keeps apart (Q-492), and a
   file server at an address of its own that opens SSH there -- has the
   prober, taking the latest answer for a neighbour as Windows and macOS
   do, reach the server with the router beside it, every byte it sends
   acknowledged
   (`a_client_kept_apart_on_a_wire_reaches_what_a_machine_opens_there_with_the_router_beside`).
   Whatever address the machine under test has there, the prober is a
   client of the provider and never stands at the provider's address, which
   the provider could then not take: a lease where it hands addresses out,
   else a free address of its own beside the machine -- on a way out at a
   fixed address too, where a machine tested alone has the prober stand at
   its gateway (Q-275). So the office of `examples/office` holds its file
   server's claims with its router beside it (realuse-r2;
   `the_office_s_file_server_holds_every_claim_with_its_router_booted_beside_it`).
   And the world behind a router: on a neighbour's way out the image is not on, the
   prober has a card of its own and stands as the world there, as it does
   behind a machine tested alone -- beyond a provider the test stands in
   front of a line the neighbour dials, which lets in the account its
   configuration names with the password its vault holds, as in front of a
   machine's own (Q-157) -- answering the neighbours' resolvers and
   clocks as well as the image's -- so a desk asks its names and its clock
   through the router it goes out by
   (`a_desk_keeps_its_clock_through_the_router_it_goes_out_by`). A neighbour
   boots the image made for its own test, which trusts the world the prober
   signs and certifies: as it ships, a router refuses every name of that
   world, and its desk gets none.
4. **The claims between machines**: a machine's name answered by the
   network's provider, asked from the machine itself; a site reached from a
   machine on the network it is reachable from; the clock followed; the
   desk's way out through the router -- derived as one machine's claims are,
   asked on the machine that makes them. A page the project's tests ask a
   machine for is out in the world, which the prober serves as the test
   asks it to be answered, beyond the router too (M1.7, [the world's
   pages](../boot/testd.md#the-worlds-pages)): the `behind` desk asks one
   through its router.
   The site reached is built: `sites:reaches/<site>` on every machine on a
   network another single machine's site of the internal CA is reachable
   from, where it trusts the instance's root -- OpenSSL's client connects by
   the name and verifies the chain against the bundle
   ([trust](../modules/trust.md); withdrawn with the sites in F12); the `reached`
   fixture's desk holds it, the router booted beside it
   (`a_desk_reaches_the_router_s_site_by_its_name_trusting_the_instance_s_root`).
   And `atomos test` of one machine of a project of several -- named, or by
   its file -- tests that one alone, with the others built and booted beside
   it, so that what it is to reach of them is there -- the backup hub that
   pulls it (Q-454) among them, which the test asks to pull it as it goes
   on, the hub pulling on its own clock otherwise ([the backup hub of the
   machine](../boot/testd.md#the-backup-hub-of-the-machine),
   `a_hub_pulls_its_machine_raw_and_the_machine_restores_from_it_read_whole`).
   A machine booted without its project, as the flagship's boot is,
   excuses the claim.
   The name is built too: `networks:named/<network>` on every single
   machine on a network another machine of the project runs -- its name
   asked of that network's resolver alone, the router's address there,
   over TLS under the router's name there, its certificate checked against
   the project's root (M5.132), and answered with an address the machine has there: written, or the lease
   only the machine knows ([unbound](../modules/unbound.md#tests)). Once
   per router: the router gives a name to one lease, the first to ask for
   it while it lasts, and a machine on two of its networks is answered on
   whichever that is. A machine on DHCP asks only where its file names its
   socket by its card, which the router binds its name to (decision 0076):
   the wired client's bond of slots has a name no client is given, and asks
   none. The clock followed waits for
   the network's own time server over NTS (round 15's V3, Q-243): until a
   router serves NTS, a desk keeps its time from the servers its file
   names, through the router, which the `behind` project holds.
5. **Classes**: a sample of two devices of a class, the second the one that
   shows two devices of one class in each other's way.
   Built: a class's device is tested with another device of its image
   booted before it, on every segment it is on, and claims to be told
   apart from it (`networks:apart`): the prober finds both by their cards
   and asks the router each address's name -- two names, neither missing.
   Asked from outside and of both, because a name is one lease's: two
   devices of one name leave the second nameless, and the first's own name
   claim holds -- the first run of two dnsmasq clients showed it, the other
   way round, as dnsmasq gave a name to the lease that asked for it last. Each device's name is made at boot from
   its machine ID ([Q-273](../QUESTIONS.md)); the prober finds the device
   under test by its card, its name being its own; and the device asks
   that name of the router as its lease's is answered, qualified with the
   network's own subdomain under the instance's domain alone (decision
   0076) -- `desk-1a2b3c4d.lan.home.arpa`, never the bare name. Only where a
   machine of the project runs every network the device is on: the prober
   hands its one address to whoever asks, and says so where it boots one
   device rather than two. The `sampled` fixture's desk holds every claim
   with the router and another desk beside it
   (`a_class_is_tested_as_two_devices_that_keep_out_of_each_other_s_way`).

**Bonds** keep the direct wires of their own acceptance test at first: LACP
between two machines across a learning switch is two links the switch does
not know are one, and a test of that is a test of nothing. A segment of
bonded machines is refused, saying so, until the switch can aggregate.
