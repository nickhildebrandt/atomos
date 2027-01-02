# The application protocols a service speaks

A service says what it speaks, never which port (Q-336, the owner,
2026-12-10): "a configuration says which service is reachable how and from
where, and the firewall follows". The words it says it with are this
catalogue's, `atomos_config::protocols::CATALOGUE`, which a test holds this
page to row by row:

```yaml
services:
  - name: web
    command: [/usr/sbin/nginx, -g, "daemon off;"]
    speaks: [http, https, http3]
    reachable_from: [uplink]
```

Each protocol carries two sets of ports, for its two readers:

- **A server's ports**, which a service that speaks it opens, and a route
  that carries its family (below): the number
  the IANA port registry assigns the protocol -- or, where it assigns it
  none, the software's documented default: WireGuard's 51820, Apple's and
  Google's push services' 5223 and 5228, Cassandra's 9042, Oracle's
  listener's 1521 -- over the transports the protocol runs on. HTTPS opens
  tcp/443 and no UDP port nothing answers on.
- **Its registered ports**, which a list that shuts traffic out by its
  use reads (below): the registry's, over each transport it assigns -- SMB's
  tcp/445 and udp/445 -- so that a denylist leaves no half of what the
  registry gives the protocol open. Where the registry gives the number
  over one transport to another protocol or reserves it, one transport:
  IMAP's tcp/143. Where it assigns the protocol none, the documented
  default.

Each protocol is named by its common name in lower case, the protocol's
and never a program's (N2): `mysql` and `redis` name the protocols MySQL's
and Redis's clients speak, which other servers speak too -- MariaDB,
Valkey -- and `smb` what the registry calls `microsoft-ds`. Each says
whether the internet has any business reaching a service that speaks it,
the judgement the risk analysis reads
([`reached-from-the-internet`](../warnings/reached-from-the-internet.md)).
The judgement is the protocol's and never a port number's: PostgreSQL moved
to 15432 is a database, and a web application on 5432 is none.

## Three spellings, one reader

| Written | Means | Its ports | Judged |
| --- | --- | --- | --- |
| `https` | a protocol of the catalogue, where its standard puts it | a server's, below | by its row below |
| `postgresql/15432` | the same, where the software listens elsewhere -- a difference of the environment, as WireGuard's `port` is | the protocol's own transports, on that number | by its row below, as where it is not moved |
| `tcp/7777` | software the catalogue does not describe, by its transport and port | that one | by nobody: where the internet reaches it, the build says so and holds until the configuration acknowledges what it is (Q-479: a warning when in doubt) |

Refused, at the entry, each saying what to write: a word the catalogue does
not know, with the names near it; the standard port written after its
protocol, `https/443`, which states nothing; a port after a protocol whose
standard gives it ports of several numbers, `netbios`, which one number
does not move; a protocol with no port of its own written without one,
`administration`; a bare number, `80`; and a port of 0, over 65535 or with
a leading zero. A service's entries name no port twice -- `[https,
tcp/443]` is one port twice -- and a service's former `ports` is refused at
its line, naming Q-336 and
[decision 0082](../decisions/0082-no-compatibility-before-1-0.md):
nothing is translated before 1.0.

## Families

Every protocol belongs to one family, what it is used for. What reads
traffic by its use selects families of this one table rather than write
ports a second time: a guest network's outward allowlist -- the web, mail,
VPNs, calls and push (Q-561, roadmap M5.125) --, the outward denylist of
internal networks -- the legacy protocols of a LAN and mail between
servers, whose registered ports are the owner's list of M5.124 exactly:
25, 135 to 139, 445, 23, 161 and 162, over TCP and UDP --, and what a
route carries, `carries: [web, mail]` ([decision
0460](../decisions/0460-a-route-carries-families-never-ports.md); M5.67),
built. What opens reads a server's ports: the route carries the ports its
families' servers answer on and nothing else -- the web is tcp/80, tcp/443
and udp/443, never udp/80, which nothing answers on -- and a route's
former `ports` is refused at its line. What shuts out reads the registered
ports, so that a denylist leaves no half of a protocol open. The two lists
of a network are not built yet. A port of either set belongs to one family
alone, so that a selection of families is one of whole protocols. A family
of application protocols, never an address family.

```yaml
firewall:
  routes:
    - from: guests
      to: uplink
      carries: [web, mail, calls, vpn]
```

| Family | Its protocols are |
| --- | --- |
| `web` | HTTP in each of its versions |
| `mail` | A person's mail: submitting it and reading it, as a phone does |
| `mail_transfer` | Mail between servers: what a mail exchanger answers in |
| `calls` | Calls and video calls: signalling, and the relays media goes through |
| `vpn` | Virtual private networks |
| `push` | The push services a phone keeps a connection to |
| `messaging` | Messages relayed by a server: a person's chat, and what devices publish and subscribe to |
| `infrastructure` | What a network runs for its own clients: names, addresses, time |
| `database` | Databases, and the stores queried as databases are |
| `cache` | Caches in memory |
| `administration` | Administering a machine from elsewhere |
| `legacy_lan` | The legacy protocols of a LAN: Windows's file sharing and its calls, SNMP, Telnet |
| `printing` | Printing: a print job sent to a printer, and its state asked |
| `streaming` | A camera's or a media server's stream asked for and controlled, the stream itself interleaved in that connection |

A route that carries `streaming` carries RTSP's connection, tcp/554, and a
stream interleaved in it (RFC 2326 section 10.12, RFC 7826 Appendix C.2),
and nothing else. RTP over UDP -- the transport most clients ask for first
in `SETUP`, on ports each session negotiates -- is a flow of its own from
the camera back to the client, which the route from the client's network
to the camera's does not carry: it crosses only where a route from the
camera's network to the client's carries its ports -- one that names no
`carries` carries every TCP and UDP port, and with them everything else
the camera's network sends over TCP or UDP. A client that is to show a
camera across a route to it asks for the stream over TCP (VLC's "RTP over
RTSP (TCP)", ffmpeg's `-rtsp_transport tcp`).

A route carries a family's ports by the standards, and a service may
answer elsewhere: PostgreSQL moved to `postgresql/15432`, or a web console
on `administration`, which has no port of its own. Where a machine of the
project runs such a service on a route's destination network, the
route's source network does not reach it without the route, and the
route names the service's family, assembling the project refuses the
route at that family and names the machine, the service and the port: the
route would not carry the service, and nothing else would say so. A route
that names no family reaches it. A route that carries such a port, derived
from the project's services, is roadmap M5.303. Software the catalogue
does not describe, `tcp/7777`, belongs to no family, and only a route
that names none carries it.

## The catalogue

| Name | What it is | A server's ports | Registered | Family | Standard | On the internet |
| --- | --- | --- | --- | --- | --- | --- |
| `http` | HTTP, in the clear | tcp/80 | tcp/80, udp/80 | web | RFC 9110, RFC 9112 | ordinary |
| `https` | HTTP over TLS | tcp/443 | tcp/443, udp/443 | web | RFC 9110 | ordinary |
| `http3` | HTTP/3, over QUIC | udp/443 | udp/443 | web | RFC 9114 | ordinary |
| `submission` | Mail submitted by a person's program, STARTTLS | tcp/587 | tcp/587, udp/587 | mail | RFC 6409 | ordinary |
| `submissions` | Mail submitted by a person's program, over TLS | tcp/465 | tcp/465 | mail | RFC 8314 | ordinary |
| `imap` | IMAP, STARTTLS | tcp/143 | tcp/143 | mail | RFC 9051 | ordinary |
| `imaps` | IMAP over TLS | tcp/993 | tcp/993 | mail | RFC 9051, RFC 8314 | ordinary |
| `pop3` | POP3, STARTTLS | tcp/110 | tcp/110, udp/110 | mail | RFC 1939 | ordinary |
| `pop3s` | POP3 over TLS | tcp/995 | tcp/995, udp/995 | mail | RFC 1939, RFC 8314 | ordinary |
| `smtp` | Mail between servers | tcp/25 | tcp/25, udp/25 | mail_transfer | RFC 5321 | ordinary |
| `sip` | SIP, a call's signalling | udp/5060, tcp/5060 | tcp/5060, udp/5060 | calls | RFC 3261 | ordinary |
| `sips` | SIP over TLS | tcp/5061 | tcp/5061, udp/5061 | calls | RFC 3261 | ordinary |
| `stun` | STUN and TURN, the relays a call's media goes through | udp/3478, tcp/3478 | tcp/3478, udp/3478 | calls | RFC 8489, RFC 8656 | ordinary |
| `stuns` | STUN and TURN over TLS and DTLS | udp/5349, tcp/5349 | tcp/5349, udp/5349 | calls | RFC 8489, RFC 8656 | ordinary |
| `ipsec` | IPsec's key exchange, IKEv2, and its passage through NAT | udp/500, udp/4500 | tcp/500, udp/500, tcp/4500, udp/4500 | vpn | RFC 7296, RFC 3948 | ordinary |
| `openvpn` | OpenVPN | udp/1194 | tcp/1194, udp/1194 | vpn | the OpenVPN protocol | ordinary |
| `wireguard` | WireGuard | udp/51820 | udp/51820 | vpn | the WireGuard protocol | ordinary |
| `apns` | Apple's push notification service | tcp/5223 | tcp/5223 | push | Apple Push Notification service | ordinary |
| `fcm` | Google's push notification service | tcp/5228 | tcp/5228 | push | Firebase Cloud Messaging | ordinary |
| `xmpp` | XMPP, a person's chat and presence: a client's connection, STARTTLS | tcp/5222 | tcp/5222 | messaging | RFC 6120, RFC 6121 | ordinary |
| `xmppserver` | XMPP between servers, STARTTLS | tcp/5269 | tcp/5269 | messaging | RFC 6120 | ordinary |
| `mqtt` | MQTT, what devices publish and subscribe to, in the clear | tcp/1883 | tcp/1883, udp/1883 | messaging | MQTT 5.0 (OASIS) | no business there: MQTT in the clear, whose every password and message anybody on the way reads -- mqtts carries the same over TLS |
| `mqtts` | MQTT over TLS | tcp/8883 | tcp/8883, udp/8883 | messaging | MQTT 5.0 (OASIS) | ordinary |
| `dns` | DNS | udp/53, tcp/53 | tcp/53, udp/53 | infrastructure | RFC 1035, RFC 7766 | no business there: DNS, which the internet uses to amplify floods at others with forged questions |
| `dhcp` | DHCP | udp/67 | tcp/67, udp/67, tcp/68, udp/68 | infrastructure | RFC 2131 | no business there: DHCP, which hands out a network's addresses and has nobody to serve outside it |
| `dhcpv6` | DHCPv6 | udp/547 | tcp/546, udp/546, tcp/547, udp/547 | infrastructure | RFC 9915 | no business there: DHCPv6, which hands out a network's addresses and has nobody to serve outside it |
| `ntp` | NTP | udp/123 | tcp/123, udp/123 | infrastructure | RFC 5905 | no business there: a clock, which the internet uses to amplify floods at others with forged questions |
| `ntske` | NTS's key establishment | tcp/4460 | tcp/4460 | infrastructure | RFC 8915 | no business there: a clock's key establishment, which only the clients of the network's own clock need |
| `postgresql` | PostgreSQL's frontend and backend protocol | tcp/5432 | tcp/5432, udp/5432 | database | PostgreSQL's protocol | no business there: a database, against which the internet's scanners try every password and every flaw anybody has found |
| `mysql` | MySQL's and MariaDB's client protocol | tcp/3306 | tcp/3306, udp/3306 | database | MySQL's client and server protocol | no business there: a database, against which the internet's scanners try every password and every flaw anybody has found |
| `tds` | Microsoft SQL Server's Tabular Data Stream | tcp/1433 | tcp/1433, udp/1433 | database | MS-TDS | no business there: a database, against which the internet's scanners try every password and every flaw anybody has found |
| `oracle` | Oracle Database's listener | tcp/1521 | tcp/2483, udp/2483, tcp/2484, udp/2484 | database | Oracle Net | no business there: a database, against which the internet's scanners try every password and every flaw anybody has found |
| `mongodb` | MongoDB's wire protocol | tcp/27017 | tcp/27017 | database | MongoDB's wire protocol | no business there: a database, against which the internet's scanners try every password and every flaw anybody has found |
| `cql` | Cassandra's query language, natively | tcp/9042 | tcp/9042 | database | Cassandra's native protocol | no business there: a database, against which the internet's scanners try every password and every flaw anybody has found |
| `couchdb` | CouchDB's HTTP interface | tcp/5984 | tcp/5984, udp/5984 | database | CouchDB's API | no business there: a database, against which the internet's scanners try every password and every flaw anybody has found |
| `redis` | Redis's serialisation protocol | tcp/6379 | tcp/6379 | database | RESP | no business there: a database, against which the internet's scanners try every password and every flaw anybody has found |
| `memcache` | memcached's protocol | tcp/11211, udp/11211 | tcp/11211, udp/11211 | cache | memcached's protocol | no business there: a cache, which the internet uses to amplify floods at others with forged questions |
| `ssh` | SSH | tcp/22 | tcp/22, udp/22 | administration | RFC 4253 | no business there: an administration interface, the first thing every scanner tries -- a WireGuard access keeps it off the internet altogether |
| `rdp` | Remote Desktop Protocol | tcp/3389 | tcp/3389, udp/3389 | administration | MS-RDPBCGR | no business there: an administration interface, the first thing every scanner tries -- a WireGuard access keeps it off the internet altogether |
| `rfb` | The remote framebuffer protocol, VNC's | tcp/5900 | tcp/5900, udp/5900 | administration | RFC 6143 | no business there: an administration interface, the first thing every scanner tries -- a WireGuard access keeps it off the internet altogether |
| `administration` | An administration interface, such as a web console | none of its own: tcp, written | none | administration | -- | no business there: an administration interface, the first thing every scanner tries -- a WireGuard access keeps it off the internet altogether |
| `telnet` | Telnet | tcp/23 | tcp/23, udp/23 | legacy_lan | RFC 854 | no business there: a login in the clear, whose every password anybody on the way reads |
| `msrpc` | Windows's remote procedure calls, their endpoint mapper | tcp/135 | tcp/135, udp/135 | legacy_lan | MS-RPCE | no business there: Windows's file and printer sharing, which only the LAN it serves should see and which worms spread by |
| `profile` | The PROFILE naming system, long out of use | tcp/136, udp/136 | tcp/136, udp/136 | legacy_lan | the IANA registry's profile | no business there: a naming system long out of use, whose port lies among those of Windows's sharing, which worms try as one |
| `netbios` | NetBIOS over TCP/IP: its names, datagrams and sessions | udp/137, udp/138, tcp/139 | tcp/137, udp/137, tcp/138, udp/138, tcp/139, udp/139 | legacy_lan | RFC 1001, RFC 1002 | no business there: Windows's file and printer sharing, which only the LAN it serves should see and which worms spread by |
| `smb` | SMB, Windows's file sharing | tcp/445 | tcp/445, udp/445 | legacy_lan | MS-SMB2 | no business there: Windows's file and printer sharing, which only the LAN it serves should see and which worms spread by |
| `snmp` | SNMP | udp/161 | tcp/161, udp/161 | legacy_lan | RFC 3411 | no business there: SNMP, which tells whoever asks how the machine is built and amplifies floods at others |
| `snmptrap` | SNMP's notifications | udp/162 | tcp/162, udp/162 | legacy_lan | RFC 3411 | no business there: SNMP's notifications, which only the network's own devices send |
| `ipp` | The Internet Printing Protocol, over TLS or in the clear | tcp/631 | tcp/631, udp/631 | printing | RFC 8011, RFC 7472 | no business there: a printer, which only the network it prints for should reach, and whose jobs and flaws strangers would otherwise send it |
| `appsocket` | AppSocket, a print job's bytes sent to a printer as they are | tcp/9100 | tcp/9100, udp/9100 | printing | the IANA registry's pdl-datastream | no business there: a printer's raw port, which prints whatever reaches it, from anybody, with no account and no encryption |
| `rtsp` | RTSP, a stream asked for and controlled, and the stream interleaved in its connection, never RTP over UDP | tcp/554 | tcp/554, udp/554 | streaming | RFC 7826, RFC 2326 | no business there: a camera's stream, which shows anybody who asks what the camera sees, and whose firmware's flaws botnets spread by |

A protocol not here is written by its transport and port until it is: a
row added is a judgement of the risk analysis's, made once, for every
project.
