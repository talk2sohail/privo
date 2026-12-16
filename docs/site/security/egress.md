# Outbound requests (egress)

Privo fetches addresses that others give it: the servers admins add, their
sign-in metadata, and AI clients' metadata documents. Any of them could point
inside your network, at a cloud metadata endpoint, the database or the
Coolify host. This page says how Privo stops that (server-side request
forgery, SSRF), how to let it reach an in-house server, and how to run it
behind a reverse proxy.

The design is
[ADR 0008](https://github.com/talk2sohail/privoclub/blob/main/docs/adr/0008-egress-and-ssrf.md).
The outbound client has been there from the first release;
`PRIVO_TRUSTED_PROXIES` arrived in 0.8.0; unconditional cloud-metadata blocking,
`PRIVO_EGRESS_ALLOW_HOSTS`, `PRIVO_EGRESS_PROXY`, `PRIVO_EGRESS_NO_PROXY`,
`PRIVO_CA_CERT_FILE`, and aligned upstream `ResponseHeaderTimeout` arrived in
0.21.0.

## How requests are checked

Every outbound request goes through one client: connections to MCP servers,
their OAuth sign-in and token requests, GitHub sign-in, and AI clients'
metadata documents.

- It checks the address each name resolves to at the moment it connects. That
  also defeats DNS rebinding: a name that pointed somewhere public when the
  server was added, and somewhere private later, is still caught.
- Redirects are checked hop by hop: never to another host, never from
  `https` to `http`, never with embedded credentials (`user:pass@`), and at
  most three (one for sign-in requests).
- Ambient `HTTP_PROXY` and `HTTPS_PROXY` environment variables are always
  ignored. Corporate VPCs that require an outbound proxy can opt in explicitly
  with `PRIVO_EGRESS_PROXY` (and optional `PRIVO_EGRESS_NO_PROXY`); Privo still
  validates target destinations before forwarding to the proxy.
- It enforces TLS 1.2+ on every HTTPS connection, gives up after 10 seconds to
  connect or to finish TLS, caps metadata/sign-in response headers at 60
  seconds, and aligns upstream MCP `ResponseHeaderTimeout` with
  `PRIVO_UPSTREAM_CALL_TIMEOUT` (default 10 minutes) so long-running tool calls
  do not abort prematurely. The limits on servers' replies are the
  `PRIVO_UPSTREAM_*` settings in the
  [configuration reference](../installation/configuration.md).

When a server is added, its address must be `http` or `https`, with no user
name or password, and every address its name resolves to must pass. Otherwise
the admin API answers 422 with the reason; here, for a server at a private
address:

```json
{"error": "egress policy refused https://mcp.internal.example/mcp: egress: 10.0.0.5 refused: private network"}
```

## Addresses refused

| Range | What it is |
| --- | --- |
| `127.0.0.0/8`, `::1` | Loopback: Privo's own host |
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` | Private networks |
| `169.254.0.0/16`, `fe80::/10` | Link-local, including cloud metadata at `169.254.169.254` |
| `100.64.0.0/10` | Carrier-grade NAT |
| `0.0.0.0/8`, `::` | "This network" and unspecified |
| `224.0.0.0/4`, `ff00::/8` | Multicast |
| `240.0.0.0/4`, `192.0.0.0/24`, `198.18.0.0/15`, `100::/64` | Reserved, protocol assignments, benchmarking, discard |
| `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32` | Documentation |
| `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `2001::/32` | NAT64, 6to4 and Teredo, which can carry a private IPv4 address inside IPv6 |

An IPv4 address written as IPv6, such as `::ffff:10.0.0.5`, is checked as the
IPv4 address.

## Allowing an internal server

On a self-hosted install, prefer **`PRIVO_EGRESS_ALLOW_HOSTS`** (0.21.0) over a
broad CIDR when allowing an in-house MCP server:

```sh
PRIVO_EGRESS_ALLOW_HOSTS=mcp.corp.internal:8443,10.20.0.15:8080
```

Each entry must be an explicit `host:port` (no wildcards). Privo permits
private, loopback, and carrier-grade NAT addresses **only** when the dial
target matches that exact `host:port`, defeating DNS rebinding from unrelated
hostnames that resolve to the same internal IP. Link-local, multicast,
unspecified, and cloud metadata addresses remain refused.

When a whole internal subnet is required (for example a dynamic internal pool
or GitHub Enterprise Server), set `PRIVO_EGRESS_ALLOW_CIDRS` to the narrowest
CIDRs that work and restart Privo:

```sh
PRIVO_EGRESS_ALLOW_CIDRS=10.20.0.15/32
```

Catch-all `/0` prefixes (`0.0.0.0/0`, `::/0`) are rejected at startup, and
cloud instance metadata endpoints (`169.254.169.254`, `169.254.170.2`,
`169.254.169.253`, `100.100.100.200`, `fd00:ec2::254`) are refused
**unconditionally**, even if an allowed CIDR or host covers their surrounding
range.

!!! warning
    Prefer `PRIVO_EGRESS_ALLOW_HOSTS` or `/32` CIDRs over broad RFC 1918 ranges
    such as `10.0.0.0/8`. Every admin who adds a server can reach whatever an
    allowed CIDR covers, and so can a server that names an address there in its
    sign-in metadata.

AI clients' metadata documents never use `PRIVO_EGRESS_ALLOW_CIDRS`,
`PRIVO_EGRESS_ALLOW_HOSTS`, or `PRIVO_EGRESS_NO_PROXY`: a client that has not
signed in yet chooses that address. Privo fetches them from public addresses
only, within five seconds, and follows no redirect. If you enable
`PRIVO_EGRESS_PROXY`, avoid combining it with `PRIVO_OAUTH_CLIENTS=any` unless
your corporate proxy also blocks internal and metadata destinations on its
egress side (split-DNS hostnames unresolvable locally are resolved by the
proxy).

## Corporate outbound proxy and private Root CAs

*Arrived in 0.21.0.*

For private subnets that block direct internet egress or use an internal CA:

- **`PRIVO_EGRESS_PROXY`**: set to `http://proxy.corp.internal:3128` or
  `https://proxy.corp.internal:8443` (embedded credentials are rejected so
  proxy passwords never enter config output or logs). Privo still validates
  every target URL and redirect hop (blocking cloud metadata hostnames/IPs,
  obfuscated IPv4 literals, `localhost`, and any private IP resolved by local
  DNS) before forwarding to the proxy. Configure your corporate proxy to also
  block internal/metadata destinations on its egress side for split-DNS
  hostnames that only the proxy can resolve.
- **`PRIVO_EGRESS_NO_PROXY`**: comma-separated exact hosts, `.domain` suffixes,
  or CIDRs that bypass `PRIVO_EGRESS_PROXY` and connect directly (still
  subject to full dial-time SSRF checks). Wildcard `*` is refused.
- **`PRIVO_CA_CERT_FILE`**: path to a PEM-encoded corporate or private Root CA
  bundle appended to the host's system trust store for all outbound TLS
  connections. Startup fails closed if the file is unreadable or contains no
  valid PEM certificates.

## Behind a reverse proxy

Privo counts some limits per client address: today, AI clients that register
themselves. Behind a reverse proxy, such as Traefik on Coolify, every request
arrives from the proxy, so every client would share one count.

Set `PRIVO_TRUSTED_PROXIES` to your proxies' ranges. Privo then reads
`X-Forwarded-For` from the right. Each proxy adds the address it received the
request from, so the first address that is not a trusted proxy is the
client's. Anything to its left was written by the client and is never used.
Without the setting, Privo uses the connection's own address and ignores the
header.

On Coolify, list the Docker networks of Coolify's Traefik, for example the
private ranges Docker uses (`docker network inspect` shows yours):

```sh
PRIVO_TRUSTED_PROXIES=10.0.0.0/8,172.16.0.0/12
```

With a CDN such as Cloudflare in front of the proxy, add the CDN's published
ranges too, or every request seems to come from the CDN. IPv6 clients are
counted per `/64`, since one subscriber usually has a whole `/64`.

!!! warning
    Never list an address that a client can reach Privo from directly. A
    client there could write any `X-Forwarded-For` it likes, and choose its
    own address.

## Not built yet

- Blocked attempts are not audit events yet. A blocked address is refused
  when a server is added; a name that resolves to one later fails to connect.
- The isolated stdio runner's outbound proxy (ADR 0007). The development-only
  [local runner](../advanced/stdio-runner.md) runs processes whose own network
  traffic Privo does not check at all.
