# Egressy configuration reference

Egressy's `egressy` daemon reads strict YAML from `/etc/egressy/config.yaml` by
default. Change the path with `--config` or `EGRESSY_CONFIG`. Unknown fields
are rejected.
Start from `config/config.example.yaml` and run `egressy check` before startup.

## Top-level settings

### HTTP and Docker

| Field | Default | Meaning |
|---|---|---|
| `listen` | `0.0.0.0:8080` | Dashboard and API listener. |
| `docker_socket` | restricted proxy URL | Docker API endpoint used for read-only observation. |

Use the bundled HAProxy configuration. Pointing directly at a socket broadens
the security boundary even when the mount is marked read-only.

### `network`

| Field | Example | Meaning |
|---|---|---|
| `name` | `vpn-egress` | External Docker network. |
| `subnet` | `172.30.0.0/24` | Enrolled IPv4 source range. |
| `gateway_ip` | `172.30.0.2` | Egressy address on that network. |
| `host_bridge` | `br-vpn-egress` | Stable host bridge interface name. |
| `route_table` | `200` | Dedicated Linux policy table. |
| `ipv6.enabled` | `false` | Route enrolled IPv6 through the tunnel. When off, enrolled IPv6 is rejected. |
| `ipv6.subnet` | `fd30:172:30::/64` | Enrolled IPv6 subnet, /120 or shorter. Must match the Docker network. |
| `ipv6.gateway_ip` | `fd30:172:30::2` | Egressy's IPv6 address on the enrolled network. |
| `gateway_isolation` | absent | Set only when the gateway is not a Docker container (a Kubernetes pod attached by Multus). When absent, egressy behaves as before. |
| `gateway_isolation.id` | — (required) | The gateway's own `egressy.isolation-id`. Required when the block is present. |
| `gateway_isolation.allow` | empty | The gateway's `egressy.isolation-allow`. |
| `gateway_isolation.accept` | empty | The gateway's `egressy.isolation-accept`. |
| `gateway_isolation.mac` | discovered | The MAC of the gateway's enrolled attachment, bound to `gateway_ip` so no other bridge port can claim it. When absent, egressy uses the MAC of its own interface holding `gateway_ip`. |

These values must match the Docker network and installed host policy.
With `gateway_isolation` set, Docker must not list any container at
`gateway_ip`: such a container is a conflict, so `topology.docker_network`
fails and the isolation policy is incomplete. The gateway address must also be
bound to a MAC, which needs `kubernetes.enabled` with an `address_range`;
otherwise the isolation policy is incomplete and enforce mode degrades to
audit.

### `wireguard`

| Field | Meaning |
|---|---|
| `interface` | Managed interface name, normally `wg0`. |
| `source` | Explicitly selects `mounted` or `gui_managed`. |
| `config_path` | Protected raw profile path. |
| `config_base64_path` | Optional protected base64 profile path. |
| `manage` | Whether Egressy starts and stops the interface. |
| `profile_database_path` | GUI-managed encrypted revision database. |
| `storage_key_path` | Protected external 32-byte base64 AEAD key. |
| `admin_token_path` | Protected bearer token for profile mutation. |
| `trusted_origins` | Reviewed reverse-proxy browser origins. |

The normal managed mode rewrites a tmpfs copy with `Table = off`. Do not add
PostUp/PostDown commands that compete with Egressy firewall ownership.

### `port_forwarding`

`port_forwarding.backend` is `disabled` by default. `nat_pmp` enables the
optional backend. `gateway` is the provider service address,
`refresh_seconds` is the maximum renewal interval, and `lifetime_seconds` is
the requested lease. Refresh must be positive and shorter than the requested
lifetime. Each port renews independently at the configured interval or after
three quarters of the shorter TCP and UDP grant, whichever comes first.
`max_leases` bounds concurrent leases from 1 to 5. `primary_usage_id` projects
one designated lease into the backward-compatible
singular API field. When unset, a sole lease is selected automatically.

### `dns`

`enabled`, `listen`, and `upstream.source` control the bounded UDP/TCP forwarder.
Use `profile` to derive IPv4 DNS from the profile or `explicit` with
`upstream.addresses` for reviewed overrides.
`timeout_ms` limits each upstream attempt and `max_concurrent_queries` bounds
total load, while a per-client bound stops any single client consuming it all:
a global bound alone lets one client recovering from an outage take every
permit and deny service to every other enrolled client.

That per-client bound is a share of the global budget — the budget divided by
the clients currently using the forwarder, floored at 64 and capped at the
global budget — so a gateway with one busy client can reach the capacity it is
configured for instead of stopping at a fixed fraction of it. Set
`max_concurrent_queries_per_client` to pin a fixed ceiling instead; it is unset
by default and, unlike the derived share, is absolute. A client's share is
released when its query leaves UDP for the TCP fallback, so a slow upstream
costs latency rather than admission capacity.

The derived share binds only while the budget is scarce. A share describes how
capacity is divided when clients compete for it, so while a quarter of the
global budget is still free a client may borrow the idle capacity above its
share; once the free pool falls to that reserve, every client is held to its
share again. That keeps a gateway with one busy client from refusing traffic it
has the capacity to serve, while the reserve keeps a client that has not asked
for anything yet able to be admitted.
Refusals
are counted separately per limit in `egressy_dns_queries_refused_total`, and
are answered REFUSED rather than dropped, so a refused client fails now instead
of waiting out its own resolver timeout and retrying into the same limit. A
query the gateway tried and could not answer is answered SERVFAIL on the same
reasoning.
`local_zones.enabled` answers single-label enrolled-bridge container names
from Docker discovery instead of forwarding them; see `docs/NETWORKING.md` for
the constraints that keep it from shadowing public names or leaking internal
ones. `cache` bounds a response cache that expires entries on the answer's own
shortest TTL, capped at five minutes, and keys them on the exit resolver so a
tunnel that moves exit server misses rather than serving what the previous one
said. Denials are cached on the same terms RFC 2308 sets: NXDOMAIN and NODATA
expire on the SOA in the authority section, bounded by its MINIMUM field and by
the same five-minute cap. A denial the upstream did not qualify with an SOA is
not cached, and no other rcode is.

Resolution health is exported as `egressy_dns_resolution_healthy`, and is the
signal to alert on. The container healthcheck probes `/livez`, which reports
process liveness only and stays green while every query is failing, so it will
not tell you a resolver has gone away. `/readyz` reflects critical data-plane
checks and is the stricter choice if you want the container marked unhealthy.

`udp_attempts` retries transient UDP loss before falling back to TCP to
the same in-tunnel resolver. `failure_threshold` and `success_threshold`
provide global check hysteresis while individual failures remain logged. They
are counts of queries, so on a busy gateway they describe a fraction of a
second. A degraded verdict is therefore held for a minute before a recovery may
clear it, long enough for a scrape or a status poll to land on it, and clearing
it also requires the recent outcomes to look like a working resolver — at most
one failure in eight across the last 128, so an episode ends when the trouble
stops rather than when the timer does. Its duration is then a measure of how
long the trouble lasted. Queries
refused by admission control count towards the verdict alongside queries the
upstream failed to answer — to a client they are the same event — and are
reported with the `dns.queries_refused` reason code rather than
`dns.upstream_udp_failures`.
Enrolled clients should use only the gateway listener; firewall policy rejects
other plain DNS destinations.

### `probe` and `validation.identity`

The internal companion URL is polled at `interval_seconds`. `token_path` may
protect the local status exchange. Optional identity validation uses bounded
`plain_text_contains`, allowlisted `json_string_contains`, or allowlisted
`json_boolean` matchers and remains advisory.

The companion itself is configured with `EGRESSY_PROBE_*` variables in
Compose, including DNS address, identity URL, expected identity, token, and
optional external validation settings.

### `external_probe`

This daemon section gates ingestion and staleness reporting. It is disabled by
default. The companion performs outbound validation using its
`EGRESSY_EXTERNAL_PROBE_*` environment variables. Keep the settings aligned.
The endpoint must use HTTPS, a DNS hostname, and a public non-tailnet address.
The default external interval is 10 seconds with a 5-second timeout, while the
daemon polls the companion every 10 seconds. With NAT-PMP enabled, their
combined worst-case propagation time must remain shorter than the lease refresh
interval so every renewal can receive correlated evidence.

### `persistence`

`enabled` controls SQLite history. `path` selects the database,
`retention_days` bounds age, `bucket_seconds` controls aggregation resolution,
and `writer_capacity` bounds the asynchronous queue. Database failure degrades
history only; it does not relax routing protection.
Per-workload bandwidth history is stored in the same SQLite buckets and follows
the configured retention and bucket lifecycle.

### `otel`

OTLP/HTTP protobuf export is disabled by default. Configure it in YAML or with:

- `EGRESSY_OTEL_ENABLED`
- `OTEL_EXPORTER_OTLP_ENDPOINT`
- `OTEL_EXPORTER_OTLP_PROTOCOL` (`http/protobuf` only)
- `OTEL_EXPORTER_OTLP_TIMEOUT`
- `OTEL_SERVICE_NAME`
- `EGRESSY_OTEL_HEADERS_PATH`
- `EGRESSY_OTEL_INSECURE`

HTTPS is required unless the explicit insecure flag is set. Store headers in a
protected file, never inline in tracked Compose.

### `vpn_server`, `recovery`, and `reconcile`

`vpn_server` controls optional endpoint-latency observation. `recovery` sets
failure and success hysteresis plus maximum backoff. `reconcile.interval_seconds`
sets the enforcement loop. `apply_gateway_firewall` must remain `true`; false
is rejected because managed routing without a fail-closed owner is unsafe.

### `kubernetes`

Read-only discovery of pods attached to the bridge through Multus. Off by
default. See `docs/KUBERNETES.md`.

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Lists pods and merges them with Docker discovery. |
| `node_name` | empty | Required when enabled. Pods are listed with `spec.nodeName=<node_name>`. |
| `network_attachment` | `personal-arr/vpn-egress` | The `namespace/name` attachment, or list of attachments, read from `k8s.v1.cni.cncf.io/network-status`. A pod is matched when any listed attachment belongs to its own namespace. The old single string remains accepted. |
| `network_attachments` | unset | Compatibility alias for the earlier list spelling; mutually exclusive with `network_attachment`. |
| `namespaces` | empty | Required when enabled. The trusted namespaces whose pods are listed, each through its own namespaced URL. Pods anywhere else are ignored. |
| `address_range` | unset | Required when enabled. The pod IPAM range; inside `network.subnet`, clear of the bridge and gateway addresses. Every source in it must be a discovered pod. |
| `isolation_static_clients` | empty | Pods at a static address outside `address_range` that still get an isolation identity, as a list of `{namespace, isolation_id, address}`. A pod qualifies only when its namespace, its `egressy.isolation-id` annotation and its address all match one entry. Each address must be a host address in `network.subnet`, not the bridge or gateway, outside `address_range`, and listed once; each namespace must be in `namespaces`. Invalid entries stop startup. |
| `api_url` | unset | `https` API server URL. Unset means in-cluster (`KUBERNETES_SERVICE_HOST`). |
| `token_path` | service-account token path | Bearer token file, re-read on every listing. |
| `ca_path` | service-account CA path | CA bundle for the API server. |
| `timeout_seconds` | `10` | Listing timeout, 1 to 60. |
| `max_stale_seconds` | `300` | How long the last good listing is kept while the API is unreachable, 1 to 3600. Past it every pod is dropped (fails closed). |

## Client labels

| Label | Purpose |
|---|---|
| `egressy.enabled=true` | Requests enrollment and monitoring. |
| `egressy.usage-id` | Stable history identity across container recreation. |
| `egressy.port-forward=true` | Requests an independent forwarding lease. |
| `egressy.target-port` | Unique NAT-PMP lease key and TCP/UDP destination port inside that client. |
| `egressy.isolation-id` | Stable shared-bridge policy identity. |
| `egressy.isolation-allow` | Comma-separated destination and port allowances. |
| `egressy.isolation-accept` | Comma-separated isolation identities whose Kubernetes pod allowances may open this client (see `docs/KUBERNETES.md`). |

A label without a valid network address or with a declared alternate default
route is non-compliant. Labels never alter container networking. Kubernetes
pods use the same keys as annotations (`docs/KUBERNETES.md`).

## Commands

```text
egressy [--config PATH] run
egressy [--config PATH] check
egressy [--config PATH] render-host-setup
egressy [--config PATH] render-gateway-firewall
```

The two render commands write policy to standard output and do not apply it.
