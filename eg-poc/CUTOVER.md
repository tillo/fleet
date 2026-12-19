# Cutover design: Envoy Gateway in front of ingress-nginx

Status: LAN rehearsal proven on 2026-12-13. No public host has been migrated.
Bead: infra-qwet.5. infra-qwet.9 executes this in per-host waves.

## Shape of the change

The router DNAT is per-IP, not per-host: every mdapi and sftpgo DNAT on 80 and 443
targets .191. A per-host public rollout therefore needs something at .191 that picks
by SNI.

Envoy Gateway takes the .191 VIP. An SNI that has not been migrated is passed through
untouched to ingress-nginx. A migrated host is an HTTPRoute that Envoy terminates.
Envoy speaks PROXY protocol v2 to nginx, so nginx keeps the real client address on the
path it no longer terminates itself.

Rollback is per host or global. Delete one HTTPRoute and that host returns to the
passthrough. Flip the DNAT back to nginx and every host returns at once.

## Why passthrough alone was rejected

nginx runs with `use-forwarded-headers=false` (infra-az8.40), the real_ip module is
off, and `whitelist-source-range` filters the TCP peer. Seven production Ingresses
depend on that address:

| namespace/ingress               | allowlist                                        |
| ------------------------------- | ------------------------------------------------ |
| agentgateway/mcp                | 192.168.1.0/24, 192.168.164.3/32                 |
| agentgateway/mcp-oauth          | 192.168.1.0/24, 192.168.164.3/32, 160.79.104.0/21, 153.61.208.0/20 |
| k8s-mcp/k8s-mcp                 | 192.168.1.0/24, 192.168.164.3/32, 10.8.0.5/32    |
| litellm/litellm                 | 192.168.1.0/24, 192.168.164.3/32                 |
| monitoring/grafana-embed        | 192.168.1.0/24, 192.168.164.3/32, 10.8.0.5/32    |
| monitoring/pushgateway          | 192.168.1.0/24, 192.168.164.3/32                 |
| monitoring/pushgateway-write    | 192.168.1.0/24, 192.168.164.3/32                 |

Measured 2026-11-30 on the cutover rehearsal: with plain passthrough, nginx logs
`remote_addr` 10.52.3.118, an Envoy pod, for every request. All seven allowlists then
refuse the client, while the same request from bpi-r4 straight to .191 is admitted.
That measurement is why option 1 exists.

## Option 1: a second PROXY-speaking nginx

Bundle `eg-pp-nginx` runs a second ingress-nginx in eg-poc, same 1.14.5 image, with
`use-proxy-protocol: true` and its own IngressClass. Envoy sends PROXY v2 to it on
every routed path (`BackendTrafficPolicy pp-proxy-protocol`).

Proven 2026-12-01 and re-proven 2026-12-13:

- jump pod 10.52.1.86 gets 403 from `whitelist-source-range`;
- bpi-r4 192.168.1.254 gets 200;
- nginx logs `remote_addr` = `proxy_protocol_addr` = the real client for both.

A scoped ingress-nginx (`rbac.scope: true`) renders no ClusterRole, and IngressClass
is cluster-scoped, so it ignores every Ingress and answers 404 with its fake
certificate. The read-only ClusterRole `eg-pp-nginx-ingressclass-reader` fixes that
(fleet !3122, guarded by `test_scoped_ingress_nginx_can_read_ingress_classes.py`).

## The catch-all

Gateway API TLSRoute requires at least one hostname, and there is no bare `*`. The
design therefore pairs a ListenerSet listener with no hostname (`pp-any`), so it can
carry any SNI no other listener claims, with a TLSRoute that lists a wildcard plus the
apex for each hosted zone. Production generates that list from the Ingress hosts.

Measured through .67 on 2026-12-13:

- unknown SNI `pp-unknown.example` returns 404 from nginx's default server, with the
  ingress-nginx fake certificate;
- a client that sends no SNI is refused at the handshake (curl 000);
- 21 requests in 24 h reach nginx's default server (host `_`). Those are the only
  requests the no-SNI case affects.

The default server writes no access log. ingress-nginx renders its `server_name _`
block with `access_log off`, so the client address on that path cannot be asserted
from a log line. What proves PROXY v2 reached the catch-all route is that nginx
completed TLS at all: every :443 listener is `listen 443 proxy_protocol`, so a missing
or v1 header fails the handshake.

## Decision 2026-12-14: Envoy gets its own VIP, .191 stays with nginx

infra-qwet.12 replaces the .191 takeover below. .191 is not free to move:
Harvester's registerExposeService owns `kube-system/ingress-expose`, and
`f/heal/ingress_vip_guard` puts .191 back on it every 5 minutes (infra-cfpax).
So:

- eg-edge holds 192.168.1.68 (MetalLB, ETP Local), and the cutover flips the
  bpi-r4 80/443 DNATs from .191 to .68. Flipping them back is the global
  rollback. The DNATs for other ports stay on .191.
- Production nginx keeps .191 unchanged, without PROXY, for LAN clients, sslh
  (TLS_BACKEND stays as it is) and Harvester.
- Envoy's passthrough goes to `edge-pp-nginx`, a cluster-scoped clone of
  production nginx in kube-system that requires PROXY v2 (fleet
  `edge-pp-nginx/`). It must not carry `app.kubernetes.io/name=rke2-ingress-nginx`,
  because ingress-expose selects that name, so every policy that admits nginx by
  name lists both (`tests/test_edge_pp_nginx.py`).
- The catch-all is `eg-edge/passthrough.yml`; its zones come from
  `tools/edge_catchall.py`, which exits 1 if a live Ingress host falls outside them.

Before the flip, LAN clients can rehearse every host through .68 with
`curl --resolve <host>:443:192.168.1.68`.

## .191 takeover (superseded, kept for the inventory)

Inventory read on 2026-12-01 and re-checked on 2026-12-13:

- .191 is a kube-vip Service VIP (`harvester-system/kube-vip`, one lease
  `plndr-svcs-lock`, held by a control-plane node), not MetalLB.
- `kube-system/ingress-expose` is type LoadBalancer, `externalTrafficPolicy: Local`,
  `kube-vip.io/loadbalancerIPs: 192.168.1.191`, selecting the rke2-ingress-nginx
  controller pods.
- Every router DNAT already targets .191, so the router needs no change if Envoy owns
  the address.
- Envoy's Service must be a kube-vip LoadBalancer with `externalTrafficPolicy: Local`,
  which means Envoy has to run where the lease can land: a DaemonSet on the
  control-plane nodes, or on all nodes.

Two things break as soon as nginx requires PROXY:

- jump sslh. `TLS_BACKEND` is `ingress-expose.kube-system.svc.cluster.local:443`
  (`jump/bastion.yml:101`, `jump/jump-entrypoint-cm.yml:14`). It has to point at Envoy,
  which then adds the PROXY header.
- nginx's hostPort 443 and 80 on all four nodes have to go.

Also to change with the takeover:

- the catch-all probes against `https://192.168.1.191/` in
  `monitoring-rules/73-ingress-catchall.yml`;
- the rancher-monitoring addon URLs on .191, which are `externalUrl` links only.

## The access path that must survive

Jump access is the one path with no fallback. .52 is DNATed to jump .62, where sslh
demultiplexes ssh, OpenVPN and TLS on a single port, and forwards TLS to TLS_BACKEND.
Changing TLS_BACKEND moves Guacamole and every other sslh TLS client to Envoy.

Check after each step:

- ssh through .52;
- a TLS request through .52 for one migrated and one unmigrated host.

## Sequence

1. LAN rehearsal. Done.
2. WAF parity on the PoC, infra-qwet.4, and the TLS model, infra-qwet.6. Both are
   proven detection-only on the PoC before anything is installed for production.
3. Observability parity, infra-qwet.7.
4. Production-grade Envoy Gateway install, infra-qwet.8, carrying the policies proven
   in steps 2 and 3.
5. Flip the bpi-r4 80/443 DNATs to Envoy's own VIP, with edge-pp-nginx as the
   passthrough backend (infra-qwet.12, decision above).
6. Migrate hosts in waves, infra-qwet.9. Public change waits for all of .4 to .8.
7. Decommission nginx, infra-qwet.10.

## What the matrix proves today

`DOM=eg.mdapi.ch VIP=192.168.1.67 ~/kgw-poc/matrix.sh`, 2026-12-13: 17 rows, 0
failures.

| row          | asserts                                                      |
| ------------ | ------------------------------------------------------------ |
| passthru     | Envoy TLS passthrough to a backend's own TLS                  |
| tcp          | TCPRoute on :9000                                             |
| listenerset  | a ListenerSet listener serves its host                        |
| ls-scale     | 11 hosts, each with its own certificate                       |
| cloud-dav    | an excepted path passes the WAF                               |
| cloud-waf    | the same attack outside the exception is blocked              |
| cutover      | passthrough to production nginx, nginx's own certificate      |
| cutover-waf  | the production WAF still blocks through the hop               |
| pp-deny      | PROXY v2: an off-allowlist client is refused by nginx         |
| pp-allow     | PROXY v2: a LAN client is admitted                            |
| pp-addr      | nginx logged both real client addresses                       |
| pp-nosni     | no SNI is refused at the handshake                            |
| pp-anysni    | unknown SNI reaches nginx's default server                    |
| pp-anysni-tls| nginx's PROXY-speaking default server terminated it           |
| pp-http      | plain HTTP reaches nginx :80 through PROXY v2                 |
| pp-http-lan  | the same from a LAN host                                      |
| pp-http-addr | nginx logged both real client addresses on :80                |

## Traps found while rehearsing

Egress proxy. This seat exports `HTTPS_PROXY`, and the catch-all host is deliberately
outside `NO_PROXY` (only `*.mdapi.ch` is listed). A bare curl sends the test SNI to the
egress proxy and reports its reset as if the gateway had failed. Row `row_pp_any` now
passes `--noproxy '*'`.

Default server logging. `access_log off` in the `server_name _` block, as above.

Body buffers. Envoy Gateway sets 32 KiB on the listener and on every upstream cluster,
and 64 KiB on the HTTP/2 stream window. A body held by the WAF or the buffer filter is
capped by these. `ClientTrafficPolicy eg-buffers` and `BackendTrafficPolicy eg-buffers`
raise them to 1 MiB, and a route-level BackendTrafficPolicy replaces the Gateway-wide
one unless `mergeType` is set.

Envoy Gateway 1.10. Lua extension policies are off by default, so an
EnvoyExtensionPolicy that uses Lua fails the whole listener with 500. The controller
also OOMKilled at the default memory limit.

Wildcard enumeration. A GA TLSRoute takes hostnames, not a zone. The production
catch-all list has to cover every hosted zone's wildcard and apex, and it goes stale
when a zone is added.

## TLS model

One ListenerSet per namespace. `Gateway.spec.listeners` and
`ListenerSet.spec.listeners` are both capped at 64 entries, and the estate has about 95
hosts, so a single Gateway cannot carry them.

A listener's `certificateRefs` must name a Secret in the same namespace as the
ListenerSet. cert-manager already writes every Ingress's TLS Secret into the
application's namespace, so a migration points `certificateRefs` at the existing
Secret and issues nothing new. cert-manager v1.21.3 runs with no Gateway API feature
gate, so it is not gateway-aware and every Certificate stays explicit; the Gateway shim
would only save writing those objects.

Because the ListenerSets live in the application namespaces, the Gateway must accept
Listeners from them: `allowedListeners.namespaces.from` is `All` in the PoC. That lets
any namespace which can create a ListenerSet claim an SNI on the Gateway, so a
production install should use `Selector` over labelled namespaces instead.

Proof so far: 11 listeners in one namespace, each with its own Certificate and Secret
(`ls-scale.yml`, row `ls-scale`), and a ListenerSet in another namespace attached to the
Gateway (`tls-per-namespace.yml`).
