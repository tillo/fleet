# Egress allow-list: what it is and how the list gets made

This is the working document for phase 2 of the proxy: turning the hosts a workload
actually uses into an allow-list it can be held to. It is deliberately a draft. The
list itself lives in `allowlist.yml`, one entry per host, and this file records why an
entry is there and what is still missing.

## Why not build it from the cluster's flow logs

The estate has been logging every new pod connection to a public address since
2026-11-10 (`egress-guard` tier, OpenObserve `netpol_flows`). That data answers "which
IP and port", not "which service": seven days of the jump seat's traffic came to 174
distinct destinations behind 170 public IPs, 166 of them on 443, and 43 of those IPs
sit in Cloudflare ranges. An IP allow-list built from that would be enormous, would
break the moment a service moves behind a different CDN address, and would say nothing
about intent.

The proxy logs the host name a client asked for. One week of those logs is the only
honest input for a host allow-list, and it is what phase 1 produces.

## What the week must show

For each workload that opts in, the logs name every host it reached. Then the rule is:

- a host used by ordinary operation is listed, with the service named in a comment;
- a host seen once and never again is left out and watched for a second sighting;
- a host that only appears during an incident (software update, certificate check,
  provider API) is listed anyway, because the day it is blocked is the day it is
  needed.

## The list as it stands

The starter entries in `allowlist.yml` come from what the jump seat is known to need,
not from a complete capture: the LLM doors, the estate's own public sites, the forges
and package sources an operator uses, the infrastructure APIs scripts call, and the
certificate-check endpoints whose absence makes every TLS client fail. Every group
carries a comment saying what uses it.

## Phase 2, in two steps

**2a, now:** the jump pod carries `HTTP(S)_PROXY` pointing at the proxy, and this
namespace's policy admits it. The allow-list stays in `mode: observe`, so every host is
still allowed and only logged. The point is data: `allowlist.yml` and this document are
written from what the seat actually reached, not from a guess.

**2b, the flip:** `mode: enforce` plus a jump egress policy that leaves the proxy as the
only way out to the internet (everything LAN- and cluster-side stays direct). That is
the step that changes behaviour, so it is a separate change, made after the log has
been read, and it is one field plus one policy.

## What phase 2 must not do

Phase 2 flips `mode` to `enforce` and adds two things together: the jump pod reaches
the proxy, and the network policy stops allowing it any other way out. Neither half is
useful alone: a proxy without the policy is a suggestion, and a policy without the
proxy is an outage.

The paths that must never go through the proxy are listed in the bead: the LAN and the
management API, the BMCs, Akeyless, the off-site backup bucket and DNS. They are
direct routes, and the allow-list only governs what leaves the estate.

## Open items

- Confirm the proxy's host log reaches OpenObserve, not only pod stdout on the node.
- Add `envoyproxy/envoy` to zot's pull-through prefixes and move the image off
  docker.io.
- Decide how other namespaces join, given that each one needs its own policy exception.
