# customer-data-guard (litellm DB guardrail)

The source of record for litellm's `customer-data-guard`
(`guardrail_id 405df09d-2db5-465b-b617-b34406ca4fd0`), which masks deny-listed
customer names on every **cloud-bound** deployment. Local `local-*` deployments
do not carry it.

The guardrail is **DB-stored**, not part of this bundle's manifests: Fleet does
not deploy it, and none of these files is a Kubernetes resource. It authenticates
to Akeyless with a read-only credential scoped to the deny-list alone, and that
credential exists **only** in the live DB row. `guard.py` is the same code with
its four credential constants set to `__FROM_LIVE_ROW__`.

| file | what it is |
|---|---|
| `guard.py`      | the guardrail code, credentials as placeholders |
| `sync.py`       | `diff` the live row against `guard.py`, or `deploy` `guard.py` |
| `harness.py`    | fake sandbox primitives (`http_post`, `allow/flag/block/modify`, regex) |
| `test_guard.py` | behaviour tests for the deny-list cache state machine |
| `test_sync.py`  | tests for the sanitise / render / deploy path |

## Change it

```sh
python3 -m unittest discover -s . -t .   # stdlib only; no cluster, no Akeyless
python3 sync.py diff                     # what is live vs. what is here (exit 1 = drift)
python3 sync.py deploy                   # pre-flight, then PATCH every replica
```

`deploy` reads the four credential values from the live row, writes them into
`guard.py`, and pre-flights the result with `POST /guardrails/test_custom_code`.
Only then does it PATCH **each replica directly**, because a PATCH through the
Service re-registers the guardrail on the one replica that served it. Every call
runs inside a litellm container using that container's own master key. The tool
handles no secret except the four constants, and it never prints them.

A green deploy and an `x-litellm-applied-guardrails` header do **not** prove the
guard runs; they stayed green through a 20-hour silent disarm in Oct 2026. The
evidence is `LiteLLM_SpendLogs.metadata->'guardrail_information'`:
`guardrail_status = success` on recent cloud rows.

## Behaviour that matters

- The deny-list is fetched from Akeyless and cached **per replica**, refreshed
  every 25 calls (the sandbox has no clock). The counter counts down and is
  reset on **every** outcome. Before 2026-11-30 it was reset only on success, so
  during an outage every request retried Akeyless (76 fetches per 100 calls).
- Both outbound calls carry `timeout=6`. Without an explicit timeout they
  inherited 30 s, the same as the sandbox's execution budget, so a hung Akeyless
  expired the budget first and the caller got a 500 instead of the fallback.
- **A cold replica fails closed.** With no deny-list ever loaded it cannot know
  whether a request carries customer data, so it `block()`s rather than sending
  the request unmasked to a cloud provider. A warm replica keeps masking from its
  stale cache while Akeyless is unreachable.
