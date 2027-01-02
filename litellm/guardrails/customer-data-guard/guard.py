# Fetches the customer-data deny-list directly from Akeyless (a narrowly
# scoped credential that can read ONLY this one secret -- see
# litellm-customer-denylist-ro, an Akeyless role+auth-method bound by a
# single item-rule to /mdapi/litellm/litellm-env-secret/CUSTOMER_DENYLIST).
# Nothing here lives in fleet/config -- this guardrail is DB-stored, created
# via POST /guardrails, so it can be toggled from /ui/guardrails/ (default_on)
# independent of any git-managed config.
#
# Cloud-vs-local scoping is NOT decided here: this guardrail is only
# attached (via each deployment's litellm_params.guardrails) to the CLOUD
# model_list entries in fleet. A local deployment never references this
# guardrail's name at all, so it never runs for a local-bound request.
#
# Masking only (no block mode in this version) -- mirrors the previous
# custom callback's default behaviour, which is what day-to-day use relies
# on. A term under 3 characters is dropped: too short to be a real
# identifier, and the single historical case of this (the article "a")
# silently corrupted ordinary prose on every cloud call.
#
# RestrictedPython forbids any name starting with "_" (reserved for its own
# guard functions), so every helper here uses a plain name instead of the
# usual leading-underscore "private" convention.

akeyless_gw = "__FROM_LIVE_ROW__"
akeyless_access_id = "__FROM_LIVE_ROW__"
akeyless_access_key = "__FROM_LIVE_ROW__"
denylist_path = "__FROM_LIVE_ROW__"
min_term_len = 3

# No clock primitive exists in this sandbox, so a call counter stands in for a
# TTL. It counts DOWN to the next fetch and is reset on every outcome, success
# and failure alike -- otherwise a failed fetch leaves the counter past its
# refresh point forever and Akeyless gets retried on every single request.
# How soon we retry depends on what we are holding:
refresh_every_n_calls = 25   # after a good fetch, and while serving a stale
                             # cache: the deny-list in hand is still usable
retry_when_cold_n_calls = 3  # holding NO deny-list: every request is being
                             # refused, so recover as soon as we reasonably can

# Each outbound call must finish well inside the guardrail's 30s wall-clock
# budget. With no explicit timeout http_post inherits a 30s default, equal to
# that budget, so the budget expires first and the handling below never runs.
akeyless_timeout_seconds = 6

special_chars = "\\.^$*+?{}[]|()"

# "calls" = how many more requests are served before the next fetch.
cache_state = {"terms": None, "calls": 0}


def escape_term(term):
    out = []
    for ch in term:
        if ch in special_chars:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def term_pattern(term):
    esc = escape_term(term)
    if term[0].isalnum():
        esc = "\\b" + esc
    if term[-1].isalnum():
        esc = esc + "\\b"
    return esc


def parse_terms(raw):
    out = []
    for line in raw.replace(",", "\n").splitlines():
        term = line.strip()
        if term and not term.startswith("#") and len(term) >= min_term_len:
            out.append(term)
    # Longest first, same reasoning as the callback this replaces: in an
    # overlap, the longer, more specific identity should be the one that
    # actually gets masked.
    return sorted(set(out), key=len, reverse=True)


async def fetch_terms():
    auth = await http_post(
        akeyless_gw + "/auth",
        body={
            "access-id": akeyless_access_id,
            "access-key": akeyless_access_key,
            "access-type": "api_key",
        },
        timeout=akeyless_timeout_seconds,
    )
    if not auth["success"] or not isinstance(auth["body"], dict):
        return None
    token = auth["body"].get("token")
    if not token:
        return None

    secret = await http_post(
        akeyless_gw + "/get-secret-value",
        body={"names": [denylist_path], "token": token},
        timeout=akeyless_timeout_seconds,
    )
    if not secret["success"] or not isinstance(secret["body"], dict):
        return None
    raw = secret["body"].get(denylist_path)
    if not isinstance(raw, str):
        return None
    return parse_terms(raw)


async def get_terms():
    if cache_state["calls"] <= 0:
        fresh = await fetch_terms()
        if fresh is not None:
            cache_state["terms"] = fresh
            cache_state["calls"] = refresh_every_n_calls
        elif cache_state["terms"] is None:
            cache_state["calls"] = retry_when_cold_n_calls
        else:
            # Akeyless is unreachable but a usable deny-list is cached: keep
            # masking from it rather than hammering a source that is down.
            cache_state["calls"] = refresh_every_n_calls
    cache_state["calls"] = cache_state["calls"] - 1
    return cache_state["terms"]


def mask_text(text, terms):
    # Returns the (possibly) masked text only; callers compare it against
    # the original to learn whether anything changed. Plain multi-value
    # assignment (`a, b = f()`) needs a sandbox guard this environment does
    # not provide -- only `for a, b in pairs:` unpacking works here.
    result = text
    i = 0
    for term in terms:
        i = i + 1
        pattern = term_pattern(term)
        if regex_match(result, pattern, 2):  # re.IGNORECASE == 2
            result = regex_replace(result, pattern, "[CUSTOMER-%d]" % i, 2)
    return result


async def apply_guardrail(inputs, request_data, input_type):
    texts = inputs.get("texts")
    if not texts:
        return allow()

    terms = await get_terms()
    if terms is None:
        # Fail CLOSED. This replica has never held a deny-list, so it cannot
        # tell whether this request carries customer data. Passing it to a
        # cloud provider unmasked is the one outcome this guardrail exists to
        # prevent; the local-* deployments carry no guardrail and still serve.
        return block(
            "customer-data-guard: customer deny-list unavailable (Akeyless "
            "unreachable and no cached copy on this replica), so this request "
            "cannot be masked and will not be sent to a cloud provider. Use a "
            "local-* model, or retry once Akeyless is reachable."
        )
    if not terms:
        return allow()

    new_texts = []
    any_changed = False
    for text in texts:
        masked = mask_text(text, terms)
        new_texts.append(masked)
        if masked != text:
            any_changed = True

    if not any_changed:
        return allow()
    return modify(texts=new_texts)
