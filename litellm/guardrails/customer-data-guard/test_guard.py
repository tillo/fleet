"""Behaviour tests for the customer-data-guard cache state machine.

These encode what the guard must do when Akeyless is unavailable. They are
written against the behaviour a caller sees (masked / passed through /
refused) and the load the guard puts on Akeyless, not against its internals.

Run: python3 -m unittest discover -s . -v
"""

import unittest

from harness import FakeAkeyless, call_guard, load_guard

GUARD_CODE = "guard.py"

# The sandbox kills a guardrail run at 30s wall clock
# (DEFAULT_EXECUTION_TIMEOUT_SECONDS in litellm's custom_code guardrail).
EXECUTION_BUDGET_SECONDS = 30.0

# One request can make at most these two outbound calls: auth, then get-secret.
MAX_OUTBOUND_CALLS_PER_REQUEST = 2

TEXT_WITH_CUSTOMER = "please summarise the Globex account"


def fresh(terms_raw=None):
    """A cold replica: new process namespace, new empty cache."""
    fake = FakeAkeyless() if terms_raw is None else FakeAkeyless(terms_raw=terms_raw)
    return fake, load_guard(GUARD_CODE, fake)


class HealthySteadyState(unittest.IsolatedAsyncioTestCase):
    async def test_masks_a_denylisted_term(self):
        fake, guard = fresh()
        result = await call_guard(guard, [TEXT_WITH_CUSTOMER])
        self.assertEqual(result["action"], "modify")
        self.assertNotIn("Globex", result["texts"][0])

    async def test_refetches_once_per_refresh_window_not_once_per_call(self):
        fake, guard = fresh()
        for _ in range(50):
            await call_guard(guard, ["nothing sensitive here"])
        self.assertEqual(
            fake.auth_calls,
            2,
            "50 calls should cost 2 Akeyless fetches at a 25-call refresh window",
        )


class OutageWithWarmCache(unittest.IsolatedAsyncioTestCase):
    """A replica that has already fetched once must ride out an outage."""

    async def test_keeps_masking_from_the_stale_cache(self):
        fake, guard = fresh()
        await call_guard(guard, ["warm the cache"])
        fake.up = False
        result = await call_guard(guard, [TEXT_WITH_CUSTOMER])
        self.assertEqual(result["action"], "modify")
        self.assertNotIn("Globex", result["texts"][0])

    async def test_does_not_retry_akeyless_on_every_single_call(self):
        # The window must outlast the refresh counter: the amplification only
        # starts once the counter passes the refresh point and -- if it is
        # never reset on failure -- stays past it for every later call.
        fake, guard = fresh()
        await call_guard(guard, ["warm the cache"])
        fake.up = False
        before = fake.auth_calls
        for _ in range(100):
            await call_guard(guard, ["nothing sensitive here"])
        attempts = fake.auth_calls - before
        self.assertLessEqual(
            attempts,
            10,
            "a dead Akeyless must not be retried on nearly every request while "
            "a usable cached deny-list is already in hand "
            "(got %d attempts across 100 calls)" % attempts,
        )


class ColdStartDuringOutage(unittest.IsolatedAsyncioTestCase):
    """A replica that has never held a deny-list cannot mask, so it must refuse."""

    async def test_refuses_rather_than_passing_customer_data_through_unmasked(self):
        fake, guard = fresh()
        fake.up = False
        result = await call_guard(guard, [TEXT_WITH_CUSTOMER])
        self.assertEqual(
            result["action"],
            "block",
            "a cold replica with no deny-list must not forward an unmasked "
            "request to a cloud provider",
        )

    async def test_recovers_within_a_bounded_number_of_calls(self):
        fake, guard = fresh()
        fake.up = False
        for _ in range(5):
            await call_guard(guard, ["nothing sensitive here"])
        fake.up = True
        for _ in range(4):
            result = await call_guard(guard, [TEXT_WITH_CUSTOMER])
            if result["action"] == "modify":
                return
        self.fail("guard did not resume masking within 4 calls of Akeyless returning")


class OutboundCallBudget(unittest.IsolatedAsyncioTestCase):
    """The fail-open/fail-closed paths only run if the HTTP call RETURNS."""

    async def test_every_outbound_call_sets_a_timeout(self):
        fake, guard = fresh()
        await call_guard(guard, ["warm the cache"])
        self.assertTrue(fake.timeouts_seen, "expected outbound calls")
        self.assertTrue(
            all(t is not None for t in fake.timeouts_seen),
            "an outbound call with no timeout inherits the 30s default, which "
            "equals the execution budget and makes the fallback unreachable",
        )

    async def test_worst_case_fetch_leaves_headroom_under_the_execution_budget(self):
        fake, guard = fresh()
        await call_guard(guard, ["warm the cache"])
        timeouts = [t for t in fake.timeouts_seen if t is not None]
        worst_case = sum(sorted(timeouts, reverse=True)[:MAX_OUTBOUND_CALLS_PER_REQUEST])
        self.assertLess(
            worst_case,
            EXECUTION_BUDGET_SECONDS,
            "worst-case fetch (%.1fs) must finish inside the %.0fs budget so the "
            "guard can act on the failure" % (worst_case, EXECUTION_BUDGET_SECONDS),
        )


if __name__ == "__main__":
    unittest.main()
