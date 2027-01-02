"""Drive the customer-data-guard custom_code with fake sandbox primitives.

litellm executes this code under RestrictedPython with a curated globals dict
(`get_custom_code_primitives()`). Here we supply the same names backed by the
stdlib, so the cache state machine can be exercised without a cluster, without
Akeyless and without credentials.

Only the names the guardrail actually uses are provided; anything else it
reaches for should fail loudly rather than be silently stubbed.
"""

import re

DEFAULT_TERMS_RAW = "Acme Corporation\nGlobex\nInitech"


class FakeAkeyless:
    """Stands in for the Akeyless REST API behind cm.mdapi.ch.

    `up=False` reproduces what haproxy returned once it health-checked the
    appliance down: a fast non-2xx, which is the case the guardrail's own
    error handling is supposed to cope with.
    """

    def __init__(self, terms_raw=DEFAULT_TERMS_RAW):
        self.terms_raw = terms_raw
        self.up = True
        self.auth_calls = 0
        self.secret_calls = 0
        self.timeouts_seen = []

    def _down(self):
        return {
            "status_code": 502,
            "body": None,
            "headers": {},
            "success": False,
            "error": "Bad Gateway",
        }

    async def http_post(self, url, body=None, headers=None, timeout=None):
        self.timeouts_seen.append(timeout)
        if url.endswith("/auth"):
            self.auth_calls += 1
            if not self.up:
                return self._down()
            return {
                "status_code": 200,
                "body": {"token": "fake-token"},
                "headers": {},
                "success": True,
                "error": None,
            }
        if url.endswith("/get-secret-value"):
            self.secret_calls += 1
            if not self.up:
                return self._down()
            return {
                "status_code": 200,
                # keyed by whatever path the guard asked for: the real path is a
                # placeholder in git and only exists in the live DB row
                "body": {body["names"][0]: self.terms_raw},
                "headers": {},
                "success": True,
                "error": None,
            }
        raise AssertionError("guardrail called an unexpected URL: %s" % url)


def _primitives(fake):
    return {
        "http_post": fake.http_post,
        "allow": lambda: {"action": "allow"},
        "flag": lambda reason, metadata=None: {"action": "flag", "reason": reason},
        "block": lambda reason, detection_info=None: {"action": "block", "reason": reason},
        "modify": lambda **kw: dict({"action": "modify"}, **kw),
        "regex_match": lambda text, pattern, flags=0: re.search(pattern, text, flags) is not None,
        "regex_replace": lambda text, pattern, repl, flags=0: re.sub(pattern, repl, text, flags=flags),
        "regex_find_all": lambda text, pattern, flags=0: re.findall(pattern, text, flags),
        "regex_match_all": lambda text, pattern, flags=0: re.fullmatch(pattern, text, flags) is not None,
    }


def load_guard(code_path, fake):
    """Exec the guardrail source in a fresh namespace; returns that namespace.

    A fresh namespace per load is what gives each test a cold replica: the
    module-level `cache_state` dict is the per-replica cache.
    """
    with open(code_path) as handle:
        source = handle.read()
    namespace = _primitives(fake)
    exec(compile(source, code_path, "exec"), namespace)  # noqa: S102 - the code under test
    return namespace


async def call_guard(guard, texts):
    """Invoke the guardrail the way litellm's request path does."""
    return await guard["apply_guardrail"](
        {"texts": list(texts)}, {"model": "cn-deepseek-flash"}, "request"
    )
