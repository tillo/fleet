# Rekor

The signature transparency log. `rekor.mdapi.ch` accepts entries from cosign
and serves inclusion proofs.

Rekor v1, with Trillian for the log and MySQL for its queue. Rekor v2 does
not yet have tested verifier support in Kyverno (kyverno#15557).

The log's signing key lives in Trillian's tree table, so a MySQL backup is
also a backup of that key. Keep `trillian-mysql` in the platform backup set.
