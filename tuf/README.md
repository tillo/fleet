# TUF

The trust root clients read before verifying: `https://tuf.mdapi.ch/metadata/`.
`root.json`, `targets.json` (Fulcio CA chain, Rekor key, `trusted_root.json`),
`snapshot.json` and `timestamp.json`.

Root and targets keys live only in Akeyless and sign a CA or log key rotation.
Snapshot and timestamp keys are online: `tuf-keys`, refreshed daily at 04:15 by
the `tuf-refresh` job. If that job stops, the timestamp expires within a day and
every verifier refuses — the alert on the failed Job is part of the contract.

The committed `tuf-baseline` ConfigMap seeds the volume once; after that the job
owns it. Changing a target is a ceremony on the seat with the offline key, then
a new baseline and a volume reset.
