# GitHub App diagnostic for Paseo

This is a test adapter. It has no production listener, installation, key,
default policy, or fallback to a developer login. The existing read-only App
and merge gate remain separate. The only supported request is an inspection
of Actions settings and runs for the current reviewed head of frdminc/paseo
PR 50. It cannot change settings, approve a run, retry CI, push or merge.

## Local protocol

The trusted launcher must create a private Linux AF_UNIX stream listener per
launch, enable SO_PASSCRED before accepting connections, pass the active
generation to the worker and keep the client isolated from other workloads.
One client writes the ASCII line below followed by LF and half-closes its
write side. The service must set a total request deadline outside the worker.

```text
inspect-ci frdminc/paseo 50
```

In `bin/ade_gh_probe_seat.py`, the peer PID and UID must match kernel
credentials on each read. A process using the broker, root, hub operator or
nobody UID is ineligible. A supervisor must independently map the live process
to an unexpired, unique launch assignment. Recheck that mapping before each
GitHub read, before minting and before releasing the result. A directory label,
agent UUID, network membership or message is insufficient. A cloud agent needs
an authenticated private connection and verified workload attestation.
No cloud transport is wired here.

## Required integrations before activation

1. Isolate all privileged paths, control sockets and writable service inputs.
   Keep the private App key in a dedicated local Secretspec pool with service-only
   access. Verify App and installation identity and approved permissions before
   each diagnostic. Never use a general operator vault as a substitute.
2. Provide an external registry, a durable one-use reservation and audited
   completion. Record the authenticated subject, generation, policy revision,
   operation, numeric target IDs, SHA, timing, outcome and safe reason code.
   Never journal request bodies, raw errors, tracebacks, auth headers or
   credential values. A crash or uncertain mint or revocation blocks further
   issuance for that installation pending reconciliation. Persist that state
   across restarts. Stop issuance on audit, policy or identity failure.
3. Use a fixed GitHub HTTPS transport with trusted roots, no redirects, ambient
   proxies or tracing, bounded strict JSON parsing, timeouts and no automatic
   retries. Reject incomplete pagination, including a next link. Request
   only Administration, Actions, Pull requests and Metadata read for one
   numeric repository. Compare the returned grant and effective repository
   listing before reading settings. Preserve cleanup after cancellation.
4. Return only the projected receipt or a fixed failure code. A changed head,
   malformed response, expanded grant or incomplete run list invalidates the
   observation. An empty list means no run to approve on that head. An
   action-required conclusion alone cannot establish approval eligibility.
5. Test the actual installation response and revocation without changing
   Actions. Recheck with two enrolled seats, across expiry and after a restart.
   On hub outage, fail closed. On rollback, disable issuance first, drain
   reservations and revoke outstanding grants. Keep revoked assignments
   revoked across restored generations.

The fixture in `tests/test_ade_gh_pr_probe.py` injects the clock, grant store,
App authorization and GitHub responses. Passing it proves neither live GitHub
permissions nor unattended renewal.
