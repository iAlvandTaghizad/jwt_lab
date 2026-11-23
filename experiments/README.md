# Lifecycle experiments (owner: Ali)

Not implemented yet. Planned design:

## revocation.py — revocation delay
Revoke a token at time t0 and measure how long until the system first rejects it.
Strategies:
1. **Short lifetime only:** no revocation list; delay = remaining lifetime (exp - t0). Vary lifetime: 1, 5, 15, 60 min.
2. **jti denylist:** checked on every request; delay ≈ propagation time of the list to the validator (simulate a sync interval: 0, 10, 60 s).
3. **Introspection (RFC 7662 style):** a local endpoint answers active/inactive, with a response cache; delay = cache TTL. Also measure the added latency per request.

Report: delay, extra latency per request, extra state the validator must hold.

## rotation.py — key rotation
Simulate a local JWKS with a validator-side cache (lifespan L). Rotate k0 → k1 at t0.
Measure:
- **new-key gap:** how long tokens signed with the new key are wrongly rejected (cache still old)
- **old-key window:** how long tokens signed with the retired key are still accepted

Vary L (e.g. 0, 60, 300, 3600 s) and compare the "refetch on unknown kid" behaviour vs fixed cache.
Use simulated time (pass `now` explicitly) so runs are fast and repeatable.
