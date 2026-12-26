### Security

- Hardened `skills/model-routing/scripts/chains-check.py` with `O_NOFOLLOW` bounded
  regular-file reads, iterative strict JSON and YAML pre-parse gates, bounded `Popen`
  plus `selectors` subprocess capture with strict env allowlisting and validated timeouts,
  exact-type and `HOME`/path/host validation, iterative cycle detection, and an O(N)
  idempotent diagnostic sanitizer for all emitted output and errors (#1883)
