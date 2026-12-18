### Security
- `bin/firecrawl_mit_bridge.py` tightened `MIT_HOST_RE` to require a leading ASCII letter or digit, passed `--mit-host=VALUE` as a single argv token, and added `lstat` owner, mode, and symlink checks on `fetch.py`, `browserfetch.py`, and their parent directories (#1529)
