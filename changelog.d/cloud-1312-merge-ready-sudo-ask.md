### Security
- Made `bin/ade-merge-ready approve-post` fail closed with exit 3 (`sudo-ask unavailable`) and post nothing when `sudo-ask` is absent or not executable, dropping the silent NOPASSWD `/usr/bin/sudo -k /usr/bin/true` fallback (#1527).
