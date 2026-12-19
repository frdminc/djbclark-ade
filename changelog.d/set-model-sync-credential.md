### Fixed

- `paseo-set-model`: works again on Paseo 0.21.1. Its `readLocalCredentialForTarget` is now synchronous, so the helper failed with `.catch is not a function` when the daemon reported no owner endpoint. The local credential is also passed as `localCredential`, the key the 0.20 and 0.21 clients read; before, only the 0.22 key `legacyLocalCredential` was sent, so a password-protected 0.21 daemon refused the helper (#1668).
