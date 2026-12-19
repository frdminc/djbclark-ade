### Fixed

- `lib/ade-coord/registry.js` (`inbox pull`) and `lib/ade-coord/daemon.js` (`CoordDaemon._processRoleInbox`): validate `report.payload.sender` with `isSafeToken` before calling `core.getAssignment` and catch `CoordError("INVALID")` from `getAssignment`, quarantining poison reports with unsafe or non-string `payload.sender` (`REPORT_ASSIGNMENT_MISMATCH`) and redacting unsafe senders to `null` in `quarantined[].sender` instead of throwing `INVALID` and wedging inbox intake for the role (#1595)
