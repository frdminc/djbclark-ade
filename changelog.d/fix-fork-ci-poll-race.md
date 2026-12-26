### Fixed

- Upstream `Verify fork CI` waited for the fork mirror push to create a workflow run instead of failing on the first empty API response, which had been red-flagging fresh PR pushes until a manual re-run (#1838)