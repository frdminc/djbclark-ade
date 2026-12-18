### Added
- `bin/ade-cloud-relay` (`send`, `wait-ack`): message an agent that is reachable only through GitHub (a cloud session with no Paseo id and no `ListAgents` row) as a PR or issue comment with a message id and an exact `ack <sender> <msg-id>` reply request, then wait for that exact ack; refuses secrets, private paths and adversary markers; docs/orchestration-practices.md 5a item 10 adds the route ladder (Paseo, `ListAgents`, GitHub relay, operator clipboard last) (#1314).

### Fixed
- `bin/ade-cloud-relay wait-ack` walks HTML comments, `<pre>` and `<details>` line by line together with fences (markup inside a fence no longer hides a real ack), follows CommonMark fence indentation (a fence line indented 4 or more spaces past its list item neither opens nor closes a fence), and accepts an ack comment edited after posting only when GitHub names an ack-from login as its last editor (unreadable edit history fails closed) (#1314).
