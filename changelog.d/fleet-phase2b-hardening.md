### Security
- Harden `bin/ade-remote-worktree` (require trusted `origin_url` or existing local checkout `origin`, never letting `push_remote_url` authorize arbitrary clones) and `bin/ade_fleet_exec.py` (`--` + origin trust validation on `git clone` and post-apply `120000`/working-tree symlink-escape screening) (#1429)
