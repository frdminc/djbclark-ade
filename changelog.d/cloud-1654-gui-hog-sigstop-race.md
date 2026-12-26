### Fixed

- Waited via `_wait` for real processes to reach state `T` after `SIGSTOP` before asserting stopped state in `tests/test_gui_hog_freeze.py` (`test_real_tree_is_stopped_root_first_and_resumed_children_first`, `test_real_write_ahead_record_exists_before_the_first_sigstop`, `test_real_crash_after_the_root_stopped_is_recovered`, `test_real_timed_freeze_resumes_when_due_and_not_before`, and `test_cli_full_cycle_on_a_real_tree`), eliminating the asynchronous `SIGSTOP` delivery flake under load (Refs #1654) (#1689).
