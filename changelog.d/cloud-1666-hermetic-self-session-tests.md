### Fixed

- Made five self-session and fleet CLI tests hermetic against hosts where `/bin:/usr/bin` lacks `git` (such as NixOS) and against temporary directories nested inside a git checkout (#1666): preserved `PATH` (falling back to `os.defpath`) in the synthetic `Service` environments that invoke real `git`, and gave the three non-git-parent tests in `tests/test_self_session.py` a `nongit_parent` fixture outside any enclosing repository (#1702).
