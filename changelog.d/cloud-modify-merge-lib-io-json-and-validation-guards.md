### Security

- `agents/modify_merge_lib.py`: harden file I/O (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` parent traversal, `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` bounded regular-file/stdin reads requiring `S_ISREG` and `st_nlink == 1`, atomic `mkstemp` + `fchmod(0o600)` + `fsync` + anchored `os.replace` + dir `fsync` re-raising `EIO`/`ENOSPC`), iterative O(N) JSON/TOML pre-parse and tree-bound validators, strict exact-type/path/`HOME` checks in `refuse_live_home`, and a linear-time idempotent diagnostic sanitizer (`sanitize_diagnostic`) (#1884)
