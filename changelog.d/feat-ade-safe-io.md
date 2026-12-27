### Added

- Added shared safe file-I/O and strict JSON helper module `lib/ade_safe_io.py` (`O_NOFOLLOW`/`dir_fd` bounded regular-file reads, `O_CREAT|O_EXCL` atomic private writes, and strict JSON parsing/serialization) for reuse across ADE tools and skills (issue #1964) (#1979)
