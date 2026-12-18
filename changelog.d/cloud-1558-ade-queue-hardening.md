### Security

- Hardened `bin/ade-queue` to skip symlinked section directories without reading them, refuse symlinked `docs/`, `docs/queue.d`, and `docs/queue.md` across `validate`, `build`, `split`, and `new`, reject blank, `---`, and unindented continuation lines in fragment bodies, and reformatted `carried/157` with rebuilt `docs/queue.md` (#1589)
