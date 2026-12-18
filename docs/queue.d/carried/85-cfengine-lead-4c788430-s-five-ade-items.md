---
id: 85
status: open
order: 3
---
**cfengine lead 4c788430's five ADE items** (2026-11-21, carried by c44bd321, 3b88cf33, 2aa44305; send 4c788430 the PRs when (a)-(c) land): (a) keep the `container` apiserver up for bgrun container runs; (b) `bgrun container run` exits 0 on an XPC "Connection invalid" failure, must be non-zero; (c) linuxgate `out/<sha>` stale-pass: key the output directory by run id or timestamp, not the sha alone; (d) one VM + CI resource skill ([PR 845](https://github.com/djbclark/djbclark-ade/pull/845)); (e) address leads by role, not id ([issue 779](https://github.com/djbclark/djbclark-ade/issues/779), [PR 813](https://github.com/djbclark/djbclark-ade/pull/813); unenrolled repo-lead lookup `bin/ade-lead-of REPO` + `ade-self-session link` + refusal candidate hints shipped in Done 46).
