# Idle VM reaper

Use `bin/ade-vm-reaper scan --json` to see the running local VMs, their leases,
idle time, and any reason a stop is held. `load-watch status` lists overdue rows
and running VMs with opaque workloads and missing leases, or with stale leases. When present, these rows appear
under `vm_idle_offenders` in `load-watch status --json`.
If the optional probe raises, JSON adds `vm_probe_error: true` and
`vm_probe_error_class`. Text status adds a note when it shows a VM sample.
Status still succeeds and reports only the exception class.
Absent tools are skipped. The reaper issues graceful stop commands and preserves
VM disks, images and state. Route VM work to bigmac.

For fake backend tests, set `ADE_VM_REAPER_TOOL_DIR` to the directory containing
the fake executables. Inventory and reaper commands use absolute paths from that
directory. Tools missing from it are unavailable, including the Paseo peer check
and the optional macOS process probe. When unset, the reaper uses the host tools.

## Lease a job

ADE has no executable VM launch path. Its skills instruct callers to acquire a
lease before starting or using a VM. Use a distinct owner for each concurrent
job. Touch the lease during work, for example once a minute for a long job.
When work ends, finish detached tasks and explicitly stop the VM before releasing
the lease. Use a cleanup trap in scripts, retry a contended lease release a few times, and
delete only your ephemeral clones.
The reaper is a backstop for forgotten VMs.

```sh
owner="${PASEO_AGENT_ID:-local}-$$"
ade-vm-reaper lease acquire --backend tart --name my-work-vm --owner "$owner"
ade-vm-reaper lease touch --backend tart --name my-work-vm --owner "$owner"
# When the workload finishes:
tart stop my-work-vm
ade-vm-reaper lease release --backend tart --name my-work-vm --owner "$owner"
```

The CLI defaults the owner to the current Paseo agent ID or `local`. An active
lease is fresh for the configured grace period. A release starts a new grace
period. Jobs that arrive during grace acquire their own lease before using the
VM. Lease changes and applied stops share a host-local lock. Lock contention
returns an error after five seconds so the caller can retry. Lease and observation
files are written atomically with mode 0600 under
`${XDG_STATE_HOME:-$HOME/.local/state}/djbclark-ade/vm-leases/`.

## Idle decisions

The default grace period is 900 seconds. Use `reap --grace` to set it
from 600 to 900 seconds for an invocation or in the scheduled command. A backend
that can prove there is no running workload starts counting from its first successful
apply observation. The next scheduled sample continues the count if the VM
remains idle. A failed or missed sample, changed lifecycle marker or new lease activity
restarts it. Reap checks the workload again under the lease lock before stopping.
The five-minute cadence can extend the time before shutdown.

| Lease backend and name | Idle evidence and graceful stop |
|---|---|
| `tart`, VM name | Complete lease release. `tart stop NAME`. |
| `container`, container ID | Complete lease release for a running container, which is itself a VM workload. `container stop NAME`. |
| `container-system`, `apiserver` | The all-containers list contains no active VM. `container system stop`. |
| `kiri-machine`, machine name | Complete lease release. `kiri machine stop NAME`. |
| `kiri-k8s`, `kiri` | Complete lease release and an empty live Paseo fleet listing. If peers are present, follow the Kiri skill's peer check before a manual stop. `kiri k8s stop`. |
| `kiri-engine`, `engine` | Running-container count. Inventory only. Kiri handles its own idle sleep. |
| `podman`, machine name | Neither the machine's rootless nor rootful Podman store has running, paused, or external containers, including Buildah storage containers. Checks query the named local guest independent of the default Podman connection. `podman machine stop NAME`. |
| `lima`, instance name | Complete lease release. `limactl stop NAME`. |
| `try-omarchy`, `Try Omarchy` | Complete lease release enables overdue reporting. The operator shuts down the guest through the app after use. |

A lease or workload in use yields `in-use`. For opaque guests this verdict
also covers unknown workload state, including stale, unreleased leases. A release
certifies that the guest has finished its work. For a guest without a verified boot identity, a
release older than the grace plus three five-minute sweeps is stale and the scan
reports a hold for manual verification. Podman's `last_up` reflects its last
shutdown and serves as a lifecycle marker. With idle evidence, the verdict
changes from `idle-grace` to `idle-overdue` at the grace boundary, or to
`unleased-overdue` when no lease exists. An awake shared Kiri engine can appear
overdue while its own sleep is pending. Scans and dry-runs read existing
observations and leave the state untouched. Apply drops completed leases, or
leases whose open holders were all untouched for over 24 hours, only after
a successful backend inventory shows the VM absent.

## Enable the scheduled job

Inspect the inventory and dry-run `bin/ade-vm-reaper reap` first. The opt-in
`com.djbclark.ade-vm-reaper` job runs `reap --apply` every 300 seconds.
Install it as the account that owns the VMs. From the ADE checkout:

```sh
bin/ade-sched --set "__STATE__=$HOME/.local/state/djbclark-ade/vm-reaper-job" \
  install config/launchd/com.djbclark.ade-vm-reaper.plist
bin/ade-sched status com.djbclark.ade-vm-reaper
```

Stop attempts and lease drops each append a line with the backend, name, timestamp and outcome to
`${XDG_STATE_HOME:-$HOME/.local/state}/djbclark-ade/vm-reaper/actions.jsonl`.

Exit codes are 0 for no overdue rows (or no stops on apply), 1 for overdue rows
on scan/dry-run or successful stops on apply, 2 for usage or state/config errors
or an unexpected exception (one line on stderr, never Python's own exit 1),
and 3 for backend query or stop errors. A failure on one backend leaves other
backends eligible. The scheduled `--apply` job lists 1 in `SuccessExitStatus`, so
a successful stop does not fail the systemd unit and cron exits 0. Exit 2 and 3
still fail. Launchd keeps the real exit code.

Output shapes are documented by [Tart's list command](https://github.com/cirruslabs/tart/blob/main/Sources/tart/Commands/List.swift),
[Apple's container inspection guide](https://github.com/apple/container/blob/main/docs/container-inspection.md),
[Kiri's CLI source](https://github.com/libracoder/kiri/tree/main/crates/kiri/src),
[Podman's machine list command](https://github.com/containers/podman/blob/main/cmd/podman/machine/list.go),
[Podman's external container listing](https://docs.podman.io/en/latest/markdown/podman-ps.1.html),
and [Lima's list command](https://lima-vm.io/docs/reference/limactl_list/).
