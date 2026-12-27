# Staged private GitHub Actions runner setup

The 2026-12-27 private Linux x64 policy starts with live, no-card Groundbox
(3,000 free 2-vCPU minutes/month, half-rate Flex), then live Ubicloud
(standard 2 vCPU at $0.00125/min), then live Blacksmith (3,000). Ubicloud has
30 GB free cache per repo, transparent cache enabled and SSH debugging.
Its $2.50 monthly credit is applied at invoicing and is shared with VMs,
Managed Postgres, Kubernetes and AI inference. Verify the first invoice with
usage before treating Ubicloud as free. At the standard rate the credit can
cover 2,000 minutes, with 1,250 retained as the advertised planning floor.

Reserve ephemeral `vps-hub` and eligible `bigmac` slots for overflow and
trusted internal jobs. Block when free capacity and owned slots run out.
Ubicloud's required card is the only approved payment method exception, with
a $5/year card limit and a $5 console cutoff that checks every five minutes.
WarpBuild is an emergency or macOS opt-in under $2/job and $10/month caps.
Public repos stay on free GitHub-hosted CI
with [fork-CI offload](fork-ci-offload.md) and opt-in fallback for hosted failures.

Set both `groundbox-for-organizations` and `ubicloud-managed-runners` to
**Only select repositories** and select private repos only. Keep all fork
PRs on GitHub-hosted, and keep jobs with `secrets.*`, `environment:`, write
permissions, releases or merge gates on GitHub-hosted or trusted owned runners.
All third-party runners have the same exclusions.

```yaml
runs-on: ${{ vars.CI_RUNNER || 'groundbox-2vcpu-ubuntu-2404' }}
permissions:
  contents: read
```

Use `groundbox-flex-2vcpu` for jobs that can wait. Leave
account-wide **Groundbox first** interception off. The least-privilege app
has Actions/Contents/Metadata read and organization runner write access
with no secret access. Keep **Variables: read/write**, **Every feature** and
Groundbox automatic switching disabled for these repos. `CI_RUNNER` holds a
full label. Groundbox's `groundbox` and `github` mode values would stall
jobs with this expression. The switcher's hosted fallback can also fail
under the $0 Actions budget. Use manual or ADE `CI_RUNNER` updates.
See the [capacity runbook](ci-runners.md#private-linux-capacity-and-fallback)
for the router, credit checks and exclusions.

These templates are for an operator-approved pilot. Apply them only after
reviewing the current plan, capacity, network rules and registration mechanism.

## GitHub access

In **frdminc → Settings → Actions → Runner groups**, create the group with the
following desired state. The repository names represent the initial allowlist.
Check that each repository is still private before adding it.

```yaml
name: frdminc-self-hosted
visibility: selected
allows_public_repositories: false
repositories:
  - frdminc/techno-euphora
  - frdminc/ci-image-plektra-ghcr-staging
  - frdminc/peer-link
  - frdminc/site-private-dann
```

Confirm custom groups are available on the current org plan in the settings UI.
Keep the bridge in place if the private group cannot be provisioned.
Record the assigned group ID for the registration controller. At the org and
repository Actions settings, require approval for all external contributors
where applicable, and leave private fork workflow execution disabled. If a
repository must enable private fork runs, enforce the self-hosted boundary with
selected trusted workflows pinned to protected refs in the runner group, or
keep that repository out of the group. Approval alone never authorizes a fork
job on these runners. Keep public repositories and public fork PRs outside the
group and avoid `pull_request_target` jobs that check out or execute PR code.

Example for a trusted private same-repository job:

```yaml
permissions:
  contents: read
jobs:
  checks:
    if: github.event_name == 'push' || github.event_name == 'workflow_dispatch' || (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository)
    runs-on:
      group: frdminc-self-hosted
      labels: [self-hosted, linux, x64, ade-linux-x64, vps-hub]
    timeout-minutes: 30
    steps:
      # Replace the placeholder with the reviewed upstream checkout commit SHA.
      - uses: actions/checkout@0000000000000000000000000000000000000000
        with:
          persist-credentials: false
```

See [runner group access controls](https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/manage-access) and
[ephemeral runner registration](https://docs.github.com/en/actions/reference/runners/self-hosted-runners).
The operator waived the third-party isolation concern for eligible internal
`frdminc` jobs. Runner access still grants code execution on the selected
runner and network. Review workflows individually before enrollment.

## vps-hub — two rootless Podman slots

Host snapshot on 2026-12-26: NixOS x86_64, 8 vCPU, 23 GiB RAM,
about 5 GiB available with all 4 GiB swap in use, and Gradle cache on tailnet
TCP 5071. Admit one slot initially at one CPU and 1536 MiB, with no swap.
Enable the second only after verifying memory pressure, cache latency and
agent responsiveness. Two slots are the ceiling and cap CI at two CPUs and
3 GiB combined.

First build an Ubuntu 24.04 x64 image with a reviewed GitHub Actions runner
release unpacked in `/opt/actions-runner`, runner OS dependencies and Git.
Build it elsewhere, verify the upstream runner archive checksum and stage
the immutable image in the dedicated rootless storage under the tag below.
For each slot, preload as its dedicated user with the same
`XDG_RUNTIME_DIR=/run/ade-ci-slot-N` and Podman `--cgroup-manager=cgroupfs`
used by the service. Provision the runtime directory with the slot's ownership
before preloading so the store records the matching runroot.
Set the image USER to an unprivileged user who owns the runner directory.
Include only tools needed by the migrated jobs. Container actions and services
require separate runtime support, so use the bridge for such jobs until proven.

Merge the following NixOS module into the staged configuration. Replace
the four UID/GID placeholders with unused host IDs after checking allocations.
UID 992 already belongs to `acme` and GID 992 to `sudo-secretspec` on
`vps-hub`. Check subordinate ranges independently. Each slot has a separate
rootless store, home and runtime directory. The two units are manually
started after admission.

```nix
{ lib, pkgs, ... }:
let
  slot1Uid = throw "Set an unused UID for ade-ci-slot-1";
  slot1Gid = throw "Set an unused GID for ade-ci-slot-1";
  slot2Uid = throw "Set an unused UID for ade-ci-slot-2";
  slot2Gid = throw "Set an unused GID for ade-ci-slot-2";
  allowGradleCache = false;
  podman = "${pkgs.podman}/bin/podman --cgroup-manager=cgroupfs";
  slotUser = name: uid: subId: {
    isSystemUser = true;
    inherit uid;
    group = name;
    home = "/var/lib/${name}";
    createHome = true;
    subUidRanges = [{ startUid = subId; count = 65536; }];
    subGidRanges = [{ startGid = subId; count = 65536; }];
  };
  slot = number:
    let name = "ade-ci-slot-${number}"; in {
      description = "Ephemeral private CI runner slot ${number}";
      after = [ "network-online.target" "nftables.service" ];
      wants = [ "network-online.target" ];
      requires = [ "nftables.service" ];
      path = [ "/run/wrappers" pkgs.passt ];
      serviceConfig = {
        User = name;
        Group = name;
        RuntimeDirectory = name;
        Environment = "XDG_RUNTIME_DIR=/run/${name}";
        LoadCredential = "runner.jit:/run/ade-ci-control/slot-${number}.jit";
        CPUQuota = "100%";
        MemoryMax = "1536M";
        MemorySwapMax = "0";
        TasksMax = 512;
        Restart = "no";
        RuntimeMaxSec = "40min";
        TimeoutStopSec = "30s";
        ExecStart = pkgs.writeShellScript name ''
          set -eu
          exec ${podman} run --rm --pull=never \
            --name ${name} --cgroups=disabled \
            --network=pasta --cap-drop=ALL --security-opt=no-new-privileges \
            --entrypoint=/bin/bash -i localhost/ade-actions-ubuntu-2404:validated \
            -ec 'cd /opt/actions-runner; IFS= read -r jit; exec ./run.sh --jitconfig "$jit"' \
            < "$CREDENTIALS_DIRECTORY/runner.jit"
        '';
        ExecStopPost = "-${podman} rm -f --ignore ${name}";
      };
    };
in {
  virtualisation.podman.enable = true;
  users.groups = {
    ade-ci-slot-1.gid = slot1Gid;
    ade-ci-slot-2.gid = slot2Gid;
  };
  users.users = {
    ade-ci-slot-1 = slotUser "ade-ci-slot-1" slot1Uid 240000;
    ade-ci-slot-2 = slotUser "ade-ci-slot-2" slot2Uid 305536;
  };
  systemd.services = {
    ade-ci-slot-1 = slot "1";
    ade-ci-slot-2 = slot "2";
  };
  networking.nftables = {
    enable = true;
    tables.ade_ci_egress = {
      family = "inet";
      content = ''
        chain output {
          type filter hook output priority filter; policy accept;
          meta skuid { ${toString slot1Uid}, ${toString slot2Uid} } jump runner
        }
        chain runner {
          ${lib.optionalString allowGradleCache "ip daddr 100.82.208.87 tcp dport 5071 accept"}
          oifname "lo" reject
          fib daddr type local reject
          ip daddr { 127.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16 } reject
          ip6 daddr { ::1, fd7a:115c:a1e0::/48, fe80::/10 } reject
        }
      '';
    };
  };
}
```

The systemd `path` option appends `/bin` to `/run/wrappers`, adding the
setuid `newuidmap` and `newgidmap` wrappers to PATH. Podman uses the system service's cgroup because `--cgroups=disabled`
prevents it from creating a separate container cgroup. Selecting the
`cgroupfs` manager avoids the user-systemd D-Bus and linger dependency.
Confirm the unit budget covers the runtime, container and `pasta` processes.
Verify that each slot's `pasta` socket uses its assigned host UID and that DNS
can resolve through an approved resolver outside the blocked destinations.
The review found that vps-hub uses the local stub at `127.0.0.53`. In the
pilot, verify Podman's `--dns` with an approved reachable resolver and test
the nftables rules alongside Podman and Tailscale.

An operator-controlled registration controller generates one fresh JIT config
per slot using the org `generate-jitconfig` endpoint with the group ID,
unique name, labels `self-hosted,linux,x64,ade-linux-x64,vps-hub`, and work
folder `_work`. Register `ade-linux-x64` only on owned Linux x64 overflow
slots. Keep it off ARM64 `bigmac` runners.
Supply the encoded value as a newline-terminated root-only file at the
`LoadCredential` path. Keep registration credentials on the controller.
Remove the input file after systemd copies it. Replenish only the two named
slots after they exit, with a fresh registration each time. Capture runner
diagnostics externally before the container disappears and check for stale
registrations or containers on recovery. Verify rootless user namespace
helpers, image permissions, cgroup inheritance and cleanup on a disposable
host before enabling any replenishment.

Publish no ports, mount no host sockets, home directories or caches, and
deny container access to host and tailnet services by default. Allow TCP 5071
only if a workflow explicitly needs an approved cache route. The optional
rule opens exactly `100.82.208.87:5071/tcp` for the two slot UIDs. It
precedes the local and tailnet rejects because the cache is on this host. Before pilot
approval, verify the runner cannot bind or interfere with 5071 and benchmark
the service under two representative jobs. Keep the systemd budget even when
using the cache.

## bigmac — disposable Ubuntu guests

Reserve one slot initially. Admission must cover the entire guest lifetime.
Use the existing local CI decision and memory admission via `bgrun` and keep
the controller command in the foreground until guest teardown. The same
org group applies, with a `bigmac` host label. Use actual runner architecture:
native Ubuntu arm64 matches `[self-hosted, linux, arm64, bigmac]`. An arm64
runner with Rosetta-backed amd64 tooling still advertises arm64. Keep jobs
requiring an x64 runner on vps-hub or Blacksmith until an x64 guest userspace
and runner pass the matching canary.

Tart path: prepare a clean, powered-off Ubuntu 24.04 arm64 base
`ade-ci-ubuntu2404` with the verified runner, SSH, and a dedicated
unprivileged guest user. Trust the clone's provisioned host key explicitly.
Keep the base free of runner registrations, host mounts and credentials.
Supply one newline-terminated JIT payload on standard input. The following
controller script is a template for an approved headless admission command
(`BG_OFFLOAD=0 ~/.local/bin/bgrun <controller-script>`).

```bash
#!/usr/bin/env bash
set -euo pipefail
: "${CI_GUEST_KNOWN_HOSTS:?Set the provisioned known-hosts file path}"
: "${CI_GUEST_SSH_KEY:?Set the dedicated SSH identity path}"
vm="ade-ci-$(uuidgen)"
owner="${PASEO_AGENT_ID:-local}-$$"
controller_pid=$$
cloned=no
heartbeat_pid=
ssh_pid=
lease() { ade-vm-reaper lease "$1" --backend tart --name "$vm" --owner "$owner"; }
cleanup() {
  if [[ -n "$heartbeat_pid" ]]; then kill "$heartbeat_pid" 2>/dev/null || true; fi
  if [[ -n "$ssh_pid" ]]; then kill "$ssh_pid" 2>/dev/null || true; fi
  if [[ "$cloned" == yes ]]; then
    tart stop "$vm" || true
    tart delete "$vm" || return 1
  fi
  for attempt in 1 2 3; do
    lease release && return 0
    [[ "$attempt" == 3 ]] || sleep 2
  done
  return 1
}
lease acquire
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
TART_NO_AUTO_PRUNE=1 tart clone ade-ci-ubuntu2404 "$vm"
cloned=yes
tart set "$vm" --cpu 2 --memory 3072
lease touch
(
  while sleep 60; do
    lease touch || { kill -TERM "$controller_pid"; exit 1; }
  done
) &
heartbeat_pid=$!
tart run --no-graphics "$vm" </dev/null &
ip=$(tart ip --wait 120 "$vm")
ssh_args=(
  -T -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes
  -o "UserKnownHostsFile=$CI_GUEST_KNOWN_HOSTS" -o GlobalKnownHostsFile=/dev/null
  -o HostKeyAlias=ade-ci-ubuntu2404 -o IdentitiesOnly=yes -i "$CI_GUEST_SSH_KEY"
  "ade-ci@$ip"
)
for attempt in {1..12}; do
  if ssh "${ssh_args[@]}" true </dev/null; then
    break
  fi
  if [[ "$attempt" == 12 ]]; then
    printf '%s\n' "SSH did not become ready for $vm at $ip" >&2
    exit 1
  fi
  sleep 2
done
exec 3<&0
ssh "${ssh_args[@]}" \
  'cd /opt/actions-runner && IFS= read -r jit && exec ./run.sh --jitconfig "$jit"' <&3 &
ssh_pid=$!
wait "$ssh_pid"
ssh_pid=
```

The Tart clone uses APFS copy-on-write. Use an ephemeral guest network and
provision the known-hosts entry `ade-ci-ubuntu2404` from the reviewed base
image's host key. Keep the dedicated SSH private key with the controller.
Remove any default image logins, disable password auth, and supply external
diagnostics and a controller timeout that runs cleanup. Confirm clone deletion
before admitting another slot.

For a lightweight Linux runner use Apple's `container run` with a disposable
Ubuntu 24.04 arm64 image, one-time JIT payload and no mounts or published
ports. Require approved egress and verify isolation from host and tailnet
services before registering the runner. Use the [Apple container
skill](../skills/apple-container/SKILL.md) for admission, lease and cleanup. If both
runtimes must coexist, start Apple `container` before Tart (`bridge100` then
`bridge101`). Starting Apple `container` with a Tart guest up can tear down
Tart's `bridge100`.

Keep CI off the shared Kiri daemon on `bigmac`. Host loopback relay is a
daemon-start setting, and restarting it mid-session can interrupt peers.
Keep permanent macOS runners deferred. If a private macOS job appears,
admit an on-demand Tart guest or opt in to capped WarpBuild for an eligible job.

## Personal private repositories

Blacksmith, WarpBuild and organization runner groups require an org. Transfer
an eligible private repository to `frdminc` after reviewing permissions,
integrations, protected branches and package ownership, then explicitly add
it to the selected group. If it stays in `djbclark/*`, register an ephemeral
runner using the repository-level JIT endpoint, omit the org group from
`runs-on` and use a separate repo-scoped registration and slot. The same
trusted-event and fork restrictions apply.

## Enforcement and cutover

1. **Pilot cloud capacity.** Verify app scope, eligible workflow permissions,
   runner labels and free balances. Confirm Groundbox runs on the selected
   private repos. Use Ubicloud standard labels only and verify the invoice credit.
   Coordinate Blacksmith availability with Skydive.
2. **Pilot owned overflow.** Verify approval and visibility settings and a
   representative workflow per host. Confirm ephemeral teardown, log
   retention, runner labels, resource limits and Gradle cache telemetry.
   Use path filters and workflow concurrency with `cancel-in-progress: true`
   to trim redundant runs. Preserve required-check behavior when adding
   filters with an always-running check or aggregator if needed.
3. **Enforce.** Provision Python with PyYAML through the approved CI
   environment, then require a review check running
   `bin/ade-ci-label-lint --private /path/to/private-checkout` for changes to
   workflow YAML. Use explicit workflow files for narrow reviews. The lint
   rejects GitHub-hosted Ubuntu, macOS and Windows label families, including
   `ubuntu-slim`, ARM and larger variants. It checks nested label lists and
   direct dotted or quoted-index matrix paths in literal axes and includes,
   plus literal defaults in `${{ vars.CI_RUNNER || '…' }}`. Review
   computed expressions, excluded matrix combinations, reusable workflow
   callers/callees and the actual GitHub runner-group settings separately.
   A same-line `# ade-ci-label-lint: allow-hosted <reason>` on a runner value
   or list header records a reviewed exception. Reserve `--allow-hosted`
   for an explicitly approved whole-scan override. Keep the check itself on
   an eligible private runner or run from an approved external review job.
4. **Dec 31 npm audit.** The Dec 26 review of `frdminc/paseo`
   `npm-release.yml` found `id-token: write` for OIDC and no reference to
   `paseo-api-2` or `paseo-3-api-key`. The operator should still inspect
   token expiry and usage directly at npmjs.com before Dec 31.
5. **Jan 1 review.** Recheck the GitHub allowance reset and actual
   provider usage with Skydive. Keep GitHub's metered cap at $0, review the
   75/90/100% alerts and verify they track the usable allowance. Compare
   each cloud provider's consumption against its free allowance. When a host
   fails its canary, pause its slots and use the next eligible free option or
   block.
