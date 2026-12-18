### Changed

- Added Kubernetes routing to the `vm-and-containers` and `kiri` skills: Kiri's built-in k3s (`kiri k8s`) is the machine's only
  Kubernetes (no separate k3s, kind, minikube or k3d install), kind is for CI only, a Tart guest runs multi-node experiments,
  and the skills cover the shared-cluster peer check, ServiceLB ports versus Caddy `80`/`443`, the outward-exposure approval
  gate, and the missing `kubectl` (#1298)
- Stated in the `kiri` and `vm-and-containers` skills that Kiri runs Docker containers through the Docker Engine API and any
  OCI image, while the podman CLI does not drive Kiri (bare `podman` stays the remote Hyades connection) (#1298)
