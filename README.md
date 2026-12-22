# Wiz Technical Exercise (Outpost) on Azure

A two-tier to-do app on Azure. Tasky runs on AKS and stores its data in MongoDB on a virtual machine. The exercise asks for deliberate weaknesses first and an Outpost remediation phase after them. `main` holds the remediated state.

## How it fits together

1. A browser reaches the Azure load balancer over HTTPS. Traefik terminates TLS and forwards to Tasky, which runs on its own node pool.
2. Tasky signs in to MongoDB over the private network. Only the cluster's node subnet can connect.
3. The VM uploads a daily backup to private Blob Storage through a private endpoint. The storage account uses a customer-managed key in Key Vault.
4. A reader pod lists and reads the backups from inside the cluster.

[docs/architecture-review.md](docs/architecture-review.md) covers the data flow, trust boundaries and further hardening.

## Remediation

| Area | State on `main` |
|---|---|
| Backups | Public access disabled, customer-managed key, separate write-only and read-only roles on the container |
| Kubernetes API | Reachable from one home address and the virtual network |
| Web app | No cluster-admin binding and no mounted API token |
| Database VM | No public IP, SSH disabled, access through Azure Run Command |
| Kept from the baseline | Ubuntu 20.04 and MongoDB 6.0. An upgrade comes after a tested restore. |

[docs/outpost-runbook.md](docs/outpost-runbook.md) has the run order, the evidence for each step and the recovery notes.

## Pipelines

Changes reach `main` through a pull request with a code-owner review and four required checks: secret scan, Terraform checks, infrastructure scan and image scan. Deployments wait for approval on a protected environment. GitHub signs in to Azure with OIDC.

| Workflow | What it does |
|---|---|
| [CI](.github/workflows/ci.yml) | The four required checks |
| [Pipeline 1 - Azure infrastructure](.github/workflows/pipeline1-infra.yml) | Terraform plan, Checkov scan of the plan, plan gate, then apply of the same saved plan |
| [Pipeline 1 cluster setup](.github/workflows/pipeline1-cluster-setup.yml) | Platform manifests, Traefik, cluster-admin removal and the backup reader |
| [Pipeline 1 - commission MongoDB](.github/workflows/pipeline1-commission.yml) | Database users and the first backup |
| [Pipeline 1 - Outpost VM and evidence](.github/workflows/pipeline1-outpost.yml) | VM mitigations and the ten-control report |
| [Pipeline 2 release](.github/workflows/pipeline2-release.yml) | Build, scan and push the image, deploy it by digest, verify the running pods |
| [Panel demo](.github/workflows/panel-demo.yml) | Triggers the binding alert and proves a privileged pod is denied |

One person owns both the author and approver accounts, so approvals here are not independent.

## Layout

| Path | Contents |
|---|---|
| [`infra/`](infra) | Terraform, VM scripts and pipeline gates |
| [`k8s/`](k8s) | Workload, platform and Traefik manifests |
| [`ops/release/`](ops/release) | Release, rollout and verification scripts |
| [`policy/`](policy) | Scanner configuration and documented exceptions |
| [`tasky/`](tasky) | The Go web app, with security fixes and tests |
| [`tests/`](tests) | Browser and smoke tests |
