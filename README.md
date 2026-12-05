# labguard

[![CI](https://github.com/zcolter/labguard/actions/workflows/ci.yml/badge.svg)](https://github.com/zcolter/labguard/actions/workflows/ci.yml)
[![CodeQL](https://github.com/zcolter/labguard/actions/workflows/codeql.yml/badge.svg)](https://github.com/zcolter/labguard/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/zcolter/labguard/badge)](https://scorecard.dev/viewer/?uri=github.com/zcolter/labguard)

A security linter for homelab `docker-compose` files, built around a hardened CI/CD and software supply chain pipeline.

Homelab stacks tend to pick up dangerous defaults: Portainer with the Docker socket, Plex with `privileged: true`, admin passwords pasted into `environment:`, and every port bound to `0.0.0.0`. labguard catches these in a PR before they reach the box.

```text
$ labguard scan examples/homelab
HIGH    LG001  examples/homelab/docker-compose.yml:8   portainer  mounts /var/run/docker.sock, which is root-equivalent access to the host
HIGH    LG002  examples/homelab/docker-compose.yml:14  plex       runs with privileged: true (all capabilities, all devices)
HIGH    LG009  examples/homelab/docker-compose.yml:16  plex       mounts host path /
MEDIUM  LG006  examples/homelab/docker-compose.yml:23  grafana    GF_SECURITY_ADMIN_PASSWORD is set to a literal value
MEDIUM  LG007  examples/homelab/docker-compose.yml:28  pihole     port "53:53/udp" is reachable from every interface
LOW     LG008  examples/homelab/docker-compose.yml:12  plex       image "plexinc/pms-docker:latest" is not pinned to a version
...
19 finding(s)
```

## Pipeline

```mermaid
flowchart LR
  PR[Pull request] --> L[golangci-lint<br/>+ gosec]
  PR --> T[go test -race<br/>linux / mac / windows]
  PR --> V[govulncheck]
  PR --> S[Self-scan<br/>detection regression tests]
  PR --> C[Container build<br/>Trivy image + Dockerfile scan]
  PR --> Q[CodeQL<br/>security-extended]
  PR --> D[Dependency review]
  Tag[git tag v*] --> G[GoReleaser<br/>6 platform binaries]
  G --> SB[Syft SBOMs]
  G --> SG[cosign keyless sign]
  G --> P1[SLSA build provenance]
  Tag --> I[Multi-arch distroless image<br/>→ GHCR]
  I --> TI[Trivy scan by digest]
  TI --> SI[cosign sign + attest]
```

| Control | Where |
|---|---|
| All third-party actions pinned to commit SHAs | every workflow |
| Least-privilege `GITHUB_TOKEN` (`contents: read` default, per-job escalation) | every workflow |
| No script injection: action inputs pass through `env:`, never `${{ }}` in `run:` | `action.yml` |
| `persist-credentials: false` on checkout | every workflow |
| SAST: gosec (via golangci-lint) + CodeQL `security-extended` | `ci.yml`, `codeql.yml` |
| SCA: govulncheck (reachability-aware) + dependency review | `ci.yml` |
| Container: distroless, nonroot, base images pinned by digest, Trivy gate on HIGH/CRITICAL | `Dockerfile`, `ci.yml` |
| Detection regression tests: every rule must fire on the insecure fixture | `ci.yml` (self-scan) |
| SBOM: SPDX per release archive (Syft) + BuildKit SBOM on the image | `release.yml` |
| Signing: Sigstore keyless (GitHub OIDC), no long-lived keys | `release.yml` |
| Provenance: SLSA build provenance attestations | `release.yml` |
| Automated updates: Dependabot for Go modules, actions and base images | `dependabot.yml` |
| Posture: OpenSSF Scorecard weekly | `scorecard.yml` |

## Rules

| ID | Severity | Check |
|---|---|---|
| LG001 | HIGH | Docker socket mounted |
| LG002 | HIGH | `privileged: true` |
| LG003 | MEDIUM | `network_mode: host` |
| LG004 | HIGH | `pid: host` / `ipc: host` |
| LG005 | HIGH | Dangerous `cap_add` (`SYS_ADMIN`, `NET_ADMIN`, `ALL`, ...) |
| LG006 | MEDIUM | Literal secret in `environment:` (`*PASSWORD*`, `*TOKEN*`, `*API_KEY*`, ...) |
| LG007 | MEDIUM | Port published on all interfaces |
| LG008 | LOW | Image not pinned (`:latest` or no tag) |
| LG009 | HIGH | Sensitive host path mounted (`/`, `/etc`, `/proc`, `/var/lib/docker`, ...) |
| LG010 | HIGH | seccomp/AppArmor/SELinux disabled |
| LG011 | LOW | `no-new-privileges` not set |

To suppress a rule for a single service, use a compose extension field:

```yaml
services:
  node-exporter:
    pid: host
    x-labguard-ignore: [LG004]
```

`examples/homelab` is a deliberately insecure stack. `examples/hardened` is the same stack fixed: socket proxy, loopback-bound ports, `${VAR}` secrets and digest-pinned images.

## Usage

```sh
go install github.com/zcolter/labguard/cmd/labguard@latest

labguard scan ~/homelab                       # walks for compose*.yml / docker-compose*.yml
labguard scan --fail-on high .                # only fail on HIGH
labguard scan --format sarif --output r.sarif # json | sarif | markdown | text
labguard rules
```

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` usage or parse error.

### Docker

```sh
docker run --rm -v "$PWD:/work:ro" ghcr.io/zcolter/labguard:1 scan
```

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write
jobs:
  labguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: zcolter/labguard@v1
        with:
          path: .
          fail-on: medium
```

Findings show up in the repo's **Security → Code scanning** tab and in the job summary.

## Verifying a release

```sh
# binaries: checksum signature + provenance
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/zcolter/labguard/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify labguard_*_linux_amd64.tar.gz --repo zcolter/labguard

# container image
cosign verify ghcr.io/zcolter/labguard:1 \
  --certificate-identity-regexp '^https://github.com/zcolter/labguard/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Development

```sh
make ci       # lint + test + govulncheck + self-scan
make docker
```

## License

MIT
