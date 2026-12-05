# labguard

[![CI](https://github.com/zcolter/labguard/actions/workflows/ci.yml/badge.svg)](https://github.com/zcolter/labguard/actions/workflows/ci.yml)

Lints docker-compose files for the stuff that tends to creep into a homelab: docker.sock mounts, privileged containers, passwords in `environment:`, ports open on every interface, `:latest` everywhere.

I wanted something I could run in CI on my own homelab repo, and a place to set up a release pipeline the way I'd want one at work.

```
$ labguard scan examples/homelab
HIGH    LG001  examples/homelab/docker-compose.yml:8   portainer  mounts /var/run/docker.sock (root on the host)
HIGH    LG002  examples/homelab/docker-compose.yml:14  plex       privileged: true
HIGH    LG009  examples/homelab/docker-compose.yml:16  plex       mounts host path /
MEDIUM  LG006  examples/homelab/docker-compose.yml:23  grafana    GF_SECURITY_ADMIN_PASSWORD is hardcoded
MEDIUM  LG007  examples/homelab/docker-compose.yml:28  pihole     port "53:53/udp" bound to all interfaces
...
```

## Install

```
go install github.com/zcolter/labguard/cmd/labguard@latest
```

or `docker run --rm -v "$PWD:/work:ro" ghcr.io/zcolter/labguard:1 scan`

## Usage

```
labguard scan [--format text|json|sarif|markdown] [--fail-on low|medium|high|none] [path ...]
labguard rules
```

Exits 1 if anything at or above `--fail-on` (default medium) is found.

To skip a rule for one service:

```yaml
  node-exporter:
    pid: host
    x-labguard-ignore: [LG004]
```

`labguard rules` lists the checks. `examples/homelab` is a bad stack, `examples/hardened` is the fixed version.

### As a GitHub Action

```yaml
- uses: zcolter/labguard@v1
  with:
    path: .
    fail-on: medium
```

Needs `security-events: write` if you want results in code scanning.

## CI / releases

- PRs: golangci-lint (incl. gosec), tests on linux/mac/windows, govulncheck, CodeQL, Trivy on the image and Dockerfile, and a self-scan that fails if any rule stops firing on `examples/homelab`.
- Tags: goreleaser builds the binaries with SBOMs, the image goes to GHCR (distroless, nonroot, multi-arch), and both are signed with cosign keyless and get SLSA provenance.
- Actions are pinned to SHAs, workflow tokens are read-only unless a job needs more, and Dependabot keeps all of it updated.

Verify a release:

```
cosign verify ghcr.io/zcolter/labguard:1 \
  --certificate-identity-regexp '^https://github.com/zcolter/labguard/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify labguard_*_linux_amd64.tar.gz --repo zcolter/labguard
```

## TODO

- `--exclude` paths
- user-defined rules
- check whether services sit behind an auth proxy
