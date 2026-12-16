# portcullis

[![CI](https://github.com/zcolter/portcullis/actions/workflows/ci.yml/badge.svg)](https://github.com/zcolter/portcullis/actions/workflows/ci.yml)

Lints docker-compose files for the stuff that tends to creep into a homelab: docker.sock mounts, privileged containers, passwords in `environment:`, ports open on every interface, `:latest` everywhere.

Mostly an excuse to build a release pipeline the way I'd want one at work, around a tool that's actually useful for self-hosters.

```
$ portcullis scan examples/homelab
HIGH    PC001  examples/homelab/docker-compose.yml:8   portainer  mounts /var/run/docker.sock (root on the host)
HIGH    PC002  examples/homelab/docker-compose.yml:14  plex       privileged: true
HIGH    PC009  examples/homelab/docker-compose.yml:16  plex       mounts host path /
MEDIUM  PC006  examples/homelab/docker-compose.yml:23  grafana    GF_SECURITY_ADMIN_PASSWORD is hardcoded
MEDIUM  PC007  examples/homelab/docker-compose.yml:28  pihole     port "53:53/udp" bound to all interfaces
...
```

## Install

```
go install github.com/zcolter/portcullis/cmd/portcullis@latest
```

or `docker run --rm -v "$PWD:/work:ro" ghcr.io/zcolter/portcullis:1 scan`

## Usage

```
portcullis scan [--format text|json|sarif|markdown] [--fail-on low|medium|high|none] [--exclude glob ...] [path ...]
portcullis rules [--format json] [ID ...]
portcullis help [command]
```

Exits 1 if anything at or above `--fail-on` (default medium) is found.

`--exclude` skips paths (relative to the directory you're scanning, `**` works). Repeat it for more than one. Files you name directly still get scanned.

```
portcullis scan --exclude "examples/**" --exclude "**/*.override.yml" .
```

`--skip PC008,PC011` turns rules off for the whole scan. `--only PC001,PC002` runs just those. A typo in a rule ID is an error, not a silent no-op.

To skip a rule for one service:

```yaml
  node-exporter:
    pid: host
    x-portcullis-ignore: [PC004]
```

`portcullis rules` lists the checks, and `portcullis rules PC007` explains one and how to fix it. `examples/homelab` is a bad stack, `examples/hardened` is the fixed version.

### As a GitHub Action

```yaml
- uses: zcolter/portcullis@v1
  with:
    path: .
    fail-on: medium
    exclude: |
      examples/**
    skip: PC011
```

Needs `security-events: write` if you want results in code scanning.

## CI / releases

- PRs: golangci-lint (incl. gosec), tests on linux/mac/windows, govulncheck, CodeQL, Trivy on the image and Dockerfile, and a self-scan that fails if any rule stops firing on `examples/homelab`.
- Tags: goreleaser builds the binaries with SBOMs, the image goes to GHCR (distroless, nonroot, multi-arch), and both are signed with cosign keyless and get SLSA provenance.
- Actions are pinned to SHAs, workflow tokens are read-only unless a job needs more, and Dependabot keeps all of it updated.
- Branch protection for `main` is in `.github/rulesets/main.json`: PRs only, all CI checks required, no force-push.

Verify a release:

```
cosign verify ghcr.io/zcolter/portcullis:1 \
  --certificate-identity-regexp '^https://github.com/zcolter/portcullis/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify portcullis_*_linux_amd64.tar.gz --repo zcolter/portcullis
```

## TODO

See [issues](https://github.com/zcolter/portcullis/issues).
