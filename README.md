# Cloudflare Zero Trust Gateway AdBlock Sync

A Go tool that fetches DNS/IP blocklists, deduplicates and rank-filters them against a cached top-million relevance dataset, chunks them into Cloudflare Zero Trust Gateway lists (staying within the 300-list / 300,000-entry quota), and reconciles Gateway firewall rules automatically via GitHub Actions.

## Architecture

| File | Responsibility |
| :--- | :--- |
| `main.go` | CLI flags, startup orchestration, fail-fast guards, capacity shedding, and summary reporting |
| `config.go` | TOML config loading, email validation, scrub-target/protected-rule matching |
| `cloudflare.go` | Cloudflare API client with write pacing, global `429` backoff, HTTP-date `Retry-After`, and safe `POST` retry rules |
| `domains.go` | Domain/IP parsing, IDNA validation, TLD validation, and strict rejected-entry extraction |
| `relevance.go` | `RELCAC03` binary cache, 16-bit radix prefix index, and CSV/CrUX rank parsing |
| `feeds.go` | Streaming HTTP fetcher with per-attempt retry isolation and spam-TLD parsing |
| `policy.go` | Cross-policy deduplication, priority-aware rank trimming, `xxh3` hash bucketing, and expression compilation |
| `sync.go` | Chunk assignment, dirty list pool, rule precedence management, orphan cleanup, and GitHub Step Summary |

## Configuration

All sources, policies, quotas, and standalone Gateway rule toggles live in [`config.toml`](config.toml).

- **Relevance filtering:** Bulk feeds default to `relevance = true`. Small, security-critical, non-trimmable feeds explicitly set `relevance = false` so long-tail domains are preserved.
- **Spam TLD ordering:** `[policies.spamtld]` runs at priority `95` (below other managed block policies). The synthesized `Allow: Spam Exceptions` rule is placed immediately above it (`priority = 94` on creation, and verified/relocated across all rule precedences on every sync) so spam-TLD allow exceptions do not bypass `Malware Block` or other policies.
- **Cross-policy dedup & trimming:** Disabled policies never claim domains during dedup, scoped trimmable policies never deduplicate against lower-priority global trimmable policies, and capacity shedding (`shedTiers`) runs before trimming below `coreRankProtectionCap` (`10,000`).

## CLI Usage

```bash
go build -o cf-gateway-sync .
./cf-gateway-sync [--config config.toml] [--force-refresh-relevance] [--strict]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--config` | `config.toml` | Path to the TOML configuration file |
| `--force-refresh-relevance` | `false` | Rebuild the local relevance dataset cache unconditionally |
| `--strict` | `false` | Exit non-zero if any upstream feed fails |

## Setup

### Cloudflare

1. Create a Cloudflare Zero Trust account (free tier works).
2. Create an API token with **Account → Zero Trust** edit permissions.
3. Copy your **Account ID** from the Cloudflare dashboard.

### GitHub Actions

The workflow in [`.github/workflows/main.yml`](.github/workflows/main.yml) runs **every 4 hours** (`0 */4 * * *`) or on manual `workflow_dispatch` with `permissions: contents: read` (write permissions are not required).

Configure these repository secrets:

| Secret | Required | Description |
| :--- | :---: | :--- |
| `API_TOKEN` | Yes | Cloudflare API token |
| `ACCOUNT_ID` | Yes | Cloudflare Account ID |
| `SECONDARY_EMAIL` | If using `restrict_users` | Identity email excluded from `restrict_users = true` policies |
| `TERTIARY_EMAIL` | No | Additional identity email excluded from `restrict_users = true` policies |
| `EXCLUDED_EMAILS` | No | Comma-separated list of additional excluded identity emails |

> **Note:** If any policy sets `restrict_users = true` and none of `SECONDARY_EMAIL`, `TERTIARY_EMAIL`, or `EXCLUDED_EMAILS` are configured, the sync fails fast instead of silently applying the policy globally.

### Generating `go.sum` Locally

After pulling changes in an environment with access to `proxy.golang.org` / `sum.golang.org`, run once and commit the populated `go.sum`:

```bash
go mod tidy
git add go.sum
```

Until `go.sum` is populated, CI automatically runs `go mod tidy` when `go.sum` is empty, then runs `go vet ./...`, `go test -race ./...`, and `go build`.
