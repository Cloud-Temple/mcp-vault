# 🔐 MCP Vault

> A secret vault for AI agents, built on OpenBao and exposed through the Model Context Protocol (MCP).

> 🇫🇷 [Version française](README.md)

Standalone PostgreSQL: [installation, four deployment paths and safe return](docs/standalone-postgres.en.md).

MCP Vault centralizes the secrets, access policies, and temporary credentials required by AI agents. It embeds [OpenBao](https://openbao.org/) for encryption and storage, adds an authenticated and policy-controlled MCP API, and provides an administration console and CLI.

**Version**: 0.40.0 · **License**: [Apache-2.0](LICENSE)

The image includes OpenBao 2.6.6 on Linux amd64 and arm64. Entity and group
aliases are case-sensitive by default on newly created authentication mounts.
Check the spelling against your identity provider before enabling a new mount.

The WAF ships with Caddy 2.11.9, Coraza 3.8.1 and OWASP CRS 4.25.2 LTS. To upgrade an existing installation, rebuild and recreate both services with `docker compose up -d --build mcp-vault waf`.

> [!IMPORTANT]
> MCP Vault is a security component intended for controlled environments. Read the [security model](#security-model) and [security audit](DESIGN/mcp-vault/SECURITY_AUDIT.md) before using it in production.

## Administration console

| Dashboard | Vaults and secrets | Audit and alerts |
| :---: | :---: | :---: |
| ![MCP Vault dashboard](screenshoots/screen1.png) | ![Vault and secret management](screenshoots/screen2.png) | ![Audit and alerts](screenshoots/screen3.png) |

## Features

- Isolated vaults and versioned secrets using OpenBao KV v2.
- Bearer authentication required by default, with policies by tool, vault, and path.
- Optional Mission JWT mode with token validation, local bindings, and fail-closed rejection.
- Temporary access through single-use wrapping, SSH certificates, and an internal PKI.
- Personal vaults and a [desktop application](client/README.md): each person has a vault that the server cannot read (0.40.0, PostgreSQL profile, optional). Setup and limits: [docs/coffres-personnels.md](docs/coffres-personnels.md) (French). The cryptography has not been reviewed by a cryptographer yet, and packages are unsigned.
- Web console, CLI, and JSONL audit log.
- Caddy/Coraza WAF included in the Docker Compose deployment.
- Local persistence with synchronization to S3-compatible storage.

## Architecture

```text
MCP client / CLI / browser
              │
              ▼
       Caddy + Coraza WAF
              │
              ▼
     MCP Vault (ASGI / MCP)
       │       │        │
       │       │        └── Authentication, policies, and audit
       │       └─────────── Administration console
       └─────────────────── Embedded OpenBao (KV, SSH, PKI)
                                  │
                                  ├── Local Docker volume
                                  └── S3 synchronization
```

The application container is not published directly by the Docker Compose configuration: traffic goes through the WAF. See [ARCHITECTURE.md](DESIGN/mcp-vault/ARCHITECTURE.md) for the complete architecture and operating contracts.

## Quick start

### Requirements

- Docker with the Compose plugin;
- S3-compatible storage;
- a generated administration bootstrap key stored as a secret.

### Installation

```bash
git clone https://github.com/Cloud-Temple/mcp-vault.git
cd mcp-vault
cp .env.example .env
```

Before starting the service, set at least the following values in `.env`:

- `ADMIN_BOOTSTRAP_KEY` to a strong random value meeting the requirements documented in `.env.example`;
- `S3_ENDPOINT_URL`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `S3_BUCKET_NAME`, and `S3_REGION_NAME`;
- the allowed host names when exposing the service through your own domain.

Never commit the `.env` file.

```bash
docker compose up -d --build

# Process liveness
curl -fsS http://localhost:8085/healthz

# Vault availability and readiness
curl -fsS http://localhost:8085/health
curl -fsS http://localhost:8085/ready
```

Default entry points:

| Interface | URL | Protection |
| --- | --- | --- |
| MCP Streamable HTTP | `http://localhost:8085/mcp` | Bearer required |
| Console | `http://localhost:8085/admin` | Authenticated administration API |
| Health | `/healthz`, `/health`, `/ready` | Public responses without sensitive details |

The CLI and its local Python prerequisites are documented in
[scripts/README.md](scripts/README.md).

## MCP tools

For a create-only deposit, call `secret_write` with `create_only: true`. OpenBao applies CAS 0. A path with existing KV metadata, including a soft-deleted secret, returns `status: "conflict"` without a new version. Check that `tools/list` reports `create_only` in the input schema before submitting any data. Stop if the option is missing. The JSON request body limit on `/mcp` is 64 KiB.

The current version exposes **41 MCP tools**. The [canonical catalog](src/mcp_vault/tool_catalog.py) is checked automatically against the tools registered by the server.

| Domain | Count | Main capabilities |
| --- | ---: | --- |
| System | 2 | Service information and health |
| Vaults | 6 | Creation, inventory, metadata, and deletion |
| Secrets | 6 | Write, read, list, delete, types, and generation |
| JIT wrapping | 5 | Single-use delivery, consumption, status, and revocation |
| SSH | 7 | SSH CA, roles, signing, and temporary operator access |
| Policies | 4 | Create, read, list, and delete |
| Tokens | 1 | Token lifecycle |
| PKI | 9 | CA, roles, issuance, CSR signing, inventory, revocation, and rotation |
| Audit | 1 | Filtered audit log access |

> [!CAUTION]
> `secret_wrap_lookup` is not a read-only lookup: this compensation can **revoke** matching wraps, while some states may remain unrevoked or indeterminate. Use `secret_wrap_status` to inspect state without revoking a wrap.

## Security model

- Secrets at rest are encrypted by the OpenBao cryptographic barrier.
- Unseal material is encrypted with AES-256-GCM before being stored in S3; the bootstrap key remains separate.
- The default `bearer` mode requires a valid token. Mission JWT and dual-stack modes are available to integrations that enforce their complete contracts.
- Policies restrict accessible tools, vaults, and paths. Vault creation and updates, SSH CA setup, and SSH signing enforce write permission from the first matching vault rule.
- Policy, Mission binding, and wrap stores reject decisions based on stale snapshots when S3 can no longer refresh them. Documented exception: the Token Store may keep authenticating its stale bearer cache, while `/health` and `/ready` report the instance as unavailable.
- The WAF filters HTTP input but does not replace network segmentation or infrastructure secret management.
- Since 0.24.0, MCP calls to `/mcp` in its exact form no longer go through the WAF's OWASP rules: their arguments are opaque data (secrets, CSRs, certificates) that these rules rejected at random. Path variants (`//mcp`, `/MCP`…) are still filtered. `/mcp` stays capped at 64 KiB and rate limited; in `bearer` mode, authentication happens before any body is read. Every other surface (console, admin API, PKI, health) is still filtered. A WAF 403 refusal carries the `X-MCP-Vault-Block: waf` header; a size refusal (413) does not.

### Important limitations

- **Single-instance deployment**: OpenBao is embedded and S3 synchronization is last-write-wins. MCP Vault is not an active-active cluster and must not be horizontally replicated as-is.
- **Asynchronous durability**: the local volume is the active copy; S3 provides restoration and synchronization. An abrupt shutdown can leave the latest remote copy behind.
- **Local audit**: the JSONL log lives on a local volume. It is not synchronized to S3, immutable, or WORM, and rotation keeps only about 300 MiB. Export it to your logging system when those properties or a retention period are required.
- **One S3 bucket per instance**: unseal keys have a fixed path there. A new instance refuses to start on another instance's bucket.
- **S3 trust boundary**: grant write access to metadata objects only to operator identities authorized to administer the vault.
- **PKI**: on initial setup, OpenBao generates and stores the root in the vault, including in production mode.
- **Wrapping**: the TTL limits the delivery envelope, not the lifetime of the external credential it contains.
- **Memory and responses**: an authorized secret necessarily exists in plaintext in process memory and in the response sent to the authorized client.
- **Bootstrap key**: when presented to the service, it grants full administration access; its compromise is already a major incident. Combined with an S3 compromise, it also defeats the protection of persisted data and unseal material.

Read the [security audit](DESIGN/mcp-vault/SECURITY_AUDIT.md) for residual risks and mitigations.

## Configuration

The [`.env.example`](.env.example) file is the exhaustive, tested reference. Its main groups are:

| Group | Purpose |
| --- | --- |
| Bootstrap | Unseal material protection and initial administration |
| S3 | Persistence, restoration, and authorization stores |
| Network and WAF | Public port, allowed hosts, TLS, and HTTP filtering |
| Authentication | Opaque bearer, Mission JWT, or dual-stack transition |
| OpenBao | Embedded process, local storage, and lifecycle |
| SSH / PKI / wrapping | Temporary access and certificate authorities |
| Audit and retention | Logging and purging of revoked or expired objects |

Sensitive values must be injected at deployment time, never baked into an image or committed to Git.

The ACME proxy also supports native role-scoped client endpoints. Network
publication, EAB admission and role restrictions remain operator configuration:
see the [PKI contract](DESIGN/mcp-vault/TECHNICAL.md#311b-vaultpki_capy--pki-certificate-authority-v051).

For a PKI dedicated to signing CSRs, `pki setup --prod --no-acme` disables ACME.
`pki_sign_csr` signs a CSR without ever seeing the private key, under a role
restricted to a single DNS name below `PKI_CSR_DOMAIN` (disabled while that
variable is empty). Root and intermediate lifetimes are set at setup and
rotation (`root_ttl`, `int_ttl`); a certificate shorter than requested is
refused instead of being silently truncated.

One authority can sign for several domains:
`PKI_CSR_DOMAIN=lan.example.com,prod.example.com`. A policy only signs for the
first one, unless its `pki_rules` name others, usage by usage
(`policy create … --pki-rules '[{"domain":"prod.example.com","usages":["server"]}]'`).
Full rules and nested domains: see the
[PKI contract](DESIGN/mcp-vault/TECHNICAL.md#311b-vaultpki_capy--pki-certificate-authority-v051).

CSR signing and PKI administration are available on every surface: MCP tool
`pki_sign_csr`, CLI (`pki sign-csr FILE --cert-out … --chain-out …`,
`pki status`), admin API (`POST /admin/api/pki/sign-csr`, admins only) and the
console. `pki status` and the console show the next CRL update. In the console,
"Replay the configuration" does what `pki setup` does on an existing PKI:
authorities and issued certificates are kept, while the ACME configuration,
publication URLs and CRL settings are rewritten (a confirmation screen says so).

Since 0.30.0, `pki_sign_csr` also signs **client** and **peer** certificates
for mutual TLS (etcd, for example): `usage` option (`server` by default,
`client`, `peer`; CLI `--usage`). CSR checks are unchanged. For `client` and
`peer`, the policy must name `pki_sign_csr:client` or `pki_sign_csr:peer`
explicitly, in addition to `pki_sign_csr`: an existing token does not gain
this right by itself. The response states the usage applied; an older server
ignores it, and both the CLI and the console detect that.

### Optional native operator TLS listener

The canonical HTTP listener `127.0.0.1:8200` remains unchanged. Set all three
`OPENBAO_OPERATOR_TLS_ADDRESS`, `OPENBAO_OPERATOR_TLS_CERT_FILE` and
`OPENBAO_OPERATOR_TLS_KEY_FILE` to enable an additional native OpenBao listener;
all default to empty. Use an explicit RFC1918 IPv4 address and port, keep
`OPENBAO_ADDR` at `http://127.0.0.1:8200`, and attach that interface before Bao
starts. TLS 1.2 minimum is fixed. Do not publish a host port or WAF route.

Place a matching PEM certificate and unencrypted key outside the backend in a
private 0700 directory owned by the server UID. Files must have the same owner,
the key must be 0400/0600, and the certificate must not be group/other writable;
symlinks are rejected. Server startup checks these files; loading Settings alone
does not. Native Bao policies are distinct from MCP permissions. Only authorized
operator actors may join this network; clients verify CA and hostname.

Use an initialized vault or trust every operator network member before Source
initialization: `sys/init` is unauthenticated during bootstrap. Older images may
silently ignore the new environment variables. Reusing an already reachable Bao
does not regenerate its configuration, so TLS may be absent: clients must fail
closed without an HTTP fallback. No MCP tool enables the listener.

## Development and tests

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest -q
```

Some integration suites require Docker, S3, and a running server. The [test guide](tests/README.md) documents the available levels, requirements, and targeted commands; the [E2E catalog](tests/TEST_CATALOG.md) describes the covered scenarios.

## Documentation

| Document | Contents |
| --- | --- |
| [Architecture](DESIGN/mcp-vault/ARCHITECTURE.md) | Architecture, persistence, security, and detailed contracts |
| [Technical documentation](DESIGN/mcp-vault/TECHNICAL.md) | Modules, dependencies, deployment, and maintenance |
| [Security audit](DESIGN/mcp-vault/SECURITY_AUDIT.md) | Consolidated findings, fixes, and residual risks |
| [CLI guide](scripts/README.md) | Administration and operations commands |
| [Test guide](tests/README.md) | Local, live, and Docker test execution |
| [Changelog](CHANGELOG.md) | Version history |

## License

MCP Vault is distributed under the [Apache License 2.0](LICENSE).
