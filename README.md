# Privo

The team gateway to AI work and the MCP world: one endpoint per organisation in
front of every MCP server, with policies, human approvals, encrypted
credentials and a tamper-evident audit trail.

Your team's AI clients (Claude Code, Cursor, VS Code, Codex and others) connect
to one address, `https://<privo>/mcp`. Behind it, Privo aggregates remote and
local MCP servers, pins tool definitions before they reach clients, scopes
access per team and toolset, runs each call with a shared or per-person
credential, applies policy rules and human approvals, and logs every call and
admin change. It ships as one static Go binary with an embedded admin site.

Status: before 1.0. Architecture is settled in [`docs/adr/`](docs/adr/);
progress per feature is in [`docs/todo.md`](docs/todo.md).

## Quick start

From source (needs Go 1.27+, no Node needed):

```sh
make build                                                    # bin/privo
openssl rand -base64 32 > master.key && chmod 600 master.key  # back this key up
PRIVO_MASTER_KEY_FILE=master.key PRIVO_DATA_DIR=./data bin/privo serve

# In another terminal:
curl localhost:8080/livez
```

Or with Docker (`localhost:8080`, no Go needed):

```sh
make image
# 0700 dir protects the key; 0644 lets the container's nonroot user (65532) read it
mkdir -m 700 secrets && openssl rand -base64 32 > secrets/master.key && chmod 644 secrets/master.key
docker run -d --name privo -p 127.0.0.1:8080:8080 \
  -v privo_data:/data -v "$PWD/secrets/master.key:/run/secrets/master_key:ro" \
  -e PRIVO_PUBLIC_URL=http://localhost:8080 \
  -e PRIVO_MASTER_KEY_FILE=/run/secrets/master_key \
  privo:$(tr -d '[:space:]' < internal/buildinfo/VERSION)
curl localhost:8080/livez
```

Next: create your first token or browser sign-in in
[Build and run](docs/site/installation/build-and-run.md#your-first-sign-in-or-token),
or follow the full team setup in
[First setup and sign-in](docs/site/getting-started/first-setup.md) and
[Your first server and AI client](docs/site/getting-started/first-call.md).

## Architecture

One process, `privo serve`, serves the MCP endpoint, the admin API and the
admin site. Each box below is a package under [`internal/`](internal/).

```mermaid
flowchart LR
    ai["AI clients<br/>Claude Code, Cursor, VS Code, Codex"]
    people["People in a browser<br/>admins, approvers, members"]

    subgraph privo["privo serve: one static Go binary per organisation"]
        subgraph entry["Entry points"]
            gateway["gateway<br/>/mcp"]
            oauthserver["oauthserver<br/>/oauth/*, optional"]
            web["web<br/>/admin, /auth, /connect<br/>embedded Preact app"]
            control["control<br/>/api/v1 admin API"]
        end
        subgraph decide["Decisions"]
            auth["auth, token, limit<br/>who is calling, how often"]
            policy["policy<br/>allow, ask or deny"]
            approval["approval<br/>held calls, single use"]
        end
        subgraph conns["Upstream connections"]
            upstream["upstream<br/>supervisors, pins, toolsets"]
            creds["vault, keyring, grants<br/>sealed credentials"]
            egress["egress<br/>SSRF-guarded HTTP client"]
            runner["runner<br/>stdio processes"]
        end
        subgraph records["Records"]
            audit["audit<br/>hash chain, signed checkpoints"]
            telemetry["telemetry<br/>call stats, diagnostic log, metrics"]
        end
    end

    store[("store: SQLite<br/>PRIVO_DATA_DIR")]
    key[/"master key<br/>PRIVO_MASTER_KEY_FILE"/]
    remote["Remote MCP servers<br/>GitHub, Linear, Sentry ..."]
    local["Local MCP servers<br/>stdio"]
    github["GitHub OAuth<br/>admin sign-in"]
    upstreamAS["Upstream OAuth servers<br/>each person's own account"]

    ai -->|"MCP over HTTP"| gateway
    ai -.->|"sign in"| oauthserver
    people --> web
    web -.-> github
    web -->|"same-origin bridge"| control
    gateway --> decide
    gateway --> records
    gateway --> upstream
    control --> upstream
    upstream --> creds
    upstream --> egress --> remote
    upstream --> runner --> local
    creds -.->|"refresh grants"| upstreamAS
    key -->|"wraps per-org data keys"| creds
    privo --> store
```

A `tools/call` goes through the request pipeline
([ADR 0001](docs/adr/0001-request-pipeline.md)). Nothing runs before its audit
intent record is written, and the AI client never holds the credential.

```mermaid
sequenceDiagram
    autonumber
    participant C as AI client
    participant G as gateway
    participant D as auth, policy, approval
    participant A as audit
    participant U as upstream, vault
    participant S as MCP server

    C->>G: tools/call with a token or OAuth sign-in
    G->>D: authenticate and rate limit
    G->>G: resolve tool in caller's toolset, check pin, validate and freeze arguments
    G->>D: decide on server, tool, caller and arguments
    opt rule says ask
        D->>D: hold the call while an approver decides in the browser
    end
    alt denied, or not approved yet
        G-)A: refusal record
        G-->>C: refusal, or a link to wait for approval
    else allowed or approved
        G->>A: intent record, written before the call (fail closed)
        G->>U: open the shared or per-person credential
        U->>S: call over HTTP (egress) or stdio (runner)
        S-->>G: result
        G-)A: completion record, batched
        G-->>C: result
    end
```

For the design in depth, see:

- tenancy: [0002](docs/adr/0002-data-model-and-tenancy.md)
- secrets: [0003](docs/adr/0003-secrets-and-authentication.md),
  [0013](docs/adr/0013-key-custody.md)
- approvals: [0005](docs/adr/0005-approvals.md)
- audit: [0006](docs/adr/0006-audit.md),
  [0028](docs/adr/0028-audit-signing-key-and-checkpoints.md)
- stdio runner: [0007](docs/adr/0007-stdio-runner.md)
- egress: [0008](docs/adr/0008-egress-and-ssrf.md)
- threat model: [0009](docs/adr/0009-threat-model.md)
- per-person upstream OAuth: [0017](docs/adr/0017-upstream-oauth-broker.md)
- gateway sign-in: [0022](docs/adr/0022-gateway-sign-in-with-oauth.md)

## Documentation

Everything else is on [docs.privo.club](https://docs.privo.club), built from
[`docs/site/`](docs/site/index.md) with MkDocs (`make docs-serve` to read it
locally):

- **Getting started:**
  [How Privo works](docs/site/getting-started/how-it-works.md),
  [Deploy Privo](docs/site/getting-started/deploy.md),
  [First setup and sign-in](docs/site/getting-started/first-setup.md),
  [Your first server and AI client](docs/site/getting-started/first-call.md)
- **Using Privo:**
  [The admin site](docs/site/basics/admin-site.md),
  [servers](docs/site/basics/servers.md),
  [teams](docs/site/basics/teams.md),
  [rules and approvals](docs/site/basics/rules-and-approvals.md),
  [connecting AI clients](docs/site/basics/tokens.md)
- **Advanced:**
  [Per-team toolsets](docs/site/advanced/toolsets.md),
  [policy engine](docs/site/advanced/policy-engine.md),
  [OAuth clients](docs/site/advanced/oauth-clients.md),
  [the audit trail](docs/site/advanced/audit.md)
- **Operations:**
  [Build and run](docs/site/installation/build-and-run.md),
  [Deploy on Coolify](docs/site/installation/coolify.md),
  [Configuration reference](docs/site/installation/configuration.md)
- **Development:**
  [How a feature is made](docs/site/development/workflow.md),
  [architecture decisions](docs/site/development/decisions.md)

## Contributing, security and license

- [CONTRIBUTING.md](CONTRIBUTING.md): how a change is made.
- [SECURITY.md](SECURITY.md): report a vulnerability privately, never in an
  issue.
- Privo is open source under the [MIT License](LICENSE).
