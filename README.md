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
