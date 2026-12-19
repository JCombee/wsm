# Architecture decisions

Every lasting decision in wsm is recorded as an architecture decision record
(ADR): its context, the decision and its consequences. They are numbered in
the order they were made, and a later ADR can replace an earlier one.

Good places to start: [0005](./0005-helper-protocol-and-manager-api) for
the manager and its helper, [0010](./0010-code-into-the-sandbox) for how
code moves, [0020](./0020-tenant-api) for the control room's tenant API,
and [0029](./0029-push-requests) for push requests.

## All decisions

- [0001: Egress filter per project UID with nftables](./0001-per-uid-egress-filter)
- [0002: Manager access to per-project Podman sockets](./0002-podman-socket-access)
- [0003: Thin REST client for Podman](./0003-podman-rest-client)
- [0004: Create project users at runtime through wsm-helper](./0004-project-users-at-runtime)
- [0005: wsm-helper protocol and manager API](./0005-helper-protocol-and-manager-api)
- [0006: Isolation test harness](./0006-isolation-test-harness)
- [0007: Command of the workspace container](./0007-workspace-container-command)
- [0008: Project images: builds and pulls](./0008-image-builds)
- [0009: Deploy keys and secrets at rest](./0009-deploy-keys-and-secrets-at-rest)
- [0010: Code into the sandbox](./0010-code-into-the-sandbox)
- [0011: The MCP server](./0011-mcp-server)
- [0012: MCP in the manager](./0012-mcp-in-the-manager)
- [0013: Shared services per version](./0013-shared-services-per-version)
- [0014: Service grants](./0014-service-grants)
- [0015: Per-sandbox services](./0015-per-sandbox-services)
- [0016: Dashboard authentication](./0016-dashboard-authentication)
- [0017: Preview origins and access](./0017-preview-origins-and-access)
- [0018: Dashboard frontend](./0018-dashboard-frontend)
- [0019: Ubuntu 26.04 LTS as the host platform](./0019-ubuntu-host-platform)
- [0020: The tenant API](./0020-tenant-api)
- [0021: Tenant sockets in systemd's fd store](./0021-tenant-sockets-in-the-fd-store)
- [0022: hidepid=invisible on the host](./0022-hidepid-on-the-host)
- [0023: The control room as a rootless Quadlet pod](./0023-control-room-pod)
- [0024: Control room secrets and the value filter](./0024-control-room-secrets)
- [0025: Control room egress](./0025-control-room-egress)
- [0026: No workspace commands in the control room](./0026-no-workspace-commands-in-the-control-room)
- [0027: The archive route](./0027-archive-route)
- [0028: The front door for boards and webhooks](./0028-front-door)
- [0029: Git custody and push requests](./0029-push-requests)
- [0030: Step-up for approvals in the dashboard](./0030-step-up)
- [0031: low_trust_review, the MCP gateway and the audit summary under wsm](./0031-low-trust-mcp-gateway-audit-summary)
- [0032: wsm doctor and its read-only status routes](./0032-wsm-doctor)
- [0033: Admin MCP for the owner](./0033-admin-mcp)
- [0034: A project's ceiling as one YAML document](./0034-project-config-yaml)
- [0035: Paperclip Runner through a wsm ingress](./0035-paperclip-runner-ingress)
