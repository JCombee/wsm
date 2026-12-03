---
layout: home

hero:
  name: wsm
  text: Isolated sandboxes for AI coding agents
  tagline: Self-hosted. One Linux user and rootless Podman per project, least-privilege services through MCP, and a dashboard to watch it all.
  actions:
    - theme: brand
      text: Get started
      link: /guide/introduction
    - theme: alt
      text: Install
      link: /guide/install
    - theme: alt
      text: Security model
      link: /security

features:
  - title: One user per project
    details: Every project runs under its own Linux user with rootless Podman. Sandboxes get no root, no capabilities, hard CPU, memory and pids limits, and an nftables egress filter.
  - title: Code goes in as a bundle
    details: wsm clones your repository into a locked-down mirror and hands each sandbox a git bundle on its own branch. The sandbox gets no remote and no credentials.
  - title: Services through MCP
    details: Agents ask for MariaDB or Redis through a per-sandbox MCP token. Each sandbox gets its own account and database, and only the versions you allowed.
  - title: Every call audited
    details: Each MCP request is written to an append-only, hash-chained audit log before the answer goes out, denied calls included.
  - title: Dashboard and previews
    details: A web dashboard with passkey login, a file editor and a terminal. Each sandbox app gets a preview on its own origin.
  - title: A small static install
    details: Three static Go binaries, systemd units and an install script for Debian-like hosts.
---
