---
layout: default
title: EndoriumFort Documentation
---

# EndoriumFort

Documentation hub for deployment, operations, and release notes.

- Main project documentation: [README](../README.md)
- Editions and gating: [Open-core architecture](./OPEN-CORE.md)
- Architecture decisions: [ADR 0001 — browser RDP (`rdpgate`)](./adr/0001-rdp-navigateur.md), [ADR 0002 — outbound relay](./adr/0002-relais-sortant.md)

## Before you install: sizing

How many vCPU, how much RAM, disk and bandwidth for your concurrent sessions,
targets and recordings: the [sizing guide](https://endorium.space/docs/#/dimensionnement)
and the [sizing calculator](https://endorium.space/#sizing) on the EndoriumFort site.

## Operate

- Admin console and operator walkthrough: [Admin Console Guide](./admin-console.md)
- REST and WebSocket API: [API reference](./api.md)
- Runtime configuration reference: [Runtime configuration](./configuration.md)
- Production deployment, upgrades, artifact verification: [Deployment and support](./deployment.md)
- Relay fabric and relay daemon: [Relay deployment](./relay-deployment.md)

## Features

- Agent tunnel and deep links: [Agent tunnel](./agent.md)
- File share resources: [Ressources « partage de fichiers »](./fileshare.md)
- Isolated browser compatibility (typing, files, printing, popups; applications checked): [Compatibilité du navigateur isolé](./rbi-compatibility.md)
- Integration configuration: [Configuration des intégrations](./integration-settings.md)
- SIEM / log export: [Export SIEM / logging](./siem-logging.md)
- Mobile companion app: [Mobile app](./mobile-app.md)

## Contribute

- Development and test suites: [Development](./development.md)
- Security policy: [SECURITY](../SECURITY.md)
- Changelog: [CHANGELOG](../CHANGELOG.md)

If you are viewing this page on GitHub Pages, use the repository root for the full documentation set.
