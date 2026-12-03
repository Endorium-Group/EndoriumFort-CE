# EndoriumFort Helm chart

Deploy the [EndoriumFort](https://github.com/Endorium-Group/EndoriumFort-CE) PAM
bastion on Kubernetes.

## Install

```bash
helm install ef oci://ghcr.io/endorium-group/charts/endoriumfort \
  --version <X.Y.Z> \
  --namespace endoriumfort --create-namespace \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host=pam.example.com \
  --set config.webauthn.rpId=pam.example.com \
  --set config.webauthn.origin=https://pam.example.com \
  --set secrets.vaultKey=$(openssl rand -hex 32)
```

> **First-time 401 `unauthorized`?** A GHCR package is **private by default** on its
> first publish, independently of the repository being public — so an anonymous
> `helm install` gets `401`. One-time fix (org owner): GitHub → org **Packages** →
> `charts/endoriumfort` → **Package settings** → **Change visibility → Public**.
> To keep it private instead, `helm registry login ghcr.io -u <user> --password-stdin`
> with a PAT (`read:packages`) before installing.

## Architecture notes

- One pod runs the backend (`:8080`) and nginx (`:80` redirect, `:443` TLS with a
  built-in self-signed cert). The Service exposes `:443`; terminate the
  browser-facing TLS at the Ingress and re-encrypt to the pod over HTTPS
  (`nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"`, already set).
- **Single replica only.** The embedded SQLite store is a single writer on a
  `ReadWriteOnce` volume; the Deployment uses the `Recreate` strategy. Active/active
  HA is an Enterprise feature and out of scope for this chart.
- Persistent volumes: `/app/data` (databases, audit log, uploaded license) and
  `/app/recordings` (session recordings).

## Storage: SQLite or PostgreSQL

The chart defaults to the embedded SQLite file on the `data` PVC — single node,
nothing else to run. Point it at PostgreSQL to lift the single-writer limit:

```yaml
database:
  type: postgresql
  postgresql:
    dsn: 'postgresql://endoriumfort:PASSWORD@pg:5432/endoriumfort?sslmode=require'
```

The DSN carries a password, so it is delivered through the chart's Secret. Keep
it in your own Secret instead with `database.postgresql.existingSecret` (and
`existingSecretKey`), which is what you want with SOPS, Sealed Secrets or an
external-secrets operator. Selecting `postgresql` without a DSN fails the
render rather than silently falling back to SQLite.

The chart does not bundle a PostgreSQL server: tying a stateful dependency's
lifecycle to the app chart means `helm uninstall` can take the data with it.
Use a managed instance, an operator such as CloudNativePG, or the reference
single-instance manifest in `deploy/k8s/postgresql.yaml`. The `data` PVC stays
in use for the uploaded license file and session recording metadata, so keep
it.

⚠️ PostgreSQL is **necessary but not sufficient** for several replicas. The
backend still caches its working state in memory per pod, and the ids of some
tables come from in-process counters, so two pods would diverge and hand out
colliding ids. Keep `replicaCount: 1` and `updateStrategy: Recreate` until that
work lands — see the next section.

**Migrating an existing SQLite install**: stop the bastion, start it once
against the new DSN so it creates its schema, stop it again, then
`scripts/migrate-sqlite-to-postgres.py --replace` (in the repo) generates a
single SQL transaction to load the data. `--replace` is needed because that
first start seeded a default admin, so the target is no longer empty; without
it the script refuses to run against a database that already holds rows. Apply
with `psql "<dsn>" -v ON_ERROR_STOP=1 -f load.sql`.

## Upgrades and downtime

`helm upgrade` replaces the pod with the `Recreate` strategy: the old pod is
stopped **before** the new one starts, so there is a short gap. This is
deliberate, and `updateStrategy` must not be switched to `RollingUpdate` on the
default storage:

- The backend keeps its working state in memory and persists to single-writer
  SQLite databases. Two overlapping pods give you two divergent states writing
  the same files, and they break the tamper-evident audit hash chain, which is
  strictly sequential. That is data loss, not a blip.
- `persistence.*.accessMode` is `ReadWriteOnce`, so the volume attaches to one
  node at a time. With `maxUnavailable: 0`, a new pod scheduled onto a different
  node hangs in `Multi-Attach error` and the upgrade deadlocks.

Zero-downtime upgrades need an external shared database and active/active
clustering first; the chart exposes `updateStrategy` so it is a one-line change
once that is true.

**Keeping the gap short.** Probes target `:443` (the port the Service routes to)
so a pod is Ready only when nginx _and_ the backend serve traffic, and
`readinessProbe.periodSeconds: 2` flips it within ~2s of the app being up. A
`startupProbe` absorbs a slow boot so readiness can poll that aggressively.
`terminationGracePeriodSeconds: 15` stops the old pod lingering.

The largest remaining cost is usually the image pull, which happens inside the
gap. Pre-pull the new tag on the node before upgrading:

```bash
# k3s / containerd
sudo k3s ctr images pull docker.io/nergyr/endoriumfort:1.0.35
```

With the image already present and `image.pullPolicy: IfNotPresent`, the gap is
roughly backend start + ~2s.

## Must-set values

| Value                                             | Why                                                                                  |
| ------------------------------------------------- | ------------------------------------------------------------------------------------ |
| `config.webauthn.rpId` / `config.webauthn.origin` | Passkey/WebAuthn login fails unless these match the public hostname.                 |
| `secrets.vaultKey`                                | 64 hex chars (`openssl rand -hex 32`); enables AES-256-GCM vault encryption at rest. |
| `ingress.*` + cert-manager                        | Provides the real HTTPS certificate (browsers require a secure context).             |

## k3s

k3s differs from the chart defaults in two ways:

- **Ingress = Traefik** (not nginx-ingress). Use `examples/values-k3s.yaml`: it sets
  `ingress.className: traefik` and `traefik.serversTransport.enabled: true`, which
  renders a Traefik `ServersTransport` and auto-adds the annotations to re-encrypt
  to the pod's self-signed `:443`.
  ```bash
  helm install ef oci://ghcr.io/endorium-group/charts/endoriumfort \
    -n endoriumfort --create-namespace \
    -f examples/values-k3s.yaml \
    --set-string secrets.vaultKey=$(openssl rand -hex 32)
  ```
- **Storage = local-path** (default StorageClass). Leave `persistence.*.storageClass`
  empty — it just works. Note `local-path` is node-local (fine on single-node k3s).

No ingress at all? `examples/values-k3s-simple.yaml` exposes the pod's TLS `:443`
directly via a `LoadBalancer` (k3s ServiceLB) — browse `https://<node-ip>` and accept
the self-signed cert once (HTTPS is still a secure context, so WebAuthn works).

If you prefer nginx-ingress on k3s, disable Traefik (`--disable traefik`), install
ingress-nginx, and use the default values.

## File share drives

`fileshare` resources (a web drive per user, with sharing between bastion
users) are served by a **separate Deployment**, `<release>-endoriumfort-files`,
enabled by default (`fileshare.enabled`):

- its own pod and PVC (`fileshare.persistence`, 20Gi), single replica,
  `Recreate`;
- non-root (65532), read-only root filesystem, all capabilities dropped,
  `RuntimeDefault` seccomp, no service account token;
- a NetworkPolicy (`fileshare.networkPolicy.enabled`) that admits only the
  bastion pod on :8090 and gives the service **no egress at all** (needs a CNI
  that enforces NetworkPolicy);
- the ticket key shared with the bastion is generated on first install and kept
  in `<release>-endoriumfort-files-key` (`helm.sh/resource-policy: keep`), or
  set `fileshare.secret` / `fileshare.existingSecret`.

nginx in the bastion pod reaches the service by its fully qualified name
(`clusterDomain`, default `cluster.local`). Deleting a fileshare resource
purges its drive space automatically. See `docs/fileshare.md`.

## Browser RDP gateway (Enterprise)

RDP in the browser (license feature `rdp`) goes through a **separate
Deployment**, `<release>-endoriumfort-rdpgate`, off by default:

```yaml
rdpgate:
  enabled: true
```

- the bastion signs each opening and relays the browser to the gateway over
  plain TCP frames on :8092 (`ENDORIUMFORT_RDPGATE_ADDR`, set by the chart);
  the gateway speaks RDP to the servers;
- non-root, read-only root filesystem, no capabilities, no service account
  token; a PVC for its hash-chained audit journal (`rdpgate.persistence`);
- a NetworkPolicy admits only the bastion pod; egress stays open, since the
  gateway must reach the RDP servers;
- the shared secret is generated once and kept in
  `<release>-endoriumfort-rdpgate-key`, or set `rdpgate.secret` /
  `rdpgate.existingSecret`;
- `rdpgate.maxSessions`, `rdpgate.fps`, `rdpgate.jpegQuality` cap the sessions
  and the picture (a resource may ask less).

A resource opens in the browser when its RDP profile has **browser** set and
the bastion holds its account in the vault.

## Direct access to published applications

Web resources in **direct** mode open on `<subdomain>.<domain>` through the
application gate, `<release>-endoriumfort-appgate`, off by default:

```yaml
appgate:
  enabled: true
  domain: apps.example.com
ingress:
  enabled: true
  tls:
    - secretName: apps-wildcard-tls # *.apps.example.com
      hosts: ['*.apps.example.com']
```

- needs a wildcard DNS record `*.apps.example.com` pointing at the ingress and
  a certificate for it: in `ingress.tls` (e.g. cert-manager with a DNS-01
  issuer), or imported in Administration › Application access (ACME DNS-01
  there is Enterprise). The domain can also be changed later in that page;
- `appgate.ingress.enabled` (default true) adds the `*.<domain>` host to the
  bastion Ingress: the bastion's nginx serves the wildcard virtual host and
  hands it to the gate;
- the gate calls the bastion's signed `/internal/appgate/*` routes through
  `<release>-endoriumfort-internal`, a ClusterIP Service that also carries the
  relay CONNECT proxy (:8093) both gateways use for resources behind a relay;
  it is never published, whatever `service.type` is;
- same hardening, PVC (audit journal, upload spool), generated key
  (`<release>-endoriumfort-appgate-key`) and NetworkPolicy as the RDP gateway;
  `appgate.tlsSkipVerify` accepts self-signed application certificates.

## Prometheus metrics

The bastion serves `GET /api/metrics` on its HTTPS port. It needs an API token
with the `metrics.read` scope: create one from **Account → API tokens**
(preferably for a service account), then store it in a Secret:

```bash
kubectl -n endoriumfort create secret generic endoriumfort-metrics \
  --from-literal=token='efapi_…'
```

```yaml
metrics:
  serviceMonitor:
    enabled: true
    tokenSecret:
      name: endoriumfort-metrics
    labels:
      release: kube-prometheus-stack # whatever your Prometheus selects on
  prometheusRule:
    enabled: true
```

Both need the Prometheus Operator CRDs (`monitoring.coreos.com/v1`); the
VictoriaMetrics operator converts them as well. The pod's certificate is
self-signed by default, hence `insecureSkipVerify: true`; set it to `false` with
`serverName` once the pod presents a trusted certificate. Alert thresholds:
`licenseExpiryDays`, `loginFailuresPerMinute`, `http5xxRatio`. Grafana
dashboard: `deploy/grafana/endoriumfort-dashboard.json`. Metric reference:
[docs/configuration.md](../../../docs/configuration.md#prometheus-metrics).

## SIEM / log export

`config.siem` ships every audit event to a SIEM or log platform (Enterprise
licence required). Credentials belong in `secrets.siemWebhookToken` /
`secrets.siemSplunkToken`, never in `config`.

Shipping to VictoriaLogs' syslog listener:

```yaml
config:
  siem:
    hostname: bastion-prod-1 # else the pod name, which changes on restart
    syslog:
      enabled: true
      host: victorialogs.monitoring.svc.cluster.local
      port: 5514
      protocol: tcp # prefer tcp/tls: UDP confirms nothing
```

Or to its HTTP ingestion API, with no listener to open:

```yaml
config:
  siem:
    webhook:
      enabled: true
      ndjson: true
      url: 'http://victorialogs.monitoring.svc.cluster.local:9428/insert/jsonline?_time_field=_time&_msg_field=_msg&_stream_fields=host,event_category'
```

Enabling a channel without its address fails the render with a named value, so a
misconfigured export is caught at `helm install` rather than at the first event.

These values are the bootstrap defaults: an operator can override any of them
from **Administration → Integrations** without a redeploy, and the UI marks a key
it has overridden so the drift from these values stays visible. Keep the repo
authoritative by not editing those fields, or see
[docs/integration-settings.md](../../../docs/integration-settings.md).
The field model, the LogsQL queries and the operational counters are documented
in [docs/siem-logging.md](../../../docs/siem-logging.md).

## License (freemium)

The default image is **freemium**: premium is compiled in but license-gated, so it
runs as the free tier out of the box. To unlock premium, provide the offline license
token inline via `secrets.license` (or a `secrets.existingSecret` with key
`ENDORIUMFORT_LICENSE`), or upload it in the admin UI — **no image swap needed**.
A premium-free Community image is published under the `:<ver>-ce` tag for those who
want it.

See `values.yaml` for the full list of options.
