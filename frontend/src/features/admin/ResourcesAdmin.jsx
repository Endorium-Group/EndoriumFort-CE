import React, { useEffect, useMemo, useState } from 'react';
import ConfirmButton from '../../shared/ui/ConfirmButton.jsx';
import { useI18n } from '../../shared/i18n.jsx';
import { configureK8sResource, createResource, deleteResource, fetchAppAccessConfig, fetchDbDynamic, fetchK8sResources, fetchResourceAssignees, grantResourcePermission, revokeResourcePermission, saveDbDynamic, updateResource } from '../../shared/api.js';
import { workspaceKind } from '../workspace/workspace.js';
import { isWorkspaceRole } from '../../shared/userRoles.js';
import { describeAccessOutcome, describeResourcePolicy, normalizeRiskLevel } from '../access/accessPolicy.js';
import { zoneOf } from '../map/MapPage.jsx';

const PROTOCOLS = ['ssh', 'rdp', 'vnc', 'http', 'https', 'agent', 'k8s', 'fileshare', 'postgres', 'jumphost'];
const DEFAULT_PORT = { ssh: 22, rdp: 3389, vnc: 5900, http: 80, https: 443, agent: 22, k8s: 443, fileshare: 443, postgres: 5432, jumphost: 443 };
const DB_TLS_MODES = ['prefer', 'require', 'verify-full', 'disable'];
const RISKS = ['low', 'medium', 'high', 'critical'];
const isWebProtocol = (protocol) => protocol === 'http' || protocol === 'https';
// A fileshare resource publishing an existing file server: smb://host/share/folder.
export const isSmbTarget = (target) => /^smb:\/\//i.test(String(target || '').trim());
// Resources whose vaulted account is the HTTP one: web apps, and file servers.
const usesHttpAccount = (protocol, target) => isWebProtocol(protocol) || (protocol === 'fileshare' && isSmbTarget(target));
// The "office" access profile only exists for office resources (tiles).
const isOffice = (form) => form.accessProfile === 'office' && !!workspaceKind({ protocol: form.protocol, agentProtocol: form.agentProtocol });

const splitTags = (csv) => String(csv || '').split(',').map((tag) => tag.trim()).filter(Boolean);

const formFrom = (resource) => {
  const tags = splitTags(resource?.tagsCsv);
  return {
    name: resource?.name || '',
    description: resource?.description || '',
    zone: resource ? zoneOf(resource) : '',
    otherTags: tags.filter((tag) => !tag.toLowerCase().startsWith('zone:')).join(', '),
    imageUrl: resource?.imageUrl || '',
    imageData: resource?.imageData || '',
    protocol: String(resource?.protocol || 'ssh').toLowerCase(),
    target: resource?.target || '',
    port: String(resource?.port ?? 22),
    agentProtocol: resource?.agentProtocol || 'tcp',
    dbTlsMode: resource?.dbTlsMode || 'prefer',
    dbDynamic: false,
    dbDynamicLoaded: false,
    dbGrantRoles: '',
    dbTtlMinutes: '60',
    jumphostAllowlist: resource?.jumphostAllowlist || '',
    tunnelTicketRateLimitMaxAttempts: String(Math.max(0, Number(resource?.tunnelTicketRateLimitMaxAttempts) || 0)),
    credentialSource: resource?.credentialSource || 'vaulted',
    sshUsername: resource?.sshUsername || '',
    sshPassword: '',
    httpUsername: resource?.httpUsername || '',
    httpPassword: '',
    k8sNamespace: 'default',
    k8sKubeconfig: '',
    riskLevel: normalizeRiskLevel(resource?.riskLevel || 'low'),
    // A new office resource is published to the Workspace portal by default.
    workspacePublished: resource ? !!resource.workspacePublished : true,
    workspaceGroup: resource?.workspaceGroup || '',
    workspaceOrder: String(resource?.workspaceOrder || 0),
    accessProfile: resource?.accessProfile === 'office' ? 'office' : 'standard',
    // Web resources (#132): isolated browser, or direct access on a subdomain.
    webAccessMode: resource?.webAccessMode === 'direct' ? 'direct' : 'rbi',
    appSubdomain: resource?.appSubdomain || '',
    // Server-side sign-in (#134, Enterprise).
    webLoginMode: ['basic', 'form'].includes(resource?.webLoginMode) ? resource.webLoginMode : 'none',
    webLoginUrl: resource?.webLoginUrl || '',
    webLoginUserSelector: resource?.webLoginUserSelector || '',
    webLoginPasswordSelector: resource?.webLoginPasswordSelector || '',
    webLoginSubmitSelector: resource?.webLoginSubmitSelector || '',
    // Transfer rules of direct access (#135, Enterprise).
    dlpReadOnly: !!resource?.webDlp?.readOnly,
    dlpDownloadMode: resource?.webDlp?.download?.mode || 'allow',
    dlpDownloadTypes: (resource?.webDlp?.download?.types || []).join(', '),
    dlpDownloadMaxMb: String(resource?.webDlp?.download?.maxMb || 0),
    dlpUploadMode: resource?.webDlp?.upload?.mode || 'allow',
    dlpUploadTypes: (resource?.webDlp?.upload?.types || []).join(', '),
    dlpUploadMaxMb: String(resource?.webDlp?.upload?.maxMb || 0),
    dlpNoCache: !!resource?.webDlp?.noCache,
    dlpCsp: resource?.webDlp?.csp || '',
    // Published application and redirections (#112, RDP, Enterprise).
    rdpProgram: resource?.rdpProfile?.program || '',
    rdpArgs: resource?.rdpProfile?.args || '',
    rdpWorkdir: resource?.rdpProfile?.workdir || '',
    rdpClipboard: !!resource?.rdpProfile?.clipboard,
    rdpPrinters: !!resource?.rdpProfile?.printers,
    rdpDrives: !!resource?.rdpProfile?.drives,
    rdpBrowser: !!resource?.rdpProfile?.browser,
    rdpJpegQuality: String(resource?.rdpProfile?.jpegQuality || ''),
    rdpMaxFps: String(resource?.rdpProfile?.maxFps || ''),
    rdpCertMode: String(resource?.rdpProfile?.certPolicy || 'strict').startsWith('sha256:') ? 'pin' : (resource?.rdpProfile?.certPolicy || 'strict'),
    rdpCertPin: String(resource?.rdpProfile?.certPolicy || '').startsWith('sha256:') ? resource.rdpProfile.certPolicy.slice(7) : '',
    requireAccessJustification: !!resource?.requireAccessJustification,
    requireDualApproval: !!resource?.requireDualApproval,
    enableCommandGuard: !!resource?.enableCommandGuard,
    adaptiveAccessPolicy: !!resource?.adaptiveAccessPolicy,
    allowFileDownload: !!resource?.allowFileDownload,
    allowFileUpload: !!resource?.allowFileUpload
  };
};

// "pdf, .DOCX csv" → ["pdf", "docx", "csv"]
const splitTypes = (text) => Array.from(new Set(String(text || '')
  .split(/[\s,;]+/).map((x) => x.trim().replace(/^\./, '').toLowerCase()).filter(Boolean)));

function TransferRule({ id, label, mode, types, maxMb, onMode, onTypes, onMax, t }) {
  return (
    <div className="ef-rdlp__rule">
      <Field id={`${id}-mode`} label={label}>
        <select id={`${id}-mode`} className="ef-input" value={mode} onChange={onMode}>
          <option value="allow">{t('resAdmin.dlp.modes.allow')}</option>
          <option value="types">{t('resAdmin.dlp.modes.types')}</option>
          <option value="block">{t('resAdmin.dlp.modes.block')}</option>
        </select>
      </Field>
      {mode === 'types' && (
        <Field id={`${id}-types`} label={t('resAdmin.dlp.types')}>
          <input id={`${id}-types`} className="ef-input ef-mono" value={types} onChange={onTypes} placeholder="pdf, docx, xlsx" required />
        </Field>
      )}
      {mode !== 'block' && (
        <Field id={`${id}-max`} label={t('resAdmin.dlp.maxMb')} hint={t('resAdmin.dlp.maxMbHint')}>
          <input id={`${id}-max`} className="ef-input ef-mono" type="number" min="0" max="102400" value={maxMb} onChange={onMax} />
        </Field>
      )}
    </div>
  );
}

function Field({ id, label, hint, children, full }) {
  return (
    <div className={full ? 'ef-rfield is-full' : 'ef-rfield'}>
      <label htmlFor={id}>{label}</label>
      {children}
      {hint && <span className="ef-hint">{hint}</span>}
    </div>
  );
}

// Who sees a resource: direct grants, toggled one user at a time (the same
// grants as the per-user access tab). Access profiles (EE) add more.
function Audience({ resourceId, users }) {
  const { t } = useI18n();
  const [assigned, setAssigned] = useState(null);
  const [error, setError] = useState('');
  useEffect(() => {
    let alive = true;
    fetchResourceAssignees(resourceId)
      .then((data) => { if (alive) setAssigned(data.userIds || []); })
      .catch((err) => { if (alive) setError(err.message || t('resAdmin.audienceError')); });
    return () => { alive = false; };
  }, [resourceId, t]);
  // Admins open everything already; Workspace users first, then by name.
  const sorted = useMemo(() => [...(users || [])]
    .filter((u) => !u.serviceAccount && u.role !== 'admin')
    .sort((a, b) => Number(isWorkspaceRole(b.role)) - Number(isWorkspaceRole(a.role))
      || String(a.username).localeCompare(String(b.username))), [users]);
  const toggle = async (user) => {
    const has = assigned.includes(user.id);
    try {
      if (has) await revokeResourcePermission(user.id, resourceId);
      else await grantResourcePermission(user.id, resourceId);
      setAssigned((prev) => (has ? prev.filter((id) => id !== user.id) : [...prev, user.id]));
      setError('');
    } catch (err) {
      setError(err.message || t('resAdmin.audienceError'));
    }
  };
  return (
    <div className="ef-rfield is-full">
      <span className="ef-zform__label">{t('resAdmin.audience')}</span>
      <p className="ef-hint" style={{ margin: '0 0 6px' }}>{t('resAdmin.audienceHint')}</p>
      {error && <p className="ef-alert ef-alert--danger" role="alert">{error}</p>}
      {assigned === null ? <p className="ef-muted">{t('common.loading')}…</p> : !sorted.length ? (
        <p className="ef-muted">{t('resAdmin.audienceEmpty')}</p>
      ) : (
        <ul className="ef-raudience">
          {sorted.map((user) => (
            <li key={user.id}>
              <label className="ef-check">
                <input type="checkbox" checked={assigned.includes(user.id)} onChange={() => toggle(user)} />
                <span>{user.username}</span>
                <span className="ef-muted"> · {t(`users.roles.${user.role}`)}</span>
              </label>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function ResourceEditor({ resource, initialProtocol, zones, users, onSaved, onDeleted, onClose, autoLoginUnlocked = false, dlpUnlocked = false, rdpAppUnlocked = false }) {
  const { t } = useI18n();
  const isNew = !resource;
  // A new resource may start from a protocol (e.g. "Add a cluster" → Kubernetes).
  const initialForm = () => {
    const base = formFrom(resource);
    if (resource || !initialProtocol) return base;
    return { ...base, protocol: initialProtocol, port: String(DEFAULT_PORT[initialProtocol] || base.port) };
  };
  const [form, setForm] = useState(initialForm);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [newZone, setNewZone] = useState(false);
  const [appAccess, setAppAccess] = useState({ enabled: false, domain: '' });
  useEffect(() => {
    fetchAppAccessConfig().then(setAppAccess).catch(() => {});
  }, []);

  useEffect(() => {
    setForm(initialForm());
    setError('');
    setNewZone(false);
    // The kubeconfig is never returned; only the namespace is recovered.
    if (resource && String(resource.protocol).toLowerCase() === 'k8s') {
      fetchK8sResources()
        .then((res) => {
          const cfg = (res.items || []).find((c) => c.resourceId === resource.id);
          if (cfg?.namespace) setForm((prev) => ({ ...prev, k8sNamespace: cfg.namespace }));
        })
        .catch(() => {});
    }
    // Per-session database roles live in their own (Enterprise) settings.
    if (resource && String(resource.protocol).toLowerCase() === 'postgres') {
      fetchDbDynamic(resource.id)
        .then((cfg) => setForm((prev) => ({
          ...prev,
          dbDynamic: !!cfg?.enabled,
          dbDynamicLoaded: !!cfg?.enabled,
          dbGrantRoles: cfg?.grantRoles || '',
          dbTtlMinutes: String(Math.round((Number(cfg?.ttlSeconds) || 3600) / 60))
        })))
        .catch(() => {});
    }
  }, [resource?.id]);

  const set = (key) => (event) => {
    const value = event.target.type === 'checkbox' ? event.target.checked : event.target.value;
    setForm((prev) => {
      const next = { ...prev, [key]: value };
      // Follow the protocol's usual port unless the admin typed another one.
      if (key === 'protocol' && String(prev.port) === String(DEFAULT_PORT[prev.protocol] ?? '')) next.port = String(DEFAULT_PORT[value] ?? prev.port);
      return next;
    });
  };

  const hasStoredHttpPassword = !isNew && !!String(resource?.httpUsername || '').trim();

  const preview = useMemo(() => {
    const draft = { ...form, riskLevel: form.riskLevel };
    return Array.from(new Set([...describeAccessOutcome(draft, t), ...describeResourcePolicy(draft, t)]));
  }, [form, t]);

  const save = async (event) => {
    event.preventDefault();
    const name = form.name.trim();
    // A file share is not dialled: its target is a label, defaulted.
    const target = form.target.trim() || (form.protocol === 'fileshare' ? 'drive' : '');
    if (!name || !target) {
      setError(t('resAdmin.required'));
      return;
    }
    const zone = form.zone.trim().toLowerCase();
    const tags = [zone && `zone:${zone}`, ...splitTags(form.otherTags).filter((tag) => !tag.toLowerCase().startsWith('zone:'))].filter(Boolean);
    const payload = {
      name,
      target,
      protocol: form.protocol,
      port: Number.parseInt(form.port, 10) || DEFAULT_PORT[form.protocol] || 22,
      tunnelTicketRateLimitMaxAttempts: Math.max(0, Number.parseInt(form.tunnelTicketRateLimitMaxAttempts, 10) || 0),
      description: form.description.trim(),
      imageUrl: form.imageData ? '' : form.imageUrl.trim(),
      imageData: form.imageData || '',
      tagsCsv: tags.join(','),
      credentialSource: form.credentialSource || 'vaulted',
      httpUsername: usesHttpAccount(form.protocol, form.target) ? form.httpUsername.trim() : '',
      httpPassword: usesHttpAccount(form.protocol, form.target) ? form.httpPassword : '',
      sshUsername: form.sshUsername.trim(),
      sshPassword: form.sshPassword,
      agentProtocol: form.protocol === 'agent' ? form.agentProtocol || 'tcp' : '',
      dbTlsMode: form.protocol === 'postgres' ? form.dbTlsMode || 'prefer' : '',
      requireAccessJustification: !isOffice(form) && !!form.requireAccessJustification,
      requireDualApproval: !isOffice(form) && !!form.requireDualApproval,
      jumphostAllowlist: form.protocol === 'jumphost' ? form.jumphostAllowlist : '',
      enableCommandGuard: !!form.enableCommandGuard,
      adaptiveAccessPolicy: !isOffice(form) && !!form.adaptiveAccessPolicy,
      accessProfile: isOffice(form) ? 'office' : 'standard',
      webAccessMode: isWebProtocol(form.protocol) ? form.webAccessMode : 'rbi',
      appSubdomain: isWebProtocol(form.protocol) ? form.appSubdomain.trim().toLowerCase() : '',
      ...(isWebProtocol(form.protocol) && autoLoginUnlocked ? {
        webLoginMode: form.webLoginMode,
        webLoginUrl: form.webLoginMode === 'none' ? '' : form.webLoginUrl.trim(),
        webLoginUserSelector: form.webLoginMode === 'form' ? form.webLoginUserSelector.trim() : '',
        webLoginPasswordSelector: form.webLoginMode === 'form' ? form.webLoginPasswordSelector.trim() : '',
        webLoginSubmitSelector: form.webLoginMode === 'form' ? form.webLoginSubmitSelector.trim() : ''
      } : {}),
      ...(isWebProtocol(form.protocol) && form.webAccessMode === 'direct' && dlpUnlocked ? {
        webDlp: {
          readOnly: !!form.dlpReadOnly,
          download: { mode: form.dlpDownloadMode, types: splitTypes(form.dlpDownloadTypes), maxMb: Math.max(0, Number.parseInt(form.dlpDownloadMaxMb, 10) || 0) },
          upload: { mode: form.dlpUploadMode, types: splitTypes(form.dlpUploadTypes), maxMb: Math.max(0, Number.parseInt(form.dlpUploadMaxMb, 10) || 0) },
          noCache: !!form.dlpNoCache,
          csp: form.dlpCsp.trim()
        }
      } : {}),
      ...((form.protocol === 'rdp' || (form.protocol === 'agent' && form.agentProtocol === 'rdp')) && rdpAppUnlocked ? {
        rdpProfile: {
          program: form.rdpProgram.trim(),
          args: form.rdpArgs.trim(),
          workdir: form.rdpWorkdir.trim(),
          clipboard: !!form.rdpClipboard,
          printers: !!form.rdpPrinters,
          drives: !!form.rdpDrives,
          ...(form.protocol === 'rdp' ? {
            browser: !!form.rdpBrowser,
            certPolicy: form.rdpCertMode === 'pin' ? `sha256:${form.rdpCertPin.trim()}` : form.rdpCertMode,
            jpegQuality: Number.parseInt(form.rdpJpegQuality, 10) || 0,
            maxFps: Number.parseInt(form.rdpMaxFps, 10) || 0
          } : {})
        }
      } : {}),
      // SSH only; a non-SSH resource never offers transfer.
      allowFileDownload: form.protocol === 'ssh' && !!form.allowFileDownload,
      allowFileUpload: form.protocol === 'ssh' && !!form.allowFileUpload,
      riskLevel: form.riskLevel,
      // Only office resources (drives, web apps, remote computers) are tiles.
      workspacePublished: !!workspaceKind({ protocol: form.protocol, agentProtocol: form.agentProtocol }) && !!form.workspacePublished,
      workspaceGroup: form.workspaceGroup.trim(),
      workspaceOrder: Math.max(-1000, Math.min(1000, Number.parseInt(form.workspaceOrder, 10) || 0))
    };
    setBusy(true);
    setError('');
    try {
      const saved = isNew ? await createResource(payload) : await updateResource(resource.id, payload);
      if (form.protocol === 'k8s' && saved?.id) {
        try {
          await configureK8sResource(saved.id, { namespace: (form.k8sNamespace || 'default').trim(), kubeconfig: form.k8sKubeconfig || '' });
        } catch (err) {
          setError(err.message || t('resAdmin.k8sError'));
        }
      }
      if (form.protocol === 'postgres' && saved?.id && (form.dbDynamic || form.dbDynamicLoaded)) {
        try {
          await saveDbDynamic(saved.id, {
            enabled: !!form.dbDynamic,
            grantRoles: form.dbGrantRoles.trim(),
            ttlSeconds: Math.max(5, Number.parseInt(form.dbTtlMinutes, 10) || 60) * 60
          });
        } catch (err) {
          setError(err.message || t('resAdmin.dbDynamicError'));
          return;
        }
      }
      onSaved(saved, isNew);
    } catch (err) {
      setError(err.message || t('resAdmin.saveError'));
    } finally {
      setBusy(false);
    }
  };

  const onImage = (event) => {
    const file = event.target.files?.[0];
    if (!file) return;
    const reader = new window.FileReader();
    reader.onload = (ev) => setForm((prev) => ({ ...prev, imageData: String(ev.target.result || ''), imageUrl: '' }));
    reader.readAsDataURL(file);
  };

  const protocol = form.protocol;

  return (
    <form className="ef-card ef-redit" onSubmit={save}>
      <div className="ef-upanel__head">
        <div style={{ flex: 1, minWidth: 0 }}>
          <div className="ef-muted" style={{ fontSize: 12 }}>{isNew ? t('resAdmin.newResource') : t('map.resource')}</div>
          <div className="ef-insp__title ef-mono">{form.name || '—'}</div>
        </div>
        <button type="button" className="ef-btn ef-btn--sm" onClick={onClose}>{t('common.close')}</button>
      </div>

      <section className="ef-rsec">
        <h3>{t('resAdmin.identity')}</h3>
        <div className="ef-rgrid">
          <Field id="r-name" label={t('resAdmin.name')}>
            <input id="r-name" className="ef-input ef-mono" value={form.name} onChange={set('name')} required />
          </Field>
          <Field id="r-zone" label={t('zones.zone')}>
            {newZone ? (
              <input id="r-zone" className="ef-input ef-mono" value={form.zone} onChange={set('zone')} placeholder="prod" autoFocus />
            ) : (
              <select
                id="r-zone"
                className="ef-input"
                value={form.zone}
                onChange={(event) => {
                  if (event.target.value === '__new__') {
                    setNewZone(true);
                    setForm((prev) => ({ ...prev, zone: '' }));
                  } else {
                    set('zone')(event);
                  }
                }}
              >
                <option value="">{t('map.noZone')}</option>
                {zones.map((zone) => <option key={zone} value={zone}>{zone}</option>)}
                <option value="__new__">{t('resAdmin.newZoneOption')}</option>
              </select>
            )}
          </Field>
          <Field id="r-desc" label={t('resAdmin.description')} full>
            <input id="r-desc" className="ef-input" value={form.description} onChange={set('description')} />
          </Field>
          <Field id="r-tags" label={t('resAdmin.otherTags')} hint={t('resAdmin.tagsHint')} full>
            <input id="r-tags" className="ef-input ef-mono" value={form.otherTags} onChange={set('otherTags')} placeholder="db, linux" />
          </Field>
          <Field id="r-image" label={t('resAdmin.image')} full>
            <div className="ef-rimage">
              {(form.imageData || form.imageUrl) && <img src={form.imageData || form.imageUrl} alt="" />}
              {!form.imageData && <input id="r-image" className="ef-input" value={form.imageUrl} onChange={set('imageUrl')} placeholder="https://…" />}
              <label className="ef-btn ef-btn--sm ef-rimage__upload">
                {t('resAdmin.upload')}
                <input type="file" accept="image/*" onChange={onImage} hidden />
              </label>
              {form.imageData && <button type="button" className="ef-btn ef-btn--sm" onClick={() => setForm((prev) => ({ ...prev, imageData: '' }))}>{t('resAdmin.removeImage')}</button>}
            </div>
          </Field>
        </div>
      </section>

      <section className="ef-rsec">
        <h3>{t('resAdmin.connection')}</h3>
        <div className="ef-rgrid">
          <Field id="r-proto" label={t('sess.protocol')}>
            <select id="r-proto" className="ef-input" value={protocol} onChange={set('protocol')}>
              {PROTOCOLS.map((value) => <option key={value} value={value}>{t(`resAdmin.protocols.${value}`)}</option>)}
            </select>
          </Field>
          {protocol !== 'fileshare' && protocol !== 'jumphost' && (
            <Field id="r-port" label={t('resAdmin.port')}>
              <input id="r-port" className="ef-input ef-mono" type="number" min="1" max="65535" value={form.port} onChange={set('port')} />
            </Field>
          )}
          {protocol === 'fileshare' ? (
            <Field id="r-target" label={t('resAdmin.driveLabel')} hint={t(isSmbTarget(form.target) ? 'resAdmin.fileshareSmbHint' : 'resAdmin.fileshareHint')} full>
              <input id="r-target" className="ef-input ef-mono" value={form.target} onChange={set('target')} placeholder="drive" />
            </Field>
          ) : protocol === 'jumphost' ? (
            <Field id="r-target" label={t('resAdmin.jumphostHome')} hint={t('resAdmin.jumphostHint')} full>
              <input id="r-target" className="ef-input ef-mono" type="url" value={form.target} onChange={set('target')} placeholder="https://intranet.example.lan/" required />
            </Field>
          ) : (
            <Field id="r-target" label={protocol === 'k8s' ? t('resAdmin.clusterLabel') : t('map.address')} hint={protocol === 'k8s' ? t('resAdmin.k8sTargetHint') : null} full>
              <input id="r-target" className="ef-input ef-mono" value={form.target} onChange={set('target')} placeholder={protocol === 'k8s' ? 'k8s.prod' : '10.0.0.12'} required />
            </Field>
          )}
          {protocol === 'jumphost' && (
            <Field id="r-allow" label={t('resAdmin.jumphostAllowlist')} hint={t('resAdmin.jumphostAllowlistHint')} full>
              <textarea id="r-allow" className="ef-input ef-mono" rows={5} value={form.jumphostAllowlist} onChange={set('jumphostAllowlist')} placeholder={'intranet.example.lan\n*.corp.lan\ngrafana.lan:3000'} spellCheck={false} />
            </Field>
          )}
          {protocol === 'agent' && (
            <>
              <Field id="r-aproto" label={t('resAdmin.tunneled')}>
                <select id="r-aproto" className="ef-input" value={form.agentProtocol} onChange={set('agentProtocol')}>
                  {['tcp', 'ssh', 'rdp', 'vnc', 'http', 'https'].map((value) => <option key={value} value={value}>{value}</option>)}
                </select>
              </Field>
              <Field id="r-auser" label={t('resAdmin.agentUser')}>
                <input id="r-auser" className="ef-input ef-mono" value={form.sshUsername} onChange={set('sshUsername')} autoComplete="off" />
              </Field>
            </>
          )}
          {protocol === 'postgres' && (
            <Field id="r-dbtls" label={t('resAdmin.dbTls')} hint={t(`resAdmin.dbTlsHint.${form.dbTlsMode}`)}>
              <select id="r-dbtls" className="ef-input" value={form.dbTlsMode} onChange={set('dbTlsMode')}>
                {DB_TLS_MODES.map((value) => <option key={value} value={value}>{t(`resAdmin.dbTlsModes.${value}`)}</option>)}
              </select>
            </Field>
          )}
          {(protocol === 'agent' || protocol === 'rdp' || protocol === 'postgres') && (
            <Field id="r-rate" label={t('resAdmin.ticketLimit')} hint={t('resAdmin.ticketLimitHint')}>
              <input id="r-rate" className="ef-input ef-mono" type="number" min="0" value={form.tunnelTicketRateLimitMaxAttempts} onChange={set('tunnelTicketRateLimitMaxAttempts')} />
            </Field>
          )}
        </div>
      </section>

      {(protocol === 'rdp' || (protocol === 'agent' && form.agentProtocol === 'rdp')) && (
        <section className="ef-rsec">
          <h3>{t('resAdmin.rdpApp.title')}{!rdpAppUnlocked && <span className="ef-muted"> · {t('resAdmin.dlp.enterprise')}</span>}</h3>
          {!rdpAppUnlocked ? (
            <p className="ef-hint">{t('resAdmin.rdpApp.locked')}</p>
          ) : (
            <div className="ef-rgrid">
              <Field id="r-rdpprog" label={t('resAdmin.rdpApp.program')} hint={t('resAdmin.rdpApp.programHint')} full>
                <input id="r-rdpprog" className="ef-input ef-mono" maxLength={260} value={form.rdpProgram} onChange={set('rdpProgram')} placeholder="||compta" />
              </Field>
              {form.rdpProgram.trim() && (
                <>
                  <Field id="r-rdpargs" label={t('resAdmin.rdpApp.args')}>
                    <input id="r-rdpargs" className="ef-input ef-mono" maxLength={1024} value={form.rdpArgs} onChange={set('rdpArgs')} placeholder="/dossier 2026" />
                  </Field>
                  <Field id="r-rdpdir" label={t('resAdmin.rdpApp.workdir')}>
                    <input id="r-rdpdir" className="ef-input ef-mono" maxLength={260} value={form.rdpWorkdir} onChange={set('rdpWorkdir')} placeholder="C:\Compta" />
                  </Field>
                </>
              )}
              <div className="ef-rchecks is-full">
                <label className="ef-check"><input type="checkbox" checked={form.rdpClipboard} onChange={set('rdpClipboard')} />{t('resAdmin.rdpApp.clipboard')}</label>
                <label className="ef-check"><input type="checkbox" checked={form.rdpPrinters} onChange={set('rdpPrinters')} />{t('resAdmin.rdpApp.printers')}</label>
                <label className="ef-check"><input type="checkbox" checked={form.rdpDrives} onChange={set('rdpDrives')} />{t('resAdmin.rdpApp.drives')}</label>
              </div>
              <p className="ef-hint is-full">{t('resAdmin.rdpApp.serverHint')}</p>
            </div>
          )}
        </section>
      )}

      {protocol === 'rdp' && rdpAppUnlocked && (
        <section className="ef-rsec">
          <h3>{t('resAdmin.rdpWeb.title')}</h3>
          <div className="ef-rgrid">
            <div className="ef-rchecks is-full">
              <label className="ef-check"><input type="checkbox" checked={form.rdpBrowser} onChange={set('rdpBrowser')} />{t('resAdmin.rdpWeb.browser')}</label>
            </div>
            <p className="ef-hint is-full">{t('resAdmin.rdpWeb.browserHint')}</p>
            {form.rdpBrowser && (
              <>
                <Field id="r-rdpuser" label={t('resAdmin.account')} hint={t('resAdmin.rdpWeb.accountHint')}>
                  <input id="r-rdpuser" className="ef-input ef-mono" value={form.sshUsername} onChange={set('sshUsername')} placeholder={'CABINET\\marie'} autoComplete="off" required />
                </Field>
                <Field id="r-rdppass" label={t('resAdmin.secret')} hint={!isNew && resource?.hasCredentials ? t('resAdmin.keepSecret') : null}>
                  <input id="r-rdppass" className="ef-input" type="password" value={form.sshPassword} onChange={set('sshPassword')} autoComplete="new-password" placeholder={!isNew && resource?.hasCredentials ? '••••••••' : ''} required={isNew || !resource?.hasCredentials} />
                </Field>
                <Field id="r-rdpcert" label={t('resAdmin.rdpWeb.cert')} hint={t(`resAdmin.rdpWeb.certHint.${form.rdpCertMode}`)}>
                  <select id="r-rdpcert" className="ef-input" value={form.rdpCertMode} onChange={set('rdpCertMode')}>
                    {['strict', 'pin', 'ignore'].map((value) => <option key={value} value={value}>{t(`resAdmin.rdpWeb.certModes.${value}`)}</option>)}
                  </select>
                </Field>
                <Field id="r-rdpq" label={t('resAdmin.rdpWeb.quality')} hint={t('resAdmin.rdpWeb.qualityHint')}>
                  <input id="r-rdpq" className="ef-input ef-mono" type="number" min="30" max="95" value={form.rdpJpegQuality} onChange={set('rdpJpegQuality')} placeholder="75" />
                </Field>
                <Field id="r-rdpfps" label={t('resAdmin.rdpWeb.fps')} hint={t('resAdmin.rdpWeb.fpsHint')}>
                  <input id="r-rdpfps" className="ef-input ef-mono" type="number" min="1" max="30" value={form.rdpMaxFps} onChange={set('rdpMaxFps')} placeholder="20" />
                </Field>
                {form.rdpCertMode === 'pin' && (
                  <Field id="r-rdppin" label={t('resAdmin.rdpWeb.pin')}>
                    <input id="r-rdppin" className="ef-input ef-mono" value={form.rdpCertPin} onChange={set('rdpCertPin')} placeholder="3f:a1:…" pattern="[0-9a-fA-F: ]{64,95}" required />
                  </Field>
                )}
              </>
            )}
          </div>
        </section>
      )}

      {(protocol === 'ssh' || usesHttpAccount(protocol, form.target) || protocol === 'k8s' || protocol === 'postgres') && (
        <section className="ef-rsec">
          <h3>{t('resAdmin.credentials')}</h3>
          <div className="ef-rgrid">
            {protocol === 'ssh' && (
              <>
                <Field id="r-csrc" label={t('resAdmin.credentialMode')} full>
                  <select id="r-csrc" className="ef-input" value={form.credentialSource} onChange={set('credentialSource')}>
                    {['vaulted', 'brokered', 'ephemeral_account'].map((value) => <option key={value} value={value}>{t(`resAdmin.modes.${value}`)}</option>)}
                  </select>
                </Field>
                <Field id="r-suser" label={t('resAdmin.account')}>
                  <input id="r-suser" className="ef-input ef-mono" value={form.sshUsername} onChange={set('sshUsername')} placeholder="root" autoComplete="off" />
                </Field>
                <Field id="r-spass" label={t('resAdmin.secret')} hint={!isNew && resource?.hasCredentials ? t('resAdmin.keepSecret') : null}>
                  <input id="r-spass" className="ef-input" type="password" value={form.sshPassword} onChange={set('sshPassword')} autoComplete="new-password" placeholder={!isNew && resource?.hasCredentials ? '••••••••' : ''} />
                </Field>
              </>
            )}
            {protocol === 'postgres' && (
              <>
                <Field id="r-duser" label={t('resAdmin.dbAccount')} hint={t('resAdmin.dbAccountHint')}>
                  <input id="r-duser" className="ef-input ef-mono" value={form.sshUsername} onChange={set('sshUsername')} placeholder="app_admin" autoComplete="off" required />
                </Field>
                <Field id="r-dpass" label={t('resAdmin.secret')} hint={!isNew && resource?.hasCredentials ? t('resAdmin.keepSecret') : null}>
                  <input id="r-dpass" className="ef-input" type="password" value={form.sshPassword} onChange={set('sshPassword')} autoComplete="new-password" placeholder={!isNew && resource?.hasCredentials ? '••••••••' : ''} />
                </Field>
                <div className="ef-rchecks is-full">
                  <label className="ef-check"><input type="checkbox" checked={form.dbDynamic} onChange={set('dbDynamic')} />{t('resAdmin.dbDynamic')}</label>
                  <span className="ef-hint">{t('resAdmin.dbDynamicHint')}</span>
                </div>
                {form.dbDynamic && (
                  <>
                    <Field id="r-dgrants" label={t('resAdmin.dbGrantRoles')} hint={t('resAdmin.dbGrantRolesHint')}>
                      <input id="r-dgrants" className="ef-input ef-mono" value={form.dbGrantRoles} onChange={set('dbGrantRoles')} placeholder="app_rw, app_ro" autoComplete="off" />
                    </Field>
                    <Field id="r-dttl" label={t('resAdmin.dbTtl')} hint={t('resAdmin.dbTtlHint')}>
                      <input id="r-dttl" className="ef-input ef-mono" type="number" min="5" max="10080" value={form.dbTtlMinutes} onChange={set('dbTtlMinutes')} />
                    </Field>
                  </>
                )}
              </>
            )}
            {usesHttpAccount(protocol, form.target) && (
              <>
                <Field id="r-huser" label={t(protocol === 'fileshare' ? 'resAdmin.smbAccount' : 'resAdmin.httpAccount')} hint={protocol === 'fileshare' ? t('resAdmin.smbAccountHint') : null}>
                  <input id="r-huser" className="ef-input ef-mono" value={form.httpUsername} onChange={set('httpUsername')} autoComplete="off" />
                </Field>
                <Field id="r-hpass" label={t('resAdmin.httpPassword')} hint={hasStoredHttpPassword ? t('resAdmin.keepSecret') : null}>
                  <input id="r-hpass" className="ef-input" type="password" value={form.httpPassword} onChange={set('httpPassword')} autoComplete="new-password" placeholder={hasStoredHttpPassword ? '••••••••' : ''} />
                </Field>
              </>
            )}
            {protocol === 'k8s' && (
              <>
                <Field id="r-ns" label={t('resAdmin.namespace')}>
                  <input id="r-ns" className="ef-input ef-mono" value={form.k8sNamespace} onChange={set('k8sNamespace')} />
                </Field>
                <Field id="r-kube" label="kubeconfig" hint={isNew ? t('resAdmin.kubeHint') : t('resAdmin.kubeKeep')} full>
                  <textarea id="r-kube" className="ef-input ef-mono ef-rtextarea" rows={5} value={form.k8sKubeconfig} onChange={set('k8sKubeconfig')} placeholder={'apiVersion: v1\nkind: Config'} />
                </Field>
              </>
            )}
          </div>
        </section>
      )}

      {workspaceKind({ protocol, agentProtocol: form.agentProtocol }) && (
        <section className="ef-rsec">
          <h3>{t('resAdmin.workspace')}</h3>
          <div className="ef-rgrid">
            <div className="ef-rchecks is-full">
              <label className="ef-check"><input type="checkbox" checked={!!form.workspacePublished} onChange={set('workspacePublished')} />{t('resAdmin.workspacePublish')}</label>
              <span className="ef-hint">{t('resAdmin.workspacePublishHint')}</span>
            </div>
            {form.workspacePublished && (
              <>
                <Field id="r-wsgroup" label={t('resAdmin.workspaceGroup')} hint={t('resAdmin.workspaceGroupHint')}>
                  <input id="r-wsgroup" className="ef-input" maxLength={64} value={form.workspaceGroup} onChange={set('workspaceGroup')} placeholder={t('resAdmin.workspaceGroupPlaceholder')} />
                </Field>
                <Field id="r-wsorder" label={t('resAdmin.workspaceOrder')} hint={t('resAdmin.workspaceOrderHint')}>
                  <input id="r-wsorder" className="ef-input ef-mono" type="number" min="-1000" max="1000" value={form.workspaceOrder} onChange={set('workspaceOrder')} />
                </Field>
              </>
            )}
            {isNew ? <p className="ef-hint is-full" style={{ margin: 0 }}>{t('resAdmin.audienceAfterSave')}</p> : <Audience resourceId={resource.id} users={users} />}
          </div>
        </section>
      )}

      <section className="ef-rsec">
        <h3>{t('resAdmin.rules')}</h3>
        <div className="ef-rgrid">
          {workspaceKind({ protocol, agentProtocol: form.agentProtocol }) && (
            <Field id="r-aprofile" label={t('resAdmin.accessProfile')} hint={t(`resAdmin.accessProfileHint.${form.accessProfile}`)} full>
              <select id="r-aprofile" className="ef-input" value={form.accessProfile} onChange={set('accessProfile')}>
                <option value="standard">{t('resAdmin.accessProfiles.standard')}</option>
                <option value="office">{t('resAdmin.accessProfiles.office')}</option>
              </select>
            </Field>
          )}
          {isWebProtocol(protocol) && (
            <>
              <Field id="r-webmode" label={t('resAdmin.webAccessMode')} hint={t(`resAdmin.webAccessModeHint.${form.webAccessMode}`)}>
                <select id="r-webmode" className="ef-input" value={form.webAccessMode} onChange={set('webAccessMode')}>
                  <option value="rbi">{t('resAdmin.webAccessModes.rbi')}</option>
                  <option value="direct" disabled={!appAccess.enabled && form.webAccessMode !== 'direct'}>{t('resAdmin.webAccessModes.direct')}</option>
                </select>
              </Field>
              {form.webAccessMode === 'direct' && (
                <Field
                  id="r-appsub"
                  label={t('resAdmin.appSubdomain')}
                  hint={appAccess.domain
                    ? t('resAdmin.appSubdomainHint', { url: `https://${form.appSubdomain.trim().toLowerCase() || '…'}.${appAccess.domain}` })
                    : t('resAdmin.appAccessOff')}
                >
                  <input id="r-appsub" className="ef-input ef-mono" maxLength={63} pattern="[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?" required value={form.appSubdomain} onChange={set('appSubdomain')} placeholder="compta" />
                </Field>
              )}
              {form.webAccessMode === 'direct' && (
                <details className="ef-rdetails is-full" open={dlpUnlocked && (form.dlpReadOnly || form.dlpDownloadMode !== 'allow' || form.dlpUploadMode !== 'allow')}>
                  <summary>{t('resAdmin.dlp.title')}{!dlpUnlocked && ` · ${t('resAdmin.dlp.enterprise')}`}</summary>
                  {!dlpUnlocked ? (
                    <p className="ef-hint">{t('resAdmin.dlp.locked')}</p>
                  ) : (
                    <>
                      <p className="ef-hint">{t('resAdmin.dlp.intro')}</p>
                      <div className="ef-rgrid">
                        <TransferRule id="r-dlpdown" label={t('resAdmin.dlp.download')} mode={form.dlpDownloadMode} types={form.dlpDownloadTypes} maxMb={form.dlpDownloadMaxMb}
                          onMode={set('dlpDownloadMode')} onTypes={set('dlpDownloadTypes')} onMax={set('dlpDownloadMaxMb')} t={t} />
                        <TransferRule id="r-dlpup" label={t('resAdmin.dlp.upload')} mode={form.dlpUploadMode} types={form.dlpUploadTypes} maxMb={form.dlpUploadMaxMb}
                          onMode={set('dlpUploadMode')} onTypes={set('dlpUploadTypes')} onMax={set('dlpUploadMaxMb')} t={t} />
                        <div className="ef-rchecks is-full">
                          <label className="ef-check"><input type="checkbox" checked={form.dlpReadOnly} onChange={set('dlpReadOnly')} />{t('resAdmin.dlp.readOnly')}</label>
                          <label className="ef-check"><input type="checkbox" checked={form.dlpNoCache} onChange={set('dlpNoCache')} />{t('resAdmin.dlp.noCache')}</label>
                        </div>
                        <Field id="r-dlpcsp" label={t('resAdmin.dlp.csp')} hint={t('resAdmin.dlp.cspHint')} full>
                          <input id="r-dlpcsp" className="ef-input ef-mono" maxLength={2048} value={form.dlpCsp} onChange={set('dlpCsp')} placeholder="default-src 'self'" />
                        </Field>
                      </div>
                    </>
                  )}
                </details>
              )}
              <Field
                id="r-login"
                label={t('resAdmin.webLogin')}
                hint={!autoLoginUnlocked
                  ? t('resAdmin.webLoginLocked')
                  : t(`resAdmin.webLoginHint.${form.webLoginMode}`)}
              >
                <select id="r-login" className="ef-input" value={form.webLoginMode} onChange={set('webLoginMode')} disabled={!autoLoginUnlocked}>
                  <option value="none">{t('resAdmin.webLoginModes.none')}</option>
                  <option value="form">{t('resAdmin.webLoginModes.form')}</option>
                  <option value="basic">{t('resAdmin.webLoginModes.basic')}</option>
                </select>
              </Field>
              {autoLoginUnlocked && form.webLoginMode !== 'none' && (
                <Field id="r-loginurl" label={t('resAdmin.webLoginUrl')} hint={t('resAdmin.webLoginUrlHint')}>
                  <input id="r-loginurl" className="ef-input ef-mono" maxLength={512} pattern="/.*" value={form.webLoginUrl} onChange={set('webLoginUrl')} placeholder="/login" />
                </Field>
              )}
              {autoLoginUnlocked && form.webLoginMode === 'form' && (
                <details className="ef-rdetails is-full">
                  <summary>{t('resAdmin.webLoginSelectors')}</summary>
                  <p className="ef-hint">{t(form.webAccessMode === 'direct' ? 'resAdmin.webLoginSelectorsHintDirect' : 'resAdmin.webLoginSelectorsHint')}</p>
                  <div className="ef-rgrid">
                    <Field id="r-loginuser" label={t('resAdmin.webLoginUserSelector')}>
                      <input id="r-loginuser" className="ef-input ef-mono" maxLength={200} value={form.webLoginUserSelector} onChange={set('webLoginUserSelector')} placeholder="#username" />
                    </Field>
                    <Field id="r-loginpass" label={t('resAdmin.webLoginPasswordSelector')}>
                      <input id="r-loginpass" className="ef-input ef-mono" maxLength={200} value={form.webLoginPasswordSelector} onChange={set('webLoginPasswordSelector')} placeholder="input[type=password]" />
                    </Field>
                    <Field id="r-loginsubmit" label={t('resAdmin.webLoginSubmitSelector')}>
                      <input id="r-loginsubmit" className="ef-input ef-mono" maxLength={200} value={form.webLoginSubmitSelector} onChange={set('webLoginSubmitSelector')} placeholder="button[type=submit]" />
                    </Field>
                  </div>
                </details>
              )}
              {autoLoginUnlocked && form.webLoginMode !== 'none' && !form.httpPassword && !resource?.hasHttpPassword && (
                <p className="ef-hint is-full ef-rwarn">{t('resAdmin.webLoginNeedsPassword')}</p>
              )}
            </>
          )}
          <Field id="r-risk" label={t('map.riskLabel')}>
            <select id="r-risk" className="ef-input" value={form.riskLevel} onChange={set('riskLevel')}>
              {RISKS.map((value) => <option key={value} value={value}>{t(`map.risk.${value}`)}</option>)}
            </select>
          </Field>
          <div className="ef-rchecks is-full">
            {!isOffice(form) && <label className="ef-check"><input type="checkbox" checked={form.requireAccessJustification} onChange={set('requireAccessJustification')} />{t('resAdmin.justification')}</label>}
            {!isOffice(form) && <label className="ef-check"><input type="checkbox" checked={form.requireDualApproval} onChange={set('requireDualApproval')} />{t('resAdmin.dualApproval')}</label>}
            {(protocol === 'ssh' || (protocol === 'agent' && form.agentProtocol === 'ssh')) && (
              <label className="ef-check"><input type="checkbox" checked={form.enableCommandGuard} onChange={set('enableCommandGuard')} />{t('resAdmin.commandGuard')}</label>
            )}
            {protocol === 'postgres' && (
              <label className="ef-check"><input type="checkbox" checked={form.enableCommandGuard} onChange={set('enableCommandGuard')} />{t('resAdmin.sqlGuard')}</label>
            )}
            {!isOffice(form) && <label className="ef-check"><input type="checkbox" checked={form.adaptiveAccessPolicy} onChange={set('adaptiveAccessPolicy')} />{t('resAdmin.adaptive')}</label>}
          </div>
          {protocol === 'ssh' && (
            <div className="ef-rchecks is-full">
              <span className="ef-muted">{t('resAdmin.fileTransfer')}</span>
              <label className="ef-check"><input type="checkbox" checked={form.allowFileDownload} onChange={set('allowFileDownload')} />{t('resAdmin.allowFileDownload')}</label>
              <label className="ef-check"><input type="checkbox" checked={form.allowFileUpload} onChange={set('allowFileUpload')} />{t('resAdmin.allowFileUpload')}</label>
            </div>
          )}
        </div>
        {preview.length > 0 && (
          <div className="ef-rpreview">
            <span className="ef-muted">{t('resAdmin.preview')}</span>
            <ul className="ef-conds">{preview.map((item) => <li key={item}>{item}</li>)}</ul>
            {form.zone && <p className="ef-hint" style={{ margin: '6px 0 0' }}>{t('resAdmin.zoneRulesToo', { zone: form.zone })}</p>}
          </div>
        )}
      </section>

      {error && <div className="ef-alert ef-alert--danger" style={{ margin: '0 16px 12px' }}>{error}</div>}
      <div className="ef-upanel__foot">
        {!isNew && (
          <ConfirmButton
            title={t('confirm.deleteResource', { name: resource.name })}
            message={t('confirm.deleteResourceMsg')}
            requireText={resource.name}
            confirmLabel={t('resAdmin.confirmDelete')}
            disabled={busy}
            onConfirm={async () => {
              setBusy(true);
              // An error stays in the confirmation dialog (ConfirmButton).
              try {
                await deleteResource(resource.id);
                onDeleted(resource.id);
              } finally {
                setBusy(false);
              }
            }}
          >
            {t('common.delete')}
          </ConfirmButton>
        )}
        <span style={{ flex: 1 }} />
        <button type="button" className="ef-btn" onClick={onClose}>{t('common.cancel')}</button>
        <button type="submit" className="ef-btn ef-btn--primary" disabled={busy}>{isNew ? t('resAdmin.create') : t('common.save')}</button>
      </div>
    </form>
  );
}

export default function ResourcesAdmin({ resources, users = [], loading, focusId, onFocusUsed, onResourcesChange, onOpenMap, autoLoginUnlocked = false, dlpUnlocked = false, rdpAppUnlocked = false }) {
  const { t } = useI18n();
  const [query, setQuery] = useState('');
  const [zoneFilter, setZoneFilter] = useState('all');
  const [selectedId, setSelectedId] = useState(null);
  const [creating, setCreating] = useState(false);
  const [notice, setNotice] = useState('');
  const [newProtocol, setNewProtocol] = useState('');

  // focusId is a resource id to edit, or "new" / "new:<protocol>" to start a new one.
  useEffect(() => {
    if (!focusId) return;
    if (String(focusId).startsWith('new')) {
      setNewProtocol(String(focusId).split(':')[1] || '');
      setSelectedId(null);
      setCreating(true);
    } else {
      setSelectedId(focusId);
      setCreating(false);
    }
    onFocusUsed?.();
  }, [focusId]);

  const zones = useMemo(() => Array.from(new Set(resources.map(zoneOf).filter(Boolean))).sort(), [resources]);

  const groups = useMemo(() => {
    const q = query.trim().toLowerCase();
    const map = new Map();
    resources
      .filter((r) => zoneFilter === 'all' || zoneOf(r) === zoneFilter)
      .filter((r) => !q || [r.name, r.target, r.tagsCsv, r.protocol, r.description].some((v) => String(v || '').toLowerCase().includes(q)))
      .sort((a, b) => String(a.name).localeCompare(String(b.name)))
      .forEach((resource) => {
        const zone = zoneOf(resource);
        if (!map.has(zone)) map.set(zone, []);
        map.get(zone).push(resource);
      });
    return Array.from(map.entries()).sort(([a], [b]) => (a === '' ? 1 : b === '' ? -1 : a.localeCompare(b)));
  }, [resources, query, zoneFilter]);

  const selected = resources.find((r) => r.id === selectedId) || null;
  const editorOpen = creating || !!selected;

  const credentialLabel = (resource) => {
    const protocol = String(resource.protocol || '').toLowerCase();
    if (protocol === 'ssh') return resource.hasCredentials ? t(`resAdmin.modesShort.${resource.credentialSource || 'vaulted'}`) : t('resAdmin.typedAtLogin');
    if (isWebProtocol(protocol)) return resource.httpUsername ? t('resAdmin.httpAccountShort') : '—';
    if (protocol === 'k8s') return 'kubeconfig';
    if (protocol === 'postgres') return resource.sshUsername ? `${resource.sshUsername} · ${t('resAdmin.modesShort.vaulted')}` : '—';
    return '—';
  };

  return (
    <div className="ef ef-adminpage">
      <div className="ef-reqpage__head">
        <div>
          <h1>{t('resAdmin.title')}</h1>
          <p>{t('resAdmin.subtitle', { count: resources.length, zones: zones.length })}</p>
        </div>
        <span style={{ flex: 1 }} />
        <button type="button" className="ef-btn" onClick={onOpenMap}>{t('resAdmin.seeMap')}</button>
        <button type="button" className="ef-btn ef-btn--primary" onClick={() => { setNewProtocol(''); setCreating(true); setSelectedId(null); setNotice(''); }}>
          <svg className="ef-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 5v14M5 12h14" /></svg>
          {t('resAdmin.newResource')}
        </button>
      </div>
      {notice && <div className="ef-alert ef-reqpage__alert">{notice}</div>}

      <div className="ef-reqpage__grid">
        <div className={editorOpen ? 'ef-card ef-ulist ef-rlist is-narrow' : 'ef-card ef-ulist ef-rlist'}>
          <div className="ef-toolbar ef-journal__bar">
            <label className="ef-search ef-search--sm">
              <svg className="ef-icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="M20 20l-4-4" /></svg>
              <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder={t('map.searchPlaceholder')} aria-label={t('map.search')} />
            </label>
            <select className="ef-input ef-journal__select" value={zoneFilter} onChange={(event) => setZoneFilter(event.target.value)} aria-label={t('zones.zone')}>
              <option value="all">{t('map.allZones')}</option>
              {zones.map((zone) => <option key={zone} value={zone}>{zone}</option>)}
              <option value="">{t('map.noZone')}</option>
            </select>
          </div>
          <div style={{ overflowX: 'auto' }}>
            <table className="ef-table">
              <thead>
                <tr>
                  <th>{t('map.resource')}</th>
                  <th>{t('map.address')}</th>
                  <th>{t('map.type')}</th>
                  <th>{t('map.riskLabel')}</th>
                  {!editorOpen && <th>{t('resAdmin.rulesShort')}</th>}
                  {!editorOpen && <th>{t('map.credentials')}</th>}
                </tr>
              </thead>
              <tbody>
                {groups.map(([zone, items]) => (
                  <React.Fragment key={zone || 'none'}>
                    <tr className="ef-table__group"><td colSpan={editorOpen ? 4 : 6}><strong>{zone || t('map.noZone')}</strong> <span className="ef-muted">· {t('map.resourceCount', { count: items.length })}</span></td></tr>
                    {items.map((resource) => {
                      const risk = normalizeRiskLevel(resource.riskLevel);
                      const rules = [
                        resource.requireDualApproval && t('resAdmin.badgeApproval'),
                        resource.requireAccessJustification && t('resAdmin.badgeReason'),
                        resource.enableCommandGuard && t('resAdmin.badgeGuard'),
                        (resource.allowFileDownload || resource.allowFileUpload) && t('resAdmin.badgeFiles')
                      ].filter(Boolean);
                      return (
                        <tr key={resource.id} className={selectedId === resource.id ? 'is-selected' : undefined} onClick={() => { setSelectedId(resource.id); setCreating(false); setNotice(''); }}>
                          <td className="ef-mono">{resource.name}</td>
                          <td className="ef-mono ef-text-2">{['fileshare', 'jumphost'].includes(String(resource.protocol).toLowerCase()) ? resource.target : `${resource.target}:${resource.port}`}</td>
                          <td className="ef-mono ef-text-2">{String(resource.protocol || '').toUpperCase()}</td>
                          <td><span className={`ef-badge ef-badge--${risk}`}>{t(`map.risk.${risk}`)}</span></td>
                          {!editorOpen && <td>{rules.length ? rules.map((r) => <span key={r} className="ef-badge" style={{ marginRight: 4 }}>{r}</span>) : <span className="ef-muted">{t('resAdmin.direct')}</span>}</td>}
                          {!editorOpen && <td className="ef-text-2">{credentialLabel(resource)}</td>}
                        </tr>
                      );
                    })}
                  </React.Fragment>
                ))}
              </tbody>
            </table>
            {!groups.length && <div className="ef-sessempty"><p>{loading ? t('common.loading') : t('resAdmin.empty')}</p></div>}
          </div>
        </div>

        {editorOpen && (
          <ResourceEditor
            resource={creating ? null : selected}
            initialProtocol={creating ? newProtocol : ''}
            zones={zones}
            users={users}
            autoLoginUnlocked={autoLoginUnlocked}
            dlpUnlocked={dlpUnlocked}
            rdpAppUnlocked={rdpAppUnlocked}
            onClose={() => { setCreating(false); setSelectedId(null); }}
            onSaved={(saved, isNew) => {
              onResourcesChange((prev) => (isNew ? [...prev, saved] : prev.map((item) => (item.id === saved.id ? saved : item))));
              setCreating(false);
              setSelectedId(saved.id);
              setNotice(isNew ? t('resAdmin.created', { name: saved.name }) : t('resAdmin.saved', { name: saved.name }));
            }}
            onDeleted={(id) => {
              const name = resources.find((r) => r.id === id)?.name || '';
              onResourcesChange((prev) => prev.filter((item) => item.id !== id));
              setSelectedId(null);
              setNotice(t('resAdmin.deleted', { name }));
            }}
          />
        )}
      </div>
    </div>
  );
}
