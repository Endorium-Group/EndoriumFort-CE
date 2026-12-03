{{/* Chart name (overridable). */}}
{{- define "endoriumfort.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Fully qualified app name. */}}
{{- define "endoriumfort.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "endoriumfort.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "endoriumfort.labels" -}}
helm.sh/chart: {{ include "endoriumfort.chart" . }}
{{ include "endoriumfort.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "endoriumfort.selectorLabels" -}}
app.kubernetes.io/name: {{ include "endoriumfort.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "endoriumfort.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "endoriumfort.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* Name of the Secret holding sensitive env (existing or rendered). */}}
{{- define "endoriumfort.secretName" -}}
{{- if .Values.secrets.existingSecret -}}
{{- .Values.secrets.existingSecret -}}
{{- else -}}
{{- include "endoriumfort.fullname" . -}}
{{- end -}}
{{- end -}}

{{/* True when at least one inline secret value is set (render a Secret). */}}
{{- define "endoriumfort.renderSecret" -}}
{{- if .Values.secrets.existingSecret -}}
{{- else if or .Values.secrets.vaultKey .Values.secrets.license .Values.secrets.relayEnrollSecret .Values.secrets.clusterSharedSecret .Values.secrets.siemWebhookToken .Values.secrets.siemSplunkToken ((.Values.database | default dict).postgresql | default dict).dsn -}}
true
{{- end -}}
{{- end -}}

{{- define "endoriumfort.image" -}}
{{- $tag := default .Chart.AppVersion .Values.image.tag -}}
{{- printf "%s:%s" .Values.image.repository $tag -}}
{{- end -}}

{{/* ── File share service (separate Deployment) ── */}}
{{- define "endoriumfort.files.fullname" -}}
{{- printf "%s-files" (include "endoriumfort.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Distinct name label: the bastion Service must never select these pods. */}}
{{- define "endoriumfort.files.selectorLabels" -}}
app.kubernetes.io/name: {{ include "endoriumfort.name" . }}-files
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "endoriumfort.files.labels" -}}
helm.sh/chart: {{ include "endoriumfort.chart" . }}
{{ include "endoriumfort.files.selectorLabels" . }}
app.kubernetes.io/component: fileshare
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "endoriumfort.files.secretName" -}}
{{- if .Values.fileshare.existingSecret -}}
{{- .Values.fileshare.existingSecret -}}
{{- else -}}
{{- printf "%s-key" (include "endoriumfort.files.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "endoriumfort.files.image" -}}
{{- $tag := default (default .Chart.AppVersion .Values.image.tag) .Values.fileshare.image.tag -}}
{{- printf "%s:%s" .Values.fileshare.image.repository $tag -}}
{{- end -}}

{{/* Fully qualified: nginx resolves it per request, without search domains. */}}
{{- define "endoriumfort.files.upstream" -}}
{{- printf "http://%s.%s.svc.%s:8090" (include "endoriumfort.files.fullname" .) .Release.Namespace .Values.clusterDomain -}}
{{- end -}}

{{/* ── Browser RDP gateway (rdpgate, Enterprise, #296) ── */}}
{{- define "endoriumfort.rdpgate.fullname" -}}
{{- printf "%s-rdpgate" (include "endoriumfort.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "endoriumfort.rdpgate.selectorLabels" -}}
app.kubernetes.io/name: {{ include "endoriumfort.name" . }}-rdpgate
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "endoriumfort.rdpgate.labels" -}}
helm.sh/chart: {{ include "endoriumfort.chart" . }}
{{ include "endoriumfort.rdpgate.selectorLabels" . }}
app.kubernetes.io/component: rdpgate
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "endoriumfort.rdpgate.secretName" -}}
{{- if .Values.rdpgate.existingSecret -}}
{{- .Values.rdpgate.existingSecret -}}
{{- else -}}
{{- printf "%s-key" (include "endoriumfort.rdpgate.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "endoriumfort.rdpgate.image" -}}
{{- $tag := default (default .Chart.AppVersion .Values.image.tag) .Values.rdpgate.image.tag -}}
{{- printf "%s:%s" .Values.rdpgate.image.repository $tag -}}
{{- end -}}

{{/* host:port the bastion dials (plain TCP frames, not HTTP). */}}
{{- define "endoriumfort.rdpgate.addr" -}}
{{- printf "%s.%s.svc.%s:8092" (include "endoriumfort.rdpgate.fullname" .) .Release.Namespace .Values.clusterDomain -}}
{{- end -}}

{{/* ── Application access gate (appgate, #132, #296) ── */}}
{{- define "endoriumfort.appgate.fullname" -}}
{{- printf "%s-appgate" (include "endoriumfort.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "endoriumfort.appgate.selectorLabels" -}}
app.kubernetes.io/name: {{ include "endoriumfort.name" . }}-appgate
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "endoriumfort.appgate.labels" -}}
helm.sh/chart: {{ include "endoriumfort.chart" . }}
{{ include "endoriumfort.appgate.selectorLabels" . }}
app.kubernetes.io/component: appgate
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "endoriumfort.appgate.secretName" -}}
{{- if .Values.appgate.existingSecret -}}
{{- .Values.appgate.existingSecret -}}
{{- else -}}
{{- printf "%s-key" (include "endoriumfort.appgate.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "endoriumfort.appgate.image" -}}
{{- $tag := default (default .Chart.AppVersion .Values.image.tag) .Values.appgate.image.tag -}}
{{- printf "%s:%s" .Values.appgate.image.repository $tag -}}
{{- end -}}

{{/* Fully qualified: nginx in the bastion pod resolves it per request. */}}
{{- define "endoriumfort.appgate.upstream" -}}
{{- printf "http://%s.%s.svc.%s:8091" (include "endoriumfort.appgate.fullname" .) .Release.Namespace .Values.clusterDomain -}}
{{- end -}}

{{/* ── Cluster-internal Service of the bastion (#296): backend port for the
     gate's signed /internal/appgate/* calls, relay CONNECT proxy for both
     gateways. Never exposed by service.type, unlike the main Service. ── */}}
{{- define "endoriumfort.internal.fullname" -}}
{{- printf "%s-internal" (include "endoriumfort.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "endoriumfort.internal.host" -}}
{{- printf "%s.%s.svc.%s" (include "endoriumfort.internal.fullname" .) .Release.Namespace .Values.clusterDomain -}}
{{- end -}}

{{/* True when either gateway is on (values reached through `default dict`
     so --reuse-values from an older release renders as "off"). */}}
{{- define "endoriumfort.gateways.enabled" -}}
{{- if or ((.Values.rdpgate | default dict).enabled) ((.Values.appgate | default dict).enabled) -}}
true
{{- end -}}
{{- end -}}
