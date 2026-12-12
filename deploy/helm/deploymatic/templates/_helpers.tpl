{{- define "deploymatic.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "deploymatic.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "deploymatic.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "deploymatic.selectorLabels" -}}
app.kubernetes.io/name: {{ include "deploymatic.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "deploymatic.labels" -}}
helm.sh/chart: {{ include "deploymatic.chart" . }}
{{ include "deploymatic.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "deploymatic.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "deploymatic.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/* Image reference: by digest when one is set, else by tag. */}}
{{- define "deploymatic.image" -}}
{{- $digest := .Values.image.digest | default "" }}
{{- if $digest }}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" $digest) }}
{{- fail "image.digest must look like sha256:<64 hex characters>" }}
{{- end }}
{{- printf "%s@%s" .Values.image.repository $digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}
{{- end }}

{{/* deploymatic.yaml: chart defaults for `server`, overridden by `config`. */}}
{{- define "deploymatic.config" -}}
{{- $cfg := deepCopy (default (dict) .Values.config) }}
{{- if not $cfg.issuers }}
{{- fail "config.issuers is required (or set existingConfigSecret)" }}
{{- end }}
{{- if not $cfg.projects }}
{{- fail "config.projects needs at least one project (or set existingConfigSecret)" }}
{{- end }}
{{- $server := dict "listen" (printf "0.0.0.0:%d" (int .Values.containerPort)) "database" "/var/lib/deploymatic/deploymatic.db" "cosign_binary" "/usr/local/bin/cosign" }}
{{- $_ := set $cfg "server" (mergeOverwrite $server (default (dict) $cfg.server)) }}
{{- toYaml $cfg }}
{{- end }}

{{- define "deploymatic.automountToken" -}}
{{- if or .Values.serviceAccount.automountToken (gt (len .Values.rbac.namespaces) 0) }}true{{ else }}false{{ end }}
{{- end }}
