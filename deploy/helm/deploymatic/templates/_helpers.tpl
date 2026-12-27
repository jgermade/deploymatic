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
{{- $admin := deepCopy (default (dict) $cfg.admin) }}
{{- if and .Values.domain (not $admin.public_url) }}
{{- $_ := set $admin "public_url" (printf "https://%s" .Values.domain) }}
{{- end }}
{{- if not $admin.public_url }}
{{- fail "set domain (or config.admin.public_url): the admin panel, and its first-boot setup page, need the public URL" }}
{{- end }}
{{- $_ := set $cfg "admin" $admin }}
{{- if not $cfg.issuers }}
{{- $_ := set $cfg "issuers" (dict "github" (dict "url" "https://token.actions.githubusercontent.com")) }}
{{- end }}
{{- $server := dict "listen" (printf "0.0.0.0:%d" (int .Values.containerPort)) "database" "/var/lib/deploymatic/deploymatic.db" "cosign_binary" "/usr/local/bin/cosign" }}
{{- $_ := set $cfg "server" (mergeOverwrite $server (default (dict) $cfg.server)) }}
{{- toYaml $cfg }}
{{- end }}

{{/* Secret with the key of the stored credentials; empty when there is none. */}}
{{- define "deploymatic.secretsKeyName" -}}
{{- if .Values.secretsKey.existingSecret }}
{{- .Values.secretsKey.existingSecret }}
{{- else if .Values.secretsKey.create }}
{{- printf "%s-secrets-key" (include "deploymatic.fullname" . | trunc 51 | trimSuffix "-") }}
{{- end }}
{{- end }}

{{- define "deploymatic.automountToken" -}}
{{- if or .Values.serviceAccount.automountToken (gt (len .Values.rbac.namespaces) 0) .Values.rbac.panelGrants.enabled .Values.selfUpdate.enabled }}true{{ else }}false{{ end }}
{{- end }}

{{/* Labels of RBAC objects: without the chart version, so an upgrade leaves them as
they are and the self-updater needs no right to change them. */}}
{{- define "deploymatic.rbacLabels" -}}
{{ include "deploymatic.selectorLabels" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/* Cluster-wide names: with the namespace, so two installs do not collide. */}}
{{- define "deploymatic.panelGrantsRole" -}}
{{- printf "%s-%s-deployer" .Release.Namespace (include "deploymatic.fullname" .) }}
{{- end }}

{{/* Namespaces the panel cannot be let into, comma-separated. */}}
{{- define "deploymatic.protectedNamespaces" -}}
{{- concat (list "kube-system" "kube-public" "kube-node-lease" .Release.Namespace) .Values.rbac.panelGrants.protectedNamespaces | uniq | join "," }}
{{- end }}

{{- define "deploymatic.updaterName" -}}
{{- printf "%s-updater" (include "deploymatic.fullname" . | trunc 38 | trimSuffix "-") }}
{{- end }}

{{/* Not the server's labels: its Service and Deployment must not select these pods. */}}
{{- define "deploymatic.updaterSelectorLabels" -}}
app.kubernetes.io/name: {{ include "deploymatic.name" . | trunc 55 | trimSuffix "-" }}-updater
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "deploymatic.updaterLabels" -}}
helm.sh/chart: {{ include "deploymatic.chart" . }}
{{ include "deploymatic.updaterSelectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/* Pod spec shared by the updater and its Job. Takes root, args and (updater) job. */}}
{{- define "deploymatic.updaterPod" -}}
{{- $root := .root -}}
{{- with $root.Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
serviceAccountName: {{ include "deploymatic.updaterName" $root }}
securityContext:
  {{- toYaml $root.Values.podSecurityContext | nindent 2 }}
{{- if not .job }}
restartPolicy: Never
{{- end }}
containers:
  - name: updater
    image: {{ include "deploymatic.image" $root | quote }}
    imagePullPolicy: {{ $root.Values.image.pullPolicy }}
    args: {{ toJson .args }}
    env:
      # helm, cosign and kubectl keep their caches under HOME.
      - name: HOME
        value: /tmp
      - name: DEPLOYMATIC_SELF_UPDATE_NAMESPACE
        value: {{ $root.Release.Namespace | quote }}
      - name: DEPLOYMATIC_SELF_UPDATE_CONFIGMAP
        value: {{ include "deploymatic.updaterName" $root | quote }}
      {{- if .job }}
      - name: DEPLOYMATIC_SELF_UPDATE_JOB
        value: {{ .job | quote }}
      {{- else }}
      - name: DEPLOYMATIC_SELF_UPDATE_RELEASE
        value: {{ $root.Release.Name | quote }}
      - name: DEPLOYMATIC_SELF_UPDATE_CHART
        value: {{ $root.Values.selfUpdate.chart | quote }}
      {{- end }}
      {{- with $root.Values.selfUpdate.env }}
      {{- toYaml . | nindent 6 }}
      {{- end }}
    securityContext:
      {{- toYaml $root.Values.securityContext | nindent 6 }}
    {{- with $root.Values.selfUpdate.resources }}
    resources:
      {{- toYaml . | nindent 6 }}
    {{- end }}
    volumeMounts:
      - name: tmp
        mountPath: /tmp
volumes:
  - name: tmp
    emptyDir: {}
{{- with $root.Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with $root.Values.affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with $root.Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end }}

{{/* The Job that runs one update. The updater completes its name and version. It is
not part of the release, so the upgrade it runs does not replace it. */}}
{{- define "deploymatic.updateJob" -}}
apiVersion: batch/v1
kind: Job
metadata:
  name: {{ include "deploymatic.updaterName" . }}
  labels:
    {{- include "deploymatic.updaterSelectorLabels" . | nindent 4 }}
spec:
  backoffLimit: 0
  activeDeadlineSeconds: 1080
  ttlSecondsAfterFinished: 604800
  template:
    metadata:
      labels:
        app.kubernetes.io/name: {{ include "deploymatic.updaterName" . }}-job
    spec:
      {{- include "deploymatic.updaterPod" (dict "root" . "args" (list "update-release")) | nindent 6 }}
{{- end }}
