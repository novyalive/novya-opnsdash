{{- define "opnsdash.name" -}}
{{- if contains "opnsdash" .Release.Name }}{{ .Release.Name | trunc 50 | trimSuffix "-" }}{{ else }}{{ printf "%s-opnsdash" .Release.Name | trunc 50 | trimSuffix "-" }}{{ end }}
{{- end }}

{{- define "opnsdash.selector" -}}
app.kubernetes.io/name: opnsdash
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "opnsdash.labels" -}}
{{ include "opnsdash.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}
