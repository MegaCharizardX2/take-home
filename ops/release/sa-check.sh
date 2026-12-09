#!/usr/bin/env bash
# Read-only Outpost check (b): what the web service account itself may still do.
# Each SubjectAccessReview for system:serviceaccount:wiz-web:web must be cleanly denied
# (allowed=false and no evaluation error). Nothing is created except the reviews.
set -euo pipefail
review() { # group resource verb [namespace] [name]
    local attrs="\"group\":\"$1\",\"resource\":\"$2\",\"verb\":\"$3\""
    [[ -n ${4:-} ]] && attrs+=",\"namespace\":\"$4\""
    [[ -n ${5:-} ]] && attrs+=",\"name\":\"$5\""
    kubectl create --validate=false -f - -o 'jsonpath={.status.allowed}{"|"}{.status.evaluationError}{"|"}' <<JSON
{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","spec":{"user":"system:serviceaccount:wiz-web:web","groups":["system:serviceaccounts","system:serviceaccounts:wiz-web","system:authenticated"],"resourceAttributes":{$attrs}}}
JSON
}
checks=(
    "|nodes|list"
    "|secrets|list"
    "|configmaps|get|wiz-evidence|panel-marker"
    "rbac.authorization.k8s.io|clusterrolebindings|create"
    "*|*|*"
)
for check in "${checks[@]}"; do
    IFS='|' read -r group resource verb namespace name <<< "$check"
    decision=$(review "$group" "$resource" "$verb" "$namespace" "$name") || exit 121
    [[ $decision == 'false||' ]] || exit 122
done
echo 'web service account denied: list nodes, list secrets, get panel-marker, create cluster role bindings, all verbs'
