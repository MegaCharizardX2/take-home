#!/usr/bin/env bash
# Outpost web identity transition, attached to the AKS Run Command pod.
# One Ready web pod is observed for the whole step: its own service-account token
# asks the API server whether it may read wiz-evidence/panel-marker before and
# after the cluster-admin binding is deleted. Expected first run: allowed -> denied
# on the same pod UID. After the proof the web pods also lose their API route.
# Reruns are safe and report the current decision.
# Each check exits with its own code (101-116); cluster.py maps it to a fixed label.
set -euo pipefail
k=(kubectl -n wiz-web)

phase=$(kubectl -n wiz-evidence get configmap outpost-web-phase -o jsonpath='{.data.phase}') || exit 101
case "$phase" in baseline|outpost) ;; *) exit 102 ;; esac
binding=$(kubectl get clusterrolebinding wiz-web-baseline --ignore-not-found -o name) || exit 103
[[ $phase == baseline || -z $binding ]] || exit 111

pods=$("${k[@]}" get pods -l app=web -o jsonpath='{range .items[*]}{.metadata.name}{"|"}{.metadata.uid}{"|"}{.metadata.deletionTimestamp}{"|"}{.status.conditions[?(@.type=="Ready")].status}{"\n"}{end}') || exit 104
pod='' uid=''
while IFS='|' read -r name id deleting ready; do
    if [[ -z $deleting && $ready == True && $name =~ ^web-[a-z0-9]+-[a-z0-9]+$ && $id =~ ^[a-f0-9-]{36}$ ]]; then
        pod=$name uid=$id
        break
    fi
done <<< "$pods"
[[ -n $pod ]] || exit 104
# A projected serviceAccountToken source means the pod carries an API credential.
projected=$("${k[@]}" get pod "$pod" -o jsonpath='{range .spec.volumes[*]}{.projected.sources[*].serviceAccountToken.path}{end}') || exit 104

# Print allowed, denied, absent or unreachable. The fixed-purpose checker prints only
# the decision and exits 2 when it has no token or gets no review answer.
observe() {
    local out rc=0
    out=$("${k[@]}" exec "$pod" -c web -- /app/check-panel-marker-access 2>/dev/null) || rc=$?
    if [[ -n $projected ]]; then
        if [[ $phase == outpost && $rc == 2 && -z $out ]]; then
            # Rerun after an earlier proof closed the pod's API route: no answer is the goal.
            echo unreachable
            return 0
        fi
        [[ $rc == 0 && ( $out == allowed || $out == denied ) ]] || return 1
        echo "$out"
    else
        [[ $rc == 2 && -z $out ]] || return 1
        echo absent
    fi
}

# Exercise the jq features needed below before the irreversible binding removal.
jq -ne 'all([true][]; .)' >/dev/null 2>&1 || exit 114
# Before the irreversible removal: the authorizer must answer a cleanly-denied review for a
# web service account with no binding (the "after" decision), and network.yaml must pass the API
# server, so a later failure cannot strand the one-time proof.
probe=$(kubectl create --validate=false -f - -o 'jsonpath={.status.allowed}{"|"}{.status.evaluationError}{"|"}' <<'JSON'
{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","spec":{"user":"system:serviceaccount:wiz-web:outpost-probe","groups":["system:serviceaccounts","system:serviceaccounts:wiz-web","system:authenticated"],"resourceAttributes":{"namespace":"wiz-evidence","verb":"get","group":"","resource":"configmaps","name":"panel-marker"}}}
JSON
) || exit 119
[[ $probe == 'false||' ]] || exit 119
kubectl apply --server-side --field-manager=outpost-infra --dry-run=server -f network.yaml >/dev/null || exit 120
before=$(observe) || exit 105
printf 'pod %s %s\nbefore %s\n' "$pod" "$uid" "$before"
if [[ -n $binding ]]; then
    [[ $before == allowed ]] || exit 105
    kubectl delete clusterrolebinding wiz-web-baseline --ignore-not-found >/dev/null || exit 106
fi
remaining=$(kubectl get clusterrolebinding wiz-web-baseline --ignore-not-found -o name) || exit 103
[[ -z $remaining ]] || exit 107
# RBAC changes reach the authorizer within seconds; allow up to a minute.
# A transient exec failure must not end the one-time proof: retry it a few times.
after=allowed
failures=0
for ((attempt = 0; attempt < 20; attempt++)); do
    if ! next=$(observe); then
        ((++failures < 4)) || exit 105
        sleep 3
        continue
    fi
    failures=0
    after=$next
    [[ $after == allowed ]] || break
    sleep 3
done
[[ $after != allowed ]] || exit 108
# The proof only counts if the same pod answered both times.
now=$("${k[@]}" get pod "$pod" -o jsonpath='{.metadata.uid}{"|"}{.metadata.deletionTimestamp}') || exit 109
[[ $now == "$uid|" ]] || exit 109
printf 'after %s\n' "$after"
if [[ $phase == baseline ]]; then
    kubectl -n wiz-evidence patch configmap outpost-web-phase --type=json \
        -p='[{"op":"test","path":"/data/phase","value":"baseline"},{"op":"replace","path":"/data/phase","value":"outpost"}]' >/dev/null || exit 110
fi
# Rotate the old token-bearing pods while their API route is still available.
# Otherwise the release guard could never distinguish denial from a broken exec.
"${k[@]}" patch deployment web --type=merge -p '{"spec":{"template":{"spec":{"automountServiceAccountToken":false}}}}' >/dev/null || exit 115
"${k[@]}" rollout status deployment/web --timeout=300s >/dev/null || exit 116
# Only now, with the proof recorded: no token AND no route. Apply the hardened
# network.yaml (no API egress for web) and drop the baseline-only transition policy.
kubectl apply --server-side --field-manager=outpost-infra -f network.yaml >/dev/null || exit 112
kubectl -n wiz-web delete networkpolicy tasky-api-transition --ignore-not-found >/dev/null || exit 112
# Every wiz-web egress rule must name destinations, and the only address allowed is MongoDB.
policies=$("${k[@]}" get networkpolicy -o json) || exit 113
jq -e '([.items[].metadata.name] | sort) == ["default-deny", "tasky"] and
       all(.items[].spec.egress[]?; (.to // []) | length > 0 and all(.[]; .ipBlock == null or .ipBlock.cidr == "10.84.2.36/32"))' \
    <<< "$policies" >/dev/null || exit 113
printf 'phase outpost\napi egress closed\n'
