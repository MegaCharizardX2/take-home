#!/usr/bin/env bash
# Called before a full plan: both workloads must be running, and the CMK
# prerequisites must already be in state before the backup account switches keys.
set -euo pipefail
stage=$1
[[ $stage == outpost ]] || { echo 'Only the outpost stage can be planned.' >&2; exit 2; }
resources=$(terraform -chdir=infra state list)
if ! grep -Fxq 'azurerm_disk_encryption_set.mongo' <<<"$resources"; then
    echo 'Complete the disk-encryption-set bootstrap before a full run.' >&2
    exit 1
fi
if grep -Fxq 'azapi_resource.aks' <<<"$resources"; then
    power=$(az aks show -g takehome-rg -n aks-outpost --query powerState.code -o tsv --only-show-errors)
    [[ $power == Running ]] || { echo 'AKS is not running.' >&2; exit 1; }
fi
if grep -Fxq 'azurerm_linux_virtual_machine.mongo' <<<"$resources"; then
    power=$(az vm get-instance-view -g takehome-rg -n vm-mongo \
        --query "instanceView.statuses[?starts_with(code, 'PowerState/')].code | [0]" -o tsv --only-show-errors)
    [[ $power == PowerState/running ]] || { echo 'Mongo VM is not running.' >&2; exit 1; }
fi
private_first=false
if grep -Fxq 'azurerm_storage_account.backup' <<<"$resources"; then
    if ! grep -Fxq 'azurerm_key_vault_key.backup' <<<"$resources" ||
       ! grep -Fxq -e 'azurerm_role_assignment.backup_cmk' -e 'azurerm_role_assignment.lab["cmk"]' <<<"$resources"; then
        echo 'The backup key and its id-backup-cmk grant must exist before the CMK switch.' >&2
        exit 1
    fi
    # Decide from the LIVE account, not from Terraform outputs or saved state.
    # backup_stage depends on a variable alone, so a failed apply can save
    # "outpost" before the storage update runs; and a timed-out update can leave
    # Azure changed while state is stale. plan_gate.py judges the refreshed
    # "before" values, so the preflight must read the same live truth.
    account=$(terraform -chdir=infra show -json | jq -r '
        [.values.root_module.resources[] | select(.address == "azurerm_storage_account.backup")] |
        if length != 1 then error("Missing backup account state") else .[0].values.name end')
    [[ $account =~ ^stoutpost[0-9a-f]{10}$ ]] || { echo 'Invalid backup account in state.' >&2; exit 1; }
    live=$(az storage account show -g takehome-rg -n "$account" \
        --query '[publicNetworkAccess, encryption.keySource]' -o tsv --only-show-errors | tr '\t\n' '  ' | tr '[:upper:]' '[:lower:]')
    read -r network key_source <<<"$live"
    case "$network/$key_source" in
        enabled/microsoft.storage|none/microsoft.storage) private_first=true ;;  # step A: still public, no CMK
        disabled/microsoft.storage|disabled/microsoft.keyvault|enabled/microsoft.keyvault|none/microsoft.keyvault) private_first=false ;;
        # Any other value (e.g. a network security perimeter mode) is outside this lab's design:
        # stop and inspect rather than guess a step.
        *) echo 'Unsupported or unreadable live backup storage settings; inspect the account before retrying.' >&2; exit 1 ;;
    esac
    case "$private_first" in
        true|false) ;;
        *) echo 'Could not identify the backup storage step.' >&2; exit 1 ;;
    esac
fi
printf 'private_first=%s\n' "$private_first" >> "$GITHUB_OUTPUT"
echo 'Verified power state and the backup CMK prerequisites.'
