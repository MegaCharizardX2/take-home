import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("backup-preflight.sh")


class BackupPreflight(unittest.TestCase):
    def test_step_a_is_only_for_existing_public_storage_without_a_cmk(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            terraform = folder / "terraform"
            terraform.write_text(
                '#!/bin/sh\ncase "$2" in\n'
                'state) cat "$STATE_LIST" ;;\n'
                'show) cat "$STATE_JSON" ;;\n'
                '*) exit 1 ;;\nesac\n'
            )
            terraform.chmod(0o700)
            state_list = folder / "resources"
            state_json = folder / "state.json"
            output = folder / "output"
            az = folder / "az"
            az.write_text('#!/bin/sh\nprintf "%s\\t%s\\n" "$LIVE_NETWORK" "$LIVE_KEY"\n')
            az.chmod(0o700)
            env = dict(os.environ, PATH=f"{folder}:{os.environ['PATH']}",
                       STATE_LIST=str(state_list), STATE_JSON=str(state_json), GITHUB_OUTPUT=str(output))
            resources = ["azurerm_disk_encryption_set.mongo", "azurerm_storage_account.backup",
                         "azurerm_key_vault_key.backup", "azurerm_role_assignment.backup_cmk"]
            # The choice follows the LIVE account only. Saved state and outputs can be
            # stale after a failed apply (e.g. backup_stage already "outpost").
            for existing, network, key, stage, expected in (
                (True, "Enabled", "Microsoft.Storage", None, "true"),         # Phase 1: step A first
                (True, "None", "Microsoft.Storage", None, "true"),            # unset means public
                (True, "Enabled", "Microsoft.Storage", "outpost", "true"),    # failed apply saved the output first
                (True, "Disabled", "Microsoft.Storage", None, "false"),       # interrupted A: storage already private
                (True, "Disabled", "Microsoft.Storage", "outpost", "false"),
                (True, "Disabled", "Microsoft.Keyvault", "outpost", "false"), # done: B keeps the CMK
                (True, "Enabled", "Microsoft.Keyvault", None, "false"),       # never remove an existing CMK
                (True, "Disabled", "Microsoft.KeyVault", None, "false"),      # key-source casing varies
                (False, None, None, None, "false"),                           # fresh account
            ):
                with self.subTest(existing=existing, network=network, key=key, stage=stage):
                    state_list.write_text("\n".join(resources if existing else resources[:1]) + "\n")
                    state_json.write_text(json.dumps({"values": {
                        "outputs": {"backup_stage": {"value": stage}} if stage else {},
                        "root_module": {"resources": [{
                            "address": "azurerm_storage_account.backup",
                            "values": {"name": "stoutpost0123456789"},
                        }] if existing else []},
                    }}))
                    output.write_text("")
                    subprocess.run(["bash", str(SCRIPT), "outpost"], env=dict(env, LIVE_NETWORK=str(network), LIVE_KEY=str(key)),
                                   check=True, capture_output=True, text=True)
                    self.assertEqual(output.read_text(), f"private_first={expected}\n")

    def test_unreadable_live_settings_stop_the_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "terraform").write_text(
                '#!/bin/sh\ncase "$2" in\nstate) printf "%s\\n" azurerm_disk_encryption_set.mongo azurerm_storage_account.backup '
                'azurerm_key_vault_key.backup azurerm_role_assignment.backup_cmk ;;\n'
                'show) echo \'{"values":{"root_module":{"resources":[{"address":"azurerm_storage_account.backup","values":{"name":"stoutpost0123456789"}}]}}}\' ;;\n'
                '*) exit 1 ;;\nesac\n')
            (folder / "az").write_text('#!/bin/sh\nprintf "\\n"\n')
            for f in ("terraform", "az"):
                (folder / f).chmod(0o700)
            env = dict(os.environ, PATH=f"{folder}:{os.environ['PATH']}", GITHUB_OUTPUT=str(folder / "output"))
            result = subprocess.run(["bash", str(SCRIPT), "outpost"], env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
