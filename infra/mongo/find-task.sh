#!/bin/bash
# Panel proof that a task created in the app is stored in MongoDB.
# Run from a workstation, no SSH needed:
#   az vm run-command invoke -g takehome-rg -n vm-mongo --command-id RunShellScript \
#     --scripts @infra/mongo/find-task.sh --parameters <task-id>
# It signs in as the read-only outpost-backup user. The credential is read
# inside mongosh from the root-only file the commissioning step wrote, so it
# never appears in argv, the environment or the output. Only the matching
# task's _id, name and status are printed.
set -euo pipefail
id=${1:-}
[[ $id =~ ^[0-9a-f]{24}$ ]] || { echo 'Usage: find-task.sh <24-character hex task id>' >&2; exit 2; }
export MONGOSH_DISABLE_TELEMETRY=1 TASK_ID=$id
mongosh --quiet --norc 'mongodb://127.0.0.1:27017/?directConnection=true' --eval '
const fs = require("fs");
const uri = JSON.parse(fs.readFileSync("/etc/outpost/backup.json", "utf8")).uri;
const cred = /^mongodb:\/\/(outpost-backup):([a-f0-9]{64})@127\.0\.0\.1:27017\/\?authSource=admin$/.exec(uri);
if (!cred) throw new Error("Unexpected backup credential format");
const result = db.getSiblingDB("admin").auth(cred[1], cred[2]);
if (!(result === 1 || result?.ok === 1)) throw new Error("Authentication failed");
const doc = db.getSiblingDB("go-mongodb").todos.findOne(
  { _id: ObjectId(process.env.TASK_ID) }, { _id: 1, name: 1, status: 1 });
print(doc ? "FOUND " + EJSON.stringify(doc) : "NOT FOUND " + process.env.TASK_ID);
'
