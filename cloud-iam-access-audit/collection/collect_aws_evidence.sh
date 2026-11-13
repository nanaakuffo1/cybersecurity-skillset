#!/usr/bin/env bash
# Read-only AWS evidence collection for one account, using an IAM Identity Center (SSO) profile
# that has the SecurityAudit or ReadOnlyAccess permission set.
#
#   aws sso login --profile prod-audit
#   ./collect_aws_evidence.sh prod-audit ../evidence/2026_Q4
#
# Produces the file names iam_audit expects:
#   cred-report-<id>_<date>.csv, cloudtrail-root_<id>_<date>.json, cloudtrail-createaccesskey_<id>_<date>.json,
#   iam-password-policy_<id>_<date>.json, cloudtrail-trails_<id>_<date>.json
#
# Notes
# - generate-credential-report only (re)builds the report; it does not change any resource.
# - IAM and root sign-in events are global and recorded in us-east-1, so CloudTrail lookups MUST use
#   --region us-east-1. Event history only keeps 90 days.
# - The console "Download events" CSV works too; iam_audit reads the console CSV format.
set -euo pipefail
PROFILE="$1"; OUT="$2"; D=$(date +%F)
mkdir -p "$OUT"
ID=$(aws sts get-caller-identity --profile "$PROFILE" --query Account --output text)
echo "Account $ID via $PROFILE"

aws iam generate-credential-report --profile "$PROFILE" >/dev/null
until [ "$(aws iam generate-credential-report --profile "$PROFILE" --query State --output text)" = "COMPLETE" ]; do sleep 2; done
aws iam get-credential-report --profile "$PROFILE" --query Content --output text | base64 -d > "$OUT/cred-report-${ID}_${D}.csv"

START=$(date -u -d '-90 days' +%FT%TZ 2>/dev/null || date -u -v-90d +%FT%TZ)
for pair in "Username=root:root" "EventName=CreateAccessKey:createaccesskey" "EventName=CreateUser:createuser"; do
  attr=${pair%%:*}; name=${pair##*:}
  aws cloudtrail lookup-events --region us-east-1 --profile "$PROFILE" --start-time "$START" \
    --lookup-attributes AttributeKey=${attr%%=*},AttributeValue=${attr##*=} > "$OUT/cloudtrail-${name}_${ID}_${D}.json"
done

aws iam get-account-password-policy --profile "$PROFILE" > "$OUT/iam-password-policy_${ID}_${D}.json" 2>/dev/null \
  || echo '{"PasswordPolicy": null, "Note": "NoSuchEntity: AWS default policy in effect"}' > "$OUT/iam-password-policy_${ID}_${D}.json"

TRAILS=$(aws cloudtrail describe-trails --profile "$PROFILE" --region us-east-1 --include-shadow-trails --output json)
echo "$TRAILS" | python3 - "$PROFILE" > "$OUT/cloudtrail-trails_${ID}_${D}.json" <<'PY'
import json, subprocess, sys
profile = sys.argv[1]
trails = json.load(sys.stdin).get("trailList", [])
for t in trails:
    st = subprocess.run(["aws", "cloudtrail", "get-trail-status", "--name", t["TrailARN"], "--region", t["HomeRegion"],
                         "--profile", profile, "--output", "json"], capture_output=True, text=True)
    t["Status"] = json.loads(st.stdout) if st.returncode == 0 else {"IsLogging": None}
print(json.dumps({"trailList": trails}, indent=2, default=str))
PY
ls -l "$OUT" | grep "$ID"
