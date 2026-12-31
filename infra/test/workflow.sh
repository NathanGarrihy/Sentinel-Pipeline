#!/bin/bash
# Runs the step that stores a bundle, word for word as it is in evidence.yml, with the rights of
# the role that it gets.
set -euo pipefail
cd "$(mktemp -d)"

store() { jq --raw-output ".EVIDENCE_$1.value" /shared/store.json; }

# Writes a file that sets the keys of a role. moto doesn't look at who takes it.
take() {
  aws sts assume-role-with-web-identity --role-arn "$(store "$1")" \
    --role-session-name test --web-identity-token "not looked at" \
    | jq --raw-output '.Credentials | "export AWS_ACCESS_KEY_ID=\(.AccessKeyId)",
        "export AWS_SECRET_ACCESS_KEY=\(.SecretAccessKey)",
        "export AWS_SESSION_TOKEN=\(.SessionToken)"' > "$1"
}

step() {
  tr -d '\r' < "/workflows/$1" | sed -n "/- name: $2\$/,/^\$/p" | sed '1,/ run: |$/d' > step.sh
  [ -s step.sh ] || { echo "$1 has no step \"$2\"" >&2; exit 1; }
}

take WRITER_ROLE
take READER_ROLE
# From now on, moto looks at what a role may do
curl --fail --silent --show-error --output /dev/null --header "Content-Type: text/plain" \
  --data 0 "$AWS_ENDPOINT_URL/moto-api/reset-auth"

export BUCKET
BUCKET=$(store BUCKET)
echo "a bundle" > evidence.zip
step evidence.yml "Store the bundle"
source WRITER_ROLE
bash -e step.sh
if bash -e step.sh; then
  echo "A second bundle took the place of the first" >&2
  exit 1
fi

source READER_ROLE
aws s3api get-object --bucket "$BUCKET" copy.zip \
  --key "evidence/$(sha256sum evidence.zip | cut -d ' ' -f 1).zip"
[ "$(cat copy.zip)" = "a bundle" ]
echo "OK: the step stores a bundle under its own SHA-256, and only once"
