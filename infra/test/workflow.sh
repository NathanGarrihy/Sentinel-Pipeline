#!/bin/bash
# Runs the steps that store a bundle and fetch it again, word for word as they are in the
# workflows, each with the rights of the role that it gets.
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
  bash -e step.sh
}

take WRITER_ROLE
take READER_ROLE
# From now on, moto looks at what a role may do
curl --fail --silent --show-error --output /dev/null --header "Content-Type: text/plain" \
  --data 0 "$AWS_ENDPOINT_URL/moto-api/reset-auth"

export BUCKET
BUCKET=$(store BUCKET)
echo "a bundle" > evidence.zip
source WRITER_ROLE
step evidence.yml "Store the bundle"
if (step evidence.yml "Store the bundle"); then
  echo "A second bundle took the place of the first" >&2
  exit 1
fi

# An image whose statement names this bundle, as cosign would print it. Another one came before.
mkdir bin
echo '#!/bin/sh' > bin/docker
cat > bin/cosign << 'END'
#!/bin/sh
for sha256 in 0000 $(sha256sum evidence.zip); do
  jq --null-input --compact-output --arg sha256 "$sha256" \
    '{payload: ({predicate: {commit: "c0ffee", evidence_sha256: $sha256}} | tojson | @base64)}'
done | head -2
END
chmod +x bin/*
export GITHUB_OUTPUT=output GITHUB_REPOSITORY=Octo-Org/Octo-Repo GITHUB_ACTOR=x GH_TOKEN=x
export DIGEST=sha256:abc IDENTITY=x ISSUER=x
PATH="$PWD/bin:$PATH" step deploy.yml "Ask the image for its evidence"
grep --quiet --line-regexp "name=ghcr.io/octo-org/octo-repo/demo@sha256:abc" output
grep --quiet --line-regexp "commit=c0ffee" output

SHA256=$(sed -n 's/^sha256=//p' output)
export SHA256
rm evidence.zip
source READER_ROLE
step deploy.yml "Fetch it from the evidence store"
[ "$(cat evidence.zip)" = "a bundle" ]
echo "OK: a bundle is stored under its own SHA-256, only once, and found through the statement"
