#!/usr/bin/env bash
# Does this image judge? Good code must pass, bad code must not, and every scanner must have run.
#
#   .github/smoke-test-sentinel.sh IMAGE
set -euo pipefail
image=$1

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work"/{good,bad,out,cache}
echo 'print("hello")' > "$work/good/app.py"
echo 'eval(input())' > "$work/bad/app.py"
# Trivy leaves out secrets in these places unless .trivy-secrets.yml switches that off. The key is
# put together here, so that this script does not count as a leak.
key="ghp_$(printf 'A1b%.0s' {1..12})"
leaks=(a.dist-info/a.py test/a.py examples/a.py lib/vendor/a.py usr/lib/a.py lib/locale/a.py
  README.md opt/yarn-v1.0/a.py usr/local/go/a.py usr/local/lib/python3/a.py usr/lib/gems/a.py
  usr/src/wordpress/a.py var/log/anaconda/a.py)
for leak in "${leaks[@]}"; do
  mkdir -p "$(dirname "$work/bad/$leak")"
  echo "token = '$key'" > "$work/bad/$leak"
done

in_image() {
  docker run --rm --user "$(id -u):$(id -g)" -v "$work/cache:/cache" \
    -v "$work/good:/good:ro" -v "$work/bad:/bad:ro" -v "$work/out:/out" "$@"
}
expect() {
  local wanted=$1 got=0
  shift
  in_image "$@" || got=$?
  [ "$got" = "$wanted" ] || { echo "exit $got instead of $wanted: $*" >&2; exit 1; }
}

expect 0 "$image" scan /good -o /out/good.zip --skip-signing
# Checkov is advisory, so the exit code does not tell if it broke.
for scanner in semgrep trivy checkov syft; do
  unzip -p "$work/out/good.zip" "pdr/pdr-$scanner.json" | grep -qE '"decision": ?"PASS"' \
    || { echo "$scanner did not pass good code" >&2; exit 1; }
done
expect 3 "$image" verify /out/good.zip --target /good  # sound, but unsigned

expect 1 "$image" scan /bad -o /out/bad.zip --skip-signing
# A scanner that crashed is exit 1 too.
unzip -p "$work/out/bad.zip" pdr/pdr-semgrep.json | grep -q dangerous-eval \
  || { echo "eval() was not found" >&2; exit 1; }
report=$(unzip -p "$work/out/bad.zip" raw/trivy-output.json)
for leak in "${leaks[@]}"; do
  grep -qF "\"Target\": \"$leak\"" <<< "$report" \
    || { echo "the key in $leak was not found" >&2; exit 1; }
done

expect 0 --entrypoint cosign "$image" version
echo "The image works."
