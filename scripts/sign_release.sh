#!/usr/bin/env bash
# Run on the release runner from the protected workflow revision, even for an older tag.
set -euo pipefail
[[ "$GITHUB_REF" == refs/heads/main ]] || { echo "Expected protected main" >&2; exit 1; }
mode=$1
shift
case "$mode" in
  --preflight) [[ $# == 0 ]] || exit 2 ;;
  --sign)
    : "${CERT_IDENTITY:?}" "${CERT_OIDC_ISSUER:?}"
    bundles=$1
    shift
    [[ $# -gt 0 ]] || exit 2
    mkdir -p "$bundles"
    for artifact in "$@"; do
      [[ -s "$artifact" && ! -L "$artifact" ]] || { echo "Invalid input $artifact" >&2; exit 1; }
      [[ ! -e "$bundles/$(basename "$artifact").sigstore.json" ]] || exit 1
    done ;;
  *) exit 2 ;;
esac

# Keep signing dependencies independent of the wheel under test.
work=$(mktemp -d "${RUNNER_TEMP:?}/release-signer.XXXXXXXX")
python -I -m venv "$work/env"
py="$work/env/bin/python"
"$py" -I -m pip install --disable-pip-version-check sigstore==4.6.0 tuf==7.0.1
trust_config="$work/production.json"
"$py" -I - "$trust_config" <<'PY'
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import sys

from sigstore._utils import read_embedded
from sigstore.models import ClientTrustConfig
from tuf.ngclient import Updater

repository = "https://tuf-repo-cdn.sigstore.dev"
with TemporaryDirectory() as directory:
    metadata = Path(directory) / "metadata"
    targets = Path(directory) / "targets"
    metadata.mkdir()
    targets.mkdir()
    updater = Updater(
        str(metadata), repository, str(targets), f"{repository}/targets/",
        bootstrap=read_embedded("root.json", repository),
    )
    updater.refresh()
    documents = {}
    for name, target in (
        ("trustedRoot", "trusted_root.json"),
        ("signingConfig", "signing_config_rekor_v2.v0.2.json"),
    ):
        info = updater.get_targetinfo(target)
        if info is None:
            raise SystemExit(f"Missing trusted Sigstore target: {target}")
        documents[name] = json.loads(Path(updater.download_target(info)).read_bytes())
    config = json.dumps({
        "mediaType": ClientTrustConfig.ClientTrustConfigType.CONFIG_0_1.value,
        **documents,
    })
    client = ClientTrustConfig.from_json(config)
    client.force_tlog_version = 2
    signing = client.signing_config
    signing.get_fulcio()
    if not signing.get_tlogs():
        raise SystemExit("No active production Rekor v2 log")
    Path(sys.argv[1]).write_text(config, encoding="utf-8")
PY

echo "Production Rekor v2 trust configuration verified"
[[ "$mode" == --sign ]] || exit 0
for artifact in "$@"; do
  bundle="$bundles/$(basename "$artifact").sigstore.json"
  "$py" -I -m sigstore --trust-config "$trust_config" sign --bundle "$bundle" --rekor-version 2 "$artifact"
  test -s "$bundle"
  "$py" -I -m sigstore --trust-config "$trust_config" verify identity "$artifact" \
    --bundle "$bundle" --cert-identity "$CERT_IDENTITY" --cert-oidc-issuer "$CERT_OIDC_ISSUER"
  echo "SIGSTORE_VERIFIED=$(basename "$bundle")"
done
