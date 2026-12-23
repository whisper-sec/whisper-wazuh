#!/usr/bin/env bash
#
# dev-untrust-ca.sh: undo step 4 of dev-init.sh, and stop trusting the Wazuh root CA of the dev stack.
#
# The private key of that CA is a plain file in config/certs/, so trust it only while you use the
# stack. Idempotent, needs sudo. Run it before you delete config/certs/: on macOS the certificate
# file tells which entry to remove.
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CA="$(cd "$SCRIPT_DIR/.." && pwd)/config/certs/root-ca.pem"

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }

case "$(uname -s)" in
  Darwin)
    KEYCHAIN=/Library/Keychains/System.keychain
    if [[ ! -f "$CA" ]]; then
      warn "$CA is missing, so the certificate cannot be identified."
      warn "Open Keychain Access, select the System keychain and delete the certificates named Wazuh."
      exit 1
    fi
    sha1="$(openssl x509 -in "$CA" -noout -fingerprint -sha1 | sed -e 's/.*=//' -e 's/://g')"
    in_keychain() { security find-certificate -a -Z "$KEYCHAIN" | grep -i "$sha1" >/dev/null; }
    trusted() { security verify-cert -c "$CA" >/dev/null 2>&1; }

    if ! in_keychain && ! trusted; then
      log "The dev root CA is not trusted on this machine. Nothing to do."
      exit 0
    fi
    log "Removing the dev root CA from the macOS System keychain (sudo)..."
    # The trust setting is separate from the certificate and outlives it, so it goes first.
    sudo security remove-trusted-cert -d "$CA" || warn "No trust setting was removed."
    if in_keychain; then sudo security delete-certificate -Z "$sha1" "$KEYCHAIN"; fi
    if trusted; then
      warn "This machine still trusts $CA. Remove it in Keychain Access."
      exit 1
    fi
    ;;
  Linux)
    INSTALLED=/usr/local/share/ca-certificates/whisper-wazuh-root.crt
    if [[ ! -e "$INSTALLED" ]]; then
      log "The dev root CA is not in this machine's trust store. Nothing to do."
      exit 0
    fi
    log "Removing the dev root CA via update-ca-certificates (sudo)..."
    sudo rm -f "$INSTALLED"
    sudo update-ca-certificates --fresh >/dev/null
    ;;
  *)
    warn "Unsupported OS: remove $CA from your trust store by hand."
    exit 1
    ;;
esac
log "Done. This machine no longer trusts the dev root CA."
