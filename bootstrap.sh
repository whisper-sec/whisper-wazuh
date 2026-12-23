#!/bin/sh
# bootstrap.sh — one-line installer for the whisper-wazuh integration.
#
# Downloads the latest release bundle, checks it against the SHA256SUMS of that release, and runs
# its install.sh with the args you pass. Run AS ROOT on a Wazuh manager:
#
#   curl -sSL https://raw.githubusercontent.com/whisper-sec/whisper-wazuh/main/bootstrap.sh \
#     | sudo sh -s -- --group sshd --api-key-file /path/to/your-whisper-key.txt
#
# Environment (behind sudo, write it as: | sudo NAME=value sh -s -- ...):
#
#   WHISPER_WAZUH_VERSION=v1.4.0   Install this release instead of the latest one. Do not pin a
#                                  version older than v1.3.0: earlier versions can write the API key
#                                  to ossec.log.
#   WHISPER_WAZUH_URL=...          Take the bundle from a mirror (https://...) or a local file
#                                  (file:///path/whisper-wazuh.tar.gz, or just the path).
#   WHISPER_WAZUH_SHA256=<digest>  The SHA-256 the bundle must have. A mirror or a local file is not
#                                  verified without it.
#
# Prefer to inspect before running as root? Download the tarball from the Releases page, unpack
# it, read install.sh, and run it yourself — this script does exactly that, nothing more.
set -eu

say()  { printf 'bootstrap: %s\n' "$*"; }
fail() { printf 'bootstrap: ERROR: %s\n' "$*" >&2; exit 1; }

# https only, for every redirect as well.
fetch() { curl -fsSL --proto '=https' --proto-redir '=https' "$@"; }

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1"; else shasum -a 256 < "$1"; fi | cut -d ' ' -f 1
}

# check_digest <expected> <source of the expected digest>
check_digest() {
    [ "$ACTUAL" = "$1" ] || fail "the SHA-256 of the bundle does not match $2, so nothing was run (expected $1, got $ACTUAL)"
    say "SHA-256 matches $2"
}

# Everything runs from main, called on the last line: a download that was cut short does nothing.
main() {
    REPO="whisper-sec/whisper-wazuh"
    VERSION="${WHISPER_WAZUH_VERSION:-latest}"
    URL="${WHISPER_WAZUH_URL:-}"
    DIGEST="$(printf '%s' "${WHISPER_WAZUH_SHA256:-}" | tr '[:upper:]' '[:lower:]')"

    command -v curl >/dev/null 2>&1 || fail "curl is required"
    command -v tar  >/dev/null 2>&1 || fail "tar is required"
    command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 \
        || fail "sha256sum (or shasum) is required"

    TMP="$(mktemp -d)" || fail "cannot create a temporary directory"
    trap 'rm -rf "$TMP"' EXIT
    trap 'exit 1' HUP INT PIPE TERM
    BUNDLE="$TMP/bundle.tar.gz"

    if [ -n "$URL" ]; then
        say "taking the bundle from WHISPER_WAZUH_URL"  # not its value, which can hold a password
        case "$URL" in
            https://*) fetch "$URL" -o "$BUNDLE" || fail "download failed (WHISPER_WAZUH_URL)" ;;
            file://*)  curl -fsS --proto '=file' "$URL" -o "$BUNDLE" || fail "cannot read the file in WHISPER_WAZUH_URL" ;;
            *://*)     fail "WHISPER_WAZUH_URL must be an https:// or file:// URL, or the path of a local file" ;;
            *)         cat < "$URL" > "$BUNDLE" || fail "cannot read the file in WHISPER_WAZUH_URL" ;;
        esac
    else
        if [ "$VERSION" = "latest" ]; then
            # Resolved once, so that the bundle and its checksums come from the same release.
            VERSION="$(fetch -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest")" \
                || fail "cannot find the latest release"
            VERSION="${VERSION##*/}"
        fi
        case "$VERSION" in
            *[!A-Za-z0-9.+-]*) fail "not a release tag: $VERSION" ;;
            v[0-9]*) ;;
            *) fail "not a release tag: $VERSION (expected something like v1.4.0)" ;;
        esac
        NAME="whisper-wazuh-${VERSION#v}.tar.gz"
        BASE="https://github.com/$REPO/releases/download/$VERSION"
        say "downloading $BASE/$NAME"
        # download to a file first (a piped `curl | tar` hides curl's exit behind tar's)
        fetch "$BASE/$NAME" -o "$BUNDLE" || fail "download failed ($BASE/$NAME)"
        fetch "$BASE/SHA256SUMS" -o "$TMP/SHA256SUMS" || fail "download failed ($BASE/SHA256SUMS)"
    fi

    ACTUAL="$(sha256_of "$BUNDLE")"
    if [ -z "$URL" ]; then
        # "<digest>  <name>"; sha256sum puts a * before the name in binary mode.
        EXPECTED="$(awk -v name="$NAME" '$2 == name || $2 == "*" name { print $1 }' "$TMP/SHA256SUMS")"
        [ -n "$EXPECTED" ] || fail "SHA256SUMS of $VERSION has no line for $NAME, so nothing was run"
        check_digest "$EXPECTED" "SHA256SUMS of $VERSION"
    fi
    if [ -n "$DIGEST" ]; then
        check_digest "$DIGEST" "WHISPER_WAZUH_SHA256"
    elif [ -n "$URL" ]; then
        say "NOTE: nothing verified this bundle. Set WHISPER_WAZUH_SHA256 to the digest it must have"
    fi

    # The recorded owner is a user of the build host, not of this one.
    tar -xz --no-same-owner -f "$BUNDLE" -C "$TMP" || fail "extract failed"
    DIR="$(find "$TMP" -maxdepth 1 -type d -name 'whisper-wazuh-*' | head -n 1)"
    [ -n "$DIR" ] && [ -f "$DIR/install.sh" ] || fail "install.sh not found in the bundle"

    say "running install.sh"
    sh "$DIR/install.sh" "$@"
}

# The braces make a line that was cut after "main" a syntax error instead of a run without flags.
{ main "$@"; }
