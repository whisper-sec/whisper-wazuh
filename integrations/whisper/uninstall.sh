#!/bin/sh
# uninstall.sh — remove the custom-whisper integration from a Wazuh manager.
#
# Mirrors install.sh: deletes the marker-delimited ossec.conf block, removes the
# installed files, restarts the manager and verifies the integration is gone.
# Run AS ROOT on the manager.
#
# Ordering & safety: everything is checked first, the certificate of the indexer too. ossec.conf is
# backed up to /var/ossec/var/whisper-backup (root only) and the new file is written in place. If
# the write or the restart fails, ossec.conf and the rules go back to what they were, and nothing
# else has been removed yet.
#
# Usage:
#   uninstall.sh [--purge] [--skip-template] [--indexer-url URL] [--indexer-user USER]
#                [--indexer-pass-file PATH] [--indexer-ca PATH | --indexer-insecure]
#
#   --purge          Also remove the API key file, the dedup cache and the files of the log source
#                    (default keeps them so a reinstall picks up where it left off).
#   --skip-template  Leave _template/whisper installed on the indexer.
#   --indexer-*      As in install.sh: a remote indexer is verified (--indexer-ca PATH names its CA,
#                    --indexer-insecure skips the check), and the password is best given as
#                    --indexer-pass-file PATH. --indexer-pass PASS still works, but shows it in the
#                    process list, the shell history and the sudo log.

set -u

ME=uninstall.sh
WAZUH_PATH="${WAZUH_PATH:-/var/ossec}"
FILEBEAT_YML="${FILEBEAT_YML:-/etc/filebeat/filebeat.yml}"  # a variable so a test can fake it
OSSEC_CONF="$WAZUH_PATH/etc/ossec.conf"
BACKUP_DIR="$WAZUH_PATH/var/whisper-backup"
MARKER_BEGIN="whisper-integration:begin"
MARKER_END="whisper-integration:end"
LOGS_MARKER_BEGIN="whisper-logs:begin"
LOGS_MARKER_END="whisper-logs:end"
LOGS_SPOOL="$WAZUH_PATH/logs/whisper-agent-activity.json"
DEDUP_DIR="$WAZUH_PATH/var/whisper"
RULES_DIR="$WAZUH_PATH/etc/rules"

PURGE=0
SKIP_TEMPLATE=0
INDEXER_URL_ARG="$(printf '%s' "${INDEXER_URL:-https://localhost:9200}" | tr -d '"')"
INDEXER_USER_ARG="${INDEXER_USERNAME:-admin}"
INDEXER_PASS_ARG="${INDEXER_PASSWORD:-}"
INDEXER_PASS_FILE=""
INDEXER_CA_ARG=""
INDEXER_INSECURE=0

# ==== shared by install.sh and uninstall.sh: begin (a test keeps both copies identical) ====
log()  { printf '%s: %s\n' "$ME" "$*"; }
warn() { printf '%s: WARNING: %s\n' "$ME" "$*" >&2; }
fail() { printf '%s: ERROR: %s\n' "$ME" "$*" >&2; exit 1; }

WORK=""           # private directory for everything this run renders
ROLLBACK_CONF=""  # the backup to restore, set only while a change to ossec.conf is in flight

make_work_dir() {
    mkdir -p "$WAZUH_PATH/tmp" || fail "cannot create $WAZUH_PATH/tmp"
    # mktemp makes it 0700: the wazuh group can write to tmp/, but not into this directory.
    # `wazuh-control start` empties tmp/, so nothing here is needed after the restart.
    WORK="$(mktemp -d "$WAZUH_PATH/tmp/whisper.XXXXXX")" || fail "cannot create a private directory in $WAZUH_PATH/tmp"
}

# The wazuh user can write to most of the directories this script writes to as root, so a link found
# there is never followed.
refuse_link() {
    [ ! -L "$1" ] || fail "$1 is a symbolic link. Nothing was changed. Replace the link with a regular file or directory, or remove it, then run this again"
}

# etc/ belongs to the wazuh user, so a linked rules directory is trusted only when root linked it.
refuse_foreign_rules_link() {
    [ -n "$(find "$RULES_DIR" -prune -user 0 2>/dev/null)" ] || refuse_link "$RULES_DIR"
}

# --- ossec.conf ---
# Each managed block needs one begin and one end marker, in that order, with no other marker in
# between. Anything else would make the sed range below delete text that is not ours.
check_markers() {
    awk -v names="whisper-integration whisper-logs" '
        BEGIN { count = split(names, name, " ") }
        {
            hits = 0
            for (i = 1; i <= count; i++) {
                if (index($0, name[i] ":begin")) { hits++; if (inside || seen[i]++) bad = 1; inside = i }
                if (index($0, name[i] ":end"))   { hits++; if (inside != i) bad = 1; inside = 0 }
            }
            if (hits > 1) bad = 1
        }
        END { exit (bad || inside ? 1 : 0) }
    ' "$OSSEC_CONF" || fail "the whisper-integration / whisper-logs marker comments in $OSSEC_CONF are not in order: each block needs one ':begin' line above it and one ':end' line below it. Nothing was changed. Put the missing line back (or remove the extra one), then run this again"
}

closing_tags() { grep -c '</ossec_config>' "$1"; }

# The rendered file must have as many closing tags as the file it replaces.
check_rendered() {
    [ "$(closing_tags "$TMP_CONF")" = "$(closing_tags "$OSSEC_CONF")" ] \
        || fail "the new ossec.conf would lose a closing </ossec_config> line: it stands inside a managed block or shares a line with a marker comment. Nothing was changed"
}

# Backups live in a directory that only root can enter, not in etc/, where the wazuh user can write.
make_backup_dir() {
    [ -d "$BACKUP_DIR" ] || mkdir -p "$BACKUP_DIR" || fail "cannot create $BACKUP_DIR"
    chown -h root:root "$BACKUP_DIR" && chmod 700 "$BACKUP_DIR" || fail "cannot make $BACKUP_DIR private to root"
}

backup_conf() {
    BACKUP="$BACKUP_DIR/ossec.conf.pre-whisper.$(date +%Y%m%d%H%M%S)"
    [ ! -e "$BACKUP" ] || BACKUP="$BACKUP.$$"  # two runs in one second keep both
    log "backing up ossec.conf -> $BACKUP"
    cp -p "$OSSEC_CONF" "$BACKUP" || fail "cannot back up ossec.conf"
}

# In place, like every write to ossec.conf: that keeps its owner and mode, and the inode of a bind mount.
rollback_conf() {
    [ -n "$ROLLBACK_CONF" ] || return 0
    printf '%s: rolling back ossec.conf from %s\n' "$ME" "$ROLLBACK_CONF" >&2
    if [ -L "$OSSEC_CONF" ] || ! cat "$ROLLBACK_CONF" > "$OSSEC_CONF"; then
        warn "could not restore $OSSEC_CONF: copy $ROLLBACK_CONF over it by hand"
    fi
    ROLLBACK_CONF=""
}

# --- indexer ---
NEWLINE='
'

# Every ssl.certificate_authorities entry of the output in filebeat.yml, one per line. The key can be
# written dotted or nested, the value as a block list, a flow list or one string.
filebeat_cas() {
    [ -f "$FILEBEAT_YML" ] || return 0
    awk -v sq="'" '
        # Prints each item of a value. `more` stays 1 while a flow list goes on over the next line.
        function items(s,   c, end, item) {
            sub(/^[ \t\r]+/, "", s)
            if (!more && substr(s, 1, 1) == "[") { more = 1; s = substr(s, 2) }
            for (;;) {
                sub(/^[ \t\r,]+/, "", s)
                c = substr(s, 1, 1)
                if (c == "" || c == "#") return
                if (c == "]") { more = 0; return }
                if (c == "\"" || c == sq) {
                    s = substr(s, 2)
                    end = index(s, c)
                    if (!end) return
                    item = substr(s, 1, end - 1)
                    s = substr(s, end + 1)
                } else {
                    end = more ? match(s, /[],]/) : 0
                    item = end ? substr(s, 1, end - 1) : s
                    s = end ? substr(s, end) : ""
                    sub(/[ \t]#.*$/, "", item)
                    sub(/[ \t\r]+$/, "", item)
                }
                print item
            }
        }
        more { items($0); next }
        /^[ \t\r]*(#.*)?$/ { next }
        {
            match($0, /^ */)
            indent = RLENGTH
            body = substr($0, indent + 1)
            if (body ~ /^-/) {
                if (listing && indent >= listing_indent) items(substr(body, 2))
                next
            }
            listing = 0
            if (body !~ /^[^ \t:]+[ \t]*:([ \t\r]|$)/) next
            key = body
            sub(/:.*$/, "", key)
            value = substr(body, length(key) + 2)
            gsub("[ \t\"" sq "]", "", key)
            while (depth && indents[depth] >= indent) depth--
            depth++
            indents[depth] = indent
            path[depth] = (depth > 1 ? path[depth - 1] "." : "") key
            if (path[depth] == "output.elasticsearch.ssl.certificate_authorities") {
                items(value)
                listing = 1
                listing_indent = indent
            }
        }
    ' "$FILEBEAT_YML"
}

# Every <ca> of the <indexer> blocks in ossec.conf, one per line, comments left out.
ossec_cas() {
    awk '
        { text = text $0 " " }
        END {
            while (start = index(text, "<!--")) {
                rest = substr(text, start + 4)
                end = index(rest, "-->")
                text = substr(text, 1, start - 1) (end ? substr(rest, end + 3) : "")
            }
            while (start = index(text, "<indexer>")) {
                text = substr(text, start + 9)
                end = index(text, "</indexer>")
                block = end ? substr(text, 1, end - 1) : text
                while (start = index(block, "<ca>")) {
                    block = substr(block, start + 4)
                    end = index(block, "</ca>")
                    if (!end) break
                    ca = substr(block, 1, end - 1)
                    gsub(/^[ \t\r]+|[ \t\r]+$/, "", ca)
                    print ca
                }
            }
        }
    ' "$OSSEC_CONF"
}

# The CA file to verify the indexer with: the first one that exists, else empty for the system store.
find_indexer_ca() {
    {
        printf '%s\n' "${SSL_CERTIFICATE_AUTHORITIES:-}" | tr -d "\"'"
        filebeat_cas
        ossec_cas
    } | while IFS= read -r ca; do
        case "$ca" in
            /*) if [ -f "$ca" ]; then printf '%s\n' "$ca"; break; fi ;;
        esac
    done
}

# Decide how to talk to the indexer. Its credential leaves this host only over a connection whose
# certificate was checked, unless --indexer-insecure says otherwise.
prepare_indexer() {
    if [ -n "$INDEXER_PASS_FILE" ]; then
        [ -r "$INDEXER_PASS_FILE" ] && [ ! -d "$INDEXER_PASS_FILE" ] || fail "--indexer-pass-file: cannot read $INDEXER_PASS_FILE"
        INDEXER_PASS_ARG="$(head -n 1 "$INDEXER_PASS_FILE" | tr -d '\r\n')"
        [ -n "$INDEXER_PASS_ARG" ] || fail "--indexer-pass-file: the first line of $INDEXER_PASS_FILE is empty"
    fi
    case "$INDEXER_USER_ARG$INDEXER_PASS_ARG" in
        *"$NEWLINE"*) fail "the indexer user or password contains a line break" ;;
    esac
    case "$INDEXER_URL_ARG" in  # anywhere, because a password can hold a / or a #
        *@*) fail "the indexer URL holds a user or password. Nothing was changed. Use --indexer-user and --indexer-pass-file for those" ;;
    esac
    INDEXER_TLS=verify
    case "$(printf '%s' "$INDEXER_URL_ARG" | tr '[:upper:]' '[:lower:]')" in
        https://*) ;;
        http://*) INDEXER_TLS=none ;;
        *://*) fail "--indexer-url must start with https:// or http://" ;;
        *) INDEXER_URL_ARG="http://$INDEXER_URL_ARG"; INDEXER_TLS=none ;;  # what curl would assume
    esac

    host="$(printf '%s' "${INDEXER_URL_ARG#*://}" | tr '[:upper:]' '[:lower:]')"
    host="${host%%[/?#]*}"
    case "${host##*:}" in *[!0-9]*) ;; *) host="${host%:*}" ;; esac
    INDEXER_LOOPBACK=0
    case "$host" in
        localhost | '[::1]') INDEXER_LOOPBACK=1 ;;
        127.*[!0-9.]*) ;;
        127.*) INDEXER_LOOPBACK=1 ;;
    esac

    INDEXER_CA="$INDEXER_CA_ARG"
    if [ "$INDEXER_TLS" = none ]; then
        [ "$INDEXER_LOOPBACK" = 1 ] || [ -z "$INDEXER_PASS_ARG" ] \
            || fail "refusing to send the indexer password over plain http to $INDEXER_URL_ARG. Nothing was changed. Use an https:// URL, or --skip-template to leave the indexer alone"
    elif [ -n "$INDEXER_CA_ARG" ]; then
        [ "$INDEXER_INSECURE" = 0 ] || fail "use either --indexer-ca or --indexer-insecure, not both"
        [ -f "$INDEXER_CA_ARG" ] || fail "--indexer-ca: $INDEXER_CA_ARG not found"
    elif [ "$INDEXER_LOOPBACK" = 1 ]; then
        INDEXER_TLS=insecure  # its certificate rarely names localhost, and nothing leaves this host
    elif [ "$INDEXER_INSECURE" = 1 ]; then
        INDEXER_TLS=insecure
        warn "--indexer-insecure: the certificate of $INDEXER_URL_ARG is not checked"
    else
        INDEXER_CA="$(find_indexer_ca)"
    fi
}

warn_argv_password() {
    warn "--indexer-pass puts the password in the process list, the shell history and the sudo log, which Wazuh itself may collect. Use --indexer-pass-file, and change the password if others can read those"
}

# The credential goes to curl through its config on stdin, never on a command line that `ps` shows.
# There, a backslash and a double quote inside a quoted value need a backslash in front.
idx_curl() {
    case "$INDEXER_TLS" in
        insecure) set -- -k "$@" ;;
        verify)   [ -z "$INDEXER_CA" ] || set -- --cacert "$INDEXER_CA" "$@" ;;
    esac
    # Not through a proxy from the environment: what is meant for this host stays on it.
    [ "$INDEXER_LOOPBACK" = 0 ] || set -- --noproxy '*' "$@"
    printf '%s:%s' "$INDEXER_USER_ARG" "$INDEXER_PASS_ARG" | LC_ALL=C sed -e 's/[\\"]/\\&/g' -e 's/^/user = "/' -e 's/$/"/' \
        | curl -sS --proto '=http,https' -K - "$@"
}

# $1 is the exit code of curl. Returns when the certificate was not the problem.
stop_on_tls_error() {
    case "$1" in
        51 | 60 | 77 | 83 | 90 | 91) ;;
        *) return 0 ;;
    esac
    fail "cannot verify the certificate of $INDEXER_URL_ARG with ${INDEXER_CA:-the certificate store of this system} (curl exit $1). Nothing was changed. Use --indexer-ca PATH with the CA of your indexer (and an --indexer-url its certificate names), --skip-template to leave the indexer alone, or --indexer-insecure to go on without the check, which sends the indexer password to a host nobody has verified"
}
# ==== shared by install.sh and uninstall.sh: end ====

STAGE=""  # holds the removed rules until the restart has succeeded

cleanup() {
    trap '' HUP INT PIPE TERM  # a second Ctrl-C must not interrupt the rollback
    rollback_conf
    if [ -n "$STAGE" ]; then
        for f in "$STAGE"/*.xml; do
            [ ! -f "$f" ] || mv -fT "$f" "$RULES_DIR/${f##*/}" || warn "could not put $f back into $RULES_DIR"
        done
        rmdir "$STAGE" 2>/dev/null
    fi
    [ -n "$WORK" ] && rm -rf "$WORK"
    return 0
}
trap cleanup EXIT
# End the script on a signal. Without this the shell would clean up and then carry on.
trap 'exit 1' HUP INT PIPE TERM

while [ $# -gt 0 ]; do
    case "$1" in
        --indexer-url | --indexer-user | --indexer-pass | --indexer-pass-file | --indexer-ca)
            [ $# -ge 2 ] || fail "$1 needs a value" ;;
    esac
    case "$1" in
        --purge)         PURGE=1; shift ;;
        --skip-template) SKIP_TEMPLATE=1; shift ;;
        --indexer-url)   INDEXER_URL_ARG="$2"; shift 2 ;;
        --indexer-user)  INDEXER_USER_ARG="$2"; shift 2 ;;
        --indexer-pass)  INDEXER_PASS_ARG="$2"; warn_argv_password; shift 2 ;;
        --indexer-pass-file) INDEXER_PASS_FILE="$2"; shift 2 ;;
        --indexer-ca)    INDEXER_CA_ARG="$2"; shift 2 ;;
        --indexer-insecure) INDEXER_INSECURE=1; shift ;;
        --*=*) fail "${1%%=*}: give the value after a space, not after =" ;;  # not shown, it can be a password
        *) fail "unknown argument: $1" ;;
    esac
done

[ "$(id -u)" = "0" ] || fail "must run as root"
[ -f "$OSSEC_CONF" ] || fail "$OSSEC_CONF not found"
refuse_link "$OSSEC_CONF"
refuse_link "$BACKUP_DIR"
refuse_foreign_rules_link

# ---- 1. render ossec.conf without the managed blocks (nothing changes yet) ----------------
make_work_dir
check_markers
TMP_CONF="$WORK/ossec.conf"
sed -e "/$MARKER_BEGIN/,/$MARKER_END/d" -e "/$LOGS_MARKER_BEGIN/,/$LOGS_MARKER_END/d" "$OSSEC_CONF" > "$TMP_CONF" \
    || fail "failed to render ossec.conf"
grep -q -e "$MARKER_BEGIN" -e "$LOGS_MARKER_BEGIN" "$TMP_CONF" && fail "marker block survived removal — aborting"
check_rendered

# ---- 2. check the way to the indexer, before the manager is touched ------------------------
if [ "$SKIP_TEMPLATE" = "0" ]; then
    prepare_indexer
    idx_curl -o /dev/null "$INDEXER_URL_ARG/_template/whisper" || {
        stop_on_tls_error $?
        SKIP_TEMPLATE=1
        warn "indexer unreachable at $INDEXER_URL_ARG: _template/whisper stays there, remove it manually"
    }
fi

# ---- 3. ossec.conf: back up, then write in place -------------------------------------------
make_backup_dir
if grep -q -e "$MARKER_BEGIN" -e "$LOGS_MARKER_BEGIN" "$OSSEC_CONF"; then
    grep -q "$MARKER_BEGIN" "$OSSEC_CONF" && log "removing the whisper <integration> block from ossec.conf"
    grep -q "$LOGS_MARKER_BEGIN" "$OSSEC_CONF" && log "removing the whisper-logs block from ossec.conf"
    backup_conf
    [ ! -L "$OSSEC_CONF" ] || fail "$OSSEC_CONF became a symbolic link during this run, so it was not written"
    ROLLBACK_CONF="$BACKUP"  # armed until the restart has succeeded
    cat "$TMP_CONF" > "$OSSEC_CONF" || fail "failed writing ossec.conf"
else
    log "no whisper block in ossec.conf — nothing to remove there"
fi

# ---- 4. set the rules aside and restart ----------------------------------------------------
# The rules go before the restart, so that the manager stops loading them. They wait next to the
# backup, because `wazuh-control start` empties tmp/.
STAGE="$(mktemp -d "$BACKUP_DIR/removed-rules.XXXXXX")" || fail "cannot create a directory in $BACKUP_DIR"
for f in "$WAZUH_PATH/etc/rules/whisper_rules.xml" "$WAZUH_PATH/etc/rules/whisper_test_rules.xml" \
    "$WAZUH_PATH/etc/rules/whisper_agent_rules.xml"; do
    if [ -e "$f" ] || [ -L "$f" ]; then
        mv -fT "$f" "$STAGE/${f##*/}" || warn "cannot remove $f: if it is mounted on its own, remove the mount"
    fi
done

LOG="$WAZUH_PATH/logs/ossec.log"
LOG_LINES_BEFORE="$(wc -l < "$LOG" 2>/dev/null || echo 0)"
log "restarting the manager (~15s)"
"$WAZUH_PATH/bin/wazuh-control" restart >/dev/null 2>&1 || fail "wazuh-control restart failed — check $LOG. Nothing was removed. The manager may be stopped: see '$WAZUH_PATH/bin/wazuh-control status'"
ROLLBACK_CONF=""
rm -rf "$STAGE"
STAGE=""

# ---- 5. remove installed files -----------------------------------------------------------
log "removing integration files"
rm -f "$WAZUH_PATH/integrations/custom-whisper" "$WAZUH_PATH/integrations/custom-whisper.py" \
    "$WAZUH_PATH/integrations/whisper_client.py" \
    "$WAZUH_PATH/integrations/whisper-investigate" "$WAZUH_PATH/integrations/whisper-investigate.py"
rm -f "$WAZUH_PATH/integrations/whisper-logs" "$WAZUH_PATH/integrations/whisper-logs.py"
# What Python cached for the poller, which runs as root up to its first import.
rm -f "$WAZUH_PATH/integrations/__pycache__/custom-whisper."*.pyc "$WAZUH_PATH/integrations/__pycache__/whisper_client."*.pyc
rmdir "$WAZUH_PATH/integrations/__pycache__" 2>/dev/null || true

if [ "$PURGE" = "1" ]; then
    log "purging key file + dedup cache + log-source spool/cursor/log"
    rm -f "$WAZUH_PATH/etc/whisper.key"
    rm -f "$DEDUP_DIR/dedup.db"*
    rm -f "$LOGS_SPOOL" "$LOGS_SPOOL.1" "$DEDUP_DIR/logs-cursor"*
    rm -f "$WAZUH_PATH/logs/whisper-logs.log" "$WAZUH_PATH/logs/whisper-logs.log.1"
    rmdir "$DEDUP_DIR" 2>/dev/null || true
fi

# ---- 6. remove the indexer template -------------------------------------------------------
if [ "$SKIP_TEMPLATE" = "0" ]; then
    log "removing _template/whisper from the indexer (best-effort)"
    CODE="$(idx_curl -o /dev/null -w '%{http_code}' -XDELETE "$INDEXER_URL_ARG/_template/whisper")"
    case "$CODE" in
        200 | 404) ;;
        *) warn "could not remove the template (HTTP $CODE) — remove it manually" ;;
    esac
fi

# ---- 7. verify (only lines written by THIS restart) ----------------------------------------
sleep 6
if tail -n "+$((LOG_LINES_BEFORE + 1))" "$LOG" 2>/dev/null | grep -q "Enabling integration for: 'custom-whisper'"; then
    fail "integration STILL enabled after removal — inspect ossec.conf"
fi
log "OK — integration removed and manager restarted clean"
