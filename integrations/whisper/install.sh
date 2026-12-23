#!/bin/sh
# install.sh — install the custom-whisper integration on a Wazuh manager (4.x).
# A Wazuh 5.x manager is detected and refused before anything is changed.
#
# Run AS ROOT on the manager (package-based VM or inside the manager container).
# Every step below was verified by hand on wazuh/wazuh-manager:4.14.5 before being
# codified here (issues #13-#18), and again on 4.14.12 for 1.4.0; the mapping spec
# (docs/whisper-to-wazuh-mapping.md) documents the contracts each step honors.
#
# Ordering & safety: everything is checked and prepared first, in a private directory under
# /var/ossec/tmp. Then the indexer template is PUT, so an unreachable indexer, or one whose
# certificate cannot be verified, aborts BEFORE any manager file is touched. The files are moved
# into place, never written through a symbolic link. The ossec.conf write is guarded by a rollback
# trap that restores the timestamped backup on any failure mid-write. Re-running is drift-safe:
# an existing managed block is removed and re-rendered with the current flags. Its <options> are kept.
#
# Usage:
#   install.sh [--group <csv>] [--api-key-file PATH] [--dev] [--logs] [--skip-template]
#              [--refresh-index] [--indexer-url URL] [--indexer-user USER]
#              [--indexer-pass-file PATH] [--indexer-ca PATH | --indexer-insecure]
#
#   --group <csv>     Rule groups that trigger enrichment (default: sshd). NEVER level-only,
#                     and never a group the enrichment alerts themselves carry (loop guard).
#   --api-key-file P  Install your Whisper API key from file P into /var/ossec/etc/whisper.key
#                     (640 root:wazuh). The key never touches a command line. Omit to keep the
#                     placeholder (then set the key file yourself, or use the WHISPER_API_KEY env).
#   --dev             Dev mode: also install whisper_test_rules.xml and add the whisper_test
#                     group to the trigger filter (domain-TC mechanism).
#   --logs            Also install the whisper.online agent-activity LOG SOURCE (the keyed
#                     tier): whisper-logs poller + whisper_agent_rules.xml + a self-contained
#                     json-localfile spool and a 60s command-wodle scheduler (managed in a
#                     SEPARATE whisper-logs:begin/end block). Additive — leaves enrichment
#                     identical. Needs the tenant API key in the same whisper.key / env.
#   --skip-template   Skip the indexer template PUT (install _template/whisper yourself
#                     before the first enrichment alert — mapping spec section 4.3).
#   --refresh-index   DEV ONLY (requires --dev): delete the current day's alerts index so it
#                     re-creates with the whisper template types. DESTRUCTIVE to today's alerts.
#   --indexer-url U   Where to PUT the template. Default: $INDEXER_URL (set in the official manager
#                     container), else https://localhost:9200. Plain http to another host is
#                     refused when a password is set.
#   --indexer-user U  Default: $INDEXER_USERNAME, else admin.
#   --indexer-pass-file P
#                     Read the indexer password from the first line of file P. Default:
#                     $INDEXER_PASSWORD. It is passed to curl via stdin config (-K -), never on
#                     the command line. The older --indexer-pass PASS still works, but it shows
#                     the password in the process list, the shell history and the sudo log.
#   --indexer-ca P    CA certificate (PEM) to verify the indexer with. Default: the first file
#                     that exists of $SSL_CERTIFICATE_AUTHORITIES, ssl.certificate_authorities in
#                     /etc/filebeat/filebeat.yml and the <indexer> CA in ossec.conf, else the
#                     system store. An indexer on localhost is not verified without this option.
#   --indexer-insecure
#                     Do not verify the certificate of a remote indexer.
#
# Backups of ossec.conf: /var/ossec/var/whisper-backup (root only).
#
# Secrets: the Whisper API key is NEVER placed in ossec.conf (it would appear in the
# integratord child's /proc cmdline). The key resolves env -> /var/ossec/etc/whisper.key
# -> argv; this installer creates the key file with a placeholder if absent.

set -u

ME=install.sh
WAZUH_PATH="${WAZUH_PATH:-/var/ossec}"
# The Wazuh 5.x manager installs here, not under /var/ossec. A variable so a test can fake it.
WAZUH5_PATH="${WAZUH5_PATH:-/var/wazuh-manager}"
WAZUH5_DOC_URL="https://github.com/whisper-sec/whisper-wazuh/blob/main/docs/wazuh-5.md"
FILEBEAT_YML="${FILEBEAT_YML:-/etc/filebeat/filebeat.yml}"  # a variable for the same reason
SRC_DIR="$(cd "$(dirname "$0")" && pwd -P)"
OSSEC_CONF="$WAZUH_PATH/etc/ossec.conf"
BACKUP_DIR="$WAZUH_PATH/var/whisper-backup"
KEY_FILE="$WAZUH_PATH/etc/whisper.key"
PLACEHOLDER="WHISPER_API_KEY_PLACEHOLDER"
MARKER_BEGIN="whisper-integration:begin"
MARKER_END="whisper-integration:end"
LOGS_MARKER_BEGIN="whisper-logs:begin"
LOGS_MARKER_END="whisper-logs:end"
LOGS_SPOOL="$WAZUH_PATH/logs/whisper-agent-activity.json"
DEDUP_DIR="$WAZUH_PATH/var/whisper"
RULES_DIR="$WAZUH_PATH/etc/rules"

GROUPS_CSV="sshd"
DEV_MODE=0
LOGS_MODE=0
SKIP_TEMPLATE=0
REFRESH_INDEX=0
API_KEY_FILE_ARG=""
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

cleanup() {
    trap '' HUP INT PIPE TERM  # a second Ctrl-C must not interrupt the rollback
    # Restore ossec.conf only if we died with a write in flight (backup captured, not disarmed).
    rollback_conf
    [ -n "$WORK" ] && rm -rf "$WORK"
    return 0
}
trap cleanup EXIT
# End the script on a signal. Without this the shell would clean up and then carry on.
trap 'exit 1' HUP INT PIPE TERM

while [ $# -gt 0 ]; do
    case "$1" in
        --group | --api-key-file | --indexer-url | --indexer-user | --indexer-pass | --indexer-pass-file | --indexer-ca)
            [ $# -ge 2 ] || fail "$1 needs a value" ;;
    esac
    case "$1" in
        --group)         GROUPS_CSV="$2"; shift 2 ;;
        --dev)           DEV_MODE=1; shift ;;
        --logs)          LOGS_MODE=1; shift ;;
        --skip-template) SKIP_TEMPLATE=1; shift ;;
        --refresh-index) REFRESH_INDEX=1; shift ;;
        --api-key-file)  API_KEY_FILE_ARG="$2"; shift 2 ;;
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

# ---- preconditions -----------------------------------------------------------------
# A 5.x manager is refused first, whether or not wazuh-control is present: a 5.x agent on the
# same host installs /var/ossec/bin/wazuh-control and would pass for a 4.x manager below.
if [ -e "$WAZUH5_PATH/bin/wazuh-manager-control" ]; then
    fail "this host runs a Wazuh 5.x manager ($WAZUH5_PATH). This bundle supports Wazuh 4.x only; nothing was changed. See $WAZUH5_DOC_URL"
fi
[ "$(id -u)" = "0" ] || fail "must run as root (owns $WAZUH_PATH files)"
[ -x "$WAZUH_PATH/bin/wazuh-control" ] || fail "wazuh-control not found under $WAZUH_PATH"
[ -f "$OSSEC_CONF" ] || fail "$OSSEC_CONF not found"
[ "$REFRESH_INDEX" = "1" ] && [ "$DEV_MODE" = "0" ] && fail "--refresh-index requires --dev (destructive)"

VERSION="$("$WAZUH_PATH/bin/wazuh-control" info -v 2>/dev/null)"
case "$VERSION" in
    v[0-9]*.[0-9]*.[0-9]*)
        if printf '%s\n' "${VERSION#v}" | awk -F. '{ exit ($1 * 1000000 + $2 * 1000 + $3 < 4014012 ? 0 : 1) }'; then
            log "NOTE: this manager is $VERSION; 4.14.12 or later is recommended. Versions before 4.14.8 let an enrolled agent read any file on the manager, including the Whisper key file (CVE-2026-74034)"
        fi ;;
esac

REQUIRED="custom-whisper custom-whisper.py whisper_client.py whisper-investigate whisper-investigate.py whisper_rules.xml whisper-template.json"
[ "$DEV_MODE" = "1" ] && REQUIRED="$REQUIRED whisper_test_rules.xml"
[ "$LOGS_MODE" = "1" ] && REQUIRED="$REQUIRED whisper-logs whisper-logs.py whisper_agent_rules.xml"
for f in $REQUIRED; do
    [ -f "$SRC_DIR/$f" ] || fail "source file missing: $SRC_DIR/$f"
done

# Loop guard: the trigger filter must never watch a group the enrichment alerts carry
# (mapping section 8; the emitted rules sit in whisper,whisper_enrichment,whisper_<verdict>).
EMITTED_GROUPS="whisper whisper_enrichment whisper_known_bad whisper_suspicious whisper_known_good whisper_unknown whisper_c2 whisper_new_domain whisper_threat_actor whisper_known_exploited whisper_vulnerability"
# With --logs, the agent-activity rules emit these groups too — an enrichment trigger on any of
# them would cross-fire the keyed log-source alerts back into enrichment, so forbid them as well.
[ "$LOGS_MODE" = "1" ] && EMITTED_GROUPS="$EMITTED_GROUPS whisper_agent_activity whisper_agent_dns whisper_agent_refused whisper_agent_conn whisper_agent_alloc whisper_agent_gap"
for token in $(printf '%s' "$GROUPS_CSV" | tr ',' ' '); do
    for emitted in $EMITTED_GROUPS; do
        [ "$token" = "$emitted" ] && fail "--group '$token' would create a feedback loop (enrichment alerts carry that group)"
    done
done

FILTER_GROUPS="$GROUPS_CSV"
[ "$DEV_MODE" = "1" ] && FILTER_GROUPS="$GROUPS_CSV,whisper_test"

# Where a file of the bundle goes, and its mode. The rules are 660 like the manager's own. Executables
# are 750 (integratord runs custom-whisper; analysts run whisper-investigate); the imported module is
# 640 (read, not executed). Everything is root:wazuh.
destination() {
    case "$1" in
        *.xml)             DEST="$RULES_DIR/$1"; MODE=660 ;;
        whisper.key)       DEST="$KEY_FILE"; MODE=640 ;;
        whisper_client.py) DEST="$WAZUH_PATH/integrations/$1"; MODE=640 ;;
        *)                 DEST="$WAZUH_PATH/integrations/$1"; MODE=750 ;;
    esac
}

INSTALL_FILES="whisper.key"
for f in $REQUIRED; do
    [ "$f" = whisper-template.json ] || INSTALL_FILES="$INSTALL_FILES $f"
done

refuse_link "$OSSEC_CONF"
refuse_link "$BACKUP_DIR"
refuse_link "$DEDUP_DIR"
refuse_foreign_rules_link
refuse_other_than_file() {
    refuse_link "$1"
    [ ! -e "$1" ] || [ -f "$1" ] || fail "$1 exists and is not a regular file. Nothing was changed"
}
[ "$LOGS_MODE" = "1" ] && refuse_other_than_file "$LOGS_SPOOL"
for f in $INSTALL_FILES; do
    destination "$f"
    refuse_other_than_file "$DEST"
done

# ---- prepare everything in a private directory (nothing on the manager changes yet) ---
make_work_dir
check_markers

# The admin's <options> of the existing block, comments left out. They hold the domains that must not
# be sent (exclude_domains), so a new run carries them over.
sed -n "/$MARKER_BEGIN/,/$MARKER_END/p" "$OSSEC_CONF" | awk -v last="$WORK/options.json" '
    { text = text $0 "\n" }
    END {
        while (start = index(text, "<!--")) {
            rest = substr(text, start + 4)
            end = index(rest, "-->")
            text = substr(text, 1, start - 1) (end ? substr(rest, end + 3) : "")
        }
        while ((start = index(text, "<options>")) && (end = index(text, "</options>")) > start) {
            print "    " substr(text, start, end + 10 - start)
            used = substr(text, start + 9, end - start - 9)  # integratord passes on the last one
            text = substr(text, end + 10)
        }
        print used > last
    }
' > "$WORK/options" || fail "cannot read the existing <options>. Nothing was changed"
if [ -s "$WORK/options" ]; then
    # The connector stops on options it cannot use, so the new version must not go live with them.
    REASON="$("$WAZUH_PATH/framework/python/bin/python3" -I -B -c '
import importlib.util, sys
source, options = sys.argv[1:]
sys.path.insert(0, source)
spec = importlib.util.spec_from_file_location("connector", source + "/custom-whisper.py")
connector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(connector)
try:
    connector.resolve_exclude_domains(connector.load_options(options), {})
except connector.OptionsError as exc:
    sys.exit(str(exc))
' "$SRC_DIR" "$WORK/options.json" 2>&1)" \
        || fail "the connector cannot use the <options> in $OSSEC_CONF: $(printf '%s' "$REASON" | tail -n 1). Nothing was changed. Correct or remove that line, then run this again"
    log "keeping the <options> of the existing integration block"
fi

TMP_CONF="$WORK/ossec.conf"
# Strip any existing managed block, then insert a fresh one before the FIRST standalone
# </ossec_config> line (anchored so the tag inside a comment/shared line can't match).
sed "/$MARKER_BEGIN/,/$MARKER_END/d" "$OSSEC_CONF" | awk -v groups="$FILTER_GROUPS" -v options="$WORK/options" '
    /^[[:space:]]*<\/ossec_config>[[:space:]]*$/ && !ins {
        print "  <!-- whisper-integration:begin (managed by install.sh - do not edit inside) -->"
        print "  <integration>"
        print "    <name>custom-whisper</name>"
        print "    <group>" groups "</group>"
        print "    <alert_format>json</alert_format>"
        while ((getline line < options) > 0) print line
        print "  </integration>"
        print "  <!-- whisper-integration:end -->"
        ins = 1
    }
    { print }
    END { if (!ins) exit 3 }
' > "$TMP_CONF" || fail "no standalone </ossec_config> line in ossec.conf — patch aborted (nothing changed)"
grep -q "$MARKER_BEGIN" "$TMP_CONF" || fail "patch render failed"

# The log-source block is a SEPARATE managed marker block (json localfile + command wodle),
# independent of the enrichment <integration> block above; strip any stale one, then insert a
# fresh one before the FIRST standalone </ossec_config>. The wodle runs the poller every 60s
# and ignores its output (the poller writes only to the spool, never stdout) so the scheduler
# ingests no event of its own; the json localfile tails the spool the poller writes.
if [ "$LOGS_MODE" = "1" ]; then
    sed "/$LOGS_MARKER_BEGIN/,/$LOGS_MARKER_END/d" "$TMP_CONF" | awk \
        -v poller="$WAZUH_PATH/integrations/whisper-logs" -v spool="$LOGS_SPOOL" '
        /^[[:space:]]*<\/ossec_config>[[:space:]]*$/ && !ins {
            print "  <!-- whisper-logs:begin (managed by install.sh - do not edit inside) -->"
            print "  <localfile>"
            print "    <log_format>json</log_format>"
            print "    <location>" spool "</location>"
            print "  </localfile>"
            print "  <wodle name=\"command\">"
            print "    <disabled>no</disabled>"
            print "    <tag>whisper-logs</tag>"
            print "    <command>" poller "</command>"
            print "    <interval>60s</interval>"
            print "    <ignore_output>yes</ignore_output>"
            print "    <run_on_start>yes</run_on_start>"
            print "    <timeout>50</timeout>"
            print "  </wodle>"
            print "  <!-- whisper-logs:end -->"
            ins = 1
        }
        { print }
        END { if (!ins) exit 3 }
    ' > "$WORK/ossec.conf.logs" || fail "no standalone </ossec_config> line for the log-source block — aborted (nothing changed)"
    grep -q "$LOGS_MARKER_BEGIN" "$WORK/ossec.conf.logs" || fail "log-source block render failed"
    TMP_CONF="$WORK/ossec.conf.logs"
fi
check_rendered

# The key file: --api-key-file installs the real key straight from a file (the key never appears on
# any command line — safer than an argv flag). Otherwise: create a placeholder if none exists, and
# keep the content of an existing key file (a reinstall keeps the operator's key).
if [ -n "$API_KEY_FILE_ARG" ]; then
    [ -f "$API_KEY_FILE_ARG" ] || fail "--api-key-file: $API_KEY_FILE_ARG not found"
    KEY_CONTENT="$(head -n1 "$API_KEY_FILE_ARG" | tr -d ' \t\r\n')"
    [ -n "$KEY_CONTENT" ] && [ "$KEY_CONTENT" != "$PLACEHOLDER" ] \
        || fail "--api-key-file: $API_KEY_FILE_ARG is empty or holds the placeholder"
    KEY_MESSAGE="installing the provided API key -> $KEY_FILE (640 root:wazuh)"
    printf '%s\n' "$KEY_CONTENT" > "$WORK/whisper.key" || fail "cannot prepare $KEY_FILE"
elif [ -f "$KEY_FILE" ]; then
    KEY_MESSAGE="keeping the API key file $KEY_FILE"
    cp -P "$KEY_FILE" "$WORK/whisper.key" && [ ! -L "$WORK/whisper.key" ] || fail "cannot read $KEY_FILE"
else
    KEY_MESSAGE="creating $KEY_FILE with placeholder (put your real Whisper API key in it, or use --api-key-file)"
    printf '%s\n' "$PLACEHOLDER" > "$WORK/whisper.key" || fail "cannot prepare $KEY_FILE"
fi

same_content() {
    [ -f "$2" ] || return 1
    if command -v cmp >/dev/null 2>&1; then
        cmp -s "$1" "$2"
    else  # not in every image: wazuh-manager:4.14.5 has none
        sum="$(sha256sum < "$1")" && [ "$sum" = "$(sha256sum < "$2")" ]
    fi
}

# True for a file that is mounted on its own, which cannot be replaced, only rewritten.
is_mount() {
    awk -v path="$(cd "$(dirname "$1")" 2>/dev/null && pwd -P)/${1##*/}" '$5 == path { found = 1 } END { exit found ? 0 : 1 }' \
        /proc/self/mountinfo 2>/dev/null
}

for f in $INSTALL_FILES; do
    destination "$f"
    [ "$f" = whisper.key ] || cp "$SRC_DIR/$f" "$WORK/$f" || fail "cannot copy $f"
    chown root:wazuh "$WORK/$f" && chmod "$MODE" "$WORK/$f" || fail "cannot set owner and mode of $f"
    if is_mount "$DEST" && [ ! -w "$DEST" ] && ! same_content "$WORK/$f" "$DEST"; then
        fail "$DEST is a read-only mount with other content. Nothing was changed. Update the file it is mounted from, then run this again"
    fi
done

# ---- 0. indexer template FIRST (abort before touching the manager) -------------------
if [ "$SKIP_TEMPLATE" = "1" ]; then
    log "skipping indexer template (--skip-template) — install _template/whisper yourself"
else
    prepare_indexer
    log "PUT _template/whisper -> $INDEXER_URL_ARG (legacy template, order 1)"
    CODE="$(idx_curl -o /dev/null -w '%{http_code}' -XPUT "$INDEXER_URL_ARG/_template/whisper" \
        -H 'Content-Type: application/json' -d @"$SRC_DIR/whisper-template.json")" || {
        rc=$?
        stop_on_tls_error "$rc"
        fail "indexer unreachable at $INDEXER_URL_ARG (curl exit $rc). Nothing was changed. Use --indexer-url or --skip-template"
    }
    case "$CODE" in
        200|201) log "template acknowledged (HTTP $CODE)" ;;
        *) fail "template PUT returned HTTP $CODE" ;;
    esac
    if [ "$REFRESH_INDEX" = "1" ]; then
        TODAY_INDEX="wazuh-alerts-4.x-$(date +%Y.%m.%d)"
        log "dev refresh: deleting $TODAY_INDEX so it re-creates with whisper types"
        idx_curl -o /dev/null -XDELETE "$INDEXER_URL_ARG/$TODAY_INDEX" >/dev/null 2>&1 || true
    fi
fi

# ---- 1. move the prepared files into place --------------------------------------------
# place <prepared> <destination> <mode>: mv -T replaces what is there, a link too, and never writes
# through it. A file that already has the right content, owner and mode is left alone.
place() {
    if same_content "$1" "$2"; then
        [ "$(stat -c '%u:%g:%a' "$1")" = "$(stat -c '%u:%g:%a' "$2")" ] && return 0
        is_mount "$2" || { mv -fT "$1" "$2" || fail "cannot install $2"; return 0; }
    elif is_mount "$2"; then
        cat "$1" > "$2" || fail "cannot write $2"
    else
        mv -fT "$1" "$2" || fail "cannot install $2"
        return 0
    fi
    chown -h root:wazuh "$2" && chmod "$3" "$2" || warn "cannot set $2 to $3 root:wazuh: it is mounted on its own, so set this where it is mounted from"
}

make_backup_dir
log "installing integration script -> $WAZUH_PATH/integrations/"
log "installing whisper_rules.xml -> $RULES_DIR/"
[ "$LOGS_MODE" = "1" ] && log "installing log-source poller and whisper_agent_rules.xml"
[ "$DEV_MODE" = "1" ] && log "dev mode: installing whisper_test_rules.xml (domain-TC trigger)"
log "$KEY_MESSAGE"
for f in $INSTALL_FILES; do
    destination "$f"
    place "$WORK/$f" "$DEST" "$MODE"
done

# ---- 2. dedup cache dir (connector runs as the wazuh user; /var/ossec/var is root-owned) --
# -L because logs/ itself is often a link to a bigger disk. Its own parent belongs to root.
LOG_OWNER="$(stat -L -c '%U:%G' "$WAZUH_PATH/logs" 2>/dev/null || echo 'wazuh:wazuh')"
give_to_log_owner() {
    chown -h "$LOG_OWNER" "$1" 2>/dev/null || chown -h wazuh:wazuh "$1" || warn "cannot give $1 to $LOG_OWNER"
}
log "creating dedup cache dir $DEDUP_DIR ($LOG_OWNER, 0770)"
mkdir -p "$DEDUP_DIR" || fail "cannot create $DEDUP_DIR"
give_to_log_owner "$DEDUP_DIR"
chmod 770 "$DEDUP_DIR"

# Up to 1.3.0 the log-source poller ran as root and left these files to root, which keeps the
# wazuh user from writing to them.
own_state_files() {
    for f in "$DEDUP_DIR/dedup.db" "$DEDUP_DIR/dedup.db-wal" "$DEDUP_DIR/dedup.db-shm" \
        "$DEDUP_DIR/logs-cursor" "$WAZUH_PATH/logs/whisper-logs.log"; do
        if [ -f "$f" ] && [ ! -L "$f" ]; then give_to_log_owner "$f"; fi
    done
}
own_state_files

# ---- 3. log-source spool (logcollector tails it; create it so it is picked up at once) ---
if [ "$LOGS_MODE" = "1" ]; then
    log "creating log-source spool $LOGS_SPOOL ($LOG_OWNER, 0660)"
    if [ ! -e "$LOGS_SPOOL" ]; then
        : > "$WORK/spool" && chmod 660 "$WORK/spool" && mv -fT "$WORK/spool" "$LOGS_SPOOL" \
            || fail "cannot create $LOGS_SPOOL"
    fi
    give_to_log_owner "$LOGS_SPOOL"
fi

# ---- 4. ossec.conf: back up, then write the rendered file in place ----------------------
backup_conf
# Arm rollback around the in-place write (a truncated ossec.conf breaks the manager).
[ ! -L "$OSSEC_CONF" ] || fail "$OSSEC_CONF became a symbolic link during this run, so it was not written"
ROLLBACK_CONF="$BACKUP"
cat "$TMP_CONF" > "$OSSEC_CONF" || fail "failed writing ossec.conf"
# NOTE: rollback stays ARMED across the restart + verify below. If the manager rejects the new
# config at startup (e.g. a bad wodle/localfile), the verify times out and the trap restores the
# backup — disarming here would strand a manager-breaking ossec.conf. Disarmed only on success.
log "ossec.conf patched (trigger groups: $FILTER_GROUPS)"

# ---- 5. restart + verify (only lines written by THIS restart) -------------------------
LOG="$WAZUH_PATH/logs/ossec.log"
LOG_LINES_BEFORE="$(wc -l < "$LOG" 2>/dev/null || echo 0)"
log "restarting the manager (~15s)"
"$WAZUH_PATH/bin/wazuh-control" restart >/dev/null 2>&1 || fail "wazuh-control restart failed — check $LOG (backup: $BACKUP). The manager may be stopped: see '$WAZUH_PATH/bin/wazuh-control status'"
# A clean restart means the new ossec.conf loaded — disarm rollback HERE. A FAILED restart above
# (manager won't start on a broken config) is the dangerous case and already rolled back. The
# verify step below is advisory (integratord slow to log / group filter matched nothing) and must
# NOT revert a valid, already-running config.
ROLLBACK_CONF=""
own_state_files  # again: a poller of an earlier version may have been running until the restart

log "verifying integratord enabled the integration"
tries=0
while [ $tries -lt 15 ]; do
    if tail -n "+$((LOG_LINES_BEFORE + 1))" "$LOG" 2>/dev/null | grep -q "Enabling integration for: 'custom-whisper'"; then
        log "OK — integratord: Enabling integration for: 'custom-whisper'"
        log "install complete. Trigger groups: $FILTER_GROUPS"
        if [ "$LOGS_MODE" = "1" ]; then
            log "log source installed: whisper-logs poller (60s wodle) -> $LOGS_SPOOL -> logcollector"
            log "  rules: whisper_agent_rules.xml (100510-100515). Ensure the tenant API key is set"
            log "  (WHISPER_API_KEY env for the manager, or $KEY_FILE) so op:logs can authenticate."
            # Best-effort: confirm modulesd/logcollector actually picked up the new block (the
            # manager can start while silently dropping a malformed wodle/localfile).
            if tail -n "+$((LOG_LINES_BEFORE + 1))" "$LOG" 2>/dev/null | grep -qi "whisper-logs"; then
                log "  OK — the whisper-logs block was loaded (found in $LOG)"
            else
                log "  NOTE: could not confirm the whisper-logs wodle/localfile loaded in $LOG —"
                log "  verify the poller runs (check $WAZUH_PATH/logs/whisper-logs.log after ~60s)"
            fi
        elif grep -q "$LOGS_MARKER_BEGIN" "$OSSEC_CONF"; then
            log "NOTE: the log source is installed too, and this run did not update it. Run again with --logs"
        fi
        if grep -q "$PLACEHOLDER" "$KEY_FILE" 2>/dev/null; then
            log "NOTE: $KEY_FILE holds no API key yet. Unless the manager has WHISPER_API_KEY set, enrichment runs without one: 100 queries an hour, 500 a day. For steady use put a key in the file (640 root:wazuh)"
        fi
        exit 0
    fi
    tries=$((tries + 1))
    sleep 2
done
fail "integration not enabled after restart — check $LOG (backup: $BACKUP)"
