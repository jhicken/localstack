#!/usr/bin/env bash
# Manages the self-signed certificate that LStack builds are signed with.
#
# macOS remembers permissions (Full Disk Access, Automation, firewall, Keychain) per *signing identity*.
# Ad-hoc builds have none, so each release looked like a new app and every permission had to be granted
# again. Signing every build with this one certificate keeps them, and the in-app updater only installs
# builds signed with it. Create it once, ever, and keep a backup: a new certificate means re-granting once.
#
#   macos/signing.sh create         make the certificate, import it into the login keychain and write a backup
#   macos/signing.sh import FILE    import a backup .p12 on another build Mac (asks for its password)
#   macos/signing.sh status         show the identity macos/build.sh will use
#   macos/signing.sh ci FILE        store a backup .p12 as GitHub Actions secrets for release.yml (gh)
set -euo pipefail
NAME="LStack Release Signing"
BACKUP_DIR="${LSTACK_SIGNING_DIR:-$HOME/.lstack-signing}"
# LibreSSL writes .p12 files the macOS keychain can import; Homebrew's OpenSSL 3+ doesn't by default.
OPENSSL=/usr/bin/openssl

die() { echo "✗ $*" >&2; exit 1; }

# SHA-1 of the identity in the keychain search list, if any (untrusted self-signed identities included).
identity() { security find-identity -p codesigning | awk -v n="\"$NAME\"" 'index($0, n) && !f {print $2; f=1}'; }

read_password() {
  if [[ -n "${LSTACK_SIGNING_PASSWORD:-}" ]]; then printf '%s' "$LSTACK_SIGNING_PASSWORD"; return; fi
  local pw; read -r -s -p "Password for $1: " pw; echo >&2; printf '%s' "$pw"
}

import_p12() {  # file password
  security import "$1" -k "$(security default-keychain -d user | tr -d ' "')" -P "$2" -T /usr/bin/codesign >/dev/null \
    || die "couldn't import $1 (wrong password?)"
}

case "${1:-status}" in
  create)
    [[ -z "$(identity)" ]] || die "\"$NAME\" already exists ($(identity)). Keep using it; a new one makes every Mac re-grant permissions."
    [[ ! -e "$BACKUP_DIR/lstack-signing.p12" ]] || die "$BACKUP_DIR/lstack-signing.p12 exists — import it instead: $0 import $BACKUP_DIR/lstack-signing.p12"
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    cat > "$tmp/cfg" <<EOF
[req]
distinguished_name=dn
x509_extensions=ext
prompt=no
[dn]
CN=$NAME
[ext]
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,codeSigning
subjectKeyIdentifier=hash
EOF
    # 30 years: macOS doesn't check a self-signed certificate's dates for these permissions, but stay valid anyway.
    "$OPENSSL" req -x509 -newkey rsa:3072 -sha256 -nodes -days 10950 -config "$tmp/cfg" -keyout "$tmp/key.pem" -out "$tmp/cert.pem" 2>/dev/null
    pw="$("$OPENSSL" rand -base64 24)"
    mkdir -p -m 700 "$BACKUP_DIR"
    (umask 077; "$OPENSSL" pkcs12 -export -inkey "$tmp/key.pem" -in "$tmp/cert.pem" -name "$NAME" -passout "pass:$pw" -out "$BACKUP_DIR/lstack-signing.p12")
    import_p12 "$BACKUP_DIR/lstack-signing.p12" "$pw"
    echo "✓ created \"$NAME\" ($(identity)) in your login keychain"
    echo
    echo "  Backup: $BACKUP_DIR/lstack-signing.p12"
    echo "  Password: $pw"
    echo
    echo "  Store both somewhere safe (e.g. 1Password), then delete the backup file. Whoever has them can sign"
    echo "  builds that LStack's updater will install, and losing them means every Mac re-grants permissions once."
    echo "  To let GitHub Actions build releases too:  $0 ci $BACKUP_DIR/lstack-signing.p12"
    echo "  The first codesign may ask for keychain access: choose Always Allow."
    ;;
  import)
    [[ -f "${2:-}" ]] || die "usage: $0 import FILE.p12"
    [[ -z "$(identity)" ]] || die "\"$NAME\" is already in your keychain ($(identity))"
    import_p12 "$2" "$(read_password "$2")"
    echo "✓ imported \"$NAME\" ($(identity))"
    ;;
  status)
    id="$(identity)"
    if [[ -n "$id" ]]; then
      echo "✓ builds are signed with \"$NAME\" ($id)"
    else
      echo "✗ no \"$NAME\" certificate: builds are signed ad-hoc. Run: $0 create (or $0 import FILE.p12)"
      exit 1
    fi
    ;;
  ci)
    [[ -f "${2:-}" ]] || die "usage: $0 ci FILE.p12"
    command -v gh >/dev/null || die "GitHub CLI not found — brew install gh"
    pw="$(read_password "$2")"
    # Check the password before uploading.
    "$OPENSSL" pkcs12 -in "$2" -passin "pass:$pw" -noout 2>/dev/null || die "wrong password for $2"
    base64 -i "$2" | gh secret set LSTACK_SIGNING_P12
    printf '%s' "$pw" | gh secret set LSTACK_SIGNING_PASSWORD
    echo "✓ set LSTACK_SIGNING_P12 and LSTACK_SIGNING_PASSWORD for $(gh repo view --json nameWithOwner -q .nameWithOwner)"
    ;;
  -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//' ;;
  *) die "unknown command: $1 (see --help)" ;;
esac
