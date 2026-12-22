#!/usr/bin/env bash
# deploy/lib/certs.sh: CA and leaf certificate generation.
# Shared by devtools/setup-dev.sh and deploy/armctl.sh. Sourced, never executed.
# Needs deploy/lib/common.sh loaded first. Callers set ARM_CERTS_DIR.

# Create the internal CA (EC P-384, 10 years) only when neither CA file
# exists. An existing CA is a trust anchor: never repair or replace it
# implicitly. Use the explicit --rotate-ca flow for intentional replacement.
ensure_ca() {
    mkdir -p "${ARM_CERTS_DIR}"
    local ca_key="${ARM_CERTS_DIR}/arm-ca.key"
    local ca_crt="${ARM_CERTS_DIR}/arm-ca.crt"

    if [[ ! -e "$ca_key" && ! -L "$ca_key" && ! -e "$ca_crt" && ! -L "$ca_crt" ]]; then
        arm_say "generating CA (EC P-384, 10y)"
        run_quiet openssl ecparam -name secp384r1 -genkey -noout -out "$ca_key" || return 1
        chmod 400 "$ca_key" || return 1
        run_quiet openssl req -x509 -new -nodes -key "$ca_key" -sha384 -days 3650 \
            -subj "/CN=ARM v3 Local CA" \
            -addext "basicConstraints=critical,CA:TRUE" \
            -addext "keyUsage=critical,keyCertSign,cRLSign" \
            -addext "subjectKeyIdentifier=hash" \
            -out "$ca_crt" || return 1
        chmod 444 "$ca_crt" || return 1
        return 0
    fi

    if [[ ! -f "$ca_key" || ! -f "$ca_crt" ]]; then
        arm_err "incomplete CA state; refusing to generate or replace a trust anchor. Restore both arm-ca.key and arm-ca.crt from backup, or use the explicit --rotate-ca flow."
        return 1
    fi

    if ! openssl x509 -in "$ca_crt" -noout -checkend 0 >/dev/null 2>&1 ||
       ! openssl x509 -in "$ca_crt" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:TRUE' ||
       ! openssl x509 -in "$ca_crt" -noout -ext keyUsage 2>/dev/null | grep -q 'Certificate Sign' ||
       ! openssl x509 -in "$ca_crt" -noout -ext subjectKeyIdentifier 2>/dev/null | grep -q 'Subject Key Identifier' ||
       ! cmp -s <(openssl pkey -in "$ca_key" -pubout 2>/dev/null) <(openssl x509 -in "$ca_crt" -pubkey -noout 2>/dev/null); then
        arm_err "existing CA certificate or key is invalid or mismatched; refusing to modify the trust anchor. Restore the matching pair from backup, or use the explicit --rotate-ca flow."
        return 1
    fi

    arm_say "CA already exists; reusing"
}

# san_is_ipv4 <value>: true for a dotted IPv4 address.
san_is_ipv4() {
    [[ "$1" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]
}

# make_leaf <name> [extra SAN ...]: issue a leaf signed by the CA. The name is
# always a DNS SAN; each extra SAN is an IP when it looks like one, DNS otherwise.
# Keys are 440, group-owned by ARM_PGID when the caller sets it, else by the
# installing user's group. A stack whose PUID/PGID differs from that user still
# starts: the service entrypoint (services/_common/docker-entrypoint.sh,
# private_tls_key) hands the dropped user a private copy of a key it cannot read.
make_leaf() {
    local name="$1"; shift
    local extra_sans=("$@")
    local key="${ARM_CERTS_DIR}/${name}.key"
    local csr="${ARM_CERTS_DIR}/${name}.csr"
    local crt="${ARM_CERTS_DIR}/${name}.crt"
    local ext="${ARM_CERTS_DIR}/${name}.ext"
    local san="DNS:${name}" s
    for s in "${extra_sans[@]:-}"; do
        [[ -z "$s" ]] && continue
        if san_is_ipv4 "$s"; then
            san+=",IP:${s}"
        else
            san+=",DNS:${s}"
        fi
    done
    arm_say "issued leaf: ${name} (SANs: ${san})"
    # Clear any earlier 0440/0444 files so openssl can overwrite.
    rm -f "$key" "$crt"
    run_quiet openssl ecparam -name prime256v1 -genkey -noout -out "$key"
    chmod 440 "$key"
    chgrp "${ARM_PGID:-$(id -g)}" "$key" 2>/dev/null || true
    run_quiet openssl req -new -key "$key" -subj "/CN=${name}" -out "$csr"
    cat > "$ext" <<EOF
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyAgreement
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = ${san}
extendedKeyUsage = serverAuth, clientAuth
EOF
    run_quiet openssl x509 -req -in "$csr" -CA "${ARM_CERTS_DIR}/arm-ca.crt" \
        -CAkey "${ARM_CERTS_DIR}/arm-ca.key" -CAcreateserial \
        -out "$crt" -days 3650 -sha384 -extfile "$ext"
    chmod 444 "$crt"
    rm -f "$csr" "$ext"
}

# ui_leaf_sans: the extra SANs for the UI leaf, one per line: localhost, the
# host name, and the primary IPv4 address selected by the default route. This
# lets LAN browsers reach https://<host-ip>:8081 without adding Docker bridge
# addresses to the certificate. Values are read at issue time; refresh_ui_leaf
# re-issues the leaf on `up` when the host's required SANs have changed.
ui_leaf_sans() {
    local host ip

    echo localhost

    host="$(hostname -f 2>/dev/null || hostname 2>/dev/null || true)"
    if [[ -n "$host" && "$host" != "localhost" ]]; then
        echo "$host"
    fi

    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '
        {
            for (i = 1; i < NF; i++) {
                if ($i == "src") {
                    print $(i + 1)
                    exit
                }
            }
        }
    ')"

    if [[ -n "$ip" ]] && san_is_ipv4 "$ip" && [[ "$ip" != 127.* ]]; then
        echo "$ip"
    fi
}
# leaf_needs_reissue <name>: return success when the leaf is missing,
# malformed, or not verifiable against the current CA.
leaf_needs_reissue() {
    local name="$1"
    local crt="${ARM_CERTS_DIR}/${name}.crt"
    local key="${ARM_CERTS_DIR}/${name}.key"
    local ca="${ARM_CERTS_DIR}/arm-ca.crt"

    [[ -s "$crt" && -s "$key" && -s "$ca" ]] || return 0
    cmp -s <(openssl pkey -in "$key" -pubout 2>/dev/null) <(openssl x509 -in "$crt" -pubkey -noout 2>/dev/null) || return 0

    openssl x509 -in "$crt" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:FALSE' || return 0
    openssl x509 -in "$crt" -noout -ext keyUsage 2>/dev/null | grep -q 'Digital Signature' || return 0
    openssl x509 -in "$crt" -noout -ext subjectKeyIdentifier 2>/dev/null | grep -q 'Subject Key Identifier' || return 0
    openssl x509 -in "$crt" -noout -ext authorityKeyIdentifier 2>/dev/null | grep -Eq '[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){19}' || return 0
    openssl x509 -in "$crt" -noout -ext subjectAltName 2>/dev/null | grep -q 'DNS:' || return 0
    openssl x509 -in "$crt" -noout -ext extendedKeyUsage 2>/dev/null | grep -q 'TLS Web Server Authentication' || return 0
    openssl verify -CAfile "$ca" "$crt" >/dev/null 2>&1 || return 0

    return 1
}
# refresh_ui_leaf: re-issue the UI leaf when its SAN list differs from the
# current host addresses. Exact comparison removes stale names and addresses
# as well as adding new ones. Without an existing certificate the installer
# has not run; nothing is issued here. The new leaf is a new file behind
# arm-ui's single-file bind mount, so the running container keeps the old one
# until restart_ui_for_new_leaf (deploy/lib/lifecycle.sh) restarts it.
UI_LEAF_REISSUED=0
refresh_ui_leaf() {
    local crt="${ARM_CERTS_DIR}/arm-ui.crt"
    local listed wanted san reason=""

    [[ -f "$crt" ]] || return 0

    listed="$(openssl x509 -in "$crt" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr ',' '\n' | sed 's/^[[:space:]]*//' | sort -u || true)"

    mapfile -t ui_sans < <(ui_leaf_sans)

    if leaf_needs_reissue arm-ui; then
        reason="its certificate or required extensions are invalid"
    elif [[ -z "$listed" ]]; then
        reason="its addresses cannot be read"
    else
        wanted="$(
            {
                echo "DNS:arm-ui"
                for san in "${ui_sans[@]}"; do
                    if san_is_ipv4 "$san"; then
                        echo "IP Address:${san}"
                    else
                        echo "DNS:${san}"
                    fi
                done
            } | sort -u
        )"

        if [[ "$listed" != "$wanted" ]]; then
            reason="its SAN list does not match the current host addresses"
        fi
    fi

    [[ -n "$reason" ]] || return 0

    arm_say "re-issuing the UI certificate: ${reason}"
    make_leaf arm-ui "${ui_sans[@]}"

    # shellcheck disable=SC2034  # read by restart_ui_for_new_leaf in deploy/lib/lifecycle.sh
    UI_LEAF_REISSUED=1
}
