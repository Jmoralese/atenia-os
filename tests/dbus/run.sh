#!/usr/bin/env bash
# Validate every D-Bus introspection file in data/dbus/ against the D-Bus
# introspection DTD (T010 acceptance check).
#
# The DTD is the copy the dbus package installs (dbus 1.16 in the dev
# container), not a copy kept in this repository. The files name the DTD by
# its public identifier and URL, as D-Bus introspection data does; an XML
# catalog maps both to the installed copy, so xmllint never touches the
# network (--nonet). Before the real files, a document that breaks the DTD
# must fail, which shows the validation is not a no-op. A missing DTD, a
# missing xmllint or an empty data/dbus/ is a failure, never a skip.
#
# Usage: tests/dbus/run.sh [DTD]

set -euo pipefail

readonly DEFAULT_DTD=/usr/share/xml/dbus-1/introspect.dtd
readonly PUBLIC_ID="-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
readonly SYSTEM_ID="http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd"

tmp=""
cleanup() {
    if [[ -n "${tmp}" ]]; then
        rm -rf -- "${tmp}"
    fi
}
trap cleanup EXIT

# Validate one file against the DTD, quietly.
validate() {
    XML_CATALOG_FILES="${tmp}/catalog.xml" \
        xmllint --noout --nonet --dtdvalid "$1" "$2"
}

main() {
    local dtd="${1:-${DEFAULT_DTD}}"
    local root file failed=0
    local -a files=()

    root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
    command -v xmllint >/dev/null 2>&1 || {
        printf 'tests/dbus: xmllint is not installed\n' >&2
        return 1
    }
    [[ -r "${dtd}" ]] || {
        printf 'tests/dbus: DTD %s is not readable\n' "${dtd}" >&2
        return 1
    }

    tmp="$(mktemp -d)"
    cat >"${tmp}/catalog.xml" <<EOF
<?xml version="1.0"?>
<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog">
  <public publicId="${PUBLIC_ID}" uri="file://${dtd}"/>
  <system systemId="${SYSTEM_ID}" uri="file://${dtd}"/>
</catalog>
EOF
    # An interface without its required name attribute breaks the DTD.
    printf '<node><interface><method/></interface></node>\n' >"${tmp}/invalid.xml"
    if validate "${dtd}" "${tmp}/invalid.xml" 2>/dev/null; then
        printf 'tests/dbus: a document that breaks the DTD passed validation\n' >&2
        return 1
    fi

    shopt -s nullglob
    files=("${root}"/data/dbus/*.xml)
    shopt -u nullglob
    ((${#files[@]} > 0)) || {
        printf 'tests/dbus: no XML files in data/dbus/\n' >&2
        return 1
    }

    for file in "${files[@]}"; do
        if validate "${dtd}" "${file}"; then
            printf 'ok   %s\n' "${file#"${root}"/}"
        else
            printf 'FAIL %s\n' "${file#"${root}"/}" >&2
            failed=1
        fi
    done
    return "${failed}"
}

main "$@"
