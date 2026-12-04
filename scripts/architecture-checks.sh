# shellcheck shell=bash
# Shared by the workspace architecture checks after setting architecture_label.

architecture_failed=0

report_violation() {
    printf '%s: %s\n%s\n' "$architecture_label" "$1" "$2" >&2
    architecture_failed=1
}

check() {
    local description="$1"
    local pattern="$2"
    shift 2

    local matches
    if matches=$(grep -REn -- "$pattern" "$@" 2>/dev/null); then
        report_violation "$description" "$matches"
    fi
}

finish_architecture_checks() {
    exit "$architecture_failed"
}
