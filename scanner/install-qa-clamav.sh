#!/usr/bin/env bash
# Install the verified upstream scanner into this ephemeral runner only.
set -euo pipefail
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]]
: "${RUNNER_TEMP:?}" "${GITHUB_PATH:?}"
work="$(mktemp -d "$RUNNER_TEMP/nekronex-clamav.XXXXXXXX")"
file='clamav-1.5.5.linux.x86_64.deb'
url="https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/$file"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --retry 2 --max-time 120 --output "$work/$file" "$url"
printf '%s  %s\n' 'fff17fb1f8917d1ea1308c9736dabe376077458aba000a5dadcce7193a8c538c' "$file" \
  | (cd "$work"; sha256sum --check --strict -)
dpkg-deb --extract "$work/$file" "$work/package"
prefix="$work/package/usr/local"
test -s "$prefix/etc/certs/clamav.crt"
mkdir "$work/bin"
for exe in clamscan sigtool; do
  test -x "$prefix/bin/$exe"
  {
    printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail'
    printf 'export LD_LIBRARY_PATH=%q\n' "$prefix/lib"
    printf 'export CVD_CERTS_DIR=%q\n' "$prefix/etc/certs"
    printf 'exec %q "$@"\n' "$prefix/bin/$exe"
  } > "$work/bin/$exe"
  chmod 0700 "$work/bin/$exe"
done
for exe in clamscan sigtool; do
  actual="$("$work/bin/$exe" --version)"
  [[ "$actual" =~ ^ClamAV\ 1\.5\.5([/[:space:]]|$) ]]
  printf '%s: %s\n' "$exe" "$actual"
done
printf '%s\n' "$work/bin" >> "$GITHUB_PATH"
