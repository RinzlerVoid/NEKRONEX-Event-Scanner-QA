#!/usr/bin/env bash
# Use a tested environment from the managed runner; install missing prerequisites once.
set -euo pipefail
: "${RUNNER_TEMP:?}" "${GITHUB_ENV:?}"
elapsed_start=$SECONDS
tools=(curl sha256sum dpkg-deb)
packages=(curl coreutils dpkg)
missing=()

venv_ready() {
  command -v python3 >/dev/null || return 1
  python3 -m venv "$venv" && "$venv/bin/python" -m pip --version >/dev/null
}

for i in "${!tools[@]}"; do
  if ! command -v "${tools[$i]}" >/dev/null; then
    missing+=("${packages[$i]}")
  fi
done

venv="$(mktemp -d "$RUNNER_TEMP/nekronex-cvd-venv.XXXXXXXX")"
venv_ok=false
if venv_ready; then
  venv_ok=true
else
  missing+=(python3 python3-venv)
fi

if (( ${#missing[@]} )); then
  sudo apt-get update -qq
  sudo apt-get install -y --no-install-recommends "${missing[@]}"
  if [[ "$venv_ok" == false ]]; then
    # The first creation may have left a partial environment; never reuse it.
    venv="$(mktemp -d "$RUNNER_TEMP/nekronex-cvd-venv.XXXXXXXX")"
    venv_ready
  fi
  mode=apt-fallback
else
  mode=preinstalled
fi

for tool in "${tools[@]}"; do
  command -v "$tool" >/dev/null
done
printf 'NEKRONEX_CVD_VENV=%s\n' "$venv" >> "$GITHUB_ENV"
printf 'NEKRONEX runner preparation: mode=%s seconds=%s\n' "$mode" "$(( SECONDS - elapsed_start ))"
