#!/bin/sh
# Installs headlessauthctl, the headless-auth command-line tool, on macOS and Linux:
#
#   curl -fsSL https://github.com/EpicQuest-Studios/headless-auth/releases/latest/download/install.sh | sh
#
# It needs no sudo: the tool goes to ~/.local/bin, and that folder is added to your PATH.
# Settings, all optional:
#   HEADLESS_AUTH_CLI_VERSION    install this version instead of the latest
#   HEADLESS_AUTH_CLI_DIR        install into this folder
#   HEADLESS_AUTH_CLI_KEEP_PATH  set to 1 to leave your shell's files alone
set -eu

repo="https://github.com/EpicQuest-Studios/headless-auth"

fail() {
  echo "error: $*" >&2
  exit 1
}

fetch() {
  curl --proto '=https' --retry 2 --connect-timeout 15 -fsSL "$@"
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d ' ' -f 1
}

platform() {
  case "$(uname -s)" in
    Darwin) os=darwin ;;
    Linux) os=linux ;;
    *) fail "this script is for macOS and Linux; for Windows, download the .zip from $repo/releases" ;;
  esac
  case "$(uname -m)" in
    x86_64 | amd64) arch=amd64 ;;
    arm64 | aarch64) arch=arm64 ;;
    *) fail "there is no headlessauthctl for $(uname -m)" ;;
  esac
  # A shell running under Rosetta says x86_64 on an Apple silicon Mac.
  if [ "$os" = darwin ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then arch=arm64; fi
}

latest_version() {
  # The page redirects to .../releases/tag/v<version>.
  target="$(curl --proto '=https' --retry 2 --connect-timeout 15 -fsS -o /dev/null -w '%{redirect_url}' "$repo/releases/latest")" ||
    fail "could not reach $repo"
  case "$target" in
    */releases/tag/v*) version="${target##*/v}" ;;
    *) fail "no release found at $repo/releases" ;;
  esac
}

# The file that this person's shell reads when a new terminal opens.
shell_file() {
  case "${SHELL:-}" in
    */zsh) echo "${ZDOTDIR:-$HOME}/.zshrc" ;;
    */fish) echo "${XDG_CONFIG_HOME:-$HOME/.config}/fish/conf.d/headlessauthctl.fish" ;;
    */bash)
      if [ "$os" = linux ]; then echo "$HOME/.bashrc"; return; fi
      # bash on a Mac reads only the first of these that exists.
      for file in "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile"; do
        if [ -e "$file" ]; then echo "$file"; return; fi
      done
      echo "$HOME/.bash_profile"
      ;;
    *) echo "$HOME/.profile" ;;
  esac
}

add_to_path() {
  line="export PATH=\"$dir:\$PATH\""
  case ":$PATH:" in
    *":$dir:"*) return ;;
  esac
  if [ "${HEADLESS_AUTH_CLI_KEEP_PATH:-}" = 1 ]; then
    echo "$dir is not on your PATH. To add it: $line"
    return
  fi
  file="$(shell_file)"
  added="$line"
  case "$file" in *.fish) added="fish_add_path \"$dir\"" ;; esac
  if ! grep -qsF "$added" "$file"; then
    mkdir -p "$(dirname "$file")"
    # Do not continue a last line that has no newline.
    if [ -s "$file" ] && [ -n "$(tail -c 1 "$file")" ]; then echo >>"$file"; fi
    printf '\n# headlessauthctl\n%s\n' "$added" >>"$file" || fail "could not write $file; add this line yourself: $added"
    echo "Added $dir to your PATH in $file."
  fi
  echo "Open a new terminal, or run this in the current one:"
  echo "  $added"
}

main() {
  command -v curl >/dev/null 2>&1 || fail "curl is needed"
  platform
  version="${HEADLESS_AUTH_CLI_VERSION:-}"
  [ -n "$version" ] || latest_version
  version="${version#v}"
  case "$version" in
    *[!0-9.]* | *..* | .* | *.) fail "\"$version\" is not a version, such as 1.2.3" ;;
  esac
  dir="${HEADLESS_AUTH_CLI_DIR:-$HOME/.local/bin}"
  case "$dir" in
    *[\"\$\`\\:]*) fail "the folder name $dir has a character that cannot be used on the PATH" ;;
    /*) ;;
    *) dir="$PWD/$dir" ;;
  esac

  name="headlessauthctl_${version}_${os}_${arch}.tar.gz"
  work="$(mktemp -d)"
  new=""
  trap 'rm -rf "$work"; [ -z "$new" ] || rm -f "$new"' EXIT
  trap 'exit 1' HUP INT TERM

  echo "Downloading headlessauthctl $version for $os/$arch"
  for file in "$name" SHA256SUMS; do
    fetch -o "$work/$file" "$repo/releases/download/v$version/$file" ||
      fail "could not download $file of version $version; see $repo/releases"
  done
  expected="$(awk -v name="$name" '$2 == name { print $1 }' "$work/SHA256SUMS")"
  [ -n "$expected" ] && [ "$(sha256 "$work/$name")" = "$expected" ] ||
    fail "the checksum of $name is wrong; nothing was installed"
  tar -xzf "$work/$name" -C "$work" headlessauthctl

  mkdir -p "$dir" || fail "could not create $dir"
  # Copied next to its destination first, so the old version is replaced in one step.
  new="$dir/.headlessauthctl.$$"
  cp "$work/headlessauthctl" "$new" || fail "could not write to $dir"
  chmod 755 "$new"
  case "$("$new" --version 2>/dev/null || true)" in
    "headlessauthctl $version") ;;
    *) fail "the downloaded headlessauthctl does not run on this computer; nothing was installed" ;;
  esac
  mv -f "$new" "$dir/headlessauthctl"
  new=""
  echo "Installed headlessauthctl $version in $dir"

  add_to_path
  first="$(command -v headlessauthctl || true)"
  if [ -n "$first" ] && [ "$first" != "$dir/headlessauthctl" ]; then
    echo "warning: $first is another copy, and your terminal may start that one instead" >&2
  fi
  echo "To upgrade later: headlessauthctl upgrade"
}

# Last, so that a download that was cut off runs nothing.
main
