#!/usr/bin/env bash
# Installs the latest gmail-mcp release binary (macOS) into ~/.local/bin.
#
# Run it with:  curl -fsSL <pinned raw URL from the README> | bash
#
# Needs only tools that ship with macOS (curl, shasum, tar). It never touches your Google
# account or the Keychain; signing in stays a separate step (`gmail-mcp auth`).
#
# Why everything sits in main(), called on the last line: with `curl | bash`, a download
# cut off halfway would otherwise run whatever part had arrived. A cut-off file has no
# call to main, so it runs nothing.
#
# What the checks prove: SHA256SUMS comes from the same release as the archive, so the
# checksum only proves the file arrived intact. GitHub's build attestation proves the file
# was built by this repository's release workflow; it needs the GitHub CLI (`gh`), so it
# runs when `gh` is installed and the script says so when it is not. A failed check
# installs nothing.

set -euo pipefail

main() {
  local repo="BorntraegerMarc/GMail-MCP"
  local base="https://github.com/$repo"
  local dest="${GMAIL_MCP_INSTALL_DIR:-$HOME/.local/bin}"

  if [ "$(uname -s)" != "Darwin" ]; then
    echo "error: release binaries exist for macOS only; build from source (see the README)." >&2
    exit 1
  fi

  # why global: the EXIT trap runs after main returns, when a local would be gone.
  work="$(mktemp -d)"
  # why: the temporary folder holds only this run's downloads; nothing else is removed.
  trap 'rm -rf "${work:?}"' EXIT
  cd "$work"

  # /releases/latest redirects to /releases/tag/vX.Y.Z; the last path part is the tag.
  local final tag
  final="$(curl -fsSL -o /dev/null -w '%{url_effective}' "$base/releases/latest")"
  tag="${final##*/}"
  # why: the tag becomes part of a URL and a file name; accept only vX.Y.Z.
  if ! [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "error: could not find the latest release." >&2
    exit 1
  fi
  local archive="gmail-mcp-${tag#v}-macos-universal.tar.gz"

  echo "Downloading gmail-mcp $tag"
  curl -fsSL -o "$archive" "$base/releases/download/$tag/$archive"
  curl -fsSL -o SHA256SUMS "$base/releases/download/$tag/SHA256SUMS"

  shasum -a 256 -c SHA256SUMS

  if command -v gh >/dev/null 2>&1; then
    gh attestation verify "$archive" --repo "$repo"
    echo "Build attestation verified: built by $repo's release workflow."
  else
    echo "note: the GitHub CLI (gh) is not installed, so only the checksum was checked," >&2
    echo "      not the build attestation. See the README for what that means." >&2
  fi

  tar -xzf "$archive" gmail-mcp
  # The binary is not notarized; clearing the download flag stops macOS from blocking it.
  xattr -d com.apple.quarantine gmail-mcp 2>/dev/null || true

  mkdir -p "$dest"
  install -m 755 gmail-mcp "$dest/gmail-mcp"

  echo
  echo "Installed $dest/gmail-mcp ($("$dest/gmail-mcp" --version 2>&1))"
  case ":$PATH:" in
    *":$dest:"*) ;;
    *) echo "note: $dest is not on your PATH; use the full path above." >&2 ;;
  esac
  echo "Next: sign in once, then add it to Claude (README, Installation, steps 2 and 3)."
}

main "$@"
