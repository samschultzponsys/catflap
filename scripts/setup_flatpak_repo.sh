#!/bin/sh
# One-time setup so Discover and GNOME Software can update CatFlap's Flatpak.
#
# Creates the key that signs CatFlap's Flatpak repository, stores it as the
# FLATPAK_GPG_KEY Actions secret, and turns on GitHub Pages (published by the
# release workflow). Run it on your own computer, signed in with the GitHub CLI
# (gh auth login) as the repository's owner. Needs: gh, gpg.
#
# It writes catflap-flatpak-signing-key.asc next to where you run it: keep that
# file somewhere safe (a password manager) and delete it from disk. If the key
# is ever lost, a new one means everyone has to re-add the repository.
set -eu
REPO=${REPO:-samschultzponsys/catflap}
command -v gh >/dev/null || { echo "Install the GitHub CLI (gh) first."; exit 1; }
command -v gpg >/dev/null || { echo "Install gpg first."; exit 1; }
gh auth status >/dev/null 2>&1 || { echo "Sign in first: gh auth login"; exit 1; }
if gh secret list --repo "$REPO" | grep -q '^FLATPAK_GPG_KEY'; then
  echo "FLATPAK_GPG_KEY is already set for $REPO; nothing to do. (Delete it first to make a new key.)"
  exit 0
fi
GNUPGHOME=$(mktemp -d); export GNUPGHOME
trap 'rm -rf "$GNUPGHOME"' EXIT
gpg --batch --passphrase '' --quick-gen-key \
  "CatFlap Flatpak repository <catflap-flatpak@users.noreply.github.com>" ed25519 sign never
umask 077
gpg --armor --export-secret-keys > catflap-flatpak-signing-key.asc
gh secret set FLATPAK_GPG_KEY --repo "$REPO" < catflap-flatpak-signing-key.asc
echo "Stored the signing key as the FLATPAK_GPG_KEY secret."
if gh api "repos/$REPO/pages" >/dev/null 2>&1; then
  gh api -X PUT "repos/$REPO/pages" -f build_type=workflow >/dev/null
else
  gh api -X POST "repos/$REPO/pages" -f build_type=workflow >/dev/null
fi
echo "GitHub Pages is on (published by the release workflow)."
echo
echo "Done. The next release publishes the repository. Then, once on each computer:"
echo "  flatpak install --user --reinstall https://${REPO%%/*}.github.io/${REPO#*/}/io.github.samschultzponsys.CatFlap.flatpakref"
echo
echo "Now move catflap-flatpak-signing-key.asc somewhere safe and delete it here."
