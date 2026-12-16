#!/bin/sh
# Lay out the GitHub Pages site that serves CatFlap's signed Flatpak repository.
# Usage: make_site.sh REPO_DIR PUBLIC_KEY.gpg REPO_URL OUT_DIR
set -eu
repo="$1"; key="$2"; url="$3"; out="$4"
app=io.github.samschultzponsys.CatFlap
base="${url%repo/}"
mkdir -p "$out"
cp -a "$repo" "$out/repo"
gpgkey=$(base64 -w0 "$key")
cp "$key" "$out/catflap-repo-key.gpg"
cat > "$out/catflap.flatpakrepo" <<EOR
[Flatpak Repo]
Title=CatFlap
Url=$url
Homepage=https://github.com/samschultzponsys/catflap
Comment=Safe one-click WireGuard remote access to your sites
GPGKey=$gpgkey
EOR
cat > "$out/$app.flatpakref" <<EOR
[Flatpak Ref]
Name=$app
Branch=master
Title=CatFlap
Url=$url
SuggestRemoteName=catflap
RuntimeRepo=https://dl.flathub.org/repo/flathub.flatpakrepo
IsRuntime=false
GPGKey=$gpgkey
EOR
cat > "$out/index.html" <<EOR
<!doctype html><meta charset="utf-8"><title>CatFlap Flatpak repository</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem}code{background:#8882;padding:.1em .3em;border-radius:4px}</style>
<h1>CatFlap Flatpak repository</h1>
<p>Install CatFlap so Discover or GNOME Software keeps it up to date:
<a href="$app.flatpakref">$app.flatpakref</a> (open it with your software center), or:</p>
<p><code>flatpak install --user ${base}$app.flatpakref</code></p>
<p>Already have CatFlap from a <code>.flatpak</code> file? Run the same command; add
<code>--reinstall</code> if Flatpak says it's installed from another remote.
Your sites and settings are kept.</p>
<p><a href="https://github.com/samschultzponsys/catflap">CatFlap on GitHub</a></p>
EOR
touch "$out/.nojekyll"
