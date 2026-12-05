# Arch Linux (AUR) package

`zamantp-bin/` holds the PKGBUILD and .SRCINFO for the `zamantp-bin` AUR package,
which installs the release binary, man page and systemd unit.

To publish it, from an AUR account with an SSH key:

    git clone ssh://aur@aur.archlinux.org/zamantp-bin.git
    cp packaging/aur/zamantp-bin/PKGBUILD packaging/aur/zamantp-bin/.SRCINFO zamantp-bin/
    cd zamantp-bin && git add PKGBUILD .SRCINFO && git commit -m "zamantp-bin 0.3.0" && git push

For a new release, update `pkgver` and both `sha256sums` lines from the
release's `SHA256SUMS`, regenerate `.SRCINFO` with
`makepkg --printsrcinfo > .SRCINFO`, and push again.
