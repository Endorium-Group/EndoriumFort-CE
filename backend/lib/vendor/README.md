# Vendored third-party code

Source copies that are built with the backend, so a build does not depend on a
system package (or on `pkg-config`, which CMake used to need to find libssh2).
Everything here keeps its upstream license file. Do not edit these trees:
change the version by replacing the directory and updating this file.

## libssh2 1.11.1

| | |
|---|---|
| Upstream | https://libssh2.org / https://github.com/libssh2/libssh2 |
| Release | `libssh2-1.11.1.tar.gz` (the latest release when vendored, 2026-11-13) |
| SHA-256 | `d9ec76cbe34db98eec3539fe2c899d26b0c837cb3eb466a56b0f109cabf658f7` (identical from libssh2.org and the GitHub release) |
| Signature | GPG `.asc` verified, key `27EDEAF22F3ABCEB50DB9A125CC908FDB71E12C2` (Daniel Stenberg) |
| License | BSD-3-Clause, see `libssh2/COPYING` |
| Used by | SSH proxy (`ssh.cc`), SFTP transfer (`ssh_transfer.cc`), `pro/vault_rotation.cc`, `pro/k8s.cc` |

Removed from the tarball (not used by the CMake build): the autotools files
(`configure`, `ltmain.sh`, `m4/`, `aclocal.m4`, `acinclude.m4`, `config.*`,
`compile`, `depcomp`, `install-sh`, `missing`, `test-driver`, `tap-driver.sh`,
`Makefile.in`), `tests/`, `example/`, `os400/`, `vms/`, `maketgz`,
`git2news.pl`, `libssh2-style.el`. Nothing else was changed.

How the backend builds it (`backend/CMakeLists.txt`, `_ef_add_vendored_libssh2`):
static library, OpenSSL crypto backend (the same OpenSSL as the backend), no
zlib, debug logging off (the trace can contain protocol secrets), excluded from
`all` and from install. `-DENDORIUMFORT_VENDORED_LIBSSH2=OFF` uses a system
libssh2 instead (distro packaging).

### Upgrading

1. Download the new tarball and its `.asc` into an empty directory; verify the
   signature and compare the SHA-256 with a second source.
2. Replace `libssh2/`, repeat the removals above.
3. Update the table, then run `backend/scripts/refactor-gate.sh` (EE and CE).
4. Watch https://www.libssh2.org/ for security advisories: a vendored copy is
   not updated by the OS.
