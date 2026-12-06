# Third-party notices

Transport Services uses Go and modules pinned in `go.mod` and `go.sum`, including the pure-Go modernc SQLite driver. The distributed executables and images contain third-party software under its respective licenses.

Every release bundle includes `THIRD_PARTY_LICENSES/`, containing the Go license, actual top-level module license/notice texts and a module/version manifest. These texts apply to their respective third-party components. The source dependency list is available through `go list -m all`.

The image build stage uses the official Go Debian image. Runtime images use scratch and copy the operating-system CA certificate bundle; they do not include Debian executables or the source/build environment. Certificate bundles contain public trust anchors, never client keys or generated development credentials.
