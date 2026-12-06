# Publishing releases

`VERSION` holds the release version without the `v` prefix. Releases use an annotated Git tag such as `v1.0.0` and notes in `docs/releases/v1.0.0.md`.

The GitHub workflow runs Go race tests, Go vet and Docker Compose smoke tests on main/tag pushes. For a version tag it checks VERSION, builds distributables, and creates a published GitHub release using the repository-scoped workflow token. Actions are pinned to full commit IDs. No personal token or private SSH key is committed to the repository.

## Prepare and publish

1. Update `VERSION`, `CHANGELOG.md`, the release notes and README version links. Review code comments and operational changes.
2. Run `go test ./...` and `go vet ./...`; verify the Docker demonstration. Commit the release preparation with a clean worktree.
3. Optionally create and test local distributables with Python 3, Go and Docker:

   ```sh
   python3 scripts/package_release.py --output dist
   ```

   The script requires a clean checkout, builds five executables for Linux/amd64 and Windows/amd64, builds five versioned Linux/amd64 Docker images, gathers pinned module licenses, and writes three bundles plus `SHA256SUMS.txt`. Existing output files are never overwritten. `--go` and `--docker` accept explicit executable paths.
4. Push the main branch, create the annotated version tag and push it to origin. The tag workflow publishes the release and uploads all four assets only after verification succeeds.
5. Check that the tag workflow completed, the release targets the intended tag and the asset list/checksums are present. Download and verify assets before announcing the release. Never move an already published release tag; publish a patch version for corrections.

Native bundles contain `bin/`, configuration, documentation, BUILD.json and third-party license texts. The Docker bundle contains a compressed Docker-save archive, a Compose file without build blocks and a non-secret `.env` selecting the image version. No generated credentials, database, tools directory or original-client material is packaged. Image labels record version and source revision.

The package script does not publish or push by itself. When manual publication is needed, GitHub CLI can upload the generated files using `gh release create v1.0.0 dist/* --verify-tag --notes-file docs/releases/v1.0.0.md`. GitHub CLI requires separate API authentication; Git SSH authentication alone does not authenticate the release API.
