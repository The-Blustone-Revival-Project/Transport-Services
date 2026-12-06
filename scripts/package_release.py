#!/usr/bin/env python3
"""Build credential-free native and Docker release bundles from a clean checkout.

Only Python's standard library is required. Go and Docker must be installed.
Output is kept outside Git in dist/; module license texts accompany every bundle.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
COMMANDS = ("adapter", "session-service", "devcert", "demo-backend", "smoke-client")
IMAGE_NAMES = {"adapter": "adapter", "session-service": "session", "devcert": "certgen", "demo-backend": "demo", "smoke-client": "smoke-client"}


def run(*args, env=None, capture=False):
    result = subprocess.run(args, cwd=ROOT, env=env, check=True, text=True,
                            stdout=subprocess.PIPE if capture else None)
    return result.stdout.strip() if capture else None


def json_stream(text):
    decoder = json.JSONDecoder()
    while text.strip():
        value, end = decoder.raw_decode(text.lstrip())
        yield value
        text = text.lstrip()[end:]


def copy_documentation(destination):
    for name in ("README.md", "VERSION", "CHANGELOG.md", "THIRD_PARTY_NOTICES.md"):
        shutil.copy2(ROOT / name, destination / name)
    for name in ("config", "docs"):
        shutil.copytree(ROOT / name, destination / name)


def copy_licenses(go, destination):
    """Collect actual license/notice texts, rather than inferring license names."""
    destination.mkdir()
    goroot = Path(run(go, "env", "GOROOT", capture=True))
    shutil.copy2(goroot / "LICENSE", destination / "Go-LICENSE.txt")
    modules = list(json_stream(run(go, "list", "-m", "-json", "all", capture=True)))
    manifest = []
    for module in modules:
        if module.get("Main"):
            continue
        directory = module.get("Dir")
        if not directory:
            raise RuntimeError("Module license source unavailable: " + module["Path"])
        texts = [path for path in Path(directory).iterdir() if path.is_file()
                 and re.match(r"^(LICENSE|LICENCE|COPYING|NOTICE)([._-].*)?$", path.name, re.I)]
        if not texts:
            raise RuntimeError("Module has no top-level license text: " + module["Path"])
        folder = module["Path"].replace("/", "_") + "@" + module["Version"]
        target = destination / folder
        target.mkdir()
        for path in texts:
            shutil.copy2(path, target / path.name)
        manifest.append({"module": module["Path"], "version": module["Version"],
                         "licenses": [folder + "/" + path.name for path in texts]})
    (destination / "modules.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def release_compose():
    """Remove source-build blocks: the distributable loads exact prebuilt images."""
    result, build_indent = [], None
    for line in (ROOT / "compose.yaml").read_text(encoding="utf-8").splitlines():
        indent = len(line) - len(line.lstrip())
        if build_indent is not None:
            if not line.strip() or indent > build_indent:
                continue
            build_indent = None
        if line.strip() == "build:":
            build_indent = indent
            continue
        result.append(line)
    return "\n".join(result) + "\n"


def zip_directory(source, target):
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(source.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(source))


def linux_archive(source, target):
    # Windows-created files have no executable mode; set portable Unix modes
    # explicitly so a Linux user can run bin/* immediately after extraction.
    def permissions(info):
        info.mode = 0o755 if info.isdir() or (info.isfile() and info.name.startswith("bin/")) else 0o644
        return info
    with tarfile.open(target, "w:gz") as archive:
        for path in sorted(source.iterdir()):
            archive.add(path, arcname=path.name, filter=permissions)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default="go")
    parser.add_argument("--docker", default="docker")
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    options = parser.parse_args()
    # Docker Desktop invokes sibling credential helpers. An explicit --docker
    # path must work even when the caller has not refreshed its user PATH.
    docker_executable = shutil.which(options.docker) or options.docker
    if Path(docker_executable).is_file():
        os.environ["PATH"] = str(Path(docker_executable).resolve().parent) + os.pathsep + os.environ.get("PATH", "")
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise RuntimeError("VERSION must contain a release version such as 1.0.0")
    if run("git", "status", "--porcelain", capture=True):
        raise RuntimeError("Release packaging requires a clean committed checkout")
    revision = run("git", "rev-parse", "HEAD", capture=True)
    output = options.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    prefix = "transport-services-v" + version
    assets = [output / (prefix + suffix) for suffix in (
        "-linux-amd64.tar.gz", "-windows-amd64.zip", "-docker-linux-amd64.zip")]
    checksum = output / "SHA256SUMS.txt"
    if any(path.exists() for path in assets + [checksum]):
        raise RuntimeError("Release outputs already exist; choose a fresh output directory")
    run(options.go, "mod", "download", "all")
    with tempfile.TemporaryDirectory(prefix="transport-release-", dir=output) as work:
        work = Path(work)
        licenses = work / "THIRD_PARTY_LICENSES"
        copy_licenses(options.go, licenses)
        for system, asset in zip(("linux", "windows"), assets):
            stage = work / system
            stage.mkdir()
            copy_documentation(stage)
            shutil.copytree(licenses, stage / licenses.name)
            (stage / "bin").mkdir()
            for command in COMMANDS:
                env = dict(os.environ, GOOS=system, GOARCH="amd64", CGO_ENABLED="0")
                destination = stage / "bin" / (command + (".exe" if system == "windows" else ""))
                run(options.go, "build", "-trimpath", "-ldflags=-s -w", "-o", str(destination), "./cmd/" + command, env=env)
            (stage / "BUILD.json").write_text(json.dumps({"version": version, "revision": revision, "platform": system + "/amd64"}, indent=2) + "\n", encoding="utf-8")
            if system == "linux":
                linux_archive(stage, asset)
            else:
                zip_directory(stage, asset)
        images = []
        for command in COMMANDS:
            image = "blustone-transport-" + IMAGE_NAMES[command] + ":" + version
            run(options.docker, "build", "--platform=linux/amd64", "--build-arg", "COMMAND=" + command,
                "--build-arg", "VERSION=" + version, "--build-arg", "REVISION=" + revision, "-t", image, ".")
            images.append(image)
        stage = work / "docker"
        stage.mkdir()
        copy_documentation(stage)
        shutil.copytree(licenses, stage / licenses.name)
        (stage / "compose.yaml").write_text(release_compose(), encoding="utf-8")
        (stage / ".env").write_text("TRANSPORT_VERSION=" + version + "\n", encoding="utf-8")
        (stage / "BUILD.json").write_text(json.dumps({"version": version, "revision": revision, "platform": "linux/amd64", "images": images}, indent=2) + "\n", encoding="utf-8")
        raw = work / "images.tar"
        run(options.docker, "save", "--output", str(raw), *images)
        with raw.open("rb") as source, gzip.open(stage / "images.tar.gz", "wb", compresslevel=6) as target:
            shutil.copyfileobj(source, target)
        zip_directory(stage, assets[2])
    checksum.write_text("".join(hashlib.sha256(path.read_bytes()).hexdigest() + "  " + path.name + "\n" for path in assets), encoding="utf-8")
    for path in assets + [checksum]:
        print("Release asset:", path.name, path.stat().st_size, "bytes", flush=True)


if __name__ == "__main__":
    main()
