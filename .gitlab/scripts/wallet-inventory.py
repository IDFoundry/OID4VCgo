"""Write or verify the CycloneDX inventory for a built wallet SDK archive."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
from urllib.parse import quote


def command(args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def component(kind, name, version, group=""):
    path = quote(name if not group else group + "/" + name, safe="/.")
    ref = f"pkg:{kind}/{path}@{quote(version, safe='.')}"
    c = {"type": "library", "bom-ref": ref, "name": name, "version": version, "purl": ref}
    if group:
        c["group"] = group
    return c


# The modules a release builds from this repository, at its own commit:
# the mobile module, and each module mobile/go.mod replaces with its
# directory here, by that directory. The inventory lists them at the
# source revision. A replacement that isn't one of these would put code
# in the archive that the inventory can't name a version for.
LOCAL_MODULES = {
    "go.idfoundry.dev/oid4vcgo/mobile": None,
    "go.idfoundry.dev/oid4vcgo": "..",
    "go.idfoundry.dev/oid4vcgo/svglogo": "../svglogo",
}


def module_version(row, revision):
    """The name and version to list for row, one module of go list's output:
    "path|version|replacement path|replacement version", the last two empty
    for a module that isn't replaced."""
    name, version, replacement = row.split("|", 2)
    # Ours when it is replaced by its own directory, or is a main module
    # (the mobile module; any of them in a workspace): no version, and
    # no replacement.
    if name in LOCAL_MODULES and (replacement == f"{LOCAL_MODULES[name]}|" or not (version or replacement)):
        return name, revision
    if replacement:
        raise ValueError(f"unaccounted module replacement for {name}")
    return name, version


def go_modules(targets, revision):
    modules = {}
    fmt = "{{with .Module}}{{.Path}}|{{.Version}}|{{with .Replace}}{{.Path}}|{{.Version}}{{end}}{{end}}"
    for goos, arch in targets:
        env = {**os.environ, "GOOS": goos, "GOARCH": arch, "CGO_ENABLED": "1"}
        rows = command(["go", "list", "-deps", "-mod=readonly", "-f", fmt, ".", "golang.org/x/mobile/bind/seq"], cwd="mobile", env=env)
        for row in set(rows.splitlines()) - {""}:
            name, version = module_version(row, revision)
            modules[name] = component("golang", name, version)
    return list(modules.values())


def go_targets(android):
    if android:
        return [("android", a) for a in ("386", "amd64", "arm", "arm64")]
    return [("ios", "arm64"), ("ios", "amd64"), ("darwin", "arm64"), ("darwin", "amd64")]


def inventory(args, revision, checksum):
    android = args.artifact.suffix == ".aar"
    targets = go_targets(android)
    components = go_modules(targets, revision)
    properties = {"source.commit": revision, "go.version": command(["go", "env", "GOVERSION"]),
                  "go.targets": ",".join(f"{os_}/{arch}" for os_, arch in targets),
                  "gomobile.version": command(["go", "list", "-m", "-f", "{{.Version}}", "golang.org/x/mobile"], cwd="mobile")}
    if android:
        runtime = Path("mobile/android/OID4VCWallet/build/reports/release-runtime-modules.txt")
        for row in runtime.read_text().splitlines():
            group, name, version = row.split(":")
            components.append(component("maven", name, version, group))
        properties["jdk.version"] = command(["java", "-version"], stderr=subprocess.STDOUT).splitlines()[0]
        if os.environ.get("NDK_VERSION"):
            properties["ndk.version"] = os.environ["NDK_VERSION"]
        wrapper = Path("mobile/android/gradle/wrapper/gradle-wrapper.properties").read_text().splitlines()
        properties["gradle.distribution"] = next(x.split("=", 1)[1].replace("\\:", ":") for x in wrapper if x.startswith("distributionUrl="))
    else:
        properties["xcode.version"] = command(["xcodebuild", "-version"]).replace("\n", " ")
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "library", "name": args.artifact.name, "version": args.version,
                         "hashes": [{"alg": "SHA-256", "content": checksum}],
                         "externalReferences": [{"type": "vcs", "url": f"https://gitlab.com/idfoundry/oid4vcgo/-/commit/{revision}"}]},
                         "properties": [{"name": "oid4vcgo:" + k, "value": v} for k, v in sorted(properties.items())]},
            "components": sorted(components, key=lambda c: c["purl"])}


def check_archive(bom, artifact, version, revision, android):
    meta = bom["metadata"]
    c = meta["component"]
    props = {item["name"]: item["value"] for item in meta["properties"]}
    targets = ",".join(f"{os_}/{arch}" for os_, arch in go_targets(android))
    if (bom["bomFormat"] != "CycloneDX" or bom["specVersion"] != "1.6" or
        c["name"] != artifact.name or c["version"] != version or
        props.get("oid4vcgo:go.targets") != targets or
        props.get("oid4vcgo:source.commit") != revision or
        c["hashes"] != [{"alg": "SHA-256", "content": digest(artifact)}]):
        raise SystemExit("inventory does not match the expected archive, version, target or source revision")


def verify_signatures(artifact, inventory_path):
    identity = "https://gitlab.com/idfoundry/oid4vcgo//.gitlab-ci.yml@refs/heads/main"
    for path in (artifact, inventory_path):
        subprocess.run(["cosign", "verify-blob", "--bundle", str(path) + ".sigstore.json",
                        "--certificate-identity", identity, "--certificate-oidc-issuer",
                        "https://gitlab.com", str(path)], check=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("artifact", type=Path)
    p.add_argument("version")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--verify", action="store_true", help="check the build against the local source")
    mode.add_argument("--verify-release", choices=["swift", "kotlin"], help="verify a downloaded SDK release")
    p.add_argument("--source-commit", help="independently selected full OID4VCgo commit for the SDK release")
    a = p.parse_args()
    path = Path(str(a.artifact) + ".cdx.json")
    if a.verify_release:
        if not re.fullmatch(r"[0-9a-f]{40}", a.source_commit or ""):
            p.error("--verify-release requires a full --source-commit")
        android = a.verify_release == "kotlin"
        expected = f"oid4vcwallet-{a.version}.aar" if android else "Mobile.xcframework.zip"
        if a.artifact.name != expected:
            p.error(f"expected {expected} for {a.verify_release} {a.version}")
        verify_signatures(a.artifact, path)
        check_archive(json.loads(path.read_text()), a.artifact, a.version, a.source_commit, android)
        print(f"Verified {expected} at {a.source_commit}")
        raise SystemExit(0)
    if a.source_commit:
        p.error("--source-commit requires --verify-release")
    revision = command(["git", "rev-parse", "HEAD"])
    if a.verify:
        bom = json.loads(path.read_text())
        check_archive(bom, a.artifact, a.version, revision, a.artifact.suffix == ".aar")
        modules = {item["name"]: item["version"] for item in bom["components"] if item["purl"].startswith("pkg:golang/")}
        required = dict.fromkeys(LOCAL_MODULES, revision)
        for mod in ("go.idfoundry.dev/fapigo", "golang.org/x/mobile"):
            required[mod] = command(["go", "list", "-mod=readonly", "-m", "-f", "{{.Version}}", mod], cwd="mobile")
        if ((a.artifact.suffix == ".aar" and not any(item.get("group") for item in bom["components"])) or
            any(modules.get(name) != version for name, version in required.items())):
            raise SystemExit("dependency inventory differs from the release archive or source")
    else:
        path.write_text(json.dumps(inventory(a, revision, digest(a.artifact)), indent=2) + "\n")


if __name__ == "__main__":
    main()
