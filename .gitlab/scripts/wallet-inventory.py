"""Write or verify the CycloneDX inventory for a built wallet SDK archive."""
import argparse
import hashlib
import json
import os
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


def go_modules(targets, revision):
    modules = {}
    fmt = "{{with .Module}}{{.Path}}|{{.Version}}|{{with .Replace}}{{.Path}}|{{.Version}}{{end}}{{end}}"
    for goos, arch in targets:
        env = {**os.environ, "GOOS": goos, "GOARCH": arch, "CGO_ENABLED": "1"}
        rows = command(["go", "list", "-deps", "-mod=readonly", "-f", fmt, ".", "golang.org/x/mobile/bind/seq"], cwd="mobile", env=env)
        for row in set(rows.splitlines()) - {""}:
            name, version, replacement = row.split("|", 2)
            if name in {"go.idfoundry.dev/oid4vcgo/mobile", "go.idfoundry.dev/oid4vcgo"} and (not version or replacement == "..|"):
                version = revision
            elif replacement:
                raise ValueError(f"unaccounted module replacement for {name}")
            modules[name] = component("golang", name, version)
    return list(modules.values())


def inventory(args, revision, checksum):
    android = args.artifact.suffix == ".aar"
    targets = ([("android", a) for a in ["386", "amd64", "arm", "arm64"]] if android else
               [("ios", "arm64"), ("ios", "amd64"), ("darwin", "arm64"), ("darwin", "amd64")])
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


p = argparse.ArgumentParser(description=__doc__)
p.add_argument("artifact", type=Path)
p.add_argument("version")
p.add_argument("--verify", action="store_true")
a = p.parse_args()
path = Path(str(a.artifact) + ".cdx.json")
revision = command(["git", "rev-parse", "HEAD"])
checksum = digest(a.artifact)
if a.verify:
    bom = json.loads(path.read_text())
    meta = bom["metadata"]
    c = meta["component"]
    props = {x["name"]: x["value"] for x in meta["properties"]}
    modules = {item["name"]: item["version"] for item in bom["components"] if item["purl"].startswith("pkg:golang/")}
    required = {"go.idfoundry.dev/oid4vcgo/mobile": revision, "go.idfoundry.dev/oid4vcgo": revision}
    for mod in ("go.idfoundry.dev/fapigo", "golang.org/x/mobile"):
        required[mod] = command(["go", "list", "-mod=readonly", "-m", "-f", "{{.Version}}", mod], cwd="mobile")
    if (bom["bomFormat"] != "CycloneDX" or bom["specVersion"] != "1.6" or
        (a.artifact.suffix == ".aar" and not any(item.get("group") for item in bom["components"])) or
        c["name"] != a.artifact.name or c["version"] != a.version or
        c["hashes"] != [{"alg": "SHA-256", "content": checksum}] or props["oid4vcgo:source.commit"] != revision or
        any(modules.get(name) != version for name, version in required.items())):
        raise SystemExit("dependency inventory differs from the release archive or source")
else:
    path.write_text(json.dumps(inventory(a, revision, checksum), indent=2) + "\n")
