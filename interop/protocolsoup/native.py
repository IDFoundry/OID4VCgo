#!/usr/bin/env python3
"""Run one native wallet against the issuer and verifier pinned by run.sh."""
import argparse
import base64
import contextlib
import json
import os
from pathlib import Path
import plistlib
import re
import socket
import ssl
import subprocess
import tempfile
import time
from urllib.parse import urlencode
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[2]
IOS = ROOT / "mobile/ios/OID4VCWallet"
ANDROID = ROOT / "mobile/android"
SWIFT_TEST = "OID4VCWalletTests/SessionTests/testProtocolSoupWallet"
KOTLIN_TEST = "dev.idfoundry.oid4vcwallet.SessionTest#protocolSoupWallet"
QUERY = {"credentials": [{"id": "degree", "format": "dc+sd-jwt",
                           "meta": {"vct_values": ["https://protocolsoup.com/credentials/university_degree"]},
                           "claims": [{"path": ["family_name"]}]}]}


def run(*args, cwd=ROOT, capture=False):
    return subprocess.run(args, cwd=cwd, text=True, check=True,
                          stdout=subprocess.PIPE if capture else None).stdout


def peer_source(work):
    pin = re.search(r"^PROTOCOLSOUP_PIN=([0-9a-f]{40})$", Path(__file__).with_name("run.sh").read_text(), re.M)[1]
    if "PROTOCOLSOUP_SRC" in os.environ:
        source = Path(os.environ["PROTOCOLSOUP_SRC"]).resolve()
    else:
        source = work / "source"
        run("git", "init", "-q", source)
        run("git", "fetch", "-q", "--depth", "1", "https://github.com/ParleSec/ProtocolSoup.git", pin, cwd=source)
        run("git", "checkout", "-q", "FETCH_HEAD", cwd=source)
    if run("git", "rev-parse", "HEAD", cwd=source, capture=True).strip() != pin:
        raise ValueError("ProtocolSoup checkout differs from run.sh's pin")
    if run("git", "status", "--porcelain", cwd=source, capture=True).strip():
        raise ValueError("ProtocolSoup checkout has local changes")
    return source


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def service(args, work, log, **env):
    with (work / log).open("w") as stream:
        proc = subprocess.Popen(args, cwd=work, env={**os.environ, **env}, stdout=stream, stderr=stream)
        try:
            yield proc
        finally:
            proc.terminate()
            proc.wait(timeout=35)


class Peer:
    def __init__(self, work, port):
        self.work = work
        self.base = f"https://localhost:{port}"
        context = ssl.create_default_context(cafile=work / "ca.pem")
        self.http = build_opener(ProxyHandler({}), HTTPSHandler(context=context))

    def call(self, path, payload=None):
        body = None if payload is None else json.dumps(payload).encode()
        with self.http.open(Request(self.base + path, data=body, headers={"Content-Type": "application/json"}), timeout=8) as res:
            return json.load(res)

    def request(self):
        r = self.call("/oid4vp/request/create", {"dcql_query": QUERY, "profile": "haip",
                      "response_mode": "direct_post.jwt", "request_uri_method": "post"})
        return r["request_id"], "openid4vp://?" + urlencode({k: r[k] for k in ("client_id", "request_uri", "request_uri_method")})

    def fixture(self):
        offer = self.call("/oid4vci/offers/pre-authorized", {"credential_configuration_ids": ["UniversityDegreeCredentialSDJWT"], "tx_code_required": False})
        issuer = (self.work / "pki/iaca_root.pem").read_text()
        ca = (self.work / "ca.pem").read_text()
        config = {"client_id": "native-interop", "redirect_uri": "org.example.native:/cb", "development": True,
                  "development_roots": ca, "issuer_roots": issuer, "mdoc_issuer_roots": issuer,
                  "verifier_roots": ca, "credential_issuers": [self.base + "/oid4vci"],
                  "no_revocation_check": ["issuer", "verifier", "status"], "batch_size": 1}
        yes, link = self.request()
        no, other = self.request()
        data = {"config": config, "offer": "openid-credential-offer://?" + urlencode({"credential_offer_uri": offer["credential_offer_uri"]}),
                "request": link, "otherRequest": other, "otherRoot": (self.work / "other-ca.pem").read_text()}
        return base64.b64encode(json.dumps(data).encode()).decode(), yes, no

    def verify(self, yes, no):
        accepted = self.call("/oid4vp/result/" + yes)
        result = accepted.get("result", {})
        checks = ["nonce_validated", "audience_validated", "expiry_validated", "holder_binding_verified"]
        if accepted["status"] != "completed" or result.get("policy", {}).get("allowed") is not True or not all(result.get(k) is True for k in checks):
            raise ValueError("ProtocolSoup did not verify the signed SD-JWT VC and its holder binding")
        claims = result.get("credential_evidence", {}).get("disclosed_claims", {})
        if set(claims) != {"family_name"}:
            raise ValueError("ProtocolSoup did not receive exactly the selected claim")
        if self.call("/oid4vp/result/" + no)["status"] != "pending":
            raise ValueError("the untrusted verifier received a response")


def ios_runner(work):
    devices = json.loads(run("xcrun", "simctl", "list", "devices", "available", "-j", capture=True))["devices"]
    sim = os.environ["IOS_SIMULATOR_UDID"]
    if not any(d["udid"] == sim for group in devices.values() for d in group):
        raise ValueError("IOS_SIMULATOR_UDID must identify an available simulator")
    os.environ["OID4VC_TEST_FRAMEWORK"] = "1"
    if not (ROOT / "mobile/build/test/Mobile.xcframework").is_dir():
        run("mobile/build-xcframework.sh", "-tags", "mobiletest")
    derived = Path(os.environ.get("NATIVE_DERIVED_DATA", work / "DerivedData")).resolve()
    dest = "platform=iOS Simulator,id=" + sim
    run("xcodebuild", "build-for-testing", "-scheme", "OID4VCWallet", "-destination", dest,
        "-derivedDataPath", derived, "-quiet", cwd=IOS)
    products = derived / "Build/Products"
    template, = (p for p in products.glob("*.xctestrun") if p.name.startswith("OID4VCWallet"))
    settings = plistlib.loads(template.read_bytes())

    def execute(encoded):
        configs = settings.get("TestConfigurations", [])
        targets = [t for c in configs for t in c["TestTargets"]] if configs else settings.values()
        for target in targets:
            if isinstance(target, dict) and "TestBundlePath" in target:
                target.setdefault("EnvironmentVariables", {})["OID4VC_PROTOCOLSOUP_FIXTURE"] = encoded
        # __TESTROOT__ resolves relative to the run file.
        with tempfile.NamedTemporaryFile(suffix=".xctestrun", dir=products) as configured:
            plistlib.dump(settings, configured)
            configured.flush()
            bundle = work / "wallet.xcresult"
            try:
                run("xcodebuild", "test-without-building", "-xctestrun", configured.name, "-destination", dest,
                    "-resultBundlePath", bundle, "-parallel-testing-enabled", "NO", "-only-testing:" + SWIFT_TEST, "-quiet", cwd=IOS)
            except subprocess.CalledProcessError:
                if bundle.exists():
                    summary = json.loads(run("xcrun", "xcresulttool", "get", "test-results", "summary", "--path", bundle, capture=True))
                    for failure in summary.get("testFailures", []):
                        print(failure.get("failureText", "XCTest failed"), flush=True)
                raise
    return execute


def android_runner(port, cleanup):
    serial = os.environ["ANDROID_SERIAL"]
    adb = ["adb", "-s", serial]
    if not serial.startswith("emulator-") or run(*adb, "shell", "getprop", "ro.kernel.qemu", capture=True).strip() != "1":
        raise ValueError("ANDROID_SERIAL must identify an Android emulator")
    if not (ROOT / "mobile/build/test/mobile.aar").is_file():
        run("mobile/build-aar.sh", "-tags", "mobiletest")
    gradle = ["./gradlew", ":OID4VCWallet:assembleDebugAndroidTest", "-Poid4vc.testFramework=true"]
    if "JAVA17_HOME" in os.environ:
        gradle.append("-Porg.gradle.java.installations.paths=" + os.environ["JAVA17_HOME"])
    run(*gradle, cwd=ANDROID)
    apk, = (ANDROID / "OID4VCWallet/build/outputs/apk/androidTest/debug").glob("*.apk")
    run(*adb, "install", "-r", "-t", apk)
    run(*adb, "reverse", "--no-rebind", f"tcp:{port}", f"tcp:{port}")
    cleanup.callback(run, *adb, "reverse", "--remove", f"tcp:{port}")

    def execute(encoded):
        result = subprocess.run([*adb, "shell", "am", "instrument", "-w", "-e", "class", KOTLIN_TEST,
                                 "-e", "protocolSoup", encoded,
                                 "dev.idfoundry.oid4vcwallet.test/androidx.test.runner.AndroidJUnitRunner"],
                                capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError("Android instrumentation failed: " + result.stderr)
        out = result.stdout
        if "OK (1 test)" not in out:
            raise RuntimeError(out)
    return execute


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=["ios", "android"])
    platform = parser.parse_args().platform
    with tempfile.TemporaryDirectory(prefix="protocolsoup-native-") as directory, contextlib.ExitStack() as clean:
        work = Path(directory)
        source = peer_source(work)
        run("go", "build", "-o", work / "peer", "./cmd/server-vc", cwd=source / "backend")
        run("go", "build", "-o", work / "proxy", "./interop/waltid/scripts/serve")
        run("go", "run", "./interop/protocolsoup/scripts/setup", "-out", work, "-host", "localhost", "-attester", "https://attester.example")
        port = free_port()
        inner = free_port()
        while inner == port:
            inner = free_port()
        native = ios_runner(work) if platform == "ios" else android_runner(port, clean)
        peer = Peer(work, port)
        svc = clean.enter_context(service([work / "peer"], work, "peer.log", SHOWCASE_ENV="development",
                   SHOWCASE_LISTEN_ADDR=f"127.0.0.1:{inner}", SHOWCASE_BASE_URL=peer.base,
                   BACKEND_ORIGIN=f"http://127.0.0.1:{inner}",
                   OID4VP_SD_JWT_TRUST_ANCHOR_PEM_FILE=str(work / "pki/iaca_root.pem"),
                   SHOWCASE_DATA_DIR=str(work / "data"), SHOWCASE_MDOC_PKI_PATH=str(work / "pki"),
                   OID4VP_X509_SANDNS_CERT_CHAIN_PEM=(work / "verifier-chain.pem").read_text(),
                   OID4VP_X509_SANDNS_PRIVATE_KEY_PEM=(work / "verifier-key.pem").read_text()))
        proxy = clean.enter_context(service([work / "proxy", "-dir", work, "-proxy", f"127.0.0.1:{port}=http://127.0.0.1:{inner}"], work, "proxy.log"))
        for _ in range(100):
            if svc.poll() is not None or proxy.poll() is not None:
                raise RuntimeError("peer startup failed: " + (work / "peer.log").read_text()[-1000:] + (work / "proxy.log").read_text()[-500:])
            try:
                peer.call("/health")
                break
            except OSError:
                time.sleep(.15)
        else:
            raise TimeoutError("ProtocolSoup failed its health check")
        encoded, accepted, refused = peer.fixture()
        native(encoded)
        peer.verify(accepted, refused)
        print(platform + ": issued and presented an SD-JWT VC, verified holder binding and refused an unrelated verifier CA")


if __name__ == "__main__":
    main()
