"""Check the public Apple Annex C example without redistributing the sample."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.request import urlopen

url = "https://developer.apple.com/tutorials/data/documentation/identitydocumentservices/requesting-a-mobile-document-on-the-web.json"
with urlopen(url, timeout=30) as response:
    doc = json.load(response)
samples = [line for section in doc["primaryContentSections"] for item in section.get("content", [])
           if item.get("type") == "codeListing" for line in item["code"]]
data = {}
for name, digest in {
    "deviceRequest": "80c8e6c7a07dd902954ff62572922cbad6c2856065f8f57e821bff29264743b4",
    "encryptionInfo": "65b253632c76dcdaafecd919b984aa2f241da21dd1313539ecd86df0be0ec74b",
}.items():
    matches = re.findall(rf'"{name}"\s*:\s*"([\w-]+)"', "\n".join(samples))
    if len(matches) != 1 or hashlib.sha256(matches[0].encode()).hexdigest() != digest:
        raise SystemExit(f"Apple's {name} sample changed")
    data[name] = matches[0]
with tempfile.TemporaryDirectory() as directory:
    path = Path(directory) / "request.json"
    path.write_text(json.dumps(data))
    subprocess.run(["go", "test", "-count=1", "-run", "^TestAppleWebSample$", "./mdocdcapi"],
                   env={**os.environ, "OID4VC_APPLE_REQUEST_SAMPLE": str(path)}, check=True)
