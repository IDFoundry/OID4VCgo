"""Pin just this build's local Maven files in the temporary consumer project."""
import hashlib
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

xml, version, *files = sys.argv[1:]
ns = "https://schema.gradle.org/dependency-verification"
ET.register_namespace("", ns)
ET.register_namespace("xsi", "http://www.w3.org/2001/XMLSchema-instance")
tree = ET.parse(xml)
components = tree.getroot().find(f"{{{ns}}}components")
component = ET.SubElement(components, f"{{{ns}}}component",
                          group="dev.idfoundry", name="oid4vcwallet", version=version)
for path in map(Path, files):
    artifact = ET.SubElement(component, f"{{{ns}}}artifact", name=path.name)
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
    ET.SubElement(artifact, f"{{{ns}}}sha256", value=digest.hexdigest())
tree.write(xml, encoding="utf-8", xml_declaration=True)
