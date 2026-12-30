"""Build the local search catalog from a MITRE CWE XML export."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import xml.etree.ElementTree as ET
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    raw = args.archive.read_bytes()
    with ZipFile(BytesIO(raw)) as archive:
        xml, = [name for name in archive.namelist() if name.endswith(".xml")]
        root = ET.fromstring(archive.read(xml))
    curated = {item["id"]: item for item in json.loads(
        (DATA / "cwe-curated.json").read_text(encoding="utf-8")
    )}
    weaknesses = root.findall("./{*}Weaknesses/{*}Weakness")
    records = []
    for item in weaknesses:
        if item.get("Status") == "Deprecated":
            continue
        number = item.attrib["ID"]
        cwe = f"CWE-{number}"
        description = item.find("./{*}Description")
        summary = " ".join("".join(description.itertext()).split()) if description is not None else ""
        records.append({
            "id": cwe,
            "title": item.attrib["Name"],
            "description": summary[:640] or item.attrib["Name"],
            "source": f"https://cwe.mitre.org/data/definitions/{number}.html",
            "status": item.attrib["Status"],
            **({"terms": curated[cwe]["terms"], "guidance": curated[cwe]["description"],
                "search_title": curated[cwe]["title"]}
               if cwe in curated else {}),
        })
    records.sort(key=lambda item: int(item["id"][4:]))
    assert len({entry["id"] for entry in records}) == len(records) and records
    metadata = {
        "publisher": "The MITRE Corporation",
        "version": root.attrib["Version"],
        "date": root.attrib["Date"],
        "weaknesses": len(weaknesses),
        "indexed": len(records),
        "deprecated_excluded": len(weaknesses) - len(records),
        "archive_sha256": sha256(raw).hexdigest(),
        "download_page": "https://cwe.mitre.org/data/downloads.html",
        "terms": "https://cwe.mitre.org/about/termsofuse.html",
    }
    for name, content in [("cwe.json", records), ("cwe-source.json", metadata)]:
        (DATA / name).write_text(json.dumps(content, indent=2, ensure_ascii=False) + "\n",
                                 encoding="utf-8")
    print(json.dumps(metadata))


if __name__ == "__main__":
    main()
