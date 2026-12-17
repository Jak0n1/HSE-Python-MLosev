"""Подготовить сокращённые EVE-файлы из оригинального release.zip версии 4.0.0."""

import argparse
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

HASHES = {
    "first-org-conf-2015": "66c8e3f51367368a996ba92f9edf31647fa8065d89c7bd5e537d0fa4734d3ae8",
    "honeypot-2018": "53e4a192e476f6fe04f9748047ad8a98f71d1c0371f4fb985e8dcd07ba537aa3",
}


def project_event(row):
    # Белый список полей исключает payload, почту и содержимое HTTP.
    event = {key: row[key] for key in ("timestamp", "event_type", "src_ip", "dest_ip")}
    if row["event_type"] == "alert":
        event["alert"] = {key: row["alert"][key] for key in
                          ("severity", "signature_id", "signature")}
    elif row["event_type"] == "dns":
        event["dns"] = {"type": row["dns"]["type"]}
    return event


def prepare(archive, output):
    output.mkdir(parents=True, exist_ok=True)
    with ZipFile(archive) as source:
        for name, digest in HASHES.items():
            entry = source.getinfo(f"release/{name}/eve.json")
            if entry.file_size > 10 * 1024**2:
                raise ValueError(f"{name}: неожиданный размер файла")
            raw = source.read(entry)
            if hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError(f"{name}: проверьте версию архива")
            with (output / (name + ".json")).open("w", encoding="utf-8", newline="\n") as dest:
                for line in raw.splitlines():
                    print(json.dumps(project_event(json.loads(line)), ensure_ascii=False), file=dest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parent / "data")
    args = parser.parse_args()
    prepare(args.archive, args.output)
