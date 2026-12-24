#!/usr/bin/env python3
"""Convert a single-image Buildx Docker export to a classic docker-save tar."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile


def add_bytes(archive, name, data):
    member = tarfile.TarInfo(name)
    member.size = len(data)
    member.mode = 0o644
    archive.addfile(member, io.BytesIO(data))


def convert(source, destination):
    with tarfile.open(source, "r:*") as exported:
        manifest = json.load(exported.extractfile("manifest.json"))
        if len(manifest) != 1:
            raise ValueError("export one platform and one image at a time")
        image = manifest[0]
        config = exported.extractfile(image["Config"]).read()
        metadata = json.loads(config)
        diff_ids = metadata["rootfs"]["diff_ids"]
        layers = image["Layers"]
        if not layers or len(layers) != len(diff_ids):
            raise ValueError("layer count does not match the image config")

        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as tmp:
            temporary = Path(tmp.name)
            try:
                with tarfile.open(fileobj=tmp, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                    config_name = hashlib.sha256(config).hexdigest() + ".json"
                    add_bytes(archive, config_name, config)
                    converted = []
                    parent = ""
                    for layer, expected in zip(layers, diff_ids):
                        with exported.extractfile(layer) as blob:
                            magic = blob.read(4)
                            blob.seek(0)
                            if magic.startswith(b"\x1f\x8b"):
                                with gzip.GzipFile(fileobj=blob) as stream:
                                    data = stream.read()
                            elif magic == b"\x28\xb5\x2f\xfd":
                                raise ValueError("export gzip layers, not zstd")
                            else:
                                data = blob.read()
                        digest = hashlib.sha256(data).hexdigest()
                        if expected != "sha256:" + digest:
                            raise ValueError(f"uncompressed layer checksum mismatch: {layer}")
                        chain = digest if not parent else hashlib.sha256(
                            f"sha256:{parent} {expected}".encode()
                        ).hexdigest()
                        directory = tarfile.TarInfo(chain)
                        directory.type = tarfile.DIRTYPE
                        directory.mode = 0o755
                        archive.addfile(directory)
                        path = f"{chain}/layer.tar"
                        add_bytes(archive, path, data)
                        add_bytes(archive, f"{chain}/VERSION", b"1.0")
                        layer_json = {"id": chain, "os": metadata["os"], "architecture": metadata["architecture"]}
                        if parent:
                            layer_json["parent"] = parent
                        if len(converted) + 1 == len(layers):
                            layer_json.update({k: metadata[k] for k in ("config", "variant", "created") if k in metadata})
                        add_bytes(archive, f"{chain}/json", json.dumps(layer_json).encode())
                        converted.append(path)
                        parent = chain
                    tags = image.get("RepoTags") or []
                    result = [{"Config": config_name, "RepoTags": tags, "Layers": converted}]
                    add_bytes(archive, "manifest.json", json.dumps(result).encode())
                    repositories = {}
                    for tag in tags:
                        repo, separator, version = tag.rpartition(":")
                        if separator and "/" not in version:
                            repositories.setdefault(repo, {})[version] = parent
                    add_bytes(archive, "repositories", json.dumps(repositories).encode())
                tmp.flush()
                temporary.chmod(0o644)
                temporary.replace(destination)
            finally:
                temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    convert(args.source, args.destination)
