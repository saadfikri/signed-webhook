#!/usr/bin/env python3
"""release.py COMPILER FOLDER: makes signed-webhook-VERSION.zip twice and compares, then writes its list of parts (CycloneDX,
from sbom.json) and SHA256SUMS beside it. The same files give the same bytes. Run it in a clean checkout.
COMPILER is the folder that proofs-again/replay.py unpacked or checked (see its SHA-256 there): sbom.json names that release, and this
script doesn't check the folder again."""
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
root = Path(__file__).resolve().parent.parent; sys.path.insert(0, str(root / "proofs-again"))
from replay import PACKAGE
kit, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
manifest = json.loads((root / "Rattle.json").read_text()); name, version = manifest["name"], manifest["version"]; made = []
for _ in range(2):
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder) / "copy"; copy.mkdir()
        for part in (*PACKAGE, "example"):
            if (root / part).is_file(): shutil.copyfile(root / part, copy / part)
            else: shutil.copytree(root / part, copy / part, ignore=shutil.ignore_patterns("target", "__pycache__", ".DS_Store"))
        subprocess.run([sys.executable, str(kit / "cargo-rattle"), "pack"], cwd=copy, check=True, stdout=subprocess.DEVNULL)
        made.append((copy / f"{name}-{version}.zip").read_bytes())
if made[0] != made[1]: sys.exit("two packs of the same files differ")
out.mkdir(parents=True, exist_ok=True); archive = out / f"{name}-{version}.zip"; archive.write_bytes(made[0])
parts = json.loads((root / "sbom.json").read_text()); part = parts["metadata"]["component"]
if (part["name"], part["version"]) != (name, version): sys.exit("sbom.json is about another version")
part["hashes"] = [{"alg": "SHA-256", "content": hashlib.sha256(made[0]).hexdigest()}]
(out / f"{name}-{version}.cdx.json").write_text(json.dumps(parts, indent=2) + "\n"); files = [archive, out / f"{name}-{version}.cdx.json"]
(out / "SHA256SUMS").write_text("".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in files))
print((out / "SHA256SUMS").read_text(), end="")
