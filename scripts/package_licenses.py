"""Bundle dependency license declarations and original notices with release binaries."""
import json
import shutil
import sys
from pathlib import Path


def main(metadata_file: str, destination: str) -> None:
    packages = json.loads(Path(metadata_file).read_text(encoding="utf-8-sig"))["packages"]
    output = Path(destination).resolve()
    output.mkdir(parents=True, exist_ok=True)
    declarations = []
    for package in packages:
        name = f"{package['name']}-{package['version']}"
        declarations.append(f"{name}\t{package.get('license') or 'See original license file'}")
        root = Path(package["manifest_path"]).parent
        notices = []
        for path in root.rglob("*"):
            relative = path.relative_to(root)
            if any(part in ("target", "dist", ".git") for part in relative.parts) or output in path.resolve().parents:
                continue
            if path.is_file() and (path.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE")) or path.name.upper() in ("OFL.TXT", "UFL.TXT", "UNLICENSE")):
                notices.append(path)
        if package.get("license_file"):
            explicit = root / package["license_file"]
            if explicit.is_file() and explicit not in notices:
                notices.append(explicit)
        for notice in notices:
            target = output / name / notice.relative_to(root)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(notice, target)
    (output / "PACKAGES.txt").write_text("\n".join(sorted(declarations)) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(*sys.argv[1:])
