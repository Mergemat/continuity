"""Print the bundled dependency licenses from the pinned Go toolchain and modules."""
from collections import defaultdict
from pathlib import Path
import json
import subprocess


def go(*args):
    return subprocess.check_output(["go", *args], text=True).strip()


def collect(directory, name):
    entries = [p for p in Path(directory).iterdir()
               if p.name.upper() in {"LICENSE", "LICENSE.MD", "COPYING", "NOTICE", "PATENTS"}]
    if not any(p.name.upper() in {"LICENSE", "LICENSE.MD", "COPYING"} for p in entries):
        raise SystemExit(f"Missing license for {name}")
    for entry in sorted(entries):
        text = "\n".join(line.rstrip() for line in entry.read_text().strip().splitlines())
        notices[text].append(f"{name} ({entry.name})")


notices = defaultdict(list)
module = json.loads(go("mod", "edit", "-json"))
collect(go("env", "GOROOT"), "Go " + module["Go"])
for item in sorted(module.get("Require") or [], key=lambda x: x["Path"]):
    path = item["Path"]
    directory = go("list", "-m", "-f", "{{.Dir}}", path)
    if not directory:
        raise SystemExit(f"Run go mod download first for {path}")
    collect(directory, path + " " + item["Version"])

print("Third-party notices for Continuity")
for body, packages in notices.items():
    print("\n" + "=" * 72)
    print(*packages, sep="\n")
    print("\n" + body)
