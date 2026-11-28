"""Set task status in plan/backlog.yaml without reformatting the file.
usage: setstatus.py ID=status[:note] ...
A `status:` line is inserted (or replaced) right after the task's `title:` line."""
import re, sys
p = "plan/backlog.yaml"  # run from the repository root
lines = open(p, encoding="utf-8").read().split("\n")
for arg in sys.argv[1:]:
    tid, val = arg.split("=", 1)
    status, _, note = val.partition(":")
    i = next(k for k, l in enumerate(lines) if l.strip() == f"- id: {tid}")
    j = i + 1
    assert lines[j].lstrip().startswith("title:"), (tid, lines[j])
    # remove existing status/note lines directly after title
    while lines[j + 1].lstrip().startswith(("status:", "note:")):
        del lines[j + 1]
    ins = [f"    status: {status}"]
    if note:
        ins.append('    note: "' + note.replace('"', "'") + '"')
    lines[j + 1:j + 1] = ins
open(p, "w", encoding="utf-8", newline="\n").write("\n".join(lines))
import yaml
d = yaml.safe_load(open(p, encoding="utf-8"))
print({t["id"]: t.get("status", "todo") for t in d["tasks"] if t.get("status")})
