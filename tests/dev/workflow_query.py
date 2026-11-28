#!/usr/bin/env python3
"""Read facts from a GitHub Actions workflow file, for tests/dev/ci.test.sh.

The tests assert on what GitHub would parse, not on the text of the file, so
this parses the YAML (PyYAML) and prints the piece a test asks for:

  workflow_query.py FILE get PATH         value at a dotted PATH, as JSON
                                          ("on" is the trigger map; a list
                                          index is a number: jobs.x.steps.0)
  workflow_query.py FILE keys PATH        the keys of the mapping at PATH,
                                          sorted, one per line
  workflow_query.py FILE find KEY        every value under KEY anywhere in
                                          the file, one JSON value per line
  workflow_query.py FILE steps JOB        the label of each step of JOB, one
                                          per line: its id, else its name
  workflow_query.py FILE step JOB LABEL FIELD
                                          FIELD of the step whose id or name
                                          is LABEL, or of step number N when
                                          LABEL is #N (from 0); a string is
                                          printed as it is, anything else as
                                          JSON

Exit status 2 when a path, job or step does not exist, or a label matches
more than one step; 1 when the file is not valid YAML.
"""

import json
import sys

import yaml


def die(code, message):
    print(f"workflow_query.py: {message}", file=sys.stderr)
    sys.exit(code)


def load(path):
    try:
        with open(path, encoding="utf-8") as handle:
            doc = yaml.safe_load(handle)
    except yaml.YAMLError as err:
        die(1, f"{path} is not valid YAML: {err}")
    if not isinstance(doc, dict):
        die(1, f"{path} is not a YAML mapping")
    # YAML 1.1 reads the bare key `on` as the boolean true.
    if True in doc:
        doc["on"] = doc.pop(True)
    return doc


def as_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def get(doc, path):
    node = doc
    for part in path.split("."):
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            die(2, f"no value at '{path}' (stopped at '{part}')")
    return node


def find(node, key, found):
    if isinstance(node, dict):
        for name, value in node.items():
            if name == key:
                found.append(value)
            find(value, key, found)
    elif isinstance(node, list):
        for value in node:
            find(value, key, found)
    return found


def steps_of(doc, job):
    steps = get(doc, f"jobs.{job}.steps")
    if not isinstance(steps, list):
        die(2, f"job '{job}' has no list of steps")
    return steps


def label(step):
    return str(step.get("id") or step.get("name") or "")


def main(argv):
    if len(argv) < 3:
        die(2, "usage: workflow_query.py FILE get|keys|find|steps|step ...")
    doc = load(argv[1])
    command, args = argv[2], argv[3:]
    if command == "get" and len(args) == 1:
        print(as_json(get(doc, args[0])))
    elif command == "keys" and len(args) == 1:
        node = get(doc, args[0])
        if not isinstance(node, dict):
            die(2, f"'{args[0]}' is not a mapping")
        for name in sorted(str(k) for k in node):
            print(name)
    elif command == "find" and len(args) == 1:
        for value in find(doc, args[0], []):
            print(as_json(value))
    elif command == "steps" and len(args) == 1:
        for step in steps_of(doc, args[0]):
            print(label(step))
    elif command == "step" and len(args) == 3:
        job, wanted, field = args
        steps = steps_of(doc, job)
        if wanted.startswith("#") and wanted[1:].isdigit():
            matches = steps[int(wanted[1:]) : int(wanted[1:]) + 1]
        else:
            matches = [
                s
                for s in steps
                if wanted in (str(s.get("id", "")), str(s.get("name", "")))
            ]
        if len(matches) != 1:
            die(2, f"{len(matches)} steps of '{job}' match '{wanted}'")
        if field not in matches[0]:
            die(2, f"step '{wanted}' has no '{field}'")
        value = matches[0][field]
        print(value if isinstance(value, str) else as_json(value), end="")
        if not isinstance(value, str):
            print()
    else:
        die(2, f"bad arguments: {' '.join(argv[2:])}")


if __name__ == "__main__":
    main(sys.argv)
