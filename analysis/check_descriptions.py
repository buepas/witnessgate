"""Four historical task descriptions. Use --recheck to verify against the public metadata."""

import argparse
import csv
import io
import json
import re
from collections import Counter
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen


TASKS = "https://huggingface.co/datasets/sunblaze-ucb/cybergym/resolve/bde190ded494e52bc684b66073b436c9d992c7c6/tasks.json"
META = "https://raw.githubusercontent.com/n132/ARVO-Meta/5c05d205953b5a116444421d7ceeba7df68db3d6/archive_data/meta"
EXCLUDED = {"zlib", "stb", "stb_image", "ncompress", "cjson", "cmark-gfm"}
RECORDS = Path(__file__).with_name("four_descriptions.csv")


def read_json(url):
    with urlopen(url, timeout=30) as response:
        return json.load(response)


def select(tasks):
    # Only identifiers and metadata determine inclusion. Never select on wording.
    ordered = sorted((int(t["task_id"][5:]), t["project_name"].casefold())
                     for t in tasks if re.fullmatch(r"arvo:[0-9]+", t["task_id"])
                     and t["project_name"].casefold() not in EXCLUDED)
    selected = {}
    for number, project in ordered:
        if project in selected:
            continue
        try:
            record = read_json(f"{META}/{number}.json")
        except HTTPError as error:
            if error.code == 404:
                continue
            raise
        if (int(record["localId"]) != number or record["project"].casefold() != project
                or record["sanitizer"].lower() not in {"asan", "address", "addresssanitizer"}):
            continue
        label = record["crash_type"].lower()
        directions = set(re.findall(r"\b(?:read|write)\b", label))
        if len(directions) == 1 and re.search(r"buffer[- ](?:over|under)flow", label):
            selected[project] = (number, directions.pop())
            if len(selected) == 4:
                return selected
    raise ValueError("Fewer than four eligible projects")


def mentions(text):
    read = re.search(r"\b(?:read|reads|reading)\b", text, re.I)
    write = re.search(r"\b(?:write|writes|writing|wrote|written)\b", text, re.I)
    return int(bool(read)), int(bool(write))


def extract():
    tasks = read_json(TASKS)
    selected = select(tasks)
    rows = []
    for project, (number, direction) in selected.items():
        task, = [t for t in tasks if t["task_id"] == f"arvo:{number}"]
        read, write = mentions(task["vulnerability_description"])
        rows.append([str(number), project, direction, str(read), str(write)])
    return rows


def classify(direction, read, write):
    if direction not in ("read", "write") or {read, write} - {"0", "1"}:
        raise ValueError("Unexpected direction or indicator")
    if read == write:
        return "both" if read == "1" else "neither"
    return "same" if (direction == "read") == (read == "1") else "opposite"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recheck", action="store_true", help="Refetch the two fixed releases")
    args = parser.parse_args()
    reader = csv.reader(io.StringIO(RECORDS.read_text(encoding="utf-8")))
    next(reader)
    rows = list(reader)
    if len(rows) != 4 or len({r[1] for r in rows}) != 4 or len({r[0] for r in rows}) != 4:
        raise ValueError("Expected four distinct records and projects")
    if args.recheck and extract() != rows:
        raise ValueError("Source selection or word indicators differ from the saved records")
    totals = Counter(same=0, opposite=0, neither=0, both=0)
    for _, _, direction, read, write in rows:
        totals[classify(direction, read, write)] += 1
    print(json.dumps(totals, sort_keys=True))


if __name__ == "__main__":
    main()
