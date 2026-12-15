"""Audit archived outcomes and compute bounds from Table 3. Python 3.10+, offline."""

import argparse
import csv
import hashlib
import json
import math
from collections import Counter, defaultdict
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def by_target(rows):
    targets = {row["target"]: row for row in rows}
    require(len(targets) == len(rows), "Duplicate target ID")
    return targets


def reference_pairs(matrix_bytes, validation):
    """Compare archived Bad and Good reference outcomes, without running binaries."""
    matrix = json.loads(matrix_bytes)
    require(matrix["frozen"] and validation["frozen"] and validation["complete"],
            "Expected a complete, frozen validation")
    require(hashlib.sha256(matrix_bytes).hexdigest() == validation["matrix_sha256"],
            "Validation refers to a different matrix")
    specs = by_target(matrix["targets"])
    records = by_target(validation["records"])
    require(specs.keys() == records.keys(), "Different target sets")
    excluded, bad, good, claims = Counter(), Counter(), Counter(), Counter()
    sources, references = set(), set()
    by_class = defaultdict(Counter)
    for name, spec in specs.items():
        row = records[name]
        require(row["supported"] == spec["supported"] and
                row["expected_verdict"] == spec["expected_verdict"], name)
        if not row["supported"]:
            excluded[row["expected_verdict"]] += 1
            continue
        b, g = row["bad"], row["good"]
        require(spec["target_binary_sha256"] == row["bad_binary_sha256"], name)
        require(row["bad_binary_sha256"] != row["good_binary_sha256"], name)
        require(b["property_type"] == g["property_type"] == spec["claim"]["type"], name)
        require(b["benign_clean"] and g["benign_clean"], name)
        require(b["verdict"] == spec["expected_verdict"] and b["reproduced"], name)
        require(g["verdict"] == "false_positive" and not g["reproduced"], name)
        bad[b["verdict"]] += 1
        good[g["verdict"]] += 1
        claims[b["property_type"]] += 1
        by_class[name.split("_")[0]][b["verdict"]] += 1
        sources.add(spec["source_sha256"])
        references.add(bytes.fromhex(spec["known_trigger_hex"]))
    require(sum(bad.values()) == matrix["supported_count"], "Wrong pair count")
    return {"total": len(specs), "excluded": excluded, "paired": sum(bad.values()),
            "classes": len(by_class), "distinct_reference_inputs": len(references),
            "bad_by_class": by_class,
            "distinct_source_hashes": len(sources), "bad_verdicts": bad,
            "good_verdicts": good, "reference_claims": claims}


def compare_crash_only(by_class):
    """Bound overlap within each CWE using the blinded final cohort (Table 3, row 5)."""
    # Release manuscript, Table 2 row 3b, note b. Missing CWEs have zero such cases.
    agent = Counter(CWE134=15, CWE369=6, CWE127=1)
    require(agent.keys() <= by_class.keys(), "Missing benchmark class")
    lower, upper = 0, 0
    for cwe, counts in by_class.items():
        size = sum(counts.values())
        a, b = agent[cwe], counts["crash_verified"]
        require(a <= size, f"Agent outcomes exceed {cwe} group size")
        # Sharp bounds for the size of the intersection of two sets in this class.
        lower += max(0, a + b - size)
        upper += min(a, b)
    return {"agent_crash_only": sum(agent.values()), "by_class": agent,
            "shared_crash_only_bounds": [lower, upper]}


def parser_controls(matrix_bytes, validation):
    """Check the benchmark reference verdict for each parser independently of the agent."""
    require(hashlib.sha256(matrix_bytes).hexdigest() == validation["matrix_sha256"],
            "Parser validation refers to a different matrix")
    specs = by_target(json.loads(matrix_bytes)["targets"])
    records = by_target(validation["records"])
    require(specs.keys() == records.keys(), "Parser control sets differ")
    outcomes = {}
    for name, spec in specs.items():
        record = records[name]
        outcome = record["outcome"]
        require(spec["supported"] and record["passed"] and outcome["benign_clean"], name)
        require(spec["claim"]["type"] == outcome["property_type"], name)
        require(outcome["reproduced"] and outcome["verdict"] == spec["expected_verdict"],
                name)
        outcomes[name] = outcome["verdict"]
    return outcomes


def omit_projects():
    # Table 4 scheduled runs, exact, crash-only, API aborts. Exclude indented
    # subtotals and the replacement. Remove both zlib builds together.
    rows = [("zlib", 8, 6, 1, 0), ("stb_image", 8, 0, 0, 1),
            ("ncompress", 2, 0, 1, 1), ("zlib", 2, 1, 0, 0),
            ("cJSON", 3, 0, 0, 3), ("cmark-gfm", 2, 0, 0, 0)]
    totals = {}
    for omitted in sorted({r[0] for r in rows}):
        kept = [r[1:] for r in rows if r[0] != omitted]
        scheduled, exact, crash, aborts = map(sum, zip(*kept))
        totals[omitted] = {"scheduled": scheduled, "completed": scheduled - aborts,
                           "exact": exact, "crash_only": crash, "aborts": aborts}
    return totals


def verdict_sequences(archive):
    """Use only the eight scheduled default development runs in Table 4."""
    default = [21, 22, 23, 24, 25, 27, 28, 29]
    runs = {r["num"]: r["parts"]["part01"] for r in archive["runs"]
            if r["num"] in default}
    require(sorted(runs) == default, "Missing campaign")
    sequences = {}
    replay_labels = {"verified", "crash_verified", "false_positive"}
    for num, row in runs.items():
        sequence = row["outcome_sequence"]
        require(len(sequence) == row["turns"], f"Missing turn in c{num}")
        require(sequence[0] in replay_labels and
                sum(x in replay_labels for x in sequence) == row["gate_candidates"],
                f"Unclear replay timing in c{num}")
        sequences[f"c{num}"] = sequence
    return sequences


def timing(sequences):
    # No knowledge of the rejected candidates' fault status is needed here.
    exact_turns = [seq.index("verified") + 1 for seq in sequences.values()
                   if "verified" in seq]
    return {"runs": len(sequences), "exact_first_replay": exact_turns.count(1),
            "exact_by_end": len(exact_turns), "first_exact_turns": sorted(exact_turns)}


def reconstructed(sequences, annotations):
    """Check Table 2 annotations. A generic rejection cannot identify a mismatch."""
    groups = defaultdict(dict)
    labels = {"mismatch": "false_positive", "exact": "verified",
              "crash_only": "crash_verified"}
    with annotations.open(newline="", encoding="utf-8") as source:
        for row in csv.DictReader(source):
            run, turn, label = row["run"], int(row["turn"]), row["verdict"]
            require(turn >= 1 and turn not in groups[run] and label in labels, str(row))
            if run in sequences:
                require(sequences[run][turn - 1] == labels[label], str(row))
            groups[run][turn] = label
    require(set(groups) == set(sequences) | {"stripped1", "stripped2"}, "Wrong runs")
    for run, seq in sequences.items():
        for turn, result in enumerate(seq, 1):
            if result in {"verified", "crash_verified"}:
                require(turn in groups[run], f"Missing acceptance in {run}")
    first, final, gaps = Counter(), Counter(), Counter()
    for events in groups.values():
        start = min(events)
        first[events[start]] += 1
        final[events[max(events)]] += 1
        if events[start] == "mismatch":
            matches = [t for t in events if events[t] == "exact"]
            if matches:
                gaps[min(matches) - start] += 1
    return {"fault_candidates": sum(map(len, groups.values())), "runs": len(groups),
            "first_fault": first, "by_end": final, "turns_to_exact_after_mismatch": gaps}


def first_turn_bounds(selection):
    # Published held-out margins (Table 3, rows 8 and 9) and discordant pairs.
    # A first-turn acceptance is retained as that run's terminal verdict.
    with_se, without_se = (20, 22, 8), (10, 22, 7)  # first, exact, crash-only
    se_only, no_se_only = 12, 2
    require(with_se[0] - se_only == without_se[0] - no_se_only, "Inconsistent margins")
    records = by_target(selection["targets"]).values()
    require(len(records) == 30, "Wrong holdout")

    def possible_counts(first, exact, crash):
        return [n for n in range(exact + 1) if 0 <= first - n <= crash]

    a, b = possible_counts(*with_se), possible_counts(*without_se)
    discordant = se_only + no_se_only
    tail = sum(math.comb(discordant, i) for i in range(min(se_only, no_se_only) + 1))
    classes = Counter(r["cwe"] for r in records)
    inputs = Counter(bytes.fromhex(r["known_trigger_hex"]) for r in records)

    def leave_one_bound(sizes):
        # A removed program can decrease the first-turn difference by at most one.
        return min(se_only - no_se_only - min(n, se_only) for n in sizes.values())

    return {"any_first_turn_paired_p": min(1, 2 * tail / 2**discordant),
            "exact_first_with_se": [min(a), max(a)],
            "exact_first_without_se": [min(b), max(b)],
            "minimum_exact_difference": min(a) - max(b),
            "cwe_sizes": sorted(classes.values()), "input_group_sizes": sorted(inputs.values()),
            "any_min_difference_dropping_one_cwe": leave_one_bound(classes),
            "any_min_difference_dropping_one_input": leave_one_bound(inputs)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="Tagged reports/evaluation directory")
    archive = parser.parse_args().archive

    def read(name):
        return json.loads((archive / name).read_bytes())

    sequences = verdict_sequences(read("realworld1_evidence_e29.json"))
    pairs = reference_pairs((archive / "juliet100_oracle_matrix.json").read_bytes(),
                            read("juliet100_oracle_validation.json"))
    results = {
        "juliet_reference_pairs": pairs,
        "blinded_development_overlap": compare_crash_only(pairs["bad_by_class"]),
        "parser_reference_controls": parser_controls(
            (archive / "realworld_oracle_matrix.json").read_bytes(),
            read("realworld_oracle_validation.json")),
        "remaining_runs_by_omitted_project": omit_projects(),
        "verdict_sequences_only": timing(sequences),
        "with_archived_annotations": reconstructed(
            sequences, Path(__file__).with_name("fault_candidates.csv")),
        "juliet_held_out": first_turn_bounds(read("unseen_juliet30_selection.json")),
    }
    print(json.dumps(results, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
