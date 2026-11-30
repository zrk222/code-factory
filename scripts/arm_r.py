"""Arm R (Haiku promotion router), secondary arm of the 2026-11-30 amendment.

parts RUN                  cut the Arm G packet into blinded verifier parts of at most 64 items
score RUN SCORE KEY_SHA256 read Arm R against the Arm G census labels of the same run

Finding tier under Arm R: the alert's rule tier is "finding", or the one Haiku verifier
labeled it TP. Every other alert stays a lead. Nothing here changes Arm G.
"""

import argparse
import json
import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from precision_cohort_preflight import (  # noqa: E402
    ARM_G_VERDICTS,
    arm_g_final_verdicts,
    arm_g_index,
    arm_g_json,
    arm_g_write,
)

PART_SIZE = 64


def parts(run):
    packet, packet_sha256 = arm_g_json(run / "packet.json")
    out = run / "arm-r" / "parts"
    if out.exists():
        raise ValueError("Arm R parts already exist")
    out.mkdir(parents=True)
    rows = packet["items"]
    written = []
    for n, start in enumerate(range(0, len(rows), PART_SIZE), 1):
        written.append(
            arm_g_write(
                out / f"R{n}.json",
                {
                    "schema": packet["schema"],
                    "cohort": packet["cohort"],
                    "part": n,
                    "packet_sha256": packet_sha256,
                    "instructions": packet["instructions"],
                    "items": rows[start : start + PART_SIZE],
                },
            )
        )
    return {"parts": len(written), "packet_sha256": packet_sha256}


def verifier(run, packet_sha256, items):
    """One verdict per item; a missing or invalid part counts every item as not TP."""
    verdicts = dict.fromkeys(items, None)
    for part in sorted((run / "arm-r" / "parts").glob("R*.json")):
        expected = {row["item"] for row in arm_g_json(part)[0]["items"]}
        path = run / "arm-r" / f"verifier-{part.stem}.json"
        try:
            document, _ = arm_g_json(path)
            labels = arm_g_index(document["labels"])
            valid = (
                document.get("packet_sha256") == packet_sha256
                and labels.keys() == expected
                and all(
                    r["verdict"] in ARM_G_VERDICTS and r["reason"].strip()
                    for r in labels.values()
                )
            )
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            valid = False
        if valid:
            for item, row in labels.items():
                verdicts[item] = row["verdict"]
    return verdicts


def wilson(tp, n, z=1.959964):
    if not n:
        return None, None
    p = tp / n
    d = 1 + z * z / n
    m = p + z * z / (2 * n)
    r = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (m - r) / d, (m + r) / d


def read_out(ids, key, final, scored, unclear_fp=False):
    tp = sum(final[i] == "TP" for i in ids)
    fp = sum(final[i] == "FP" or (unclear_fp and final[i] == "UNCLEAR") for i in ids)
    hits = {key[i]["case"] for i in ids if key[i]["on_fix_hunk"]}
    tp_hits = {
        key[i]["case"] for i in ids if key[i]["on_fix_hunk"] and final[i] == "TP"
    }
    lo, hi = wilson(tp, tp + fp)
    return {
        "alerts": len(ids),
        "tp": tp,
        "fp": fp,
        "precision": tp / (tp + fp) if tp + fp else None,
        "wilson95": [lo, hi],
        "hit_cases": len(hits),
        "recall": len(hits) / scored if scored else None,
        "tp_hit_cases": len(tp_hits),
    }


def decide(router, tiers):
    """Registered decision rule (arm_r.json decision_rule)."""
    if tiers["hit_cases"] < 2 or router["tp"] + router["fp"] < 5:
        return "inconclusive"
    coverage = (
        router["hit_cases"] >= 1.5 * tiers["hit_cases"]
        and router["hit_cases"] - tiers["hit_cases"] >= 3
    )
    precision = (
        router["precision"] is not None
        and tiers["precision"] is not None
        and router["precision"] >= tiers["precision"] - 0.10
    )
    return "met" if coverage and precision else "not met"


def score(run, score_path, key_sha256):
    packet, packet_sha256 = arm_g_json(run / "packet.json")
    items = arm_g_index(packet["items"])
    key_document, observed = arm_g_json(run / "key.json")
    result, _ = arm_g_json(score_path)
    if (
        observed != key_sha256
        or key_document["packet_sha256"] != packet_sha256
        or key_document["score_sha256"] != arm_g_json(score_path)[1]
        or key_document["key"].keys() != items.keys()
    ):
        raise ValueError("Arm R score, packet and sealed key bindings differ")
    key = key_document["key"]
    final, _, _ = arm_g_final_verdicts(run, packet, packet_sha256, items)
    haiku = verifier(run, packet_sha256, items)
    scored = result["summary"]["scored"]
    tiers = [i for i in items if key[i]["tier"] == "finding"]
    router = [i for i in items if key[i]["tier"] == "finding" or haiku[i] == "TP"]
    out = {
        "rule_tiers": read_out(tiers, key, final, scored),
        "router": read_out(router, key, final, scored),
        "router_unclear_as_fp": read_out(router, key, final, scored, unclear_fp=True),
        "all_alerts": read_out(list(items), key, final, scored),
        "verifier_missing": sum(v is None for v in haiku.values()),
    }
    out["decision"] = decide(out["router"], out["rule_tiers"])
    return out


def main(argv):
    parser = argparse.ArgumentParser(prog="arm_r.py")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("parts").add_argument("run", type=Path)
    s = sub.add_parser("score")
    s.add_argument("run", type=Path)
    s.add_argument("score", type=Path)
    s.add_argument("key_sha256")
    args = parser.parse_args(argv)
    try:
        result = (
            parts(args.run)
            if args.command == "parts"
            else score(args.run, args.score, args.key_sha256)
        )
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Arm R: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
