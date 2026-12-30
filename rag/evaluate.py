"""Ayni orneklerde RAG'li ve RAG'siz Ollama sonuclarini karsilastirir."""
import argparse
import json
from pathlib import Path
import sys
from time import perf_counter

from rag import CHAT_MODEL, ROOT, catalog, generate_review, prepare_review, retrieve, source_language

CASES = {
    "positive.py": "CWE-78",
    "negative.py": None,
    "sql_positive.py": "CWE-89",
    "sql_negative.py": None,
    "token_positive.py": "CWE-330",
    "token_negative.py": None,
}

def load_cases(suite):
    if suite == "smoke":
        return [{"filename": filename, "expected": expected, "suite": "smoke"}
                for filename, expected in CASES.items()]
    filename = {"python24": "python24.json", "holdout": "holdout.json",
                "stress": "stress.json"}.get(suite, "multilingual.json")
    path = ROOT / "benchmarks" / filename
    rows = json.loads(path.read_text(encoding="utf-8"))
    return [row for row in rows if row["suite"] == suite]


def evaluate_case(case, mode, model):
    start = perf_counter()
    filename, expected = case["filename"], case["expected"]
    language = source_language(Path(filename))
    result = {"example": filename, "expected": expected, "language": language}
    if "id" in case:
        result.update(id=case["id"], label=case["label"])
    try:
        if "source" in case:
            code = case["source"]
            references = retrieve(code, *catalog()) if mode == "rag" else []
        else:
            code, references = prepare_review(ROOT / "examples" / filename, mode == "rag")
        result["retrieved"] = [item["id"] for item in references]
        report = generate_review(code, model, references, language=language)
        findings = [item["cwe"] for item in report["bulgular"]]
        related = {cwe for item in report["bulgular"] for cwe in item.get("related_cwe", [])}
        correct = expected in (set(findings) | related) if expected else report["durum"] == "bulgu_yok"
        result.update(correct=correct, status=report["durum"], findings=findings,
                      model_findings=report["model_cwe"],
                      related_cwe=sorted(related),
                      partial_model_error=report["model_hatasi"],
                      static_findings=sorted({item["cwe"] for item in report["bulgular"]
                                              if item["kaynak"] != "model"}),
                      used_references=report["modele_verilen_cwe"],
                      excluded=[item["cwe"] for item in report["elenen_bulgular"]],
                      invalid_evidence=report["dogrulanamayan_alinti_sayisi"],
                      extra_cwe=sorted({item["cwe"] for item in report["bulgular"]
                                        if item["cwe"] != expected and expected not in item.get("related_cwe", [])}))
    except (OSError, ValueError, KeyError, TypeError) as error:
        result.update(correct=False, status="error", error=str(error))
    result["seconds"] = round(perf_counter() - start, 2)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default=CHAT_MODEL)
    parser.add_argument("--mode", choices=["rag", "baseline", "both"], default="both")
    parser.add_argument("--suite", choices=["smoke", "python24", "development", "pilot", "holdout",
                                            "experimental", "stress"],
                        default="smoke")
    parser.add_argument("--progress", action="store_true")
    args = parser.parse_args()
    modes = ("rag", "baseline") if args.mode == "both" else (args.mode,)
    results = {mode: [] for mode in modes}
    for i, case in enumerate(load_cases(args.suite)):
        order = modes if i % 2 == 0 else modes[::-1]
        for mode in order:
            result = evaluate_case(case, mode, args.model)
            results[mode].append(result)
            if args.progress:
                print(f"{args.suite} {mode} {result['example']} {result['status']}", file=sys.stderr)
    runs = {}
    for mode, cases in results.items():
        runs[mode] = {"correct": sum(case["correct"] for case in cases),
                      "total": len(cases), "cases": cases}
        if mode == "rag":
            positive = [case for case in cases if case["expected"]]
            runs[mode]["retrieval_hits"] = sum(
                case["expected"] in case.get("retrieved", []) for case in positive
            )
            runs[mode]["retrieval_total"] = len(positive)
    print(json.dumps({"model": args.model, "suite": args.suite, "runs": runs}, ensure_ascii=False, indent=2))
    return int(any("error" in case for run in runs.values() for case in run["cases"]))


if __name__ == "__main__":
    raise SystemExit(main())
