"""Komut satırı: yusertlik [--snapshot olgular.json] [--save dosya.json] [--json]"""
from __future__ import annotations

import argparse
import json
import sys

from .checks import evaluate, score

_SEV = {"high": "YUKSEK", "medium": "ORTA", "low": "DUSUK"}
_STATE = {True: "GECTI ", False: "KALDI ", None: "  ?   "}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="yusertlik", description="Windows/Linux sertleştirme denetimi")
    ap.add_argument("--snapshot", help="Canlı toplama yerine kayıtlı olgu dosyası")
    ap.add_argument("--save", help="Toplanan olguları bu dosyaya yaz")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

    if args.snapshot:
        with open(args.snapshot, encoding="utf-8") as f:
            facts = json.load(f)
    else:
        from .collect import collect
        try:
            facts = collect()
        except RuntimeError as e:
            print(e, file=sys.stderr)
            return 2
    if args.save:
        with open(args.save, "w", encoding="utf-8") as f:
            json.dump(facts, f, ensure_ascii=False, indent=2)

    results = evaluate(facts)
    pct = score(results)
    if args.json:
        print(json.dumps({"platform": facts.get("platform"), "score": pct, "results": [
            {"id": r.check.id, "title": r.check.title, "severity": r.check.severity,
             "passed": r.passed, "note": r.note, "fix": r.check.fix} for r in results]},
            ensure_ascii=False, indent=2))
        return 0

    print(f"Platform: {facts.get('platform')}   Sertlik puani: {pct}/100")
    print("=" * 66)
    order = {False: 0, None: 1, True: 2}
    for r in sorted(results, key=lambda r: (order[r.passed], ["high", "medium", "low"].index(r.check.severity))):
        print(f"[{_STATE[r.passed]}] {_SEV[r.check.severity]:6} {r.check.title}")
        if r.note:
            print(f"{'':17} {r.note}")
        if r.passed is False:
            print(f"{'':17} Duzeltme: {r.check.fix}")
    unknown = sum(r.passed is None for r in results)
    if unknown:
        print(f"\n{unknown} kontrol degerlendirilemedi (?): deger yok ve varsayilani surume bagli, "
              "ya da okuma izni yok. Puan bunlar haric hesaplandi.")
    return 1 if any(r.passed is False and r.check.severity == "high" for r in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
