"""Offline routing benchmark: harness-free predicate and decision times."""
import json
import platform
from pathlib import Path
from statistics import median
from time import perf_counter
from selector import adapt_legacy, decide, frozen_v010, read

ex, digest = read(Path("fixtures/holdout.json"))
records = [example["task"] for example in ex] * 400


def samples(function, payloads):
    for record in payloads:
        function(record)
    result = []
    for _ in range(7):
        start = perf_counter()
        for record in payloads:
            function(record)
        result.append(round((perf_counter()-start)*1000, 3))
    return result


s, b = samples(decide, [adapt_legacy(r) for r in records]), samples(frozen_v010.decide, records)
out = dict(mode="synthetic replicated holdout; excludes I/O", sha256=digest, records_per_round=len(records),
           independent_examples=len(ex), rounds=7, selector_ms=s, baseline_ms=b, selector_median_ms=median(s),
           baseline_median_ms=median(b), platform=platform.platform(), python=platform.python_version())
path = Path("evidence/benchmark.json")
path.parent.mkdir(exist_ok=True)
path.write_text(json.dumps(out, indent=2) + "\n")
print(json.dumps(out, indent=2))
