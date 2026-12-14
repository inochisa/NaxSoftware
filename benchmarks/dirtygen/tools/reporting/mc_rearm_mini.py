"""Read one H2 rearm diagnostic from a TestBenchServer client log."""
import argparse
import json
from pathlib import Path

from tools.reporting.epoch import BAD_MARKERS, ReportError, integer, parse_fields, require_fields


def parse(text):
    lines = text.strip().splitlines()
    if (not lines or not lines[-1].startswith("[server-client] ") or not lines[-1].endswith(": PASS")
            or any(marker in text.lower() for marker in BAD_MARKERS)):
        raise ReportError("missing successful H2 server response or simulation failure")
    records = iter(line.split() for line in lines if line.startswith("MC_REARM_MINI_"))

    def record(kind, fields):
        tokens = next(records, [])
        if not tokens or tokens[0] != "MC_REARM_MINI_" + kind:
            raise ReportError(f"expected H2 {kind} record")
        row = parse_fields(tokens[1:], kind)
        require_fields(row, ["errors", *fields.split()], kind)
        if row["errors"] != 0:
            raise ReportError(f"H2 {kind} reported errors")
        return row

    cases = []
    for mode in ("FALLBACK", "SERIAL", "PARALLEL", "FALLBACK", "PARALLEL", "SERIAL"):
        s = len(cases)
        backend = "WP_DIRTY" if s < 3 else "SHDLT"
        pages = {"FALLBACK": (2, 0), "SERIAL": (128, 0), "PARALLEL": (64, 64)}[mode]
        harts = []
        for h, count in enumerate(pages):
            row = record("HART", "sample hart pages local_rearm_cycles sync_wait_cycles hfence_cycles")
            if ((row["sample"], row["hart"], row["pages"]) != (s, h, count) or
                    not integer(row, "hfence_cycles", "HART")):
                raise ReportError(f"H2 sample {s} hart {h} ownership or HFENCE differs")
            integer(row, "sync_wait_cycles", "HART")
            if not count and row["local_rearm_cycles"] == "NOT_APPLICABLE":
                row.update(local_rearm_cycles=None, local_rearm_status="NOT_APPLICABLE")
            elif not count or not integer(row, "local_rearm_cycles", "HART"):
                raise ReportError(f"H2 sample {s} hart {h} worker interval differs")
            harts.append(row)
        case = record("CASE", "sample backend mode rearm_cycles rearm_acks hfence_acks")
        if ((case["sample"], case["backend"], case["mode"], case["rearm_acks"], case["hfence_acks"])
                != (s, backend, mode, 2 if mode == "PARALLEL" else 0, 2)
                or integer(case, "rearm_cycles", "CASE") < harts[0]["local_rearm_cycles"]):
            raise ReportError(f"H2 sample {s} mode, acknowledgement or coordinator timing differs")
        cases.append(dict(case, harts=harts))
    record("END", "")
    if next(records, None):
        raise ReportError("unexpected data after H2 END")
    return dict(scope="H2_REARM_DIAGNOSTIC_ONLY", status="PASS", cases=cases)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("console", type=Path)
    try:
        print(json.dumps(parse(parser.parse_args().console.read_text()), indent=2))
    except (ReportError, OSError) as error:
        parser.error(str(error))
