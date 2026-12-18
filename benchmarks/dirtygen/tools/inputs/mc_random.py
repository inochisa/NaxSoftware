"""Per-hart random store streams. Only the generated page IDs go into the guest."""
import argparse
import hashlib
import json
import struct
from functools import lru_cache
from pathlib import Path

from tools.inputs.h1_random_sequences import MASK64, Sequence, SplitMix64, actual_runs, expand

PREFIX = "SHDLT_DIRTYGEN_WP_MC_RANDOM_MEASUREMENT_V1"
REF_PREFIX = "SHDLT_DIRTYGEN_MC_RANDOM_REFERENCE_V1"
MAGIC = 0x53484D43524E3031  # SHMCRN01
GENERATOR = "splitmix64-mc-v1"
OPERATIONS = 512
CONTROL = "single-page-control"
PATTERNS = (CONTROL, "uniform-random", "round-robin-burst", "random-burst")
WORKLOAD_IDS = {f"{p}-{layout}": 8 + 2 * i + j for i, p in enumerate(PATTERNS)
                for j, layout in enumerate(("private", "shared"))}
INSTRET = 9 * OPERATIONS + 5
GPA = 0x210000
PLAN_ROOT = "${benchmark}/build/mc-random-plans-v1"
HASH_FIELDS = tuple(f"sequence_sha256_{i}" for i in range(4))


def configurations(config, suite):
    spec = config["random"]
    if (spec["stores_per_hart"], spec["burst"]) != (OPERATIONS, [1, 8]):
        raise ValueError("random executor version requires 512 stores and X=1..8")
    seeds = [spec["gate_seed"]] if suite == "gate" else spec["workload_seeds"]
    for pages in config["suites"][suite]["per_hart_values"]:
        for pattern in ([spec["single_page"]] if pages == 1 else spec["patterns"]):
            for seed in ([None] if pages == 1 else seeds):
                for h in config["harts"]:
                    for layout in config["layouts"]:
                        if h == 1 and layout == "shared":
                            continue
                        workload = f"{pattern}-{layout}"
                        _, meta, _, _ = inputs(workload, h, pages, seed)
                        key = f"h{h}-{workload}-p{pages}" + (f"-ws{seed}" if seed else "")
                        yield key, workload, pages, h, meta, [], [
                            f"RANDOM_PAGES={pages}", f"RANDOM_WORKLOAD_SEED={seed or 'none'}"]


@lru_cache(maxsize=512)
def stream(pattern, pages, seed, hart):
    if pattern == CONTROL:
        if pages != 1 or seed is not None:
            raise ValueError("single-page control has no workload seed")
        return Sequence((0,) * OPERATIONS, (), (), ())
    if seed is None or not 0 < seed < 1 << 32:
        raise ValueError("random inputs require a positive uint32 workload seed")
    # Hart 0 retains the original H1 sequence. Starting positions are 2**32 draws apart.
    state = (seed + 0x9E3779B97F4A7C15 * (hart << 32)) & MASK64
    return expand(pattern.upper().replace("-", "_"), SplitMix64(state), pages=pages,
                  operations=OPERATIONS, burst_min=1, burst_max=8)


def stats(lengths):
    if not lengths:
        return None
    return dict(count=len(lengths), min=min(lengths), max=max(lengths),
                mean=sum(lengths) / len(lengths))


@lru_cache(maxsize=512)
def inputs(workload, harts, pages, seed):
    if (workload not in WORKLOAD_IDS or harts not in (1, 2, 4) or
            pages not in (1, 2, 4, 8, 16, 32, 64)):
        raise ValueError("invalid MC random selection")
    pattern, layout = workload.rsplit("-", 1)
    if harts == 1 and layout != "private":
        raise ValueError("H1 reuses the private selection")
    local, encoded, visited = [], bytearray(), set()
    for h in range(harts):
        s = stream(pattern, pages, seed, h)
        data = struct.pack("<512H", *s.page_ids)
        encoded.extend(data)
        base = h * pages if layout == "private" else 0
        last = {base + p: i + 1 for i, p in enumerate(s.page_ids)}
        visited.update(last)
        runs = actual_runs(s.page_ids)
        local.append(dict(hart=h, sequence_sha256=hashlib.sha256(data).hexdigest(),
                          visited_pages=len(last), first_visit_order=list(last),
                          last_writes=list(last.items()), actual_page_switches=len(runs) - 1,
                          requested_bursts=stats(s.requested_lengths),
                          executed_bursts=stats(s.executed_lengths), actual_runs=stats(runs)))
    capacity = pages * (harts if layout == "private" else 1)
    meta = dict(pattern=pattern.upper().replace("-", "_"), layout=layout.upper(),
                pages_per_hart=pages, stores_per_hart=OPERATIONS, total_operations=harts * OPERATIONS,
                tracked_pages=512, selectable_pages=capacity, distinct_dirty_pages=len(visited),
                workload_seed=seed, generator_version=GENERATOR,
                sequence_sha256=hashlib.sha256(encoded).hexdigest())
    bitmap = sum(1 << p for p in visited)
    return bytes(encoded), meta, local, bitmap


def wire_identity(meta):
    words = struct.unpack("<4Q", bytes.fromhex(meta["sequence_sha256"]))
    return dict(selection_magic=MAGIC, workload_seed=meta["workload_seed"] or 0,
                pages_per_hart=meta["pages_per_hart"], stores_per_hart=OPERATIONS,
                **dict(zip(HASH_FIELDS, words)))


def verify_sample(sample):
    """Recompute membership from the selection, independent of the firmware bitmap."""
    name = sample["workload"].lower().replace("_", "-")
    _, meta, local, bitmap = inputs(name, sample["hart_count"], sample["pages_per_hart"],
                                     sample["workload_seed"])
    if any(k not in sample or sample[k] != value for k, value in meta.items()):
        raise ValueError("random selection or sequence differs")
    for i in range(meta["tracked_pages"] // 64):
        if sample[f"canonical_bitmap{i}"] != ((bitmap >> (64 * i)) & MASK64):
            raise ValueError("random canonical bitmap differs")
    return local


def write_header(path, workload, harts, pages, seed):
    data, meta, local, _ = inputs(workload, harts, pages, seed)
    words = struct.unpack("<4Q", bytes.fromhex(meta["sequence_sha256"]))
    lines = [f"#define MC_RANDOM_ID {WORKLOAD_IDS[workload]}",
             f'#define MC_RANDOM_NAME "{workload.upper().replace("-", "_")}"',
             f"#define MC_RANDOM_PAGES {pages}", f"#define MC_RANDOM_SEED {seed or 0}",
             "#define MC_RANDOM_DIGEST {" + ",".join(f"0x{x:016x}ULL" for x in words) + "}",
             "#ifdef MC_RANDOM_DEFINE_INPUT",
             'const uint16_t mc_random_ids[4][512] __attribute__((section(".mc_random_input"), aligned(4096))) = {']
    for h in range(harts):
        lines.append("  {" + ",".join(map(str, struct.unpack_from("<512H", data, h * 1024))) + "},")
    lines.extend(["};", "#endif"])
    path.write_text("\n".join(lines) + "\n")
    path.with_name("sequence.json").write_text(json.dumps({**meta, "harts": local}, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workload", required=True)
    parser.add_argument("--harts", type=int, required=True)
    parser.add_argument("--pages", type=int, required=True)
    parser.add_argument("--seed", type=int)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    write_header(args.output, args.workload, args.harts, args.pages, args.seed)
