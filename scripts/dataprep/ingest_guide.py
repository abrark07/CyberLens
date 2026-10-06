"""Stage 1: GUIDE CSV -> minimised Parquet parts (drops sensitive fields per SIH26157 §2).
Resumable: converts header-less CSV parts (split from the raw file) one by one; skips parts already done.
usage: python ingest_guide.py <chunk_dir> <max_seconds>"""
import sys, time, duckdb, yaml, pathlib, glob, os
root = pathlib.Path(__file__).resolve().parents[2]
cfg = yaml.safe_load(open(root / "config/corpus.yaml"))["sources"]["guide"]
drop = set(cfg["drop_fields"]) | {"ApplicationId", "ApplicationName", "OAuthApplicationId"}
raw = root / "data/raw/guide/GUIDE_Train.csv"
header = open(raw).readline().strip().split(",")
keep = [c for c in header if c not in drop]
out_dir = root / "data/interim/guide_train"; out_dir.mkdir(parents=True, exist_ok=True)
chunk_dir, budget = sys.argv[1], float(sys.argv[2]); t0 = time.time()
con = duckdb.connect(); con.execute("SET memory_limit='1500MB'; SET threads=2; SET preserve_insertion_order=false")
cols = "{" + ", ".join(f"'{c}': 'VARCHAR'" for c in header) + "}"
for part in sorted(glob.glob(f"{chunk_dir}/part_*")):
    out = out_dir / (os.path.basename(part) + ".parquet")
    if out.exists(): continue
    if time.time() - t0 > budget: break
    t = time.time(); tmp = str(out) + ".tmp"
    con.execute(f"""COPY (SELECT {', '.join(keep)} FROM read_csv('{part}', header=false, columns={cols}, quote='"'))
                    TO '{tmp}' (FORMAT parquet, COMPRESSION zstd)""")
    os.replace(tmp, out); print(out.name, f"{time.time()-t:.0f}s", flush=True)
print("done:", len(list(out_dir.glob('*.parquet'))), "parts")
