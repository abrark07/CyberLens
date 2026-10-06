"""CSE-side submission exporter: minimise, pseudonymise and sign a monthly submission before it leaves the entity.

The regulator-side tool should receive the least data that still supports supervision, and be able to prove the data was not
changed after the entity produced it. Everything here runs offline with the Python standard library plus `cryptography`.

  python -m cyberlens.exporter keygen  --out keys/CSE01
  python -m cyberlens.exporter pack    --src raw_export/ --cse CSE01 --period 2026-10 --key keys/CSE01.private.pem \\
                                       --out submissions/CSE01/2026-10 [--salt-file keys/CSE01.salt] [--hash-notes]
  python -m cyberlens.exporter sign    --dir submissions --keys keys --trust config/trust       # sign an existing corpus as is
  python -m cyberlens.exporter verify  --dir submissions/CSE01/2026-10 --pubkey config/trust/CSE01.pub.pem

pack
  * keeps only the columns defined in config/schema.yaml (anything else, e.g. IPs or usernames in extra columns, is dropped)
  * replaces analyst identifiers with keyed pseudonyms (HMAC-SHA256 with a secret salt held by the entity), stable across
    periods so longitudinal analyst analysis still works but the regulator cannot reverse them
  * with --hash-notes, replaces free-text notes by a fingerprint of the normalised text: repetition and template use stay
    measurable (signal EG04) while the wording never leaves the entity
  * writes manifest.json (file hashes, record counts, every transformation applied) and manifest.sig, an Ed25519 signature
    over the canonical manifest, so any later change to a file or to the manifest is detected on receipt
"""
from __future__ import annotations
import argparse, gzip, hashlib, hmac, io, json, os, pathlib, re, secrets, sys, time
import pandas as pd
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from .pipeline.common import CONFIG, TABLES, load_yaml, find_table_file, sha256

VERSION = "1.0"
SCHEMA = load_yaml("schema.yaml")["tables"]
ACTOR_FIELDS = {"assignee_id", "actor_id", "closed_by", "escalated_by", "acknowledged_by", "owner_id"}
NOTE_FIELDS = {"note_text"}


# ------------------------------------------------------------------ keys and signatures
def keygen(out: str) -> dict:
    sk = Ed25519PrivateKey.generate()
    priv = pathlib.Path(f"{out}.private.pem"); pub = pathlib.Path(f"{out}.pub.pem"); salt = pathlib.Path(f"{out}.salt")
    priv.parent.mkdir(parents=True, exist_ok=True)
    priv.write_bytes(sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    pub.write_bytes(sk.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    salt.write_text(secrets.token_hex(32))
    try: os.chmod(priv, 0o600); os.chmod(salt, 0o600)
    except OSError: pass
    return {"private": str(priv), "public": str(pub), "salt": str(salt), "fingerprint": fingerprint(pub.read_bytes())}


def fingerprint(pub_pem: bytes) -> str:
    body = b"".join(l for l in pub_pem.splitlines() if not l.startswith(b"-----"))
    return hashlib.sha256(body).hexdigest()[:16]


def canonical(manifest: dict) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sign_manifest(manifest: dict, private_pem: bytes) -> str:
    sk = serialization.load_pem_private_key(private_pem, password=None)
    return sk.sign(canonical(manifest)).hex()


def verify_signature(manifest: dict, sig_hex: str, public_pem: bytes) -> bool:
    try:
        pk = serialization.load_pem_public_key(public_pem)
        pk.verify(bytes.fromhex(sig_hex), canonical(manifest))
        return True
    except (InvalidSignature, ValueError):
        return False


# ------------------------------------------------------------------ minimisation
def pseudonym(salt: str, cse: str, value) -> str:
    if value is None or (isinstance(value, float) and pd.isna(value)): return value
    h = hmac.new(salt.encode(), f"{cse}|{value}".encode(), hashlib.sha256).hexdigest()[:8].upper()
    return f"{cse}-AN{h}"


def norm_note(text) -> str:
    if text is None or (isinstance(text, float) and pd.isna(text)): return text
    t = re.sub(r"\S*\d\S*", "#", str(text)); t = re.sub(r"\s+", " ", t).lower().strip()
    return "NOTE-" + hashlib.sha1(t.encode()).hexdigest()[:12]


def minimise(df: pd.DataFrame, table: str, cse: str, salt: str | None, hash_notes: bool, log: list) -> pd.DataFrame:
    keep = [c for c in df.columns if c in SCHEMA[table]["fields"]]
    dropped = [c for c in df.columns if c not in keep]
    if dropped: log.append({"table": table, "action": "dropped_columns_not_in_schema", "columns": dropped})
    df = df[keep].copy()
    if salt:
        for c in [c for c in df.columns if c in ACTOR_FIELDS or c.endswith("_by")]:
            df[c] = df[c].map(lambda v: pseudonym(salt, cse, v)); log.append({"table": table, "action": "pseudonymised", "column": c, "method": "HMAC-SHA256, entity-held salt"})
    if hash_notes:
        for c in [c for c in df.columns if c in NOTE_FIELDS]:
            df[c] = df[c].map(norm_note); log.append({"table": table, "action": "free_text_replaced_by_fingerprint", "column": c})
    return df


def write_gz(df: pd.DataFrame, path: pathlib.Path):
    raw = df.to_csv(index=False).encode()
    with open(path, "wb") as f, gzip.GzipFile(fileobj=f, mode="wb", compresslevel=3, mtime=0) as g: g.write(raw)


def read_csv_any(path) -> pd.DataFrame:
    if str(path).endswith((".json", ".jsonl")):
        return pd.read_json(path, lines=str(path).endswith(".jsonl"), dtype=False).astype("object")
    return pd.read_csv(path, dtype=str)


# ------------------------------------------------------------------ manifest
def build_manifest(folder: pathlib.Path, cse: str, period: str, transformations: list, key_id: str) -> dict:
    tables = {}
    for t in TABLES:
        p = find_table_file(folder, t)
        if p is None: continue
        n = len(read_csv_any(p)) if not str(p).endswith(".gz") else sum(1 for _ in gzip.open(p, "rt")) - 1
        tables[t] = {"file": p.name, "sha256": sha256(p), "records": int(n)}
    return {"format": "cyberlens-submission", "version": VERSION, "cse_id": cse, "period": period, "key_id": key_id,
            "tables": tables, "transformations": transformations}


def pack(src, cse, period, key, out, salt_file=None, hash_notes=False) -> dict:
    src, out = pathlib.Path(src), pathlib.Path(out); out.mkdir(parents=True, exist_ok=True)
    salt = pathlib.Path(salt_file).read_text().strip() if salt_file else None
    log: list = []
    for t in TABLES:
        p = find_table_file(src, t)
        if p is None: continue
        df = minimise(read_csv_any(p), t, cse, salt, hash_notes, log)
        write_gz(df, out / f"{t}.csv.gz")
    return sign_folder(out, cse, period, pathlib.Path(key), log)


def sign_folder(folder: pathlib.Path, cse: str, period: str, private_key: pathlib.Path, transformations=None, public_key: pathlib.Path | None = None) -> dict:
    pub = public_key or pathlib.Path(str(private_key).replace(".private.pem", ".pub.pem"))
    key_id = fingerprint(pub.read_bytes())
    m = build_manifest(folder, cse, period, transformations or [{"action": "none", "note": "signed as exported by the entity"}], key_id)
    (folder / "manifest.json").write_text(json.dumps(m, indent=1, sort_keys=True))
    (folder / "manifest.sig").write_text(sign_manifest(m, private_key.read_bytes()))
    return m


# ------------------------------------------------------------------ verification (also used by the ingest stage)
def verify_folder(folder, trust_dir=None, public_key=None) -> dict:
    """Returns {status, detail, key_id}. status: verified | unregistered_key | signature_invalid | hash_mismatch | unsigned.
    File hashes are checked first (no key needed), then the signature against the entity's registered public key."""
    folder = pathlib.Path(folder); mp, sp = folder / "manifest.json", folder / "manifest.sig"
    if not mp.exists() or not sp.exists():
        return {"status": "unsigned", "detail": "No manifest.json / manifest.sig in this submission.", "key_id": None}
    m = json.loads(mp.read_text()); bad = []
    for t, info in m.get("tables", {}).items():
        p = folder / info["file"]
        if not p.exists() or sha256(p) != info["sha256"]: bad.append(t)
    extra = [t for t in TABLES if find_table_file(folder, t) is not None and t not in m.get("tables", {})]
    if bad or extra:
        return {"status": "hash_mismatch", "detail": "Changed or missing since signing: " + ", ".join(bad + [f"{t} (not in manifest)" for t in extra]), "key_id": m.get("key_id")}
    pub = pathlib.Path(public_key) if public_key else (pathlib.Path(trust_dir or CONFIG / "trust") / f"{m.get('cse_id')}.pub.pem")
    if not pub.exists():
        return {"status": "unregistered_key", "detail": "Files match the manifest, but no public key is registered for this entity.", "key_id": m.get("key_id")}
    if fingerprint(pub.read_bytes()) != m.get("key_id") or not verify_signature(m, sp.read_text().strip(), pub.read_bytes()):
        return {"status": "signature_invalid", "detail": "The manifest signature does not verify against the registered key.", "key_id": m.get("key_id")}
    return {"status": "verified", "detail": f"{len(m['tables'])} files match the manifest signed by the registered key.", "key_id": m["key_id"]}


def sign_corpus(root, keys, trust) -> int:
    """Demo helper: give every submission in a corpus an entity-signed manifest (files unchanged)."""
    root, keys, trust = pathlib.Path(root), pathlib.Path(keys), pathlib.Path(trust); trust.mkdir(parents=True, exist_ok=True); n = 0
    for cse_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        kp = keys / f"{cse_dir.name}.private.pem"
        if not kp.exists(): keygen(str(keys / cse_dir.name))
        pub = keys / f"{cse_dir.name}.pub.pem"; (trust / f"{cse_dir.name}.pub.pem").write_bytes(pub.read_bytes())
        for per in sorted(p for p in cse_dir.iterdir() if p.is_dir()):
            sign_folder(per, cse_dir.name, per.name, kp, public_key=pub); n += 1
    return n


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen"); k.add_argument("--out", required=True)
    p = sub.add_parser("pack")
    for a in ("--src", "--cse", "--period", "--key", "--out"): p.add_argument(a, required=True)
    p.add_argument("--salt-file"); p.add_argument("--hash-notes", action="store_true")
    s = sub.add_parser("sign"); s.add_argument("--dir", required=True); s.add_argument("--keys", required=True); s.add_argument("--trust", default=str(CONFIG / "trust"))
    v = sub.add_parser("verify"); v.add_argument("--dir", required=True); v.add_argument("--pubkey"); v.add_argument("--trust")
    a = ap.parse_args(argv)
    if a.cmd == "keygen": print(json.dumps(keygen(a.out), indent=1))
    elif a.cmd == "pack":
        m = pack(a.src, a.cse, a.period, a.key, a.out, a.salt_file, a.hash_notes); print(f"packed {len(m['tables'])} tables, {len(m['transformations'])} transformations, signed")
    elif a.cmd == "sign": print(f"signed {sign_corpus(a.dir, a.keys, a.trust)} submissions")
    else:
        r = verify_folder(a.dir, a.trust, a.pubkey); print(json.dumps(r, indent=1)); sys.exit(0 if r["status"] == "verified" else 1)


if __name__ == "__main__":
    main(sys.argv[1:])
