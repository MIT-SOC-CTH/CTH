"""Bind four publishable review files to a trusted digest."""
import argparse
import hashlib
import json
from pathlib import Path

FILES = ("pending_review.csv", "candidate_state.json", "agentic_ai_iocs.csv", "catalog_status.json")

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def seal(directory):
    manifest = directory / "publication-manifest.json"
    manifest.write_text(json.dumps({name: digest(directory / name) for name in FILES}, sort_keys=True) + "\n", encoding="utf-8")
    return digest(manifest)

def verify(directory, expected):
    manifest = directory / "publication-manifest.json"
    if len(expected) != 64 or digest(manifest) != expected:
        raise ValueError("Publication manifest digest mismatch")
    actual = json.loads(manifest.read_text(encoding="utf-8"))
    if actual != {name: digest(directory / name) for name in FILES}:
        raise ValueError("Publication file digest mismatch")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["seal", "verify"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--expected", default="")
    args = parser.parse_args()
    if args.mode == "seal":
        print(seal(args.directory))
    else:
        verify(args.directory, args.expected)

if __name__ == "__main__":
    main()
