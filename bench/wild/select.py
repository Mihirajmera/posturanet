"""Pick the real-world corpus: public Terraform repos on GitHub with AWS security groups, S3
buckets or IAM policies, each pinned to a commit.

    python -m bench.wild.select --count 300     # needs `gh` signed in; writes manifest.json

Method (recorded in the manifest):
1. GitHub code search, language HCL, for each of `resource "aws_security_group"`,
   `resource "aws_s3_bucket"` and `resource "aws_iam_policy"`: the first 1,000 results each
   (the API's limit), in GitHub's best-match order.
2. Union of the repositories. Drop forks, archived repos and repos with no licence.
3. Sort by stars, then name; keep the first `--count`.
4. Pin each to the head commit of its default branch on the day of selection.

Only names, commit SHAs, star counts and licence ids are stored. No code is copied: the runner
clones each repo into a temporary directory and deletes it after the run.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "manifest.json"
QUERIES = [
    'language:HCL "resource \\"aws_security_group\\""',
    'language:HCL "resource \\"aws_s3_bucket\\""',
    'language:HCL "resource \\"aws_iam_policy\\""',
]


def _gh(*args: str) -> Any:
    out = subprocess.run(
        ["gh", "api", *args], capture_output=True, text=True, encoding="utf-8", check=False
    )
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip()[:300])
    return json.loads(out.stdout)


def search(query: str) -> set[str]:
    repos: set[str] = set()
    for page in range(1, 11):
        for attempt in range(3):
            try:
                data = _gh("-X", "GET", "search/code", "-f", f"q={query}", "-f", "per_page=100",
                           "-f", f"page={page}")  # fmt: skip
                break
            except RuntimeError as exc:
                if attempt == 2:
                    print(f"search stopped at page {page}: {exc}", file=sys.stderr)
                    return repos
                time.sleep(65)  # code search allows 10 requests a minute
        items = data.get("items", [])
        repos |= {i["repository"]["full_name"] for i in items}
        if len(items) < 100:
            break
        time.sleep(7)
    return repos


def meta(repos: list[str]) -> list[dict[str, Any]]:
    """Eligible repos with their head commit, 50 per GraphQL request. A failed request raises:
    a rate limit must not silently shrink the corpus."""
    rows: list[dict[str, Any]] = []
    fields = (
        "{nameWithOwner isFork isArchived stargazerCount licenseInfo{spdxId} "
        "defaultBranchRef{target{oid}}}"
    )
    for i in range(0, len(repos), 50):
        parts = []
        for n, repo in enumerate(repos[i : i + 50]):
            owner, name = repo.split("/")
            parts.append(
                f"r{n}: repository(owner: {json.dumps(owner)}, name: {json.dumps(name)}) {fields}"
            )
        data = _graphql("query {" + " ".join(parts) + "}")
        for r in data.values():
            if not r or r["isFork"] or r["isArchived"] or not r["licenseInfo"]:
                continue
            if not r["defaultBranchRef"]:
                continue
            rows.append(
                {
                    "repo": r["nameWithOwner"],
                    "sha": r["defaultBranchRef"]["target"]["oid"],
                    "stars": r["stargazerCount"],
                    "license": r["licenseInfo"]["spdxId"],
                }
            )
    return rows


def _graphql(query: str) -> dict[str, Any]:
    for attempt in range(3):
        out = subprocess.run(
            ["gh", "api", "graphql", "--input", "-"],
            input=json.dumps({"query": query}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        # gh exits 1 when one repo is gone, with the rest of the data still on stdout
        data = (json.loads(out.stdout) if out.stdout else {}).get("data")
        if data:
            return dict(data)
        time.sleep(10 * (attempt + 1))
    raise RuntimeError(out.stderr.strip()[:300])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m bench.wild.select")
    ap.add_argument("--count", type=int, default=300)
    args = ap.parse_args(argv)
    found: set[str] = set()
    for q in QUERIES:
        hits = search(q)
        print(f"{len(hits)} repos for {q}", file=sys.stderr)
        found |= hits
    rows = meta(sorted(found))
    rows.sort(key=lambda m: (-m["stars"], m["repo"].lower()))
    manifest: dict[str, Any] = {
        "selected_at": datetime.now(UTC).strftime("%Y-%m-%d"),
        "method": __doc__.split("Method (recorded in the manifest):\n", 1)[1].split("\n\n")[0],
        "queries": QUERIES,
        "candidates": len(found),
        "eligible": len(rows),
        "repos": rows[: args.count],
    }
    MANIFEST.write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    print(f"{len(manifest['repos'])} repos pinned in {MANIFEST}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
