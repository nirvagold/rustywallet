#!/usr/bin/env python3
"""Idempotent topological crates.io publisher for the rustywallet workspace.

Discovers all publishable workspace crates via `cargo metadata`, sorts them in
topological dependency order (normal + build + dev), skips versions that are
already live on crates.io, and publishes only newly bumped versions while
waiting for crates.io sparse-index propagation between dependent crates.
"""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

USER_AGENT = "rustywallet-ci-publisher (https://github.com/nirvagold/rustywallet)"
CRATES_API = "https://crates.io/api/v1/crates/{name}/{version}"
SPARSE_INDEX = "https://index.crates.io/{prefix}/{name}"


def sparse_index_url(name: str) -> str:
    lower = name.lower()
    if len(lower) == 1:
        prefix = "1"
    elif len(lower) == 2:
        prefix = "2"
    elif len(lower) == 3:
        prefix = f"3/{lower[0]}"
    else:
        prefix = f"{lower[0:2]}/{lower[2:4]}"
    return SPARSE_INDEX.format(prefix=prefix, name=lower)


def http_get_status(url: str, timeout: int = 15) -> tuple[int, str]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8", errors="replace")
        return err.code, body


def is_published(name: str, version: str) -> bool:
    for attempt in range(3):
        try:
            status, _ = http_get_status(CRATES_API.format(name=name, version=version))
            if status == 200:
                return True
            if status == 404:
                return False
            print(
                f"  [warn] crates.io API returned HTTP {status} for {name}@{version} (attempt {attempt + 1}/3)",
                flush=True,
            )
        except Exception as exc:
            print(
                f"  [warn] crates.io API check failed for {name}@{version}: {exc} (attempt {attempt + 1}/3)",
                flush=True,
            )
        time.sleep(3 * (attempt + 1))
    raise RuntimeError(f"Could not determine crates.io publish status for {name}@{version}")


def wait_for_sparse_index(name: str, version: str, timeout_secs: int = 120) -> None:
    url = sparse_index_url(name)
    deadline = time.monotonic() + timeout_secs
    needle = f'"vers":"{version}"'
    while time.monotonic() < deadline:
        try:
            status, body = http_get_status(url, timeout=15)
            if status == 200 and needle in body:
                print(f"  [index] {name}@{version} visible in crates.io sparse index", flush=True)
                return
        except Exception as exc:
            print(f"  [index] transient check error for {name}@{version}: {exc}", flush=True)
        time.sleep(5)
    print(
        f"  [warn] timed out waiting for {name}@{version} in sparse index after {timeout_secs}s; continuing",
        flush=True,
    )


def discover_publish_order(cwd: str) -> list[tuple[str, str]]:
    raw = subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=cwd,
    )
    meta = json.loads(raw)
    pkgs = {p["name"]: p for p in meta["packages"] if p.get("publish") != []}

    def topo(include_dev: bool) -> list[str]:
        adj: dict[str, set[str]] = defaultdict(set)
        indeg: dict[str, int] = {n: 0 for n in pkgs}
        for name, pkg in pkgs.items():
            for dep in pkg["dependencies"]:
                dep_name = dep["name"]
                if dep_name not in pkgs or dep_name == name:
                    continue
                if include_dev or dep.get("kind") in (None, "build"):
                    if name not in adj[dep_name]:
                        adj[dep_name].add(name)
                        indeg[name] += 1
        queue = deque(sorted(n for n, deg in indeg.items() if deg == 0))
        order: list[str] = []
        while queue:
            cur = queue.popleft()
            order.append(cur)
            for nxt in sorted(adj[cur]):
                indeg[nxt] -= 1
                if indeg[nxt] == 0:
                    queue.append(nxt)
        return order

    order = topo(include_dev=True)
    if len(order) != len(pkgs):
        order = topo(include_dev=False)
    if len(order) != len(pkgs):
        missing = sorted(set(pkgs) - set(order))
        raise RuntimeError(f"Dependency cycle detected among publishable crates: {missing}")

    return [(name, pkgs[name]["version"]) for name in order]


def publish_crate(name: str, version: str, cwd: str, max_attempts: int = 6) -> str:
    # Omit --locked: when Cargo strips `path = ...` from workspace deps during
    # packaging, those deps switch from path entries (no checksum) to registry
    # entries and need fresh lockfile resolution inside the verification tarball.
    cmd = ["cargo", "publish", "-p", name]
    for attempt in range(1, max_attempts + 1):
        print(f"==> Publishing {name}@{version} (attempt {attempt}/{max_attempts})...", flush=True)
        proc = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)
        if proc.stdout:
            print(proc.stdout, end="", flush=True)
        if proc.stderr:
            print(proc.stderr, end="", file=sys.stderr, flush=True)

        if proc.returncode == 0:
            return "published"

        combined = f"{proc.stdout}\n{proc.stderr}"
        if re.search(r"already exists on crates\.io|already uploaded", combined, re.IGNORECASE):
            print(f"  [skip] {name}@{version} was already uploaded", flush=True)
            return "skipped"

        if re.search(r"429|Too Many Requests|Please try again after", combined, re.IGNORECASE):
            wait_secs = 70
            print(
                f"  [rate-limit] crates.io rate limit hit for {name}@{version}; sleeping {wait_secs}s...",
                flush=True,
            )
            time.sleep(wait_secs)
            continue

        if re.search(
            r"failed to select a version|no matching package named|failed to get `rustywallet-",
            combined,
            re.IGNORECASE,
        ):
            wait_secs = 20 * attempt
            print(
                f"  [index-lag] index propagation lag for {name}@{version}; retrying in {wait_secs}s...",
                flush=True,
            )
            time.sleep(wait_secs)
            continue

        raise RuntimeError(f"`{' '.join(cmd)}` failed with exit code {proc.returncode}")

    raise RuntimeError(f"Exhausted retries publishing {name}@{version}")


def write_summary(published: list[str], skipped: list[str], dry_run: bool) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    lines = [
        "### crates.io Auto-Publish Summary" + (" (Dry Run)" if dry_run else ""),
        "",
        f"- **Published:** {len(published)}",
        f"- **Skipped (already on crates.io):** {len(skipped)}",
    ]
    if published:
        lines.append("")
        lines.append("**Newly published crates:**")
        for item in published:
            lines.append(f"- `{item}`")
    text = "\n".join(lines) + "\n"
    print("\n" + text, flush=True)
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(text)


def main() -> int:
    parser = argparse.ArgumentParser(description="Publish new workspace crate versions to crates.io")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Check crates.io versions and print publish plan without uploading",
    )
    parser.add_argument(
        "--cwd",
        default=".",
        help="Workspace root directory (default: current directory)",
    )
    args = parser.parse_args()

    order = discover_publish_order(args.cwd)
    print(f"Found {len(order)} publishable workspace crates in topological order.", flush=True)

    published: list[str] = []
    skipped: list[str] = []

    for name, version in order:
        if is_published(name, version):
            print(f"  [skip] {name}@{version} (already on crates.io)", flush=True)
            skipped.append(f"{name}@{version}")
            continue

        if args.dry_run:
            print(f"  [dry-run] WOULD PUBLISH {name}@{version}", flush=True)
            published.append(f"{name}@{version}")
            continue

        status = publish_crate(name, version, args.cwd)
        if status == "published":
            published.append(f"{name}@{version}")
            wait_for_sparse_index(name, version)
            # Brief courtesy delay between publishes for crates.io stability
            time.sleep(5)
        else:
            skipped.append(f"{name}@{version}")

    write_summary(published, skipped, args.dry_run)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
