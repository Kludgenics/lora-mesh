#!/usr/bin/env python3
"""Select proof jobs conservatively; any uncertain comparison runs every proof."""

from __future__ import annotations

import json
import os
import re
import subprocess
import urllib.parse
from pathlib import Path

JOBS = ("kani", "quint", "alloy")


def base_has_successful_ci(base: str, repository: str, token: str, api_url: str) -> bool:
    if (
        not re.fullmatch(r"[0-9a-fA-F]{40}", base)
        or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository)
        or not re.fullmatch(r"[A-Za-z0-9_.-]+", token)
        or api_url.rstrip("/") != "https://api.github.com"
    ):
        return False
    query = urllib.parse.urlencode({"head_sha": base, "event": "push", "status": "success", "per_page": 1})
    url = f"https://api.github.com/repos/{repository}/actions/workflows/ci.yml/runs?{query}"
    try:
        response = subprocess.run(
            ["curl", "--fail", "--silent", "--show-error", "--max-time", "15", "--proto", "=https", "--config", "-", "--url", url],
            input=f'header = "Authorization: Bearer {token}"\nheader = "Accept: application/vnd.github+json"\nheader = "User-Agent: lora-mesh-ci"\n',
            capture_output=True,
            text=True,
            check=True,
            timeout=20,
        )
        data = json.loads(response.stdout)
        return any(
            run.get("head_sha") == base and run.get("event") == "push" and run.get("conclusion") == "success"
            for run in data.get("workflow_runs", [])
        )
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError):
        return False


def classify(paths: list[str] | None) -> dict[str, bool]:
    result = dict.fromkeys(JOBS, False)
    if not paths:
        return dict.fromkeys(JOBS, True)
    for path in paths:
        if path in {"README.md", "CONTRIBUTING.md"} or path.startswith(("docs/", "web/")):
            continue
        if path.startswith("formal/quint/"):
            result["quint"] = result["alloy"] = True
        elif path.startswith("formal/alloy/"):
            result["alloy"] = True
        elif path.startswith("crates/meshanthrope-core/"):
            result["kani"] = result["alloy"] = True
        else:
            # Workflow, dependency, simulator and unknown changes can affect proof execution.
            return dict.fromkeys(JOBS, True)
    return result


def changed_paths(event: str, base: str, head: str) -> list[str] | None:
    if event not in {"push", "pull_request"} or not base or not head or set(base) == {"0"}:
        return None
    try:
        diff = subprocess.run(
            ["git", "diff", "--no-renames", "--name-only", "-z", base, head, "--"],
            check=True,
            capture_output=True,
            timeout=30,
        )
        return [part.decode("utf-8") for part in diff.stdout.split(b"\0") if part]
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None


def select_jobs(event: str, base: str, head: str, repository: str, token: str, api_url: str) -> dict[str, bool]:
    paths = changed_paths(event, base, head)
    if paths is not None and not base_has_successful_ci(base, repository, token, api_url):
        paths = None
    return classify(paths)


def main() -> None:
    result = select_jobs(
        os.environ.get("GITHUB_EVENT_NAME", ""),
        os.environ.get("PROOF_BASE_SHA", ""),
        os.environ.get("GITHUB_SHA", ""),
        os.environ.get("GITHUB_REPOSITORY", ""),
        os.environ.get("GITHUB_TOKEN", ""),
        os.environ.get("GITHUB_API_URL", "https://api.github.com"),
    )
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        for job, required in result.items():
            print(f"{job}={str(required).lower()}", file=output)
            print(f"{job}={str(required).lower()}")


if __name__ == "__main__":
    main()
