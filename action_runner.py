"""Trusted composite-action adapter. No target code or remediation is run."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ACTION_ROOT = Path(__file__).resolve().parent


def boolean(value):
    if value not in ("true", "false"):
        raise ValueError("Invalid boolean input")
    return value == "true"


def checkout(workspace, relative):
    workspace = Path(workspace).resolve(strict=True)
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("Checkout path must be relative")
    root = (workspace / path).resolve(strict=True)
    if not root.is_relative_to(workspace) or not root.is_dir():
        raise ValueError("Checkout outside workspace")
    marker = root / ".git"
    if not marker.is_dir() or marker.is_symlink():
        raise ValueError("Expected an ordinary Git checkout")
    return root


def classify(report, shallow):
    surfaces = report["surfaces"]
    count = len(report["findings"]) + report["commit_emails"]["with_non_noreply_address"]
    failed = any(item["status"] == "failed" for item in surfaces.values())
    incomplete = shallow or any(item["status"] == "partial" for item in surfaces.values())
    status = "failed" if failed else "incomplete" if incomplete else "findings" if count else "no-matches"
    return status, count, incomplete


def failure(policy, status, count, incomplete):
    if policy not in ("never", "findings", "incomplete", "any"):
        raise ValueError("Invalid failure policy")
    return status == "failed" or (count > 0 and policy in ("findings", "any")) or (incomplete and policy in ("incomplete", "any"))


def main():
    try:
        if sys.version_info < (3, 12):
            raise ValueError("Python 3.12 or newer required")
        history = boolean(os.environ["RG_HISTORY"])
        emails = boolean(os.environ["RG_COMMIT_EMAILS"])
        policy = os.environ["RG_FAIL_ON"]
        failure(policy, "no-matches", 0, False)
        root = checkout(os.environ["GITHUB_WORKSPACE"], os.environ["RG_PATH"])
        # Strip inherited Git overrides and avoid importing code from the target.
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0",
                   GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1")
        shallow = False
        if history or emails:
            result = subprocess.run(["git", "--no-pager", "-c", "core.fsmonitor=false",
                                     "-C", str(root), "rev-parse", "--is-shallow-repository"],
                                    env=env, capture_output=True, check=True, timeout=30)
            if result.stdout.strip() not in (b"true", b"false"):
                raise ValueError("Unknown history coverage")
            shallow = result.stdout.strip() == b"true"
        args = [sys.executable, "-I", "-c",
                "import sys, runpy; sys.path.insert(0, sys.argv.pop(1)); runpy.run_module('repoguard', run_name='__main__')",
                str(ACTION_ROOT), "scan", str(root), "--json"]
        if history:
            args.append("--history")
        if emails:
            args.append("--commit-emails")
        result = subprocess.run(args, cwd=ACTION_ROOT, env=env, capture_output=True, timeout=900)
        report = json.loads(result.stdout)
        if result.returncode not in (0, 1, 2):
            raise ValueError("Unexpected scanner exit")
        if result.returncode == 2 and "surfaces" not in report:
            raise ValueError("Scanner failed")
        status, count, incomplete = classify(report, shallow)
        if result.returncode == 2:
            status = "failed"
        report["action"] = {"status": status, "shallow_history": shallow,
                            "history_requested": history, "commit_emails_requested": history or emails,
                            "finding_count": count}
        # Private temporary report, no raw report content in workflow logs.
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix="repoguard-",
                                         suffix=".json", dir=os.environ["RUNNER_TEMP"], delete=False) as file:
            json.dump(report, file, ensure_ascii=True, indent=2)
            file.write("\n")
            report_path = file.name
        if "\n" in report_path or "\r" in report_path:
            raise ValueError("Unsafe output path")
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.write(f"report-path={report_path}\nstatus={status}\nfinding-count={count}\n")
        print(f"RepoGuard: {status}; {count} observations. Report retained locally on runner.")
        if shallow:
            print("Requested history is shallow; use a full checkout for broader coverage.")
        return int(failure(policy, status, count, incomplete))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print("RepoGuard Action failed; check inputs, Python, checkout and scan coverage.")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
