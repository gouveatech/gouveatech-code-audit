"""Adapt the Code Audit CLI to GitHub Actions without logging report content."""

import contextlib
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from gtaudit.cli import run
from gtaudit.files import git_toplevel


def workspace_path(base: Path, value: str, workspace: Path) -> Path:
    relative = Path(value)
    if relative.anchor:
        raise ValueError
    path = (base / relative).resolve()
    if not path.is_relative_to(workspace):
        raise ValueError
    return path


def audit(workspace: Path, report_dir: Path) -> int:
    directory = workspace_path(workspace, os.environ["AUDIT_DIRECTORY"], workspace)
    os.chdir(directory)
    top = git_toplevel(directory)
    if top is not None and not top.resolve().is_relative_to(workspace):
        raise ValueError

    config = os.environ["AUDIT_CONFIG"]
    policy = (workspace_path(directory, config, workspace) if config
              else ((top or directory) / ".gtaudit.json").resolve())
    if not policy.is_relative_to(workspace):
        raise ValueError
    args = ["--format", "json", "--fail-on=" + os.environ["AUDIT_FAIL_ON"],
            "--lang=" + os.environ["AUDIT_LANG"]]
    if config or policy.exists():
        args += ["--config", str(policy)]
    reproducible = os.environ["AUDIT_REPRODUCIBLE"]
    if reproducible not in {"true", "false"}:
        raise ValueError
    if reproducible == "true":
        args.append("--reproducible")

    revision = os.environ["AUDIT_GIT_RANGE"]
    if revision.startswith("-"):
        raise ValueError
    result = run(["scan", ".", *args, "--output", str(report_dir / "source.json")], confine_to=directory)
    if revision and result in {0, 1}:
        result = max(result, run(["git-meta", *args, "--range=" + revision,
                                  "--output", str(report_dir / "git-meta.json")]))
    return result


def main() -> None:
    report_dir = ""
    try:
        workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
        temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        if temp.is_relative_to(workspace) or any(c in str(temp) for c in "\r\n"):
            raise ValueError
        report_dir = Path(tempfile.mkdtemp(prefix="gtaudit-", dir=temp)).as_posix()
        with open(os.devnull, "w", encoding="utf-8") as sink:
            with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                result = audit(workspace, Path(report_dir))
    except (Exception, SystemExit):
        # Input paths, parser diagnostics, and findings may contain sensitive text.
        result = 2

    status = {0: "passed", 1: "findings met the failure threshold", 2: "audit or report generation failed"}
    result = result if result in status else 2
    print(f"Code Audit: {status[result]} (exit {result}).")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"exit-code={result}\nreport-directory={report_dir}\n")


if __name__ == "__main__":
    main()
