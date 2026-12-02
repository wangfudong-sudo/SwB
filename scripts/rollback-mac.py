#!/usr/bin/env python3
"""Restore the official SwB package in the Python environment used by launchd."""

import argparse
import fcntl
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import time


LAUNCHCTL = "/bin/launchctl"
CLI = "from switchboard.entrypoint import cli_main; cli_main()"


def cli(*args):
    return subprocess.run([sys.executable, "-I", "-c", CLI, *args],
                          capture_output=True, text=True, timeout=15)


def check_import(live):
    result = subprocess.run([sys.executable, "-I", "-c", "import switchboard; print(switchboard.__file__)"],
                            capture_output=True, text=True, check=True, timeout=15)
    if Path(result.stdout.strip()).resolve() != live / "__init__.py":
        raise RuntimeError("当前 Python 环境未加载备份包。")


def job_pid(service):
    job = subprocess.run([LAUNCHCTL, "print", service], capture_output=True, text=True, timeout=10)
    if job.returncode:
        raise RuntimeError(f"launchd 服务未加载或不可访问：{service}")
    match = re.search(r"^\s*pid = (\d+)$", job.stdout, re.MULTILINE)
    return int(match[1]) if match else None


def restart(service):
    result = subprocess.run([LAUNCHCTL, "kickstart", "-k", service], capture_output=True, timeout=15)
    if result.returncode:
        raise RuntimeError(f"launchd 重启失败：{service}")


def verify_status(service, previous_pid, args):
    options = ["--dir", str(args.instance_dir)]
    if args.status_url:
        options.extend(["--url", args.status_url])
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        pid = job_pid(service)
        if pid and pid != previous_pid:
            try:
                status = cli("status", *options)
            except subprocess.TimeoutExpired:
                continue
            if (status.returncode == 0 and status.stdout.partition("\n")[0] in {"Status: ok", "Status: degraded"}
                    and job_pid(service) == pid):
                return pid, status.stdout.rstrip()
        time.sleep(1)
    raise RuntimeError("SwB 重启后未通过 status 核验，请检查实例路径、服务状态和所有者认证。")


def restore(args, site):
    backup = args.backup_dir.resolve()
    if (backup / "switchboard").is_dir():
        backup = (backup / "switchboard").resolve()
    if not all((backup / name).is_file() for name in ("__init__.py", "entrypoint.py", "app.py", "core.py")):
        raise RuntimeError(f"备份目录缺少完整的 switchboard Python 包：{backup}")

    live = site / "switchboard"
    if live.resolve() == backup.resolve() or backup.is_relative_to(site.resolve()):
        raise RuntimeError("请使用 Python 安装目录之外的原官方备份。")
    previous_pid = job_pid(args.service)
    stage = Path(tempfile.mkdtemp(prefix=".swb-rollback-", dir=site))
    previous, official = stage / "previous", stage / "official"
    shutil.copytree(backup, official, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    print(f"回滚暂存目录 {stage}", flush=True)
    installed = restart_attempted = False
    try:
        if live.exists() or live.is_symlink():
            live.rename(previous)
        official.rename(live)
        installed = True
        check_import(live)
        if cli("--version").returncode:
            raise RuntimeError("备份包的 SwB 命令无法加载。")
        restart_attempted = True
        restart(args.service)
        pid, status = verify_status(args.service, previous_pid, args)
        check_import(live)
    except (Exception, KeyboardInterrupt):
        if installed:
            live.rename(official)
        if previous.exists() or previous.is_symlink():
            previous.rename(live)
        if restart_attempted:
            restart(args.service)
        raise

    print(f"SwB 已重启（PID {pid}）\n{status}\n当前包目录 {live}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance-dir", type=Path, required=True, help="与 launchd 中的 SwB 实例目录一致")
    parser.add_argument("--backup-dir", type=Path, default=Path.home() / "swb-trial/switchboard-pkg-backup-20261202")
    parser.add_argument("--service", default=f"gui/{os.getuid()}/uk.relaynest.swb", help="已加载的 launchd 服务目标")
    parser.add_argument("--status-url", help="覆盖 swb status 使用的本机地址")
    args = parser.parse_args()
    if sys.platform != "darwin" or sys.prefix == sys.base_prefix:
        parser.error("请在 Mac 上用 launchd 服务实际使用的虚拟环境 Python 执行。")
    args.instance_dir = args.instance_dir.expanduser().resolve()
    args.backup_dir = args.backup_dir.expanduser()
    if not args.instance_dir.is_dir():
        parser.error("--instance-dir 必须指向现有实例目录。")
    site = Path(sysconfig.get_path("purelib")).resolve()
    if not site.is_relative_to(Path(sys.prefix).resolve()):
        parser.error("Python 的 site-packages 必须在该虚拟环境内。")
    try:
        with (site / ".swb-rollback.lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError("该虚拟环境已有回滚操作正在运行。") from None
            restore(args, site)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"SwB 回滚失败。{error}\n")


if __name__ == "__main__":
    main()
