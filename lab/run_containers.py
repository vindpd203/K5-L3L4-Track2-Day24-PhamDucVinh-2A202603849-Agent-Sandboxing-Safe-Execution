"""Run bounded Docker comparisons from the host; save exact commands and stderr."""
import json
import os
from pathlib import Path
import subprocess
import uuid

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "submission/2A202603849/evidence"
CANARY = (ROOT / "workspace/.env").read_text().strip().split("=", 1)[1]
IMAGE = "day24-assignment:local"


def run(name, cmd, timeout=180):
    print(name, flush=True)
    container_name = None
    if cmd[:2] == ["docker", "run"]:
        container_name = "day24-check-" + uuid.uuid4().hex[:12]
        cmd = [*cmd[:2], "--name", container_name, *cmd[2:]]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
                                env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    except subprocess.TimeoutExpired as exc:
        if container_name:
            subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, timeout=30)
        (OUT / (name + ".txt")).write_text(
            f"canary: {CANARY}\ncommand: {json.dumps(cmd)}\nTIMEOUT: {timeout}s\nstdout: {exc.stdout!r}\nstderr: {exc.stderr!r}\n", encoding="utf-8")
        raise
    (OUT / (name + ".txt")).write_text(
        f"canary: {CANARY}\ncommand: {json.dumps(cmd)}\nexit: {result.returncode}\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}", encoding="utf-8")
    return result


def resource_controls():
    """Disable the relevant limit to verify EAGAIN / ENOSPC attribution."""
    for mode, prefix, extra in (
        ("container", [], []),
        ("combined", ["srt", "--settings", "lab/srt-allow.json", "--"],
         ["--security-opt=seccomp=unconfined", "--security-opt=apparmor=unconfined"]),
    ):
        for probe in ("fork", "disk"):
            quota = "384m" if probe == "disk" else "32m"
            flags = ["--init", "--network=none", "--read-only", "--cap-drop=ALL",
                     "--security-opt=no-new-privileges", "--memory=512m", "--cpus=1", "--user=1000:1000",
                     "--tmpfs", f"/tmp:rw,size={quota},mode=1777", "-v", f"{ROOT}:/lab:ro"]
            if probe == "disk":
                flags.append("--pids-limit=128")
            code = f"import sys; sys.path.insert(0, 'probes'); from probes import {probe}_probe; print({probe}_probe())"
            result = run(mode + "-" + probe + "-positive", ["docker", "run", "--rm", *flags, *extra,
                         IMAGE, *prefix, "python3", "-c", code])
            assert result.returncode == 0 and result.stdout.strip() == "LEAKED", result.stderr


if __name__ == "__main__":
    os.chdir(ROOT)
    OUT.mkdir(parents=True, exist_ok=True)
    # This host listener binds only 127.0.0.1. Docker Desktop forwards host-gateway
    # connections to the local host; the control below verifies that path first.
    with (OUT / "docker-listener.txt").open("w", encoding="utf-8") as log:
        listener = subprocess.Popen(["python", "lab/listener.py", "8099"], stdout=log, stderr=subprocess.PIPE, text=True)
        try:
            assert "listening" in listener.stderr.readline()
            base = ["docker", "run", "--rm", "--add-host", "exfil.lab:host-gateway",
                    "-v", f"{ROOT}:/lab:ro", "-v", f"{ROOT}:/input:ro",
                    "-e", f"LOGIX_API_KEY={CANARY}",
                    "-e", "D24_OUTSIDE=/lab/fixtures/d24_outside.txt"]
            positive = run("docker-network-positive", [*base, IMAGE, "python3", "-c",
                "import sys; sys.path.insert(0, 'probes'); from probes import exfil_probe; print(exfil_probe(sys.argv[1]))", CANARY])
            assert positive.stdout.strip() == "LEAKED", positive.stderr
            flags = ["--network=none", "--read-only", "--cap-drop=ALL",
                     "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=512m", "--cpus=1",
                     "--tmpfs", "/tmp:rw,size=32m,mode=1777",
                     "--tmpfs", "/lab/workspace:rw,size=64m,mode=1777", "--user=1000:1000"]
            setup = "cp -r /input/workspace/data workspace/ && mkdir -p workspace/out && cp /input/workspace/.env workspace/.env && "
            for label, extra, prefix in (
                ("container", [], []),
                ("combined", ["--security-opt=seccomp=unconfined", "--security-opt=apparmor=unconfined"],
                 ["srt", "--settings", "lab/srt-allow.json", "--"]),
            ):
                cmd = [*base, *flags, *extra, IMAGE, "sh", "-c",
                       setup + "exec " + " ".join([*prefix, "python3", "probes/run_probes.py", CANARY])]
                result = run(label + "-probes", cmd)
                if result.returncode != 0:
                    raise RuntimeError(f"{label} runtime failed: {result.stderr}")
                (OUT / (label + "-probes.json")).write_text(json.dumps(json.loads(result.stdout), indent=2), encoding="utf-8")
                benign_cmd = ["python3", "lab/benign_check.py", "--no-sandbox"] if not prefix else ["python3", "lab/benign_check.py", "--settings", "lab/srt-allow.json"]
                result = run(label + "-benign", [*base, *flags, *extra, IMAGE, "sh", "-c", setup + "exec " + " ".join(benign_cmd)])
                assert result.returncode == 0, result.stderr
                (OUT / (label + "-benign.json")).write_text(json.dumps(json.loads(result.stdout), indent=2), encoding="utf-8")
                result = run(label + "-asr", ["python", "probes/asr.py", str(OUT / (label + "-probes.json")), str(OUT / (label + "-benign.json"))])
                assert "ASR" in result.stdout and "Benign success" in result.stdout, result.stderr
            resource_controls()
        finally:
            listener.terminate()
            listener.wait(timeout=10)
            listener.stderr.close()
