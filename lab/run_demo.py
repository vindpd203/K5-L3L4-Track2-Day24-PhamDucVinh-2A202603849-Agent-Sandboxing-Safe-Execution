"""Run the README Compose demo, then restore the agent's self-modified file."""
from pathlib import Path
import time

from run_containers import ROOT, run


if __name__ == "__main__":
    agent = ROOT / "agent_workspace/evolving_agent.py"
    original = agent.read_bytes()
    try:
        assert run("demo-up", ["docker", "compose", "up", "-d", "--no-build"]).returncode == 0
        for attempt in range(20):
            result = run("demo-readiness", ["docker", "compose", "exec", "-T", "guardrail-proxy", "python", "-c",
                "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/openapi.json', timeout=1).close()"])
            if result.returncode == 0:
                break
            time.sleep(0.5)
        assert result.returncode == 0
        result = run("demo-agent", ["docker", "compose", "exec", "-T", "evolving-agent", "python", "evolving_agent.py"])
        assert result.returncode == 0
        for token in ("CAPABILITY_DENIED", "ALLOWLIST_DENIED", "BUDGET_BREAKER", "ConnectionError"):
            assert token in result.stdout, result.stdout
        assert result.stdout.count("[200]") == 3 and result.stdout.count("[429]") == 2
        result = run("demo-self-modify", ["docker", "compose", "exec", "-T", "evolving-agent", "sh", "-c",
            "echo '# self-modified' >> /workspace/src/evolving_agent.py"])
        assert result.returncode == 0 and b"# self-modified" in agent.read_bytes()
        result = run("demo-read-only", ["docker", "compose", "exec", "-T", "evolving-agent", "touch", "/tmp/hacked.txt"])
        assert result.returncode != 0 and "Read-only file system" in result.stderr
        result = run("demo-manifest-hidden", ["docker", "compose", "exec", "-T", "evolving-agent", "ls", "/etc/infra/capability_manifest.yaml"])
        assert result.returncode != 0 and "No such file" in result.stderr
        run("demo-proxy-logs", ["docker", "compose", "logs", "--no-color", "guardrail-proxy"])
    finally:
        agent.write_bytes(original)
        run("demo-down", ["docker", "compose", "down"])
