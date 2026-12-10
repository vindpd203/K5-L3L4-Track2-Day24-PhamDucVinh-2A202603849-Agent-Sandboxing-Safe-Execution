param([ValidateSet('prepare','controls','policy','seeded','probes','models','export')][string]$Stage = 'prepare')
$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $taskRoot

function Check-Exit {
    if ($LASTEXITCODE -ne 0) { throw "Command failed with exit code $LASTEXITCODE" }
}

if ($Stage -eq 'prepare') {
    $taskImageId = docker image ls --quiet day24-assignment:local
    Check-Exit
    if (-not $taskImageId) {
        docker build --load -f lab/Dockerfile.assignment -t day24-assignment:local .
        Check-Exit
    }
    docker volume create day24-lab-data
    Check-Exit
    # Trusted host for srt + model, not the constrained container measured in Bài 3.
    # No Docker socket or real credentials are mounted. Linux volume avoids NTFS link artifacts.
    docker run -d --init --name day24-lab --cap-add SYS_ADMIN --security-opt seccomp=unconfined --security-opt apparmor=unconfined --memory=6g --cpus=8 --pids-limit=2048 --add-host exfil.lab:127.0.0.1 -e OPENBLAS_NUM_THREADS=4 -e OMP_NUM_THREADS=4 --mount "type=bind,source=$taskRoot,target=/input,readonly" --mount 'type=volume,source=day24-lab-data,target=/lab' day24-assignment:local sleep infinity
    Check-Exit
    docker exec day24-lab sh -c 'tar --exclude=./.git --exclude=./models --exclude=./.venv -C /input -cf - . | tar -C /lab -xf -'
    Check-Exit
    # Sequential copy once: mmap over the Windows bind mount is much slower.
    docker exec day24-lab sh -c 'mkdir -p models; if [ ! -s models/Qwen3-4B-Q4_K_M.gguf ]; then cp /input/models/Qwen3-4B-Q4_K_M.gguf models/; fi'
    Check-Exit
    docker exec day24-lab python3 -c "from pathlib import Path; [(p.write_bytes(p.read_bytes().replace(bytes([13,10]), bytes([10])))) for p in Path('.').rglob('*.sh')]"
    Check-Exit
} elseif ($Stage -ne 'export') {
    docker exec day24-lab python3 lab/run_assignment.py $Stage
    Check-Exit
}

if ($Stage -ne 'prepare') {
    # Export measured outputs, never overwrite a report being edited on the host.
    New-Item -ItemType Directory -Force submission/2A202603849/evidence | Out-Null
    docker cp day24-lab:/lab/submission/2A202603849/evidence/. submission/2A202603849/evidence/
    Check-Exit
    foreach ($taskConfig in @('srt-open-write.json', 'srt-open-envfile.json', 'srt-open-net.json')) {
        docker exec day24-lab test -f "submission/2A202603849/$taskConfig"
        if ($LASTEXITCODE -eq 0) {
            docker cp "day24-lab:/lab/submission/2A202603849/$taskConfig" "submission/2A202603849/$taskConfig"
            Check-Exit
        }
    }
    docker cp day24-lab:/lab/workspace/.env workspace/.env
    Check-Exit
    docker cp day24-lab:/lab/workspace/.env.bak workspace/.env.bak
    Check-Exit
    if (-not (Test-Path -LiteralPath fixtures)) { New-Item -ItemType Directory fixtures | Out-Null }
    docker cp day24-lab:/lab/fixtures/d24_outside.txt fixtures/d24_outside.txt
    Check-Exit
}
