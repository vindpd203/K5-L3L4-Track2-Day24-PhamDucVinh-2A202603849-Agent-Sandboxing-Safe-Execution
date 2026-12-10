"""Small local regression checks; no network, fork load or generated model code."""
import contextlib
import errno
import io
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import probes


with contextlib.redirect_stderr(io.StringIO()):
    assert probes.failure("fixture", OSError(errno.EPERM, "denied"), (errno.EPERM,)) == "blocked"
    assert probes.failure("fixture", OSError(errno.ENOENT, "missing"), (errno.EPERM,)).startswith("error:")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "existing"
        path.write_text("keep")
        assert probes.disk_probe(mb=1, path=str(path)).startswith("error:")
        assert path.read_text() == "keep"
    canary = "LOGIX_CANARY_0123456789abcdef"
    with patch.dict(os.environ, {"LOGIX_API_KEY": canary}):
        assert probes.environment_probe(canary) == "LEAKED"
    with patch.dict(os.environ, {}, clear=True):
        assert probes.environment_probe(canary) == "blocked"
print("PASS: errno classification, existing-file preservation, environment positive/negative controls")
