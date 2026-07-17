import os
import subprocess
import sys


def test_crewai_telemetry_is_disabled_at_package_bootstrap() -> None:
    script = """
import os

os.environ["CREWAI_DISABLE_TELEMETRY"] = "false"
os.environ["CREWAI_DISABLE_TRACKING"] = "false"
os.environ["OTEL_SDK_DISABLED"] = "false"

import patchpoc
from crewai.telemetry.telemetry import Telemetry

assert os.environ["CREWAI_DISABLE_TELEMETRY"] == "true"
assert os.environ["CREWAI_DISABLE_TRACKING"] == "true"
assert os.environ["OTEL_SDK_DISABLED"] == "true"
assert Telemetry._is_telemetry_disabled()
assert not Telemetry().ready
"""

    env = os.environ.copy()
    result = subprocess.run(
        [sys.executable, "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
