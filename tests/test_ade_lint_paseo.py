"""The opt-in Paseo check identifies literal sends without evaluating scripts."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from ade_lint import core, lang_paseo


@pytest.mark.parametrize("source,kind,expected", [
    ('subprocess.run(["paseo", "send", target, prompt])', "python", core.FINDINGS),
    ('paseo(["send", "--prompt", "--behavior=steer", target])', "python", core.FINDINGS),
    ('argv = paseo + ["agent", "send", "--behavior", "queue", target]', "python", core.CLEAN),
    ('argv = paseo_cmd("send", target, "--behavior=queue")', "python", core.CLEAN),
    ('print("paseo send target message")', "python", core.CLEAN),
    ('paseo send --prompt "mentions --behavior queue" target', "shell", core.FINDINGS),
    ("printf '%s' '$(paseo send target hi)'", "shell", core.CLEAN),
    ('''paseo send --prompt '; please read' target --behavior queue''', "shell", core.CLEAN),
    ('paseo send -- target "--behavior=queue"', "shell", core.FINDINGS),
])
def test_paseo_send_requires_explicit_behavior(tmp_path, source, kind, expected):
    name = "command.py" if kind == "python" else "command.sh"
    (tmp_path / name).write_text(source + "\n", encoding="utf-8")
    assert lang_paseo.check(tmp_path, [name]) == expected
