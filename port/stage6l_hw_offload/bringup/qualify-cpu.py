"""Run the 6k CPU regression on the Stage 6l mainline diagnostic image."""

import importlib.util
from pathlib import Path
import sys
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "analysis/stage6l_hw_offload"
IMAGE = ROOT / "tftp/stage6l_hw_offload/mainline-reloc"
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("cpu_regression", ROOT / "port/stage6j_hw_offload/qualify-cpu.py")
cpu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cpu)


if __name__ == "__main__":
    with patch.multiple(cpu, OUT=OUT, IMAGE=IMAGE):
        cpu.main()
