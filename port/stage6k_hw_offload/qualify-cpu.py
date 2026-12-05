"""Run the archived CPU routing and radio regressions in the Stage 6k archive."""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SPEC = spec_from_file_location("stage6j_cpu", ROOT / "port/stage6j_hw_offload/qualify-cpu.py")
baseline = module_from_spec(SPEC)
SPEC.loader.exec_module(baseline)
baseline.OUT = ROOT / "analysis/stage6k_hw_offload"

if __name__ == "__main__":
    baseline.main()
