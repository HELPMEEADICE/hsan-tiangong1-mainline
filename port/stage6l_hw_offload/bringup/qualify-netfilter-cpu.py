"""Repeat the software nft flowtable CPU comparison in the Stage 6l archive."""

import importlib.util
from pathlib import Path
import sys
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "analysis/stage6l_hw_offload"
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "netfilter_baseline", ROOT / "port/stage6k_hw_offload/flow/qualify-netfilter.py")
baseline = importlib.util.module_from_spec(spec)
spec.loader.exec_module(baseline)


if __name__ == "__main__":
    with patch.object(baseline, "OUT", OUT):
        baseline.main()
