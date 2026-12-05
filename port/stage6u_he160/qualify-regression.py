"""Run the sealed Stage 6t HE80/HE20 fixtures with a Stage 6u RAM image."""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys
from unittest.mock import patch


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
STAGE = Path(__file__).resolve().parent.name
OUT = ROOT / 'analysis' / STAGE
TFTP = ROOT / 'tftp'
BASELINE = TFTP / 'stage6t_he160/he160-radar-rx-1'


def inherited_fixture():
    location = ROOT / 'port/stage6t_he160/qualify-regression.py'
    spec = spec_from_file_location('stage6t_regression', location)
    fixture = module_from_spec(spec)
    spec.loader.exec_module(fixture)
    return fixture


def main():
    fixture = inherited_fixture()
    with patch.multiple(fixture, STAGE=STAGE, OUT=OUT, BASELINE=BASELINE):
        fixture.main()


if __name__ == '__main__':
    main()
