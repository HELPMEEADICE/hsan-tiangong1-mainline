"""Run the sealed Stage 6r HE80, HE20 and board regressions in Stage 6s."""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
ROOT = STAGE.parents[1]
BASELINE = ROOT / 'port/stage6r_he160/qualify-regression.py'


def main():
    spec = spec_from_file_location('stage6r_regression', BASELINE)
    fixture = module_from_spec(spec)
    spec.loader.exec_module(fixture)
    fixture.__doc__ = __doc__
    fixture.STAGE = STAGE.name
    fixture.OUT = ROOT / 'analysis' / STAGE.name
    fixture.IMAGES['dfs-guard-1'] = ROOT / 'tftp' / STAGE.name / 'dfs-guard-1'
    fixture.main()


if __name__ == '__main__':
    main()
