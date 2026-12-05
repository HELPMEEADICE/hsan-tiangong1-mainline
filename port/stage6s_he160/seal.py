"""Create or verify the three Stage 6s SHA-256 manifests."""

from pathlib import Path
import sys


sys.dont_write_bytecode = True
STAGE = Path(__file__).resolve().parent
sys.path.insert(0, str(STAGE.parent / 'stage6r_he160/audit'))
import seal as inherited_seal


if __name__ == '__main__':
    inherited_seal.STAGE = STAGE.name
    inherited_seal.__doc__ = __doc__
    inherited_seal.main()
