from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from nsigii_ltf import inspect_file, verify_file, wrap_file

sample = Path(__file__).with_name("sample.txt")
artifact = wrap_file(sample)
print(inspect_file(artifact).to_dict())
print(verify_file(artifact).to_dict())
