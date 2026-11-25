"""Generate a cross-language fixture and run the C++ core test binary."""
import subprocess
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / 'app'))
import blocklist_format

names = {'example.com', 'ads.example.net', 'blocked.safe.example.com'} | {f'host{i:03}.test.com' for i in range(140)}
with tempfile.TemporaryDirectory() as directory:
    fixture = Path(directory) / 'list.bin'
    fixture.write_bytes(blocklist_format.encode_with_allowlist(names, {'safe.example.com'}))
    subprocess.run([sys.argv[1], str(fixture)], check=True)
