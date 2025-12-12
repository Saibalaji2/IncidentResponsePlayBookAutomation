# server/services/analyzer.py
import hashlib
from pathlib import Path

try:
    import pefile
    HAS_PE = True
except Exception:
    HAS_PE = False

try:
    import yara
    HAS_YARA = True
except Exception:
    HAS_YARA = False

def compute_hashes_of_bytes(data: bytes):
    return {
        'md5': hashlib.md5(data).hexdigest(),
        'sha1': hashlib.sha1(data).hexdigest(),
        'sha256': hashlib.sha256(data).hexdigest()
    }

def analyze_file(path: str):
    p = Path(path)
    report = {'path': path, 'exists': p.exists(), 'hashes': {}, 'pe': {}, 'yara': []}
    if not p.exists():
        return report
    data = p.read_bytes()
    report['hashes'] = compute_hashes_of_bytes(data)
    if HAS_PE:
        try:
            pe = pefile.PE(str(p))
            imports = []
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    imports.append(entry.dll.decode(errors='ignore'))
            report['pe'] = {'imports': imports}
        except Exception:
            report['pe'] = {}
    if HAS_YARA:
        try:
            rules_dir = Path(__file__).parent.parent.parent / 'yara_rules'
            rules = None
            for f in rules_dir.glob('*.yar'):
                if rules is None:
                    rules = yara.compile(str(f))
                else:
                    rules = rules + yara.compile(str(f))
            if rules is not None:
                matches = rules.match(str(p))
                report['yara'] = [m.rule for m in matches]
        except Exception:
            report['yara'] = []
    return report
