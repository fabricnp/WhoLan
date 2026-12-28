"""Build or verify the bundled IEEE registry using Python's standard library."""
import argparse
import csv
import hashlib
import io
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import urllib.request
import zlib

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / 'offline/android/app/src/main/assets'
MIRROR = ('https://raw.githubusercontent.com/StewAlexander-com/maclookup.py/'
          '65f556005f63a22ae353e6f129440dbdb3c29c06/')
REGISTRIES = {
    'oui.csv': ('MA-L', 6, 39464, 'ca6af5c09df85cc5805922d1c6d40c6e4afc9c78126870a1078fcb772cce97bc'),
    'mam.csv': ('MA-M', 7, 6413, '21f6b585c122b6d91949e4ab148db7734b4b8f406543ae37c28ae5d6c271dcfc'),
    'oui36.csv': ('MA-S', 9, 7019, '2c945b33cf2b297a80db090581d935865f7dbaba58517e1e4a02c633ad78dae0'),
}
HEADER = ['Registry', 'Assignment', 'Organization Name', 'Organization Address']
GROUP_SIZE = 64


def inputs(directory: Path, fetch: bool) -> dict[str, str]:
    assignments: dict[str, set[str]] = {}
    for name, (registry, digits, expected, digest) in REGISTRIES.items():
        path = directory / name
        if fetch and not path.exists():
            with urllib.request.urlopen(MIRROR + name, timeout=60) as response:
                data = response.read(16 << 20)
        else:
            data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f'{name} does not match the pinned IEEE snapshot')
        if not path.exists():
            directory.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        rows = csv.reader(io.StringIO(data.decode('utf-8-sig'), newline=''), strict=True)
        if next(rows) != HEADER:
            raise ValueError(f'Unexpected header in {name}')
        count = 0
        for row in rows:
            count += 1
            if len(row) != 4 or row[0] != registry or not re.fullmatch('[0-9A-F]{%d}' % digits, row[1]):
                raise ValueError(f'{name} row {count} is malformed')
            owner = ' '.join(row[2].split())
            if not owner or '\0' in owner or len(owner.encode()) > 512:
                raise ValueError(f'{name} row {count} has an invalid owner')
            assignments.setdefault(row[1], set()).add(owner)
        if count != expected:
            raise ValueError(f'{name} has {count} rows, expected {expected}')
    return {k: ' / '.join(sorted(v)) for k, v in assignments.items()}


def key(prefix: str) -> int:
    # A leading 1 preserves length, even for prefixes with leading zeros.
    return int('1' + prefix, 16)


def build(path: Path, assignments: dict[str, str]) -> None:
    names = sorted(set(assignments.values()))
    ids = {name: i for i, name in enumerate(names)}
    db = sqlite3.connect(path)
    try:
        db.executescript('''
            PRAGMA page_size=8192;
            PRAGMA user_version=1;
            CREATE TABLE assignment(prefix INTEGER PRIMARY KEY, owner INTEGER NOT NULL);
            CREATE TABLE owners(id INTEGER PRIMARY KEY, names BLOB NOT NULL);
        ''')
        db.executemany('INSERT INTO assignment VALUES(?,?)',
                       sorted((key(k), ids[v]) for k, v in assignments.items()))
        # Independently compressed name blocks keep indexed random access cheap.
        for start in range(0, len(names), GROUP_SIZE):
            block = '\0'.join(names[start:start + GROUP_SIZE]).encode('utf-8')
            if len(block) > 32768:
                raise ValueError('Name block exceeds Android decoder limit')
            db.execute('INSERT INTO owners VALUES(?,?)', (start // GROUP_SIZE, zlib.compress(block, 9)))
        db.commit()
        db.execute('VACUUM')
    finally:
        db.close()


def verify(path: Path, assignments: dict[str, str]) -> None:
    db = sqlite3.connect(path.resolve().as_uri() + '?mode=ro&immutable=1', uri=True)
    try:
        if db.execute('PRAGMA integrity_check').fetchall() != [('ok',)] or db.execute('PRAGMA user_version').fetchone() != (1,):
            raise ValueError('Unexpected SQLite integrity or schema version')
        blocks = {i: zlib.decompress(b).decode().split('\0') for i, b in db.execute('SELECT * FROM owners')}
        rows = {i: blocks[o // GROUP_SIZE][o % GROUP_SIZE] for i, o in db.execute('SELECT * FROM assignment')}
        if rows != {key(k): v for k, v in assignments.items()}:
            raise ValueError('Registry contents did not round-trip')
        for prefix in assignments:
            mac = prefix.ljust(12, '0')
            candidates = [mac[:n] for n in (9, 7, 6)]
            expected = next(assignments[p] for p in candidates if p in assignments)
            (owner,) = db.execute('SELECT owner FROM assignment WHERE prefix IN (?,?,?) '
                                  'ORDER BY prefix DESC LIMIT 1', [key(p) for p in candidates]).fetchone()
            if blocks[owner // GROUP_SIZE][owner % GROUP_SIZE] != expected:
                raise ValueError(f'Longest prefix check failed for {prefix}')
    finally:
        db.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', type=Path, default=ROOT / '.qa')
    parser.add_argument('--output', type=Path, default=ASSETS / 'oui.db')
    parser.add_argument('--fetch', action='store_true', help='Download missing pinned CSVs on the build host')
    parser.add_argument('--check', action='store_true', help='Verify the existing asset without editing it')
    args = parser.parse_args()
    assignments = inputs(args.inputs, args.fetch)
    target = args.output
    if args.check:
        verify(target, assignments)
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=target.parent) as folder:
            pending = Path(folder) / 'pending.db'
            build(pending, assignments)
            verify(pending, assignments)
            os.replace(pending, target)
    data = target.read_bytes()
    print(f'{len(assignments):,} unique prefixes checked, {len(data):,} bytes, SHA-256 {hashlib.sha256(data).hexdigest()}')


if __name__ == '__main__':
    main()
