"""Build the 1.3.4 Windows release and a separate source snapshot. Python 3.9+."""
import argparse
import hashlib
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
NAME = 'qBitKeep-1.3.4'
APP = ('qBitKeep.ps1', 'desktop/qBitKeep.cs', 'desktop/qBitKeep.ico', 'Setup.cmd')
DOCS = (
    'README.md', 'LICENSE', 'SECURITY.md', 'AUDIT.md', 'CHANGELOG.md',
    'CONTRIBUTING.md', 'docs/guide.md', 'docs/compatibility.md', 'docs/backups.md', 'docs/qbitkeep.svg',
    'docs/screenshots/port-file.png', 'docs/screenshots/sync.png', 'docs/screenshots/backups.png',
    'docs/screenshots/security.png', 'docs/screenshots/whitelist.png', 'docs/screenshots/health.png',
    'docs/screenshots/providers.png', 'docs/screenshots/appearance.png',
)
TESTS = (
    'tests/Measure-Idle.ps1', 'tests/Test-Appearance.ps1', 'tests/Test-Automatic.ps1', 'tests/Test-Backup.ps1',
    'tests/Test-Interrupted.ps1', 'tests/Test-Health.ps1', 'tests/Test-Providers.ps1', 'tests/Test-Recovery.ps1',
    'tests/Test-Safety.ps1', 'tests/Test-Settings.ps1', 'tests/Test-TrayActions.ps1',
    'tests/Test-Windows.ps1', 'tests/Test-WindowsFlow.ps1', 'tests/test_http.py',
)
SOURCE_ONLY = (
    '.gitattributes', '.gitignore', 'tools/package.py',
    '.github/workflows/windows.yml', '.github/workflows/checks.yml',
    '.github/ISSUE_TEMPLATE/bug.yml', '.github/ISSUE_TEMPLATE/feature.yml',
    '.github/ISSUE_TEMPLATE/config.yml', '.github/pull_request_template.md',
    '.github/social-preview.png',
)


def read_input(name):
    path = ROOT / name
    if path.resolve(strict=True) != path or not path.is_file():
        raise ValueError(f'Expected a regular file at {name}')
    data = path.read_bytes()
    if path.suffix in ('.png', '.ico'):
        return data
    # Keep digests independent of the checkout's Git autocrlf configuration.
    data = data.replace(b'\r\n', b'\n')
    return data.replace(b'\n', b'\r\n') if path.suffix in ('.ps1', '.cmd') else data


def digest(data):
    return hashlib.sha256(data).hexdigest()


BUNDLED = ('NetworkPulse.cs', 'Tray.cs', 'Storage.cs', 'Tray.xaml', 'Menu.xaml')


def assemble():
    """Keep the installed script standalone. Read only allowlisted source fragments."""
    script = read_input(APP[0]).decode('utf-8').replace('\r\n', '\n')
    for name in BUNDLED:
        marker = '# bundle: ' + name + '\n'
        if script.count(marker) != 1:
            raise ValueError('Expected one bundle marker for ' + name)
        opening = script.index(marker) + len(marker)
        start = script.index('\n', opening) + 1
        if script[opening:start].strip() not in ("return @'", "Add-Type -TypeDefinition @'"):
            raise ValueError('Unexpected here-string for ' + name)
        end = script.index("\n'@\n", start) + 1
        text = read_input('src/' + name).decode('utf-8')
        if not text.endswith('\n') or any(line.startswith("'@") for line in text.splitlines()):
            raise ValueError('Invalid here-string content in ' + name)
        script = script[:start] + text + script[end:]
    return script.replace('\n', '\r\n').encode('utf-8')


def sync():
    # Updating executable checksums requires a separate human review.
    (ROOT / APP[0]).write_bytes(assemble())
    print('Review the assembled script, then update its SHA-256 in Setup.cmd, README.md and docs/guide.md and the Setup.cmd hash in the guide.')
    print(digest(read_input(APP[0])).upper(), APP[0])


def verify():
    if read_input(APP[0]) != assemble():
        raise ValueError('Embedded C# or XAML differs from src/. Run python tools/package.py --sync and review the diff.')
    print('Embedded C# and XAML match src/.')


def archive(folder, name, files):
    path = folder / (name + '.zip')
    with ZipFile(path, 'x') as output:
        for filename, data in sorted(files.items()):
            # Fixed metadata excludes local paths, times and commit identifiers.
            entry = ZipInfo(name + '/' + filename)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            output.writestr(entry, data, compress_type=ZIP_DEFLATED, compresslevel=9)
    with ZipFile(path) as check:
        if check.testzip() or len(check.namelist()) != len(files):
            raise ValueError(f'Bad archive {path.name}')
        for filename, data in files.items():
            if check.read(name + '/' + filename) != data:
                raise ValueError(f'Failed readback for {filename}')
    print(digest(path.read_bytes()), path.name)
    return path


def validate_files():
    verify()
    files = {name: read_input(name) for name in APP + DOCS + TESTS}
    for name in APP[:3]:
        expected = digest(files[name]).upper().encode('ascii')
        targets = ('README.md', 'docs/guide.md', 'Setup.cmd') if name == APP[0] else (APP[0],)
        if any(expected not in files[doc] for doc in targets):
            raise ValueError(f'Review the published or embedded hash for {name}')
    if b'Copyright (c) 2026 omv421' not in files['LICENSE']:
        raise ValueError('Missing upstream copyright notice')
    if digest(files['Setup.cmd']).upper().encode('ascii') not in files['docs/guide.md']:
        raise ValueError('Review the published hash for Setup.cmd')
    print('Published and embedded hashes match.')
    return files


def build(folder):
    files = validate_files()
    source = {name: read_input(name) for name in SOURCE_ONLY + tuple('src/' + n for n in BUNDLED)}
    folder.mkdir(parents=True, exist_ok=True)
    release = archive(folder, NAME, files)
    snapshot = archive(folder, NAME + '-Source', {**files, **source})
    with (folder / 'SHA256SUMS.txt').open('x', encoding='ascii', newline='\n') as sums:
        for asset in (release, snapshot):
            sums.write(f'{digest(asset.read_bytes())}  {asset.name}\n')
        for name in APP:
            sums.write(f'{digest(files[name])}  {NAME}/{name}\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path, nargs='?', default=ROOT / 'dist')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--sync', action='store_true', help='Rebuild embedded C# and XAML from src/')
    mode.add_argument('--check', action='store_true', help='Check embedded code without writing an archive')
    args = parser.parse_args()
    if args.sync:
        sync()
    elif args.check:
        validate_files()
    else:
        build(args.output)
