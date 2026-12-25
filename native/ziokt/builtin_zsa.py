"""The source-distributed Ziokt Site Application."""
from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

APP_ID = 'cent'
VERSION = '1.2.3'


def source_root():
    from .gateway import ASSETS
    return ASSETS.parent / 'builtin_zsa' / APP_ID


def catalog():
    if not (source_root() / 'server.py').is_file():
        return []
    return [{'app_id': APP_ID, 'version': VERSION, 'entrypoint': 'server.py',
             'health_path': '/api/health', 'auto_deployed': False}]


def artifact(app_id, version):
    if not catalog() or (app_id, version) != (APP_ID, VERSION):
        raise ValueError('unknown bundled ZSA or version')
    source = source_root()
    output = BytesIO()
    with ZipFile(output, 'w', ZIP_DEFLATED) as archive:
        for path in sorted(source.rglob('*')):
            name = path.relative_to(source)
            if not path.is_file() or path.is_symlink() or '__pycache__' in name.parts:
                continue
            if name.parts[0] == 'public' or (len(name.parts) == 1 and path.suffix in ('.py', '.md')):
                entry = ZipInfo(f'cent/{name.as_posix()}', (1980, 1, 1, 0, 0, 0))
                entry.external_attr = 0o100644 << 16
                archive.writestr(entry, path.read_bytes(), compress_type=ZIP_DEFLATED)
    return output.getvalue()
