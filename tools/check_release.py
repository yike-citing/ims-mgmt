"""Verify archive structure without extracting anything. Run from the corresponding source tree."""
import argparse
import re
import stat
import tarfile
from pathlib import Path, PurePosixPath
import zipfile

ROOT = Path(__file__).resolve().parent.parent
SOURCE = {'README.md','SECURITY.md','LICENSE','MANIFEST.in','setup.py','setup.cfg','pyproject.toml'}
SOURCE.add('tools/check_release.py')
for folder,pattern in [('src/ims_mgmt','*.py'),('tests','*.py')]:
    SOURCE.update(p.relative_to(ROOT).as_posix() for p in (ROOT/folder).rglob(pattern))
META = {'PKG-INFO','SOURCES.txt','dependency_links.txt','entry_points.txt','requires.txt','top_level.txt'}


def verify(file):
    wheel = file.name.endswith('.whl');payload=set();seen=set()
    with (zipfile.ZipFile(file) if wheel else tarfile.open(file,'r:gz')) as archive:
        for item in (archive.infolist() if wheel else archive):
            name = item.filename if wheel else item.name
            path=PurePosixPath(name)
            if not path.parts or path.is_absolute() or '..' in path.parts or '\\' in name or ':' in name:
                raise ValueError('unsafe archive path')
            if name in seen:raise ValueError('duplicate entry')
            seen.add(name)
            if wheel and stat.S_ISLNK(item.external_attr>>16):raise ValueError('link in wheel')
            if item.is_dir() if wheel else item.isdir():continue
            if not wheel and not item.isfile():raise ValueError('link or special entry in sdist')
            if wheel:
                if re.fullmatch(r'ims_mgmt-[\w.]+\.dist-info/(?:METADATA|WHEEL|RECORD|top_level.txt|LICENSE|licenses/LICENSE)',name):continue
                key='src/'+name
            else:
                if not re.fullmatch(r'ims[-_]mgmt-[0-9.]+',path.parts[0]):raise ValueError('unexpected sdist root')
                key='/'.join(path.parts[1:]);meta=key.removeprefix('src/ims_mgmt.egg-info/')
                if key=='PKG-INFO' or (meta!=key and meta in META):continue
            if key not in SOURCE:raise ValueError('unexpected release member: '+key)
            payload.add(key)
            if key.endswith(('.py','.c','.md','.example','.service')):
                data=archive.read(item) if wheel else archive.extractfile(item).read()
                if data.replace(b'\r\n',b'\n')!=(ROOT/key).read_bytes().replace(b'\r\n',b'\n'):
                    raise ValueError('member differs from source: '+key)
    required={p for p in SOURCE if p.startswith('src/ims_mgmt/')} if wheel else SOURCE
    if not required<=payload:raise ValueError('incomplete archive')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('files',nargs='+',type=Path)
    for file in parser.parse_args().files:verify(file);print('verified',file.name)
