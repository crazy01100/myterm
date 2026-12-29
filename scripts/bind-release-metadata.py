#!/usr/bin/env python3
"""Bind public release metadata before the final feed signing step."""
import argparse
import importlib.util
import json
import plistlib
import re
import stat
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
spec=importlib.util.spec_from_file_location('inventory',Path(__file__).with_name('dependency-inventory.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
SP='http://www.andymatuschak.org/xml-namespaces/sparkle'
MT='urn:myterm:release:v1'
ET.register_namespace('sparkle',SP);ET.register_namespace('myterm',MT)


def one(parent, name):
    nodes = parent.findall(name)
    if len(nodes) != 1:
        raise ValueError('Expected exactly one ' + name)
    return nodes[0]


def verify_arm64_archive(path, version, build):
    # Read only the two fixed members of the locally staged ZIP. Never launch it.
    with zipfile.ZipFile(path) as archive:
        def member(name, limit):
            matches = [i for i in archive.infolist() if i.filename == 'MyTerm.app/Contents/' + name]
            if len(matches) != 1:
                raise ValueError('Missing or duplicate archive member ' + name)
            entry = matches[0]
            if not stat.S_ISREG(entry.external_attr >> 16) or not 0 < entry.file_size <= limit:
                raise ValueError('Invalid archive member ' + name)
            return archive.read(entry)

        info = plistlib.loads(member('Info.plist', 1 << 20))
        expected = {'CFBundleIdentifier': 'tw.local.MySSHClient', 'CFBundleExecutable': 'MySSHClient',
                    'CFBundleShortVersionString': version, 'CFBundleVersion': build,
                    'LSMinimumSystemVersion': '27.0'}
        if any(info.get(key) != value for key, value in expected.items()):
            raise ValueError('Unexpected archive identity')
        with tempfile.NamedTemporaryFile() as binary:
            binary.write(member('MacOS/MySSHClient', 128 << 20))
            binary.flush()
            arch = subprocess.check_output(['/usr/bin/lipo', '-archs', binary.name], text=True, timeout=30)
            if arch.strip() != 'arm64':
                raise ValueError('Unexpected archive architecture')


def bind_hardware(item, args):
    key = f'{{{SP}}}hardwareRequirements'
    hardware = item.findall(key)
    if hardware and (len(hardware) != 1 or hardware[0].text != 'arm64' or len(hardware[0])):
        raise ValueError('Invalid or duplicate hardwareRequirements')
    if int(args.version.split('.')[0]) < 2:
        if not hardware:
            raise ValueError('Missing legacy hardwareRequirements')
        return

    # Sparkle 2.11.1 omits this field for macOS 27+. Our signed feeds require it.
    build = one(item, f'{{{SP}}}version').text
    if (not re.fullmatch(r'[1-9][0-9]*', build or '') or
            one(item, f'{{{SP}}}shortVersionString').text != args.version or
            one(item, f'{{{SP}}}minimumSystemVersion').text != '27.0'):
        raise ValueError('Unexpected feed identity')
    name = f'MyTerm-{args.version}-build-{build}-arm64.zip'
    path = args.feed.with_name(name)
    enclosure = one(item, 'enclosure')
    if (path.is_symlink() or not path.is_file() or
            enclosure.get('url') != args.base_url.rstrip('/') + '/downloads/' + name or
            enclosure.get('length') != str(path.stat().st_size)):
        raise ValueError('Missing or mismatched release archive')
    verify_arm64_archive(path, args.version, build)
    if not hardware:
        ET.SubElement(item, key).text = 'arm64'


p=argparse.ArgumentParser();p.add_argument('--feed',type=Path,required=True);p.add_argument('--notes',type=Path,required=True)
p.add_argument('--signature',required=True);p.add_argument('--base-url',required=True);p.add_argument('--version',required=True);p.add_argument('--commit',required=True)
a=p.parse_args();tree=ET.parse(a.feed);item=one(one(tree.getroot(),'channel'),'item')
bind_hardware(item, a)
for name in [f'{{{SP}}}releaseNotesLink',f'{{{MT}}}sourceCommit',f'{{{MT}}}dependencies']:
 for old in item.findall(name):item.remove(old)
# 2.10 reads sparkle:length; retain the legacy attribute for older updaters.
notes_size=str(a.notes.stat().st_size)
notes=ET.SubElement(item,f'{{{SP}}}releaseNotesLink',{'length':notes_size,f'{{{SP}}}length':notes_size,f'{{{SP}}}edSignature':a.signature})
notes.text=a.base_url.rstrip('/')+f'/releases/{a.version}.html'
ET.SubElement(item,f'{{{MT}}}sourceCommit').text=a.commit
ET.SubElement(item,f'{{{MT}}}dependencies').text=json.dumps(module.inventory(),sort_keys=True)
tree.write(a.feed,encoding='utf-8',xml_declaration=True)
