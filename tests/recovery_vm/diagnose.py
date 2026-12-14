"""Print installation errors from the disposable guest without dumping generated credentials."""
from pathlib import Path
import json
import re

files = sorted(Path('/root').glob('*.log'), key=lambda p: p.stat().st_mtime, reverse=True)
for file in files[:4]:
    lines = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', file.read_text(errors='replace')).splitlines()
    errors = []
    for line in lines:
        failure = re.search(r'Error at line (\d+):.*\(exit code (\d+)\)', line)
        if failure:
            errors.append(f'upstream setup.sh:{failure[1]}, exit {failure[2]}')
            continue
        if re.search(r'^(Error:|E: |fatal:|error:|curl:|gpg:|Восстановление остановлено|Установка базы остановлена)|'
                     r'Failed to fetch|No space left|не пройдена|не удалось|Нужна перезагрузка', line, re.I):
            line = re.sub(r'\S+://\S+|[\w/+.=-]{24,}', '<redacted>', line)
            errors.append(line[:240])
    if errors:
        print(file.name, *errors[-5:], sep='\n')

# Distinguish an absent redirect from a throughput failure without logging
# client references, credentials, addresses or the contents of the VLESS state.
for path in Path('/run/az-hub/speed/owned').glob('*.json'):
    try:
        state = json.loads(path.read_bytes())
        selectors = sum(row[0] == 'azvl-host' for row in state['selectors'])
        rules = sum(rule['dev'] == 'azvl-host' for rule in state['rules'])
        print('VLESS speed selectors', selectors, 'rules', rules,
              'partial', bool(state.get('partial')),
              'pending', Path('/etc/antizapret-vless/pending.json').exists())
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError):
        print('Speed queue state unavailable')
