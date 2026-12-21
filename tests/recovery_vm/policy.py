"""Compare client-visible state and accounting history across a clean restore."""
import json
import sqlite3
import sys
import time
from pathlib import Path

HUB = Path('/opt/antizapret-awg')
PHONE = Path('/root/ext')
sys.path.insert(0, str(HUB))
import az_clients
import az_paths

STATE = Path('/var/lib/az-hub/state')


def request(action, *args):
    return az_clients.request(Path('/'), action, *args)


def apply(action, *args):
    plan = request(action, *args)
    request(action, *args, plan['confirm'])


def setup():
    cards = request('list')['clients']
    client, = [c['id'] for c in cards if c['name'] == 'labxt']
    # Stock WireGuard creates two independent cards with the same client name.
    for card in cards:
        if card['name'] in ('labthree', 'labawg', 'labwg', 'labovpn'):
            apply('merge', client, card['id'])
    apply('access', client, '7')
    apply('budget', client, '1')
    # Avoid a legitimate month rollover between recording the ledger and restoring it.
    from az_quota import bounds
    if bounds('month', time.time())[1] > time.time() + 7200:
        apply('budget', client, 'period-month')
    apply('speed', client, '8/4')
    apply('budget', client, 'slow-2')
    (PHONE / 'id').write_text(client)
    check_speed(client)


def check_speed(client):
    # After a cold boot wait for the real queues, without manually triggering sync.
    deadline = time.monotonic() + 60
    while True:
        card = request('show', client)
        expected = dict(down=8, up=4)
        assert card['budget']['throttle'] == 2 and not card['budget']['slowed']
        assert card['normal_speed'] == expected
        if not card.get('speed_warning') and card.get('speed') == expected:
            return card
        if time.monotonic() >= deadline:
            raise AssertionError('The restored speed policy is not active')
        time.sleep(2)


def snapshot():
    card = check_speed((PHONE / 'id').read_text())
    profiles = sorted(p['ref'] for p in card['profiles'])
    sources = sorted(p['source'] for p in card['profiles'])
    assert sources == ['awg2/vpn', 'awg3/vpn', 'openvpn', 'vless', 'wg/antizapret', 'wg/vpn'], sources
    vless = json.loads(Path('/etc/antizapret-vless/state.json').read_bytes())['users']['labxt']
    traffic = {ref: [s.get('up', 0), s.get('down', 0)] for ref, s in card['traffic'].items()}
    # Persist the actual daily rows so a UTC date change between VMs is harmless.
    with sqlite3.connect(f'file:{STATE}/stats.db?mode=ro', uri=True) as db:
        assert db.execute('pragma integrity_check').fetchall() == [('ok',)]
        daily = {t: sorted(list(row) for row in db.execute('SELECT * FROM ' + t))
                 for t in ('daily', 'vless_daily')}
    return dict(profiles=profiles, speed=card['speed'], access=card['access'], budget=card['budget'],
                traffic=traffic, daily=daily, awg_expiry=(STATE/'expiry.tsv').read_text(),
                vless={k: vless[k] for k in ('az', 'vpn', 'expires')},
                personal={k: vless['quota'][k] for k in ('up', 'down', 'limit')})


def main(stage):
    assert az_paths.data(HUB) == STATE
    stale = [p.name for p in HUB.iterdir() if az_paths.managed(p.name) or p.name.startswith('.before-restore-')]
    assert not stale, ('Mutable files in the application directory', stale)
    if stage == 'setup':
        settings = STATE / 'install-state.env'
        assert settings.is_file() and not settings.is_symlink() and settings.stat().st_size > 0
        assert settings.stat().st_mode & 0o777 == 0o600
        setup()
        return
    data = snapshot()
    path = PHONE / 'reference.json'
    if stage == 'record':
        assert data['budget']['limit'] == 1024**3 and data['budget']['used'] > 0
        assert data['personal']['limit'] == 2 * 1024**3
        assert data['access']['until'] and data['vless']['expires']
        assert all(name in data['awg_expiry'] for name in ('labthree', 'labawg'))
        assert sum(sum(row) > 0 for row in data['traffic'].values()) >= 5
        path.write_text(json.dumps(data))
    elif stage == 'compare':
        before = json.loads(path.read_bytes())
        assert data == before, [key for key in before if before[key] != data[key]]
    elif stage == 'growth':
        before = json.loads(path.read_bytes())
        for key in ('profiles', 'speed', 'access', 'vless', 'awg_expiry'):
            assert before[key] == data[key], key
        for budget in ('budget', 'personal'):
            assert data[budget]['limit'] == before[budget]['limit']
        for key in ('up', 'down'):
            assert data['personal'][key] >= before['personal'][key]
        deltas = [sum(row) - sum(before['traffic'][ref]) for ref, row in data['traffic'].items()]
        assert min(deltas) >= 0 and sum(d > 0 for d in deltas) >= 5, 'Traffic did not grow on all exercised protocols'
        assert sum(deltas) == data['budget']['used'] - before['budget']['used'], 'Quota debit differs from traffic'
    else:
        raise ValueError(stage)
    print(stage, 'traffic', sum(map(sum, data['traffic'].values())), 'quota used', data['budget']['used'])


if __name__ == '__main__':
    main(sys.argv[1])
