#!/usr/bin/env python3
"""revert_android.py v0.1 - L4_RESET_COMMAND for VM 101: roll the Android VM (VM 113, BlissOS)
back to its clean snapshot through the Proxmox API, then wait until it runs again.

  ~/lab-venv/bin/python ~/lab/revert_android.py            # rollback (used by run_sample.py)
  ~/lab-venv/bin/python ~/lab/revert_android.py --check    # only test cert pin + token + snapshot

Config: ~/lab/revert_android.json (mode 600, refused otherwise), or the path in REVERT_CONFIG:
  {"host": "100.107.28.55", "port": 8006, "node": "arya", "vmid": 113, "snapshot": "clean",
   "token_id": "user@pve!l4revert", "token_secret": "<uuid>", "cert_sha256": "AB:CD:..."}

Safety:
  * The server certificate is pinned (SHA-256 of the DER certificate, as shown in Proxmox
    Node > System > Certificates). The token is sent only after the pin matched.
  * The token should be privilege-separated with rights on /vms/<vmid> only.
  * The secret is never printed. Exit 0 = rolled back and running; anything else = failure,
    which makes run_sample.py set ~/lab/.sandbox_dirty.
Output: one JSON line on stdout.
"""
import argparse
import hashlib
import http.client
import json
import os
import re
import ssl
import stat
import sys
import time
import urllib.parse

VERSION = '0.1'
DEFAULT_CONFIG = os.path.join(os.path.expanduser('~'), 'lab', 'revert_android.json')
NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}')
TOKEN_ID_RE = re.compile(r'[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+![A-Za-z0-9_.-]+')
SECRET_RE = re.compile(r'[A-Za-z0-9-]{8,128}')
HOST_RE = re.compile(r'[A-Za-z0-9.-]{1,253}')
FINGERPRINT_RE = re.compile(r'[0-9A-Fa-f]{2}(:?[0-9A-Fa-f]{2}){31}')
# run_sample.py gives the reset command 300 s; finish (or fail) well before that.
TASK_DEADLINE_S = 240
RUNNING_DEADLINE_S = 40
POLL_S = 2


class RevertError(Exception):
    pass


def normalize_fingerprint(value):
    return value.replace(':', '').lower()


def load_config(path):
    try:
        st = os.stat(path)
    except OSError as exc:
        raise RevertError('config not found: %s' % exc.__class__.__name__)
    if os.name == 'posix' and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise RevertError('config must be chmod 600 (it holds the API token)')
    try:
        with open(path, encoding='utf-8') as fh:
            cfg = json.load(fh)
    except (OSError, ValueError) as exc:
        raise RevertError('config unreadable: %s' % exc.__class__.__name__)
    if not isinstance(cfg, dict):
        raise RevertError('config must be a JSON object')
    checks = (('host', HOST_RE), ('node', NAME_RE), ('snapshot', NAME_RE),
              ('token_id', TOKEN_ID_RE), ('token_secret', SECRET_RE), ('cert_sha256', FINGERPRINT_RE))
    for key, rx in checks:
        if not isinstance(cfg.get(key), str) or not rx.fullmatch(cfg[key]):
            raise RevertError('config field invalid or missing: %s' % key)
    port, vmid = cfg.get('port', 8006), cfg.get('vmid')
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise RevertError('config field invalid: port')
    if not isinstance(vmid, int) or not 100 <= vmid <= 999999999:
        raise RevertError('config field invalid: vmid')
    cfg['port'] = port
    return cfg


class Api:
    """Tiny Proxmox API client: pinned certificate, API token, JSON 'data' unwrapped."""

    def __init__(self, cfg, connect=None):
        self.cfg = cfg
        self.connect = connect or self._connect

    def _connect(self):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE        # trust comes from the pin below, not from a CA
        conn = http.client.HTTPSConnection(self.cfg['host'], self.cfg['port'], timeout=15, context=ctx)
        conn.connect()
        der = conn.sock.getpeercert(binary_form=True)
        if hashlib.sha256(der).hexdigest() != normalize_fingerprint(self.cfg['cert_sha256']):
            conn.close()
            raise RevertError('server certificate does not match cert_sha256 (token not sent)')
        return conn

    def call(self, method, path, params=None):
        conn = self.connect()
        try:
            body = urllib.parse.urlencode(params) if params else None
            headers = {'Authorization': 'PVEAPIToken=%s=%s' % (self.cfg['token_id'], self.cfg['token_secret'])}
            if body is not None:
                headers['Content-Type'] = 'application/x-www-form-urlencoded'
            conn.request(method, '/api2/json' + path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(1 << 20)
        finally:
            conn.close()
        if resp.status != 200:
            raise RevertError('%s %s -> HTTP %d' % (method, path.split('?')[0], resp.status))
        try:
            return json.loads(raw.decode('utf-8', 'replace')).get('data')
        except ValueError:
            raise RevertError('%s %s -> not JSON' % (method, path))


def vm_path(cfg, suffix=''):
    return '/nodes/%s/qemu/%d%s' % (cfg['node'], cfg['vmid'], suffix)


def check(api, cfg):
    snaps = api.call('GET', vm_path(cfg, '/snapshot')) or []
    names = [s.get('name') for s in snaps if isinstance(s, dict)]
    if cfg['snapshot'] not in names:
        raise RevertError('snapshot %r not found on VM %d' % (cfg['snapshot'], cfg['vmid']))
    snap = next(s for s in snaps if isinstance(s, dict) and s.get('name') == cfg['snapshot'])
    status = api.call('GET', vm_path(cfg, '/status/current')) or {}
    return {'snapshot': cfg['snapshot'], 'snapshot_has_ram': bool(snap.get('vmstate')),
            'vm_status': status.get('status'), 'vm_lock': status.get('lock')}


def wait_task(api, cfg, upid, deadline, sleep=time.sleep, clock=time.monotonic):
    path = '/nodes/%s/tasks/%s/status' % (cfg['node'], urllib.parse.quote(upid, safe=''))
    while True:
        st = api.call('GET', path) or {}
        if st.get('status') == 'stopped':
            if st.get('exitstatus') != 'OK':
                raise RevertError('rollback task ended: %s' % str(st.get('exitstatus'))[:120])
            return
        if clock() > deadline:
            raise RevertError('rollback task still running after %d s' % TASK_DEADLINE_S)
        sleep(POLL_S)


def wait_running(api, cfg, deadline, sleep=time.sleep, clock=time.monotonic):
    while True:
        st = api.call('GET', vm_path(cfg, '/status/current')) or {}
        if st.get('status') == 'running' and not st.get('lock'):
            return
        if clock() > deadline:
            raise RevertError('VM not running after rollback (status=%s lock=%s)'
                              % (st.get('status'), st.get('lock')))
        sleep(POLL_S)


def rollback(api, cfg, sleep=time.sleep, clock=time.monotonic):
    started = clock()
    upid = api.call('POST', vm_path(cfg, '/snapshot/%s/rollback' % cfg['snapshot']), {'start': 1})
    if not isinstance(upid, str) or not upid.startswith('UPID:'):
        raise RevertError('rollback did not return a task id')
    wait_task(api, cfg, upid, started + TASK_DEADLINE_S, sleep, clock)
    wait_running(api, cfg, clock() + RUNNING_DEADLINE_S, sleep, clock)
    return {'seconds': round(clock() - started, 1)}


def main(argv=None, api_factory=Api):
    ap = argparse.ArgumentParser(description='Roll the Android sandbox VM back to its clean snapshot.')
    ap.add_argument('--check', action='store_true', help='verify pin/token/snapshot, do not roll back')
    ap.add_argument('--config', default=os.environ.get('REVERT_CONFIG', DEFAULT_CONFIG))
    a = ap.parse_args(argv)
    out = {'revert_version': VERSION, 'mode': 'check' if a.check else 'rollback'}
    try:
        cfg = load_config(a.config)
        out.update(vmid=cfg['vmid'], snapshot=cfg['snapshot'])
        api = api_factory(cfg)
        out.update(check(api, cfg) if a.check else rollback(api, cfg))
        out['status'] = 'ok'
        code = 0
    except RevertError as exc:
        out.update(status='failed', reason=str(exc))
        code = 2
    except (OSError, http.client.HTTPException) as exc:
        out.update(status='failed', reason='network: %s' % exc.__class__.__name__)
        code = 3
    print(json.dumps(out, ensure_ascii=False))
    return code


if __name__ == '__main__':
    sys.exit(main())
