r"""Phuong an B (chot 24/11): laptop tu khoi phuc sandbox sau moi mau la.

Chi bo ket noi tren laptop (container web) noi chuyen voi Proxmox; VM 101 van KHONG co
token va khong toi duoc Proxmox. Mot vong khoi phuc:

  1. Rollback VM 113 ve snapshot sach qua API Proxmox (sandbox/vm101/revert_android.py:
     ghim chung chi, token chi co quyen tren /vms/113), cho VM chay lai.
  2. Goi `layer4_gate verify-reset` qua SSH (cung khoa bi khoa vao cong) cho toi khi cong tra
     "verified". Cong van la noi DUY NHAT quyet dinh sandbox sach (goi con sot, tep moc, egress).
     "failed"/"sandbox_dirty" -> dung ngay, can nguoi xu ly; khong bao gio xoa co ban.

Bat bang bien moi truong:
    LAYER4_AUTO_RESET=1
    LAYER4_PROXMOX_CONFIG=/run/layer4_ssh/proxmox.json   (mac dinh; chmod 600, dinh dang
                                                          nhu revert_android.json)
"""
import http.client
import importlib.util
import os
import time
from pathlib import Path

DEFAULT_CONFIG = '/run/layer4_ssh/proxmox.json'
# rollback (revert_android: task 240 s + cho chay 40 s) + cho Android on dinh
ROLLBACK_S = 300
SETTLE_S = 10
# moi lan verify-reset: cong cho khoa + VERIFY_TIMEOUT_S (420 s) cua cong
VERIFY_SSH_S = 480
VERIFY_RETRY_S = 10
MAX_VERIFY_TRIES = 6
# han chot cua CA vong (budget_s cua bo ket noi cong them, toi da 2 vong moi luot)
RESET_BUDGET_S = ROLLBACK_S + SETTLE_S + VERIFY_SSH_S
# Cong tra cac trang thai nay khi chua do duoc (thiet bi chua len, ban, egress chua chac) -> thu lai.
RETRY_STATUSES = ('retry', 'device_unavailable', 'busy_timeout', 'runner_timeout')

_REVERT = None


def revert_module():
    """Nap sandbox/vm101/revert_android.py (dung chung, khong chep lai ma API Proxmox)."""
    global _REVERT
    if _REVERT is None:
        path = Path(__file__).resolve().parents[1] / 'sandbox' / 'vm101' / 'revert_android.py'
        spec = importlib.util.spec_from_file_location('aw_revert_android', path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _REVERT = mod
    return _REVERT


def enabled(environ=None):
    environ = os.environ if environ is None else environ
    return str(environ.get('LAYER4_AUTO_RESET', '')).strip() == '1'


def load_config(environ=None):
    """Doc cau hinh Proxmox; ValueError (khong lo token) neu thieu/sai/quyen rong."""
    environ = os.environ if environ is None else environ
    R = revert_module()
    try:
        return R.load_config(environ.get('LAYER4_PROXMOX_CONFIG') or DEFAULT_CONFIG)
    except R.RevertError as exc:
        raise ValueError('cau hinh Proxmox: %s' % exc)


def auto_reset(cfg, verify, api_factory=None, sleep=time.sleep, clock=time.monotonic):
    """Rollback + verify-reset. verify(timeout) -> dict tra loi cua cong (hoac None neu loi SSH).

    Tra dict {'status': 'verified' | 'rollback_failed' | 'verify_failed' | 'verify_timeout', ...};
    khong bao gio chua token.
    """
    R = revert_module()
    started = clock()
    deadline = started + RESET_BUDGET_S
    out = {'vmid': cfg['vmid'], 'snapshot': cfg['snapshot'], 'tries': 0}
    try:
        api = (api_factory or R.Api)(cfg)
        out['rollback_s'] = R.rollback(api, cfg, sleep, clock)['seconds']
    except R.RevertError as exc:
        return dict(out, status='rollback_failed', reason=str(exc)[:200])
    except (OSError, http.client.HTTPException) as exc:
        return dict(out, status='rollback_failed', reason='network: %s' % exc.__class__.__name__)
    sleep(SETTLE_S)
    last = None
    while out['tries'] < MAX_VERIFY_TRIES:
        remaining = deadline - clock()
        if remaining < 30:
            break
        out['tries'] += 1
        reply = verify(min(VERIFY_SSH_S, remaining))
        status = reply.get('status') if isinstance(reply, dict) else None
        if isinstance(reply, dict):
            last = {'gate_status': str(status)[:40], 'reason': str(reply.get('note'))[:200]}
        else:
            last = {'gate_status': None, 'reason': 'ssh error / reply not JSON'}
        if status == 'verified':
            return dict(out, status='verified', seconds=round(clock() - started, 1))
        if status is not None and status not in RETRY_STATUSES:
            # failed / sandbox_dirty / error / bad_request: dung, cong da danh dau ban neu can
            return dict(out, **last, status='verify_failed')
        sleep(VERIFY_RETRY_S)
    return dict(out, **(last or {}), status='verify_timeout', seconds=round(clock() - started, 1))
