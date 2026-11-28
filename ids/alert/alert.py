from datetime import datetime, timezone
from config.path import LOGS_DIR
from config.path import CONFIG_DATA
import os
import json
import time
import threading
from contextlib import contextmanager
from contextvars import ContextVar

ALERT_COUNTER_FILE = CONFIG_DATA / "alert_counter.txt"
ALERT_FILE = LOGS_DIR / "alerts.json"

# Sau khi da canh bao 1 (dedup_key, src_ip), khong canh bao lai trong bao
# nhieu giay. Tranh "alert flooding": vi cac detector chay lai tren cung
# 1 cua so session (recent_sessions) MOI LAN co session moi dong, 1 cuoc
# tan cong keo dai vai chuc giay se sinh ra hang chuc alert trung lap neu
# khong co co che nay.
ALERT_COOLDOWN_SECONDS = 120

_alert_lock = threading.Lock()
_last_alert_time = {}  # (dedup_key, src_ip) : 1s -> timestamp lan canh bao gan nhat
_alert_output_override = ContextVar("ids_alert_output", default=None)
_cooldown_override = ContextVar("ids_alert_cooldown", default=None)


@contextmanager
def isolated_alert_output(path):

    output_token = _alert_output_override.set(path)
    cooldown_token = _cooldown_override.set({})
    try:
        yield
    finally:
        _cooldown_override.reset(cooldown_token)
        _alert_output_override.reset(output_token)


def _is_in_cooldown(dedup_key, src_ip):
    now = time.time()
    key = (dedup_key, src_ip) #(DoS,192.168.1.1) 

    with _alert_lock:
        cooldowns = _cooldown_override.get()
        table = cooldowns if cooldowns is not None else _last_alert_time
        last_time = table.get(key, 0)
        if now - last_time < ALERT_COOLDOWN_SECONDS:
            return True
        table[key] = now
        return False


def get_alert_id():
    with _alert_lock:
        counter = 0
        if os.path.exists(ALERT_COUNTER_FILE):
            with open(ALERT_COUNTER_FILE, "r", encoding="utf-8") as f:
                try:
                    content = f.read().strip()
                    if content:
                        counter = int(content)
                except ValueError:
                    counter = 0

        counter += 1

        with open(ALERT_COUNTER_FILE, "w", encoding="utf-8") as f:
            f.write(str(counter))

    return f"A{counter:03d}"


def save_alert_to_file(alert_data):
    output_path = _alert_output_override.get() or ALERT_FILE
    os.makedirs(os.path.dirname(os.fspath(output_path)), exist_ok=True)
    with _alert_lock:
        with open(output_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(alert_data, ensure_ascii=False) + "\n")
    return


def _make_and_save_alert(src_ip, attack_type, engine, severity, evidence, dedup_key=None):


    key = dedup_key or attack_type

    if _is_in_cooldown(key, src_ip):
        return None

    alert = {
        "alert_id": get_alert_id(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip": src_ip,
        "attack_type": attack_type,
        "engine": engine,
        "severity": severity,
        "evidence": evidence,
    }

    save_alert_to_file(alert)

    return alert


def alert_detect_brute_force(src_ip, evidence):
    return _make_and_save_alert(
        src_ip, "Web Attack - Brute Force", "behavior", "high", evidence,
        dedup_key="brute_force",
    )


def alert_detect_dos_connection(src_ip, evidence):
    return _make_and_save_alert(
        src_ip, "DoS", "behavior", "high", evidence,
        dedup_key="dos_connection",
    )


def alert_detect_ICMP_Flood(src_ip, evidence):
    return _make_and_save_alert(
        src_ip, "DoS", "behavior", "high", evidence,
        dedup_key="icmp_flood",
    )


def alert_detect_UDP_Flood(src_ip, evidence):
    return _make_and_save_alert(
        src_ip, "DoS", "behavior", "high", evidence,
        dedup_key="udp_flood",
    )


def alert_detect_HTTP_Flood(src_ip, evidence, attack_type="HTTP Flood"):
    return _make_and_save_alert(
        src_ip, attack_type, "behavior", "high", evidence,
        dedup_key=attack_type.casefold().replace(" ", "_"),
    )


def alert_detect_SYN_Flood(src_ip, evidence):
    return _make_and_save_alert(
        src_ip, "DoS", "behavior", "high", evidence,
        dedup_key="syn_flood",
    )


def alert_detect_xss(src_ip, payload):
    return _make_and_save_alert(
        src_ip, "XSS", "signature", "critical", payload,
        dedup_key="xss",
    )


def alert_detect_sqli(src_ip, payload):
    return _make_and_save_alert(
        src_ip, "SQLi", "signature", "critical", payload,
        dedup_key="sqli",
    )


def alert_machine_learning(src_ip, attack_type, confidence=None, request_text=None):
    if request_text is None:
        evidence = attack_type if confidence is None else f"{attack_type} (model confidence={confidence:.3f})"
    else:
        evidence = f"request_text: {request_text}"
        if confidence is not None:
            evidence += f" (model confidence={confidence:.3f})"
    return _make_and_save_alert(
        src_ip, attack_type, "machine learning", "high", evidence,
        dedup_key=f"ml_{attack_type}",
    )
