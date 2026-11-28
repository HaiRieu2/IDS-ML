"""
Nhan session da ghep xong.
Luu session moi vao recent_sessions.
Xoa session cu.
Goi detect_brute_force().
Goi detect_dos().
Tra ket qua detection.
"""

import time
import threading
from contextvars import ContextVar
from contextlib import contextmanager
from .brute_force_detector import detect_brute_force
from .dos_detector import detect_dos


recent_sessions = {}


_lock = threading.Lock()
_session_store = ContextVar("ids_behavior_sessions", default=None)

# Chi giu session trong TIME_WINDOW giay gan nhat
TIME_WINDOW = 120


@contextmanager
def isolated_behavior_state():
    token = _session_store.set({})
    try:
        yield
    finally:
        _session_store.reset(token)


def behavior_engine(session, rules):
    current_time = time.time()
    session_id = session.get("session_id")
    store = _session_store.get()
    if store is None:
        store = recent_sessions

    with _lock:
        store[session_id] = {
            "time": current_time,
            "session": session,
        }
        
        remove_old_sessions(current_time, store)

        sessions_snapshot = get_sessions(store)


    detect_brute_force(sessions_snapshot, rules, window_seconds=TIME_WINDOW)
    detect_dos(sessions_snapshot, rules, window_seconds=TIME_WINDOW)

    return


def remove_old_sessions(current_time, store=None):
    store = store if store is not None else recent_sessions
    stale_ids = [
        session_id
        for session_id, item in store.items()
        if current_time - item["time"] > TIME_WINDOW
    ]

    for session_id in stale_ids:
        del store[session_id]


def get_sessions(store=None):
    """Tra ve list cac session hien tai. Goi trong luc dang giu _lock."""

    store = store if store is not None else recent_sessions
    return [item["session"] for item in store.values()]
