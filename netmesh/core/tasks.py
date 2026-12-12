import threading

_TASK_EVENTS: dict[str, threading.Event] = {}
_LOCK = threading.Lock()

def stop_event(task_id: str) -> threading.Event:
    with _LOCK:
        return _TASK_EVENTS.setdefault(task_id, threading.Event())

def signal_stop(task_id: str) -> bool:
    with _LOCK:
        ev = _TASK_EVENTS.get(task_id)
    if ev:
        ev.set()
        return True
    return False
