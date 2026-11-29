"""Kill switch (SPEC §13): a file checked on every action. Global `state/STOP` or the run's own `STOP`.

Only a human command (`run.py resume`) clears it. Nothing in the agent or the demo ever deletes a STOP file.
"""
import os
from datetime import datetime, timezone

from nightshift import fileio


def global_stop_path(root):
    return os.path.join(root, "state", "STOP")


class KillSwitch:
    def __init__(self, root, run_dir=None):
        self.paths = [global_stop_path(root)]
        if run_dir:
            self.paths.append(os.path.join(run_dir, "STOP"))
        self.run_stop = self.paths[-1] if run_dir else self.paths[0]

    def active(self):
        """Return (True, reason) if any STOP file exists. Checked fresh every time (no caching)."""
        for p in self.paths:
            if os.path.exists(p):
                try:
                    with open(p, encoding="utf-8", errors="replace") as fh:
                        reason = fh.read(300).strip() or "STOP file present"
                except OSError:
                    reason = "STOP file present"
                return True, reason
        return False, ""

    def since(self):
        """Seconds since the oldest present STOP file was written (None if no STOP)."""
        import time
        ages = []
        for p in self.paths:
            try:
                ages.append(time.time() - os.path.getmtime(p))
            except OSError:
                pass
        return round(max(ages), 3) if ages else None

    def trigger(self, reason, global_=False):
        path = self.paths[0] if global_ else self.run_stop
        write_stop(path, reason)
        return path


def write_stop(path, reason):
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        fileio.atomic_write(path, f"{reason} (at {ts})\n")
    except OSError:
        # last resort: plain create; a STOP must exist even if the atomic path fails
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{reason} (at {ts})\n")


def cmd_stop(root):
    path = global_stop_path(root)
    write_stop(path, "kill switch: run.py stop by a human")
    print(f"STOP written: {path}. Every run halts its actions. Clear it with: python run.py resume")
    return 0


def cmd_resume(root, run_name=None):
    """Human-only: clear the global STOP, or one run's STOP (`--run NAME`)."""
    if run_name is not None:
        safe = os.path.basename(run_name)
        if safe != run_name or safe in ("", ".", ".."):
            print("resume: give a plain run folder name from out/")
            return 2
        path = os.path.join(root, "out", safe, "STOP")
    else:
        path = global_stop_path(root)
    if not os.path.exists(path):
        print(f"resume: nothing to clear ({path} does not exist)")
        return 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        what = fh.read(300).strip()
    os.remove(path)
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    print(f"cleared {path} at {ts} (it said: {what})")
    return 0
