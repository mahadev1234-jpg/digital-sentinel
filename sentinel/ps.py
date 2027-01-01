"""Run a fixed PowerShell script. Values are passed as environment variables, never as command text."""
import os, subprocess

FULL = os.path.join(os.environ.get("SystemRoot", ""), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
EXE = FULL if os.path.exists(FULL) else "powershell"   # the full path stops a fake powershell.exe being picked up

def run(script, values=None, timeout=60):
    done = subprocess.run([EXE, "-NoProfile", "-NonInteractive", "-Command", script],
                          env={**os.environ, **(values or {})}, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if done.returncode:
        raise RuntimeError(done.stderr.strip()[:200] or "PowerShell failed")
    return done.stdout.strip()
