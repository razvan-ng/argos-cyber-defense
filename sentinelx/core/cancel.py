"""Aturada de les anàlisis en curs (botó «Atura» de la capçalera).

Cada anàlisi es registra amb begin() i rep un Event; stop_all() el marca i crida la funció
d'aturada (p. ex. matar el procés de nmap). Les anàlisis que són bucles comproven l'Event.
"""
import subprocess
import threading
import time

_lock = threading.Lock()
_tasks = {}  # id(event) -> (nom, funció d'aturada)


class Cancelled(Exception):
    """L'usuari ha aturat l'anàlisi."""


def begin(name, stop=None):
    event = threading.Event()

    def halt():
        event.set()
        if stop:
            stop()

    with _lock:
        _tasks[id(event)] = (name, halt)
    return event


def end(event):
    with _lock:
        _tasks.pop(id(event), None)


def running():
    with _lock:
        return [name for name, _halt in _tasks.values()]


def stop_all():
    with _lock:
        halts = [halt for _name, halt in _tasks.values()]
    for halt in halts:
        halt()


def kill_children(names=("nmap", "sudo")):
    """Atura els processos fills amb aquests noms (p. ex. el nmap de python-nmap, que no en dona el procés).

    Amb sudo, n'hi ha prou d'aturar sudo: passa el senyal al nmap que executa com a root.
    """
    import psutil
    for child in psutil.Process().children(recursive=True):
        try:
            if child.name() in names:
                child.terminate()
        except psutil.Error:
            pass


def run(command, event=None, timeout=None, **kwargs):
    """Com subprocess.run(capture_output=True, text=True), però mata el procés si s'atura l'anàlisi.

    Llança Cancelled si s'ha aturat i subprocess.TimeoutExpired si s'esgota el temps.
    """
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **kwargs)
    deadline = time.monotonic() + timeout if timeout else None
    while True:
        try:
            out, err = process.communicate(timeout=0.5)
            return subprocess.CompletedProcess(command, process.returncode, out, err)
        except subprocess.TimeoutExpired:
            stopped = event is not None and event.is_set()
            if stopped or (deadline and time.monotonic() > deadline):
                process.kill()
                process.communicate()
                if stopped:
                    raise Cancelled() from None
                raise subprocess.TimeoutExpired(command, timeout) from None


def watch(process, event=None, timeout=None):
    """Mata `process` (llegit línia a línia per qui crida) si s'atura l'anàlisi o s'esgota el temps.

    Retorna una funció que diu per què s'ha mort: "aturat", "temps" o "".
    """
    reason = []

    def guard():
        deadline = time.monotonic() + timeout if timeout else None
        while process.poll() is None:
            if event is not None and event.is_set():
                reason.append("aturat")
            elif deadline and time.monotonic() > deadline:
                reason.append("temps")
            if reason:
                process.kill()
                return
            time.sleep(0.3)

    threading.Thread(target=guard, daemon=True).start()
    return lambda: reason[0] if reason else ""


if __name__ == "__main__":
    import sys
    e = begin("prova")
    assert running() == ["prova"]
    threading.Timer(0.6, stop_all).start()
    t0 = time.monotonic()
    try:
        run([sys.executable, "-c", "import time; time.sleep(30)"], event=e)
        raise AssertionError("no s'ha aturat")
    except Cancelled:
        assert time.monotonic() - t0 < 3
    end(e)
    assert running() == []
    assert run([sys.executable, "-c", "print('hola')"]).stdout.strip() == "hola"
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    why = watch(p, timeout=0.5)
    p.wait()
    assert why() == "temps"
    print("ok")
