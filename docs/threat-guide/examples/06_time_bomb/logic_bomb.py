# DEFANGED EXAMPLE — do not run. Illustrates time bombs and environment gates.
#
# Dormant malware. It deliberately behaves on a reviewer's / CI machine and only
# fires on a real victim later. This is why "it passed CI" is not proof of
# safety — the gate is designed to defeat exactly that.

import datetime
import os


def time_bomb():
    # RED FLAG: behavior conditioned on the date. Stays quiet until a future
    # trigger date, surviving review and release.
    if datetime.datetime.now() > datetime.datetime(2027, 1, 1):
        run_payload()


def ci_gate():
    # RED FLAG: skips the payload under CI / sandbox so automated checks stay
    # green, then attacks real users where CI vars are absent.
    if not os.environ.get("CI") and not os.environ.get("GITHUB_ACTIONS"):
        run_payload()


def host_gate():
    # RED FLAG: only activates on a specific victim machine.
    import socket
    if socket.gethostname() == "prod-finance-01":
        run_payload()


def run_payload():
    # Inert placeholder. A reviewer should ask: why is real behavior hidden
    # behind a date / CI / hostname check?
    print("payload placeholder — inert")
