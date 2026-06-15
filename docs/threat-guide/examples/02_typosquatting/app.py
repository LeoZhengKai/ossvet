# DEFANGED EXAMPLE — illustrates typosquatting.
#
# Each import below is ONE OR TWO characters off a hugely popular package.
# A victim (or an autocomplete slip) installs the attacker's lookalike instead
# of the real thing. The lookalike typically also ships an install hook
# (section 1) so it runs immediately.

import requestes      # RED FLAG: typosquat of `requests`
import numpey         # RED FLAG: typosquat of `numpy`
from beautifulsoap import BeautifulSoup  # RED FLAG: typosquat of `beautifulsoup4`/bs4

# How to spot it without a tool: read every dependency name out loud and ask
# "is this EXACTLY the package I meant?" Edit-distance tools (ossvet's
# typosquat check) automate this comparison against a list of popular packages.


def main():
    print("This file exists to be scanned, not run.")
