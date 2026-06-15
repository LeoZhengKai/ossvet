# DEFANGED EXAMPLE — do not run. Illustrates obfuscation (decode-then-execute).
#
# The visible source is clean; the real behavior is hidden in an encoded blob
# and only materializes at runtime. This is how malware passes a casual eyeball
# review.

import base64

# RED FLAG: a base64 string fed into exec(). You cannot read what it does — that
# is the entire point. The blob below decodes to a harmless print(), but the
# *shape* (decode -> exec) is the signature to recognize.
_blob = "cHJpbnQoJ2luZXJ0IGV4YW1wbGUgLSBub3RoaW5nIG1hbGljaW91cyBoZXJlJyk="
exec(base64.b64decode(_blob))  # RED FLAG: dynamic exec of decoded data

# Other shapes of the same idea to recognize:
#   eval(compile(...))
#   exec(codecs.decode("...", "hex"))
#   in JS: eval(atob("..."))
