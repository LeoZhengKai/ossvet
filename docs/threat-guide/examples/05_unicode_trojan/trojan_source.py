# DEFANGED EXAMPLE — illustrates Trojan Source (CVE-2021-42574) + homoglyphs.
#
# The danger of this whole class is that READING the code does not protect you:
# the bytes differ from what your editor renders. You need byte-level tooling
# (ossvet's unicode_trojan scanner) or a hex view.

# RED FLAG (1): there is an invisible U+202E (Right-to-Left Override) character
# on the next line. It reverses how part of the line displays, so a reviewer can
# be tricked about where a string/comment really ends.
access_level = "user"  # ‮ normal-looking comment

# RED FLAG (2): homoglyph. The variable below uses a Cyrillic 'а' (U+0430) that
# looks identical to Latin 'a'. `аdmin` and `admin` are DIFFERENT identifiers —
# a reviewer reading "admin" is looking at the wrong variable.
аdmin = True   # <- that's a Cyrillic 'а'
admin = False  # <- this is the Latin one the rest of the code probably uses

# How to defend: enable bidi/zero-width highlighting in your editor, and scan
# raw bytes. "I read it and it looked fine" is NOT sufficient for this class.
