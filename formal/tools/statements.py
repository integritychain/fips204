#!/usr/bin/env python3
"""statements.py M…: the definitions and the statements of the theorems in modules of the proof (Code/Ntt, Lib/Loop, …), without
their proofs. Run it in the folder with lakefile.lean."""
import re, signal, sys
signal.signal(signal.SIGPIPE, signal.SIG_DFL)
if len(sys.argv) < 2 or sys.argv[1] == '-h': sys.exit(__doc__)
OPEN, CLOSE = '([{⟨⦃', ')]}⟩⦄'
def statement(b):
    """a theorem up to the `:=` that begins its proof"""
    depth = 0
    for i, c in enumerate(b):
        if c in OPEN: depth += 1
        elif c in CLOSE: depth -= 1
        elif depth == 0 and b.startswith(':=', i) and not re.search(r'\blet [^\n;]*$', b[:i]): return b[:i].rstrip()
        elif depth == 0 and (b.startswith('\n  | ', i) or b.startswith(' where\n', i)): return b[:i].rstrip()
    return b.rstrip()
for m in sys.argv[1:]:
    s = open(f'Fips204/{m}.lean').read(); print(f'--- {m}')
    doc = ''
    for b in re.split(r'\n(?=/--|/-!|@\[|theorem |private |def |abbrev |structure |inductive |macro|syntax|elab|instance |variable|noncomputable |section |end\b|namespace |local |notation|scoped |set_option|open )', s):
        if re.fullmatch(r'(?s)\s*(/--((?!-/).)*-/|@\[[^\]]*\]( *set_option .* in)?|(set_option|open) [^\n]* in)\s*', b): doc += b.strip() + '\n'; continue
        b, doc = doc + b, ''
        head = re.sub(r'(?s)^((/--|/-!).*?-/\s*|@\[[^\]]*\]\s*|(set_option|open) [^\n]* in\s*)*', '', b)
        if re.match(r'(private |local )?theorem ', head): print(statement(b))
        elif re.match(r'(private |noncomputable )*(def|abbrev|structure|inductive|variable|macro|syntax|notation|instance|elab)|(meta |public |scoped |local notation|import |open |namespace |set_option |module)', head) or b.startswith('/-!'): print(b.rstrip())
