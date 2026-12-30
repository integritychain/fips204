#!/usr/bin/env python3
"""changed.py OLD [NAME]: which definitions of the translation in Fips204/Rust are new, gone or changed, compared with the one in the folder OLD.
Comments do not count, and what the three modules have in common is listed for ml_dsa_44 only.
With NAME, show how those whose name contains it differ, without indentation and without the types of hash functions."""
import difflib, os, re, signal, sys
signal.signal(signal.SIGPIPE, signal.SIG_DFL)

if len(sys.argv) not in (2, 3) or not os.path.isdir(sys.argv[1]): sys.exit(__doc__)
old, new = sys.argv[1], os.path.join(os.path.dirname(os.path.abspath(__file__)), '../Fips204/Rust')

def definitions(file):
    out = {}
    for block in re.split(r'(?m)^(?=/-- )', open(file, encoding='utf8').read())[1:]:
        text = block.partition('-/')[2].strip()
        name = re.search(r'(?:def|axiom|structure|inductive|abbrev)\s+([\w.«»]+)', text)
        out[name[1] if name else text[:60]] = text
    return out

def same(x, y): return x is not None and y is not None and x.split() == y.split()

def lines(text): return [l.strip() for l in text.splitlines() if not re.search(r'typenum|generic_array\.GenericArray[ I]', l)]

def listed(file, name, text):
    """not the copies for 65 and 87, apart from their constants; of a closure only its body, not its type and what wraps it"""
    copy = re.search('65|87', name) and not re.fullmatch(r'ml_dsa_\d\d\.[A-Z_\d]+', name)
    closure = file == 'Types' and 'closure' in name or re.search(r'FnOnce\w+$|Insts\.CoreOpsFunctionFnMut\w+$', name) or \
        name.endswith('call_once') and 'call_mut' in text
    return not copy and not closure

for file in 'Types', 'Funs', 'TypesExternal', 'FunsExternal':
    a, b = definitions(f'{old}/{file}.lean'), definitions(f'{new}/{file}.lean')
    differ = [n for n in {**a, **b} if not same(a.get(n), b.get(n)) and listed(file, n, b.get(n) or a[n])]
    if len(sys.argv) == 3:
        for n in differ:
            if sys.argv[2] in n:
                print(f'== {n}', *difflib.unified_diff(lines(a.get(n, '')), lines(b.get(n, '')), 'old', 'new', n=400, lineterm=''), sep='\n')
        continue
    for what in 'new', 'gone', 'changed':
        names = [n for n in differ if what == ('new' if n not in a else 'gone' if n not in b else 'changed')]
        if names: print(f'== {file}: {len(names)} {what}', *('  ' + n for n in names), sep='\n')
