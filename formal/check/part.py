#!/usr/bin/env python3
"""part.py FULL PART [FILE NAME…]: is the translation in the folder PART a part of the one in FULL?

PART has the same four files, and each begins as in FULL. Each declaration of PART has to stand in FULL, word for word. Only a trait, or an implementation
of one, may have fewer fields than there: a build with fewer features has fewer methods. The declarations NAME… may be new or different in PART, if they
stand in FILE word for word, but for the line numbers of the source: for a target that has its own form of a function, and a proof about that form in FILE."""
import os, re, sys

FILES = ('Types', 'TypesExternal', 'Funs', 'FunsExternal')

def read(folder):
    """how each file of a translation begins; and name: text, for its declarations. Each begins with the comment that Aeneas writes above it"""
    if sorted(os.listdir(folder)) != sorted(f'{file}.lean' for file in FILES): sys.exit(f'part.py: {folder} does not have the four files of a translation')
    heads, found = [], {}
    for file in FILES:
        head, *texts = re.split(r'(?m)^(?=/-- )', open(f'{folder}/{file}.lean', encoding='utf8').read())
        heads.append(head)
        for text in texts:
            text = re.sub(r'\nend \S+\s*\Z', '', text).strip()
            name = re.search(r'(?m)^(?:@\[[^\]\n]*\]\s+)*(?:noncomputable\s+)?(?:axiom|(?:impl_)?def|structure|abbrev|inductive)\s+(\S+)', text)
            if not name or name[1] in found: sys.exit(f'part.py: a declaration of {folder}/{file}.lean that it cannot read, or has twice: {text[:100]!r}')
            found[name[1]] = text
    return heads, found

def fields(text):
    """of a trait or an implementation of one: what stands above its fields, and the fields. Where an implementation uses itself, Aeneas writes impl_def"""
    text = re.sub(r'\n}\Z', '', text.replace('\nimpl_def ', '\ndef '))
    above = re.search(r'(?m)(?: where| := \{)$', text)
    return (text[:above.end()], re.split(r'\n(?=  \S)', text[above.end():])) if above else (text, [])

def fewer(part, full):
    """a trait or an implementation of one, and full with fields left out"""
    (above, some), (above1, every) = fields(part), fields(full)
    return (part.startswith(('/-- Trait declaration:', '/-- Trait implementation:')) and above == above1 and len(set(some)) == len(some)
            and set(some) <= set(every))

def unplaced(text):
    """without the lines of the source, which move when a line is added above"""
    return re.sub(r'(?m)^ *Source: .*\n', '', text)

(heads, full), (heads1, part) = read(sys.argv[1]), read(sys.argv[2])
proved, own = (open(sys.argv[3], encoding='utf8').read(), sys.argv[4:]) if sys.argv[3:] else ('', [])
wrong = [] if heads1 == heads else ['a file begins in another way']
wrong += [f'{name} is {"another one" if name in full else "new"}' for name, text in part.items()
          if name not in own and text != full.get(name) and not (name in full and fewer(text, full[name]))]
wrong += [f'{name} is not in {sys.argv[3]}, word for word' for name in own   # the whole of it: there a new comment or an empty line follows
          if name in part and not re.search(re.escape(unplaced(part[name])) + r'\n(\n|/-- |\Z)', unplaced(proved) + '\n')]
for w in wrong[:10]: print(f'{sys.argv[2]}: {w}')
sys.exit(bool(wrong))
