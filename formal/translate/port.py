#!/usr/bin/env python3
"""port.py RAW MODELS OUT: make the Lean files that Aeneas wrote to RAW compile, and write them to OUT (Types, TypesExternal, Funs, FunsExternal).

The library models that people wrote, TypeModels.lean and Models.lean in MODELS, take the place of axioms that Aeneas leaves for library items.
The other rules put in names, types and attributes; Lean checks the types of what comes out. A rule stops when the code is not what it expects."""
import re, sys

raw, models, out = sys.argv[1:]

def read(path): return open(path, encoding='utf8').read()
def write(name, text): open(f'{out}/{name}.lean', 'w', encoding='utf8').write(text)

def split(text):
    """what stands before the first declaration, and the declarations, each with the comment above it"""
    head, *declarations = re.split(r'(?m)^(?=/-- )', text)
    return head, declarations

def names(text): return set(re.findall(r'(?m)^(?:@\[\w+\] )?(?:axiom|(?:impl_)?def|structure)\s+([\w.]+)', text))

def without(text, name):
    """without the declarations that have this name (a pattern)"""
    head, declarations = split(text)
    return head + ''.join(d for d in declarations if not any(re.fullmatch(name, n) for n in names(d)))

def spell(text):
    """names and signs that Aeneas prints in a form that Lean does not read"""
    # the constant of the second rule in consts.py: it is translated, but not named where it is used
    text = re.sub(r'«sorry /- Could not find: fips204::([\w:]+)-/»', lambda m: m[1].replace('::', '.'), text)
    text = text.replace('(fun _dyn => ', '(fun (_dyn : Type) => ')  # a universe that Lean cannot work out
    text = text.replace(r'\226\138\165', '_|_')                      # ⊥ in an error message, as escaped bytes
    return re.sub(r'import \w+\.(?=\w*External|Types)', 'import Fips204.Rust.', text)

def with_models(file, model, after):
    """an External file with the import of the models, and without the axioms that they replace"""
    text = read(f'{models}/{model}.lean')
    head, declarations = split(spell(read(f'{raw}/{file}_Template.lean')))
    head = head.replace(f'public import {after}\n', f'public import {after}\npublic import Fips204.{model}\n')
    write(file, head + ''.join(d for d in declarations if not names(d) & names(text)))

def reducible(text):
    """The type of a closure is what it captures. Aeneas makes it reducible, but not when it is a tuple; then simp stops at the first tuple."""
    return re.sub(r'(?<!@\[reducible\]\n)^(?=def\s+[\w.]+\.closure(_\d+)?\b(?!\.))', '@[reducible]\n', text, flags=re.M)

def const_generics(text):
    """Aeneas leaves out the const generics of a closure that it calls through ()."""
    def rule(d):
        given = re.search(r'call_once\s((?:\s*\{[^}]*\})+)', d)
        if not given: return d
        given = ''.join(f'({n} := {n}) ' for n in re.findall(r'\{\s*(\w+)\s*:', given[1]))
        return re.sub(r'(call_mut\s+)(\(\) )', lambda m: m[1] + given + m[2], d)
    head, declarations = split(text)
    return head + ''.join(map(rule, declarations))

ITERATOR = r'Insts\.CoreIterTraitsIteratorIteratorMutA'
ITER_MUT = rf'\(core\.slice\.iter\.IterMut\.{ITERATOR}T\s+(?:[\w.]+|\([^()]*\))\)'  # the items: a type with a name, or an array
CHUNKS_MUT = rf'\(core\.slice\.iter\.ChunksMut\.{ITERATOR}Slice\s+[\w.]+\)'
NUMBERED = rf'\(core\.iter\.traits\.iterator\.IteratorEnumerate\s+{CHUNKS_MUT}\)'

def writing_iterators(text):
    """iter_mut().enumerate() and chunks_mut(n).enumerate().take(k) get the models that are written for them (Models.lean)."""
    for function, instance, model in (
        ('adapters.enumerate.IteratorEnumerate.next', ITER_MUT, 'IterMut.enumerate_next'),
        ('traits.iterator.Iterator.enumerate.trait_default', ITER_MUT, 'IterMut.enumerate'),
        ('traits.iterator.Iterator.enumerate.trait_default', CHUNKS_MUT, 'ChunksMut.enumerate'),
        ('traits.iterator.Iterator.take.trait_default', NUMBERED, 'ChunksMut.take'),
        ('adapters.take.IteratorTake.next', NUMBERED, 'ChunksMut.take_next')):
        text = re.sub(rf'core\.iter\.{re.escape(function)}\s+{instance}', f'core.slice.iter.{model}', text)
    # the instances of Iterator for the two do not type-check, and nothing uses them now
    text = without(text, rf'core\.slice\.iter\.(IterMut|ChunksMut)\.{ITERATOR}(T|Slice)')
    left = re.search(r'core\.iter\.\S+\s+\(+core\.slice\.iter\.\w+Mut\.Insts', text)
    if left: sys.exit(f'port.py: an iterator that writes, without a model: {left[0]}')
    return text

def digest_blocks(text):
    """buffer.digest_blocks(r, |blocks| core.update_blocks(blocks)): Aeneas gives a wrong type to a closure that captures &mut core, and to the function that
    it is passed to. Both become one function without a body, digest_blocks_core (Models.lean)."""
    right = (r'def\s+([\w.]+\.closure(?:_\d+)?)\.Insts\.\w+\.call_mut\s(?:(?!:= do).)*:= do\n  let sc ←\n'
             r'    sha3\.Shake256Core\.Insts\.DigestCore_apiUpdateCore\w+\.update_blocks\n      c tupled_args\n  let back := fun c1 => c1\n  ok \(sc, back\)\n')
    closures = '|'.join(map(re.escape, re.findall(right, text, re.S)))
    function = r'block_buffer\.BlockBuffer\.digest_blocks'
    # what follows its name: instances; the first closure, which has to be one of these, and its const generics; buffer, r and core
    text = re.sub(rf'({function})\s(?:(?!closure)[\w.()\s])*?[\s(](?:{closures})\.Insts\.\w+(?:[\w\s]+\))?((?:\s+\w+){{3}}\n)', r'\1_core\2', text)
    if re.search(rf'{function}\s', text): sys.exit('port.py: a closure in a call of digest_blocks is not core.update_blocks')
    head, declarations = split(without(text, rf'({closures})\.Insts\..*'))
    # a variable with the name core hides the namespace core. It gets a name that no variable in Rust has
    return head + ''.join(re.sub(r'\bcore\b(?![.:])', "core'", d) if re.search(r'(let |\()core\b(?!\.)', d) else d for d in declarations)

def lending_closures(text):
    """A closure that holds a &mut gives the borrowed value back beside its result: for impl FnOnce() -> R, the result is R and the closure. Aeneas
    translates the closure so, but not the type of the function that it is passed to."""
    head, declarations = split(text)
    code = {n: ' '.join(d.split()) for d in declarations for n in names(d)}
    def rule(d):
        m = re.search(r'core\.ops\.function\.FnOnce\s+(\([\w.]+\.closure(?:_\d+)?(?:\s+T\d+)*\))\s+Unit\s+((?:(?!:= \{).)*?)\s*:= \{', d, re.S)
        if not m or f"× {' '.join(m[1].split())}) := do" not in code[names(d).pop() + '.call_once']: return d
        return d[:m.start(2)] + f'({m[2]} ×\n  {m[1]})' + d[m.end(2):]
    return head + ''.join(map(rule, declarations))

with_models('TypesExternal', 'TypeModels', 'Aeneas')
write('Types', reducible(spell(read(f'{raw}/Types.lean'))))
with_models('FunsExternal', 'Models', 'Fips204.Rust.Types')
write('Funs', lending_closures(writing_iterators(digest_blocks(const_generics(spell(read(f'{raw}/Funs.lean')))))))
