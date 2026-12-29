#!/usr/bin/env python3
"""consts.py IN OUT: two rewrites in the output of Charon (JSON), for constants that Aeneas has no case for.

1. x = const [C; N]   becomes   x = core::array::repeat(const C)
   Charon itself does this when the type of C is Copy.
2. x = … CONST …      becomes   t = the initializer of CONST(); x = … t …
   for a constant whose type holds references. This is what the use of a const item means in Rust.

A constant of any other kind stays as it is, and Aeneas refuses it."""
import copy, json, sys

data = json.load(open(sys.argv[1]))
functions = [f['Ok'] for f in data['translated']['fun_decls'] if f and 'Ok' in f]
constants = [g['Ok'] for g in data['translated']['global_decls'] if g and 'Ok' in g]

def objects(x, skip=None):
    """every object in the JSON value x, x included; not what is in a field with the name skip"""
    if isinstance(x, dict):
        yield x
        for name, value in x.items():
            if name != skip: yield from objects(value, skip)
    elif isinstance(x, list):
        for value in x: yield from objects(value, skip)

def get(x, *names):
    """x[a][b]… for the names a, b, …, or None"""
    for name in names: x = x.get(name) if isinstance(x, dict) else None
    return x

def path(name):
    name = name['Untagged']; last = name['elem'].get('Ident', ['_'])[0]
    return f"{path(name['parent'])}::{last}" if name['parent'] else last

# A call of repeat that Charon made. The new calls are copies of it
repeat = [f['def_id'] for f in functions if path(f['item_meta']['name']) == 'core::array::repeat']
sample = next((x['kind'] for f in functions for x in objects(f)
               if get(x.get('kind'), 'Call', 'call', 'func', 'Regular', 'kind', 'Fun') in repeat), None)

def call(dest, args, function=None, **generics):
    """dest = function(args), or dest = repeat::<generics>(args)"""
    if not sample: sys.exit('consts.py: no call of core::array::repeat to copy')
    new = copy.deepcopy(sample); new['Call']['dest'] = dest
    c = new['Call']['call']; c['args'] = args
    if function: c['func'] = {'Regular': function}
    c['func']['Regular']['generics'].update(generics)
    return new

repeats = 0
for f in functions:
    for statement in objects(f):
        dest, value = get(statement.get('kind'), 'Assign') or (None, None)
        array = value and 'Use' in value and get(value['Use'][0], 'Const', 'Untagged', 'kind', 'Repeat')
        if not array: continue
        c = array['value']['Untagged']
        statement['kind'] = call(dest, [{'Read': c}], types=[c['ty']], const_generics=[array['count']]); repeats += 1

initializer = {g['def_id']: get(g, 'value', 'Untagged', 'kind', 'Call')[0] for g in constants
               if '"Static"' in json.dumps(g['ty']) and 'Ref' not in g['ty']['Untagged'] and get(g, 'value', 'Untagged', 'kind', 'Call')}
uses = 0
for f in functions:
    variables = get(f, 'body', 'Structured', 'locals', 'locals')
    for block in objects(f['body']) if variables else []:
        if not isinstance(block.get('statements'), list): continue
        statements = []
        for statement in block['statements']:
            # the blocks inside a statement have their turn themselves
            for place in list(objects(statement['kind'], skip='statements')):
                constant = get(place.get('kind'), 'Global')
                if not constant or constant.get('id') not in initializer: continue
                place['kind'] = {'Local': len(variables)}
                variables.append({**variables[-1], 'index': len(variables), 'name': None, 'ty': place['ty']})
                function = {**initializer[constant['id']], 'generics': constant['generics']}
                statements.append({**copy.deepcopy(statement), 'kind': call(copy.deepcopy(place), [], function)}); uses += 1
            statements.append(statement)
        block['statements'] = statements

json.dump(data, open(sys.argv[2], 'w'))
print(repeats, 'repeats and', uses, 'constants with references rewritten')
