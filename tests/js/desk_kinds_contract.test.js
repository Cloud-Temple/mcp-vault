#!/usr/bin/env node
'use strict';
process.exitCode = 1;
/* Types de fiche de l'application de bureau, lus dans les VRAIS fichiers de client/app/ui.
 *
 * Un type s'ajoute à cinq endroits. Oublié dans l'un d'eux, il ne se voit pas : une fiche qu'on ne
 * peut pas créer, une icône remplacée par une autre, un champ nommé « Champ », ou une page de
 * l'application rendue inaccessible parce que le type porte son nom.
 */
const fs = require('fs');
const path = require('path');
const assert = require('assert');

const UI = path.join(__dirname, '..', '..', 'client', 'app', 'ui');
const text = (name) => fs.readFileSync(path.join(UI, name), 'utf8');
const state = text('state.js');
const block = state.slice(state.indexOf('export const KINDS'), state.indexOf('export function when(')).replaceAll('export const ', 'const ');
const { KINDS, FAMILIES, LABELS, TEMPLATES, LONG, EXAMPLES, labelOf } = new Function(`${block}; return { KINDS, FAMILIES, LABELS, TEMPLATES, LONG, EXAMPLES, labelOf };`)();
const kinds = Object.keys(KINDS);

assert.deepStrictEqual(FAMILIES.flatMap(([, list]) => list).sort(), [...kinds].sort(), 'chaque type se crée depuis la fenêtre, une seule fois');
assert.deepStrictEqual(Object.keys(TEMPLATES).sort(), [...kinds].sort(), 'chaque type a son formulaire');

const dom = text('dom.js');
const paths = new Function(`${dom.slice(dom.indexOf('const PATHS'), dom.indexOf('const SVG'))}; return PATHS;`)();
const app = text('app.js');
// Deux entrées de la barre au même intitulé ne se distinguent pas.
const titles = [...app.matchAll(/entry\("\w+", "([^"]+)"/g)].map((m) => m[1]).concat(kinds.map((k) => KINDS[k].many));
assert.strictEqual(new Set(titles).size, titles.length, titles.join(', '));
const reserved = [...app.matchAll(/entry\("(\w+)"/g)].map((m) => m[1]).concat('all', 'star', 'tag', 'settings');
assert.ok(reserved.includes('health') && reserved.includes('trash'), 'témoin : les pages sont bien lues');
// La barre et la fenêtre de création se lisent à l'icône.
assert.strictEqual(new Set(kinds.map((k) => KINDS[k].icon)).size, kinds.length, 'deux types portent la même icône');
for (const kind of kinds) {
    const { one, many, hint, icon, main } = KINDS[kind];
    assert.ok(one && many && hint, kind);
    assert.ok(paths[icon], `${kind} : l'icône « ${icon} » n'existe pas`);
    assert.ok(!reserved.includes(kind), `${kind} porte le nom d'une page : elle deviendrait inaccessible`);
    const names = TEMPLATES[kind].map(([name]) => name);
    assert.strictEqual(new Set(names).size, names.length, kind);
    // Cmd+C et le double-clic : le champ visé existe dans le formulaire.
    if (kind !== 'note') assert.ok(names.includes(main || 'password'), `${kind} : rien à copier`);
    for (const [name, type] of TEMPLATES[kind]) {
        assert.ok(['text', 'secret', 'url'].includes(type), `${kind}.${name}`);
        assert.notStrictEqual(labelOf({ name, label: '' }), 'Champ', `${kind}.${name} n'a pas de libellé`);
    }
}
for (const name of [...LONG, ...Object.keys(EXAMPLES)]) assert.ok(LABELS[name], name);

// Ce qui permet d'agir à la place de la personne reste masqué à l'écran.
const hidden = ['password', 'cvv', 'pin', 'iban', 'ssn', 'seed_phrase', 'private_key', 'passphrase', 'api_key', 'api_secret', 'license_key', 'number'];
for (const kind of kinds) for (const [name, type] of TEMPLATES[kind]) assert.strictEqual(type === 'secret', hidden.includes(name), `${kind}.${name}`);

console.log(`OK : ${kinds.length} types de fiche complets, sans collision avec une page.`);
process.exitCode = 0;
