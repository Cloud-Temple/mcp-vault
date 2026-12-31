#!/usr/bin/env node
'use strict';
process.exitCode = 1;  // Une attente jamais résolue arrête Node sans erreur : l'échec est la règle.
/* Application de bureau (v0.40.0), exécutée sous Node avec les VRAIS fichiers de client/app/ui.
 *
 * Une réponse arrivée après un verrouillage ne doit rien afficher : ni la fenêtre d'un secret de
 * service, ni une page calculée avant. Le témoin (sans verrouillage) prouve que l'essai regarde
 * au bon endroit. L'écran qui montre la clé de compte à la création se ferme aussi au verrouillage.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const { pathToFileURL } = require('url');

const SECRET = 'S3cret-De-Service';

class Node {
    constructor(tag = '') {
        Object.assign(this, { tagName: tag.toUpperCase(), children: [], attributes: {}, listeners: {}, className: '', dataset: {}, scrollTop: 0, clientHeight: 0 });
        this.style = {};
        this.classList = { add() {}, remove() {}, toggle() {}, contains: () => false };
    }
    append(...nodes) { for (const n of nodes) { if (n instanceof Node) n.parent = this; this.children.push(n); } }
    prepend(...nodes) { this.children.unshift(...nodes); }
    replaceChildren(...nodes) { this.children = []; this.append(...nodes); }
    replaceWith(node) { this.parent.children[this.parent.children.indexOf(this)] = node; node.parent = this.parent; }
    remove() { if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this); }
    setAttribute(k, v) { this.attributes[k] = v; if (k === 'id') this.id = v; }
    addEventListener(k, fn) { this.listeners[k] = fn; }
    focus() {}
    click() { picked = this; }
    select() {}
    get firstChild() { return this.children[0]; }
    get lastChild() { return this.children.at(-1); }
    get textContent() { return this.children.map((c) => (c instanceof Node ? c.textContent : String(c))).join(' '); }
    set textContent(text) { this.children = [String(text)]; }
    all() { return this.children.flatMap((c) => (c instanceof Node ? [c, ...c.all()] : [])); }
    matches(selector) {
        const last = selector.trim().split(/\s+/).at(-1);
        const [, tag, id, classes] = /^([a-z]*)(?:#([\w-]+))?((?:\.[\w-]+)*)$/i.exec(last) || [];
        return !!last && (!tag || this.tagName === tag.toUpperCase()) && (!id || this.id === id)
            && (classes || '').split('.').filter(Boolean).every((c) => this.className.split(' ').includes(c));
    }
    querySelectorAll(selector) { return this.all().filter((n) => selector.split(',').some((s) => n.matches(s))); }
    querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
}

let picked = null;          // sélecteur de fichier ouvert
const root = new Node('html');
const body = new Node('body');
root.append(body);
for (const id of ['app', 'layer', 'toast']) { const n = new Node('div'); n.id = id; body.append(n); }
const $ = (s) => root.querySelector(s);

let stage = 'welcome';
const KEY = 'MV1-CLE-DE-COMPTE';
let tick = null;            // surveillance périodique de l'interface
const answers = {
    state: () => ({ version: '0', stage, stamp: 1, problem: null, settings: { theme: 'light', lock_minutes: 10, clipboard_seconds: 30 },
        account: { display_name: 'Dominique', org_name: 'Exemple', email: '', server: 'https://v.test' },
        status: { pending: 0, proposals: 0, notices: [], last_sync: null } }),
    list: () => [], service_vaults: () => [{ id: 'web', description: '' }], service_keys: () => ['acces'],
    service_read: () => ({ password: SECRET }), lock: () => { stage = 'locked'; return null; }, import_run: () => ({ added: 1, refused: [] }), import_read: () => ({ count: 0, duplicates: 0, attachments: 0, skipped: [], kinds: {} }), account_key: () => KEY, devices: () => [],
    enroll: () => ({ exists: false, escrow_checked: true, account: { org_name: 'Exemple', display_name: 'Dominique', escrow_threshold: 3, escrow_shares: 5, escrow_fingerprint: 'x' } }),
    enroll_create: () => { stage = 'unlocked'; return { account_key: KEY }; },
    unlock: () => { stage = 'unlocked'; return null; }, sync: () => null, health: () => ({ weak: [], reused: [], insecure_url: [] }),
};
let reader = null;          // lecture de fichier en cours
const asked = [];           // commandes reçues
let sent = null;            // paramètres de la dernière demande d'import
let held = null;            // commande dont la réponse est retenue
let release = () => {};
const define = (name, value) => Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
define('Node', Node);
define('FileReader', class { constructor() { reader = this; } readAsDataURL() {} });
define('navigator', { platform: 'Linux' });
define('matchMedia', () => ({ matches: false, addEventListener() {} }));
define('addEventListener', () => {});
define('requestAnimationFrame', () => {});
define('setInterval', (fn) => { tick = fn; return 0; });
define('document', { body, documentElement: root, activeElement: null, createElement: (t) => new Node(t), createElementNS: (_, t) => new Node(t), querySelector: $ });
define('window', { __TAURI__: { core: { invoke: async (_, { command, args }) => {
    if (command === 'import_run') sent = args;
    asked.push(command);
    const answer = answers[command]();
    if (command === held) await new Promise((done) => { release = done; });
    return answer;
} } } });

const settle = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
const click = async (text) => {
    const target = root.querySelectorAll('button').find((b) => b.textContent.includes(text) || b.attributes['aria-label'] === text);
    assert(target, `bouton « ${text} » introuvable`);
    target.listeners.click({ target });
    await settle();
};

(async () => {
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'mcpv-ui-'));
    try {
        const ui = path.join(__dirname, '..', '..', 'client', 'app', 'ui');
        for (const f of fs.readdirSync(ui).filter((f) => f.endsWith('.js'))) fs.copyFileSync(path.join(ui, f), path.join(folder, f));
        fs.writeFileSync(path.join(folder, 'package.json'), '{"type":"module"}');
        await import(pathToFileURL(path.join(folder, 'app.js')));
        await settle();
        const submit = async () => { await root.querySelector('form').listeners.submit({ preventDefault() {} }); await settle(); };
        // Mise en veille pendant la création : le coffre est déjà verrouillé quand la clé arrive.
        const { enroll_create: created, unlock: opened } = answers;
        answers.enroll_create = () => { stage = 'locked'; return { account_key: KEY }; };
        await submit();
        await submit();
        assert(!$('#app').textContent.includes(KEY), 'clé de compte affichée alors que le coffre est déjà verrouillé');
        answers.unlock = () => { stage = 'welcome'; return null; };  // retour au point de départ
        await submit();
        Object.assign(answers, { enroll_create: created, unlock: opened });

        // Verrouillage constaté pendant que l'état demandé juste après la création tarde à revenir.
        const { boot } = await import(pathToFileURL(path.join(folder, 'app.js')));
        const { forgetAnswers } = await import(pathToFileURL(path.join(folder, 'state.js')));
        await submit();
        held = 'state';
        const creating = submit();  // ne finira qu'une fois la réponse rendue
        await settle();
        forgetAnswers();
        release();
        await creating;
        assert(!$('#app').textContent.includes(KEY), 'clé de compte affichée par une réponse d\'avant le verrouillage');
        held = null;
        stage = 'welcome';       // retour au point de départ
        await boot();
        await settle();

        await submit();          // lien d'invitation
        await submit();          // mot de passe maître
        assert($('#app').textContent.includes(KEY), 'la clé de compte aurait dû être montrée');
        await tick();
        await settle();
        assert($('#app').textContent.includes(KEY), 'la surveillance ne doit pas retirer la clé tant que le coffre est ouvert');
        stage = 'locked';        // verrouillage par inactivité, décidé par le programme
        await tick();
        await settle();
        assert(!$('#app').textContent.includes(KEY), 'clé de compte affichée sur un poste verrouillé');
        await submit();
        for (const step of ['Coffres de service', 'web']) await click(step);

        // Témoin : sans verrouillage, la réponse tardive ouvre bien la fenêtre du secret.
        held = 'service_read';
        await click('acces');
        assert.equal($('#layer').children.length, 0);
        release();
        await settle();
        assert.equal($('#layer').children.length, 1, 'témoin : la fenêtre du secret aurait dû s\'ouvrir');
        await click('Fermer');

        await click('acces');
        await click('Verrouiller');
        assert.match($('#app').textContent, /Mot de passe|Ouvrir|Déverrouiller/i);
        release();
        await settle();
        assert.equal($('#layer').children.length, 0, 'secret de service affiché après le verrouillage');

        // Une page préparée avant le verrouillage ne remplace pas l'écran verrouillé.
        await submit();
        assert(root.querySelector('nav'), 'le coffre aurait dû se rouvrir');
        held = 'health';
        await click('Santé');
        await click('Verrouiller');
        release();
        await settle();
        assert(!root.querySelector('nav') && root.querySelector('form'), 'page affichée par-dessus l\'écran verrouillé');

        // Fichier choisi ou lu trop tard : il était destiné au coffre d'avant, pas au suivant.
        for (const moment of ['', 'choix', 'lecture']) {
            const change = async () => { stage = 'locked'; await boot(); stage = 'unlocked'; await boot(); };
            stage = 'unlocked';
            await boot();
            await click('Réglages');
            reader = null;
            asked.length = 0;
            await click('Choisir un fichier');
            if (moment === 'choix') await change();
            picked.files = [{ size: 10 }];
            picked.listeners.change();
            if (moment === 'lecture') await change();
            if (reader) { reader.result = 'data:,AAAA'; await reader.onload(); }
            await settle();
            assert.equal(asked.includes('import_read'), !moment, moment ? `fichier du coffre d'avant importé (${moment})` : 'témoin : le fichier aurait dû être lu');
        }

        // Deux aperçus ouverts : accepter le premier désigne bien le premier.
        stage = 'unlocked';
        await boot();
        await click('Réglages');
        for (const id of ['A', 'B']) {
            answers.import_read = () => ({ import: id, count: 1, duplicates: 0, attachments: 0, omitted: 0, skipped: [], kinds: {} });
            await click('Choisir un fichier');
            picked.files = [{ size: 10 }];
            picked.listeners.change();
            reader.result = 'data:,AAAA';
            await reader.onload();
            await settle();
        }
        const [first] = $('#layer').children;
        await first.querySelectorAll('button').find((b) => b.textContent.includes('Importer')).listeners.click({});
        assert.equal(sent.import, 'A', 'l\'aperçu accepté doit être nommé');

        // Clé de compte demandée, puis poste oublié : elle ne s'affiche pas sur l'écran d'accueil.
        for (const forgotten of [false, true]) {
            held = null;
            stage = 'unlocked';
            await boot();
            await click('Réglages');
            held = 'account_key';
            await click('Afficher');
            if (forgotten) { stage = 'welcome'; await boot(); }
            release();
            await settle();
            assert.equal(root.textContent.includes(KEY), !forgotten, forgotten ? 'clé de compte affichée après l\'oubli du poste' : 'témoin : la clé aurait dû s\'afficher');
        }
    } finally {
        fs.rmSync(folder, { recursive: true });
    }
    process.exitCode = 0;
    console.log('✓ aucune réponse tardive affichée après un verrouillage');
})().catch((error) => { console.error(error); process.exit(1); });
