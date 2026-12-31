#!/usr/bin/env node
'use strict';
process.exitCode = 1;  // Une attente jamais résolue arrête Node sans erreur : l'échec est la règle.
/* Application de bureau (v0.40.0), exécutée sous Node avec les VRAIS fichiers de client/app/ui.
 *
 * Copies par le clavier, saisie pendant un enregistrement, aperçu d'import accepté, et surtout :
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
        Object.assign(this, { style: {}, value: '' });
        const names = () => this.className.split(' ').filter(Boolean);
        this.classList = { contains: (n) => names().includes(n), add: (n) => { this.classList.remove(n); this.className = [...names(), n].join(' '); },
            remove: (n) => { this.className = names().filter((m) => m !== n).join(' '); }, toggle: (n, on = !names().includes(n)) => this.classList[on ? 'add' : 'remove'](n) };
    }
    append(...nodes) { for (const n of nodes) { if (n instanceof Node) n.parent = this; this.children.push(n); } }
    prepend(...nodes) { this.children.unshift(...nodes); }
    replaceChildren(...nodes) { for (const c of this.children) if (c instanceof Node) c.parent = null; this.children = []; this.append(...nodes); }
    replaceWith(node) { this.parent.children[this.parent.children.indexOf(this)] = node; node.parent = this.parent; this.parent = null; }
    remove() { if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this); this.parent = null; }
    setAttribute(k, v) { this.attributes[k] = v; if (k === 'id') this.id = v; }
    addEventListener(k, fn) { this.listeners[k] = fn; }
    focus() {}
    click() { picked = this; }
    select() {}
    closest(selector) { return selector.split(',').some((s) => this.matches(s)) ? this : this.parent?.closest(selector) ?? null; }
    get isConnected() { return this === root || !!this.parent?.isConnected; }
    insertBefore(node, next) { node.parent = this; this.children.splice(this.children.indexOf(next), 0, node); }
    get firstChild() { return this.children[0]; }
    get lastChild() { return this.children.at(-1); }
    get textContent() { return this.children.map((c) => (c instanceof Node ? c.textContent : String(c))).join(' '); }
    set textContent(text) { this.children = [String(text)]; }
    all() { return this.children.flatMap((c) => (c instanceof Node ? [c, ...c.all()] : [])); }
    matches(selector) {
        const [last, ...above] = selector.trim().split(/\s+/).reverse();
        // « .search input » : l'ancêtre compte, sinon un autre champ passerait pour celui-ci.
        if (above.length && !this.parent?.closest(above.reverse().join(' '))) return false;
        const [, tag, id, classes] = /^([a-z]*)(?:#([\w-]+))?((?:\.[\w-]+)*)$/i.exec(last) || [];
        return !!last && (!tag || this.tagName === tag.toUpperCase()) && (!id || this.id === id)
            && (classes || '').split('.').filter(Boolean).every((c) => this.className.split(' ').includes(c));
    }
    querySelectorAll(selector) { return this.all().filter((n) => selector.split(',').some((s) => n.matches(s))); }
    querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
}

let selected = '';          // texte sélectionné hors d'un champ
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
    service_read: () => ({ password: SECRET }), service_disconnect: () => null, generate: () => 'mot-de-passe', strength: () => 4, settings: () => ({ theme: 'dark', lock_minutes: 10, clipboard_seconds: 30 }), lock: () => { stage = 'locked'; return null; }, copy_text: () => ({ seconds: 30 }), import_run: () => ({ added: 1, refused: [] }), import_read: () => ({ count: 0, duplicates: 0, attachments: 0, skipped: [], kinds: {} }), account_key: () => KEY, devices: () => [],
    enroll: () => ({ exists: false, escrow_checked: true, account: { device_name: 'Mac', server: 'https://v.test', org_name: 'Exemple', display_name: 'Dominique', escrow_threshold: 3, escrow_shares: 5, escrow_fingerprint: 'x' } }),
    enroll_create: () => { stage = 'unlocked'; return { account_key: KEY }; }, notice_dismiss: () => null,
    unlock: () => { stage = 'unlocked'; return null; }, sync: () => null, health: () => ({ total: 0, weak: [], reused: [], insecure_url: [] }),
};
let reader = null;          // lecture de fichier en cours
const asked = [];           // commandes reçues
const unknown = new Set();  // commandes sans réponse prévue : l'essai croirait observer autre chose
let sent = null;            // paramètres de la dernière demande d'import
let held = null;            // commande dont la réponse est retenue
let release = () => {};
const define = (name, value) => Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
define('Node', Node);
define('FileReader', class { constructor() { reader = this; } readAsDataURL() {} });
define('navigator', { platform: 'Linux' });
define('matchMedia', () => ({ matches: false, addEventListener() {} }));
const heard = {};           // écouteurs de la fenêtre
define('addEventListener', (name, fn) => { heard[name] = fn; });
define('getSelection', () => selected);
define('requestAnimationFrame', () => {});
define('setInterval', (fn) => { tick = fn; return 0; });
define('Event', class {});
define('document', { addEventListener: (name, fn) => { heard[name] = fn; }, body, documentElement: root, activeElement: null, createElement: (t) => new Node(t), createElementNS: (_, t) => new Node(t), querySelector: $ });
define('window', { __TAURI__: { core: { invoke: async (_, { command, args }) => {
    if (['import_run', 'copy_text', 'save', 'settings', 'copy', 'reveal', 'open_url', 'service_read'].includes(command)) sent = args;
    asked.push(command);
    if (!answers[command]) unknown.add(command);
    const answer = await answers[command]();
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

        // Premier envoi sans réponse, nom corrigé, renvoi : le poste garde le premier nom, et l'écran le dit.
        const { enroll: known } = answers;
        answers.enroll = () => { throw { code: 'offline', message: 'injoignable' }; };
        const naming = () => root.querySelectorAll('input').find((i) => i.attributes['aria-label'] === 'Nom de ce poste');
        naming().value = 'Mac';
        $('#toast').textContent = '';
        await submit();
        assert(root.textContent.includes('injoignable'), 'témoin : l\'envoi devait échouer');
        answers.enroll = known;
        naming().value = 'Portable';
        await submit();
        assert($('#toast').textContent.includes('« Mac »'), 'nom ignoré sans le dire, après une panne');
        await boot();
        await settle();
        naming().value = 'Mac';
        $('#toast').textContent = '';

        // Mauvais lien : la personne revient en arrière, et voit à quel serveur elle se confie.
        await submit();
        assert(root.textContent.includes('https://v.test'), 'adresse du serveur absente avant le choix du mot de passe');
        await click('Retour');
        assert(root.textContent.includes('Bienvenue'), 'impossible de revenir au lien');
        // Le poste est déjà inscrit sous ce nom : en laisser saisir un autre ferait croire qu'il est pris.
        const named = root.querySelectorAll('input').find((i) => i.attributes['aria-label'] === 'Nom de ce poste');
        const typed = root.querySelector('textarea');
        assert.equal(named.disabled, true, 'nom encore modifiable alors qu\'il ne servirait plus');
        typed.value = 'mcpvault://autre';
        typed.listeners.input({});
        assert.equal(named.disabled, false, 'un autre lien doit permettre un autre nom');
        named.value = 'Portable';
        await submit();
        assert($('#toast').textContent.includes('« Mac »'), 'nom ignoré sans le dire');
        await click('Retour');
        await submit();          // lien d'invitation
        await submit();          // mot de passe maître
        assert($('#app').textContent.includes(KEY), 'la clé de compte aurait dû être montrée');
        await tick();
        await settle();
        assert($('#app').textContent.includes(KEY), 'la surveillance ne doit pas retirer la clé tant que le coffre est ouvert');
        stage = 'locked';        // verrouillage par inactivité, décidé par le programme
        // Réveil : le retour de la fenêtre suffit, sans attendre le passage suivant.
        assert(heard.focus && heard.visibilitychange, 'réveil non surveillé');
        await heard.visibilitychange();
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

        // Refus d'une demande d'avant le verrouillage : la saisie commencée depuis reste.
        {
            const { S } = await import(pathToFileURL(path.join(folder, 'state.js')));
            const { service_read: before } = answers;
            stage = 'unlocked';
            await boot();
            for (const step of ['Coffres de service', 'web']) await click(step);
            let refuse;
            answers.service_read = () => new Promise((_, no) => { refuse = () => no({ code: 'locked', message: 'verrouillé' }); });
            await click('acces');
            stage = 'locked';
            await boot();
            stage = 'unlocked';
            await boot();
            await click('Nouvelle fiche');
            await click('Texte confidentiel');
            S.dirty = true;
            const open = root.querySelector('form');
            refuse();
            await settle();
            assert.deepEqual([root.querySelector('form') === open, S.dirty], [true, true], 'saisie perdue par un refus ancien');
            // Témoin : un refus de la session en cours, lui, relit l'état.
            S.editing = S.dirty = false;
            await boot();
            for (const step of ['Coffres de service', 'web']) await click(step);
            await click('acces');
            stage = 'locked';
            refuse();
            await settle();
            assert(!root.querySelector('nav'), 'témoin : l\'écran verrouillé aurait dû s\'afficher');
            answers.service_read = before;

            // Une étiquette dont le nom contient une virgule reste entière, fiche modifiée ou non.
            Object.assign(answers, {
                list: () => [{ id: 'f', title: 'Compte', subtitle: '', kind: 'note', tags: ['Finance, France', 'Pro'], trashed: false }],
                open: () => ({ id: 'f', tag: 't', kind: 'note', title: 'Compte', notes: 'n', tags: ['Finance, France', 'Pro'], fields: [], history: [] }),
                edit: () => ({ tag: 't', base: null, item: { kind: 'note', title: 'Compte', notes: 'n', tags: ['Finance, France', 'Pro'], fields: [], history: [] } }),
                save: () => null,
            });
            for (const [typed, expected] of [
                [null, ['Finance, France', 'Pro']],
                ['Finance, France, Pro, Neuve', ['Finance, France', 'Pro', 'Neuve']],
                ['Pro', ['Pro']],
                ['Finance, France, Finance, France, Pro', ['Finance, France', 'Finance', 'France', 'Pro']],
                ['Finance', ['Finance']],
            ]) {
                stage = 'unlocked';
                await boot();
                const { select } = await import(pathToFileURL(path.join(folder, 'app.js')));
                await select('f');
                await click('Modifier');
                const field = root.querySelectorAll('input').find((i) => i.placeholder === 'Travail, Banque…' || i.attributes.placeholder === 'Travail, Banque…');
                assert(field, 'témoin : le champ des étiquettes');
                if (typed !== null) field.value = typed;
                sent = null;
                await root.querySelector('form.page').listeners.submit({ preventDefault() {} });
                await settle();
                assert.deepEqual(sent.item.tags, expected, `étiquettes saisies : ${typed}`);
            }
            answers.list = () => [];

            // Aucune suite d'une réponse d'avant le verrouillage ne touche l'écran rouvert depuis.
            for (const [command, start] of [
                ['lock', async () => click('Verrouiller')],
                ['service_disconnect', async () => { await click('Coffres de service'); await click('Retirer le jeton de ce poste'); }],
                ['settings', async () => { await click('Réglages'); root.querySelectorAll('select')[0].listeners.change({ target: { value: 'dark' } }); }],
            ]) {
                stage = 'unlocked';
                await boot();
                asked.length = 0;
                held = command;
                await start();
                await settle();
                assert(asked.includes(command), `témoin : ${command} aurait dû être demandé`);
                const late = release;
                held = null;
                stage = 'locked';
                await tick();
                await settle();
                stage = 'unlocked';
                await boot();
                await click('Nouvelle fiche');
                await click('Texte confidentiel');
                S.dirty = true;
                const kept = root.querySelector('form.page');
                late();
                await settle();
                assert.deepEqual([root.querySelector('form.page') === kept, S.dirty, $('#layer').children.length], [true, true, 0], `saisie touchée par la suite de « ${command} »`);
                assert(!$('#toast').textContent.includes('verrouillé'), `erreur d'avant le verrouillage montrée après : ${command}`);
                S.editing = S.dirty = false;
            }
            stage = 'unlocked';
            await boot();
            await click('Réglages');
            assert($('#app').textContent.includes('Oublier ce poste'), 'les réglages doivent encore s\'ouvrir après une réponse périmée');

            // Proposition en cours de remise : ni second clic, ni « Écarter » entre-temps.
            Object.assign(answers, { proposals: () => [{ id: 7, reason: 'missing', created_at: '', item: { kind: 'note', title: 'Perdue' } }], proposal_accept: () => null, proposal_dismiss: () => null });
            const { go } = await import(pathToFileURL(path.join(folder, 'app.js')));
            const [, reviewed] = [await go('review'), root.querySelectorAll('button').filter((b) => ['Remettre', 'Écarter'].includes(b.textContent.trim()))];
            assert.equal(reviewed.length, 2, 'témoin : la proposition est affichée');
            asked.length = 0;
            held = 'proposal_accept';
            for (const b of [reviewed[0], reviewed[0], reviewed[1]]) { b.listeners.click({ target: b }); await settle(); }
            await $('#layer').querySelectorAll('button').at(-1).listeners.click({});
            await settle();
            assert.deepEqual(asked.filter((c) => c.startsWith('proposal_')), ['proposal_accept']);
            held = null;
            release();
            await settle();
            // Même règle pour tout bouton : une invitation d'appareil demandée deux fois n'en crée qu'une.
            answers.device_invite = () => ({ link: 'mcpvault://x' });
            await boot();
            await click('Réglages');
            asked.length = 0;
            held = 'device_invite';
            await click('Ajouter un poste');
            await click('Ajouter un poste');
            assert.equal(asked.filter((c) => c === 'device_invite').length, 1);
            held = null;
            release();
            await settle();
            await click('Terminé');

            // Fichier devenu illisible pendant sa lecture.
            await click('Choisir un fichier');
            picked.files = [{ size: 10 }];
            picked.listeners.change();
            reader.onerror();
            assert($('#toast').textContent.includes('illisible'), 'échec de lecture passé sous silence');

            // Compte oublié puis finalement gardé, ou l'inverse : chaque écran l'apprend.
            for (const [from, to] of [['unlocked', 'welcome'], ['welcome', 'locked'], ['locked', 'welcome']]) {
                stage = from;
                await boot();
                stage = to;
                await tick();
                await settle();
                assert.equal(S.app.stage, to, `écran resté sur « ${from} »`);
            }
            // Mais une ouverture en cours n'est pas interrompue par la surveillance.
            stage = 'locked';
            await boot();
            const opening = root.querySelector('form');
            stage = 'unlocked';
            await tick();
            await settle();
            assert(root.querySelector('form') === opening, 'écran d\'ouverture redessiné pendant l\'ouverture');

            // Jauge : la réponse de la première saisie arrive après celle de la seconde.
            const scores = [];
            answers.master_strength = () => new Promise((done) => scores.push(done));
            stage = 'welcome';
            await boot();
            await submit();
            const meter = root.querySelectorAll('div').find((n) => n.className.split(' ').includes('meter'));
            const typed = root.querySelectorAll('input').find((i) => i.listeners.input);
            for (const value of ['a', 'ab']) {
                typed.value = value;
                typed.listeners.input({});
                await new Promise((r) => setTimeout(r, 140));
            }
            assert.equal(scores.length, 2, 'témoin : deux estimations demandées');
            scores[1](4);
            await settle();
            scores[0](1);
            await settle();
            assert.equal(meter.dataset.score, 4, 'jauge d\'une saisie remplacée');
            stage = 'unlocked';
            await boot();
            await click('Réglages');

            // Une liste demandée avant un ajout, rendue après la liste qui le contient.
            {
                const { refresh, select } = await import(pathToFileURL(path.join(folder, 'app.js')));
                const { list: usual, open: shown } = answers;
                const row = (id) => ({ id, title: id, subtitle: '', kind: 'note', tags: [], trashed: false });
                const waiting = [];
                await go('all');
                answers.open = () => ({ id: 'neuve', tag: 't', kind: 'note', title: 'neuve', notes: 'n', tags: [], fields: [], history: [] });
                answers.list = () => new Promise((done) => waiting.push(done));
                const [old, recent] = [refresh(), (await settle(), refresh())];
                await settle();
                assert.equal(waiting.length, 2, 'témoin : deux lectures en cours');
                S.selected = 'neuve';
                waiting[1]([row('ancienne'), row('neuve')]);
                await recent;
                waiting[0]([row('ancienne')]);
                await old;
                assert.deepEqual([S.items.map((i) => i.id), S.catalog.length, S.selected], [['ancienne', 'neuve'], 2, 'neuve']);
                // Lecture échouée : la surveillance la redemande.
                answers.list = () => { throw { code: 'storage', message: 'x' }; };
                await refresh().catch(() => {});
                answers.list = () => [row('relue')];
                await tick();
                await settle();
                assert.deepEqual(S.items.map((i) => i.id), ['relue']);
                Object.assign(answers, { list: usual, open: shown });
                await select(null);
            }

            // Ouverture dont la réponse tarde : le poste a été relié à un autre compte entre-temps.
            {
                stage = 'locked';
                await boot();
                $('.unlock').querySelector('input').value = 'x';
                held = 'unlock';
                const opening = $('.unlock').querySelector('form').listeners.submit({ preventDefault() {} });
                await settle();
                const late = release;
                held = null;
                stage = 'unlocked';
                await boot();
                await click('Nouvelle fiche');
                await click('Texte confidentiel');
                S.dirty = true;
                const kept = root.querySelector('form.page');
                assert(kept, 'témoin : saisie commencée');
                late();
                await opening;
                await settle();
                assert.deepEqual([root.querySelector('form.page') === kept, S.dirty], [true, true], 'saisie effacée par une ancienne ouverture');
                S.editing = S.dirty = false;
                // Même retard, mais l'autre compte est verrouillé et son mot de passe en cours de saisie.
                stage = 'locked';
                await boot();
                held = 'unlock';
                const older = $('.unlock').querySelector('form').listeners.submit({ preventDefault() {} });
                await settle();
                const slow = release;
                held = null;
                stage = 'locked';
                await boot();
                const typed = $('.unlock').querySelector('input');
                typed.value = 'en cours de saisie';
                slow();
                await older;
                await settle();
                assert.equal($('.unlock')?.querySelector('input'), typed, 'mot de passe en cours de saisie effacé');
                // L'écran change encore pendant que l'ancienne réponse relit l'état : elle n'a plus son mot à dire.
                stage = 'locked';
                await boot();
                held = 'unlock';
                const oldest = $('.unlock').querySelector('form').listeners.submit({ preventDefault() {} });
                await settle();
                const answered = release;
                held = null;
                stage = 'locked';
                await boot();
                stage = 'unlocked';
                held = 'state';
                answered();
                await settle();
                const read = release;
                assert.notEqual(read, answered, 'témoin : état en cours de lecture');
                held = null;
                await $('.unlock').querySelector('form').listeners.submit({ preventDefault() {} });
                await settle();
                await click('Nouvelle fiche');
                await click('Texte confidentiel');
                S.dirty = true;
                const written = root.querySelector('form.page');
                assert(written, 'témoin : saisie commencée');
                read();
                await oldest;
                await settle();
                assert.deepEqual([root.querySelector('form.page') === written, S.dirty], [true, true], 'saisie effacée après la relecture de l\'état');
                // Règle générale, quel que soit l'appelant : coffre ouvert, redessiner n'efface pas une saisie.
                await boot();
                await settle();
                assert.deepEqual([root.querySelector('form.page') === written, S.dirty, $('#layer').children.length], [true, true, 0]);
                S.editing = S.dirty = false;
                // Redessinée sans avoir changé d'écran, l'ouverture aboutit.
                stage = 'locked';
                await boot();
                held = 'unlock';
                const again = $('.unlock').querySelector('form').listeners.submit({ preventDefault() {} });
                await settle();
                const answer = release;
                held = null;
                stage = 'locked'; // redessinée avant que l'ouverture ne soit faite
                await boot();
                assert($('.unlock'), 'témoin : écran d\'ouverture redessiné');
                stage = 'unlocked';
                answer();
                await again;
                await settle();
                assert($('.nav') && !$('.unlock'), 'coffre ouvert, mais écran resté verrouillé');
            }

            // Jeton de service en cours d'envoi : ni seconde demande, ni saisie qui se perdrait.
            {
                const { service_vaults: usual } = answers;
                answers.service_vaults = () => { throw { code: 'service_absent', message: 'x' }; };
                answers.service_connect = () => [];
                await go('service');
                const form = root.querySelector('form.body');
                const send = () => form.listeners.submit({ preventDefault() {}, currentTarget: form });
                $('.token').value = 'mon-jeton';
                held = 'service_connect';
                asked.length = 0;
                const first = send();
                await settle();
                const late = release;
                held = null;
                assert.equal(form.inert, true, 'saisie possible pendant la connexion');
                await send();
                assert.equal(asked.filter((c) => c === 'service_connect').length, 1);
                answers.service_vaults = usual;
                late();
                await first;
                await settle();
                assert($('#app').textContent.includes('web'), 'la connexion doit mener aux coffres');
            }

            // Corbeille : une fiche en conflit n'y expire pas, et la confirmation le dit.
            {
                const { select } = await import(pathToFileURL(path.join(folder, 'app.js')));
                const { list: usual, open: shown, branches } = answers;
                answers.open = () => ({ id: 'c', tag: 't', kind: 'note', title: 'c', notes: 'n', tags: [], fields: [], history: [] });
                answers.branches = () => [];
                for (const conflict of [true, false]) {
                    answers.list = () => [{ id: 'c', title: 'c', subtitle: '', kind: 'note', tags: [], trashed: false, conflict }];
                    await go('all');
                    await boot();
                    await select('c');
                    await settle();
                    await click('Mettre à la corbeille');
                    assert.equal($('#layer').textContent.includes('ne sont pas départagées'), conflict);
                    await click('Annuler');
                }
                Object.assign(answers, { list: usual, open: shown, branches });
                if (!branches) delete answers.branches;
                await select(null);
            }

            // Double clic : le deuxième clic n'agit pas sur ce que le premier vient de faire apparaître.
            {
                const passes = (node, detail) => ['mousedown', 'click'].every((name) => {
                    let through = true;
                    heard[name]({ target: node, detail, preventDefault() {}, stopImmediatePropagation() { through = false; } });
                    return through;
                });
                await go('all');
                const opener = $('.list').querySelectorAll('button')[0];
                assert(passes(opener, 1) && passes(opener, 2), 'deux clics rapides sur le même bouton comptent');
                await opener.listeners.click({});
                const entry = $('#layer').querySelector('.menu').querySelectorAll('button').at(-1);
                assert(!passes(entry, 2), 'fiche créée par le deuxième clic d\'un double clic');
                assert(!passes($('.veil'), 2), 'fenêtre refermée par le deuxième clic');
                assert(passes(entry, 1), 'un clic voulu compte');
                await click('Annuler');
            }

            // Fermeture retenue : la raison est dite une fois, quel que soit celui qui relit l'état le premier.
            {
                const { state } = answers;
                const { refresh } = await import(pathToFileURL(path.join(folder, 'app.js')));
                let count = 0;
                answers.state = () => ({ ...state(), clipboard_stuck: count });
                for (const reader of [tick, refresh, boot]) {
                    count += 1;
                    $('#toast').textContent = '';
                    await reader();
                    assert($('#toast').textContent.includes('presse-papiers'), `fenêtre restée ouverte sans explication (${count})`);
                    $('#toast').textContent = '';
                    for (const next of [tick, refresh, boot]) await next();
                    assert.equal($('#toast').textContent, '', 'répété sans nouvelle fermeture');
                }
                answers.state = state;
                await tick();
            }

            // Ancienne connexion ou synchronisation : le jeton saisi depuis reste.
            {
                const { service_vaults: usual } = answers;
                const { refresh } = await import(pathToFileURL(path.join(folder, 'app.js')));
                answers.service_vaults = () => { throw { code: 'service_absent', message: 'x' }; };
                answers.service_connect = () => [];
                await go('service');
                const old = root.querySelector('form.body');
                held = 'service_connect';
                const first = old.listeners.submit({ preventDefault() {}, currentTarget: old });
                await settle();
                held = null;
                await go('generator');
                await go('service');
                const typed = $('.token');
                typed.value = 'SECONDE-SAISIE';
                release();
                await first;
                await settle();
                await refresh(true);
                await settle();
                assert(typed.isConnected && typed.value === 'SECONDE-SAISIE', 'jeton en cours de saisie effacé');
                // Commencé pendant que la page se prépare, quel que soit ce qui la redessine.
                for (const redraw of [() => refresh(true), () => go('service')]) {
                    await go('generator');
                    await go('service');
                    const field = $('.token');
                    const absent = answers.service_vaults;
                    let refuse = null;
                    answers.service_vaults = () => new Promise((_, no) => { refuse = () => no({ code: 'service_absent', message: 'x' }); });
                    const drawing = redraw();
                    await settle();
                    assert(refuse && field.isConnected, 'témoin : page en préparation, ancien formulaire encore là');
                    field.value = 'PENDANT';
                    refuse();
                    await drawing;
                    answers.service_vaults = absent;
                    assert(field.isConnected && field.value === 'PENDANT', 'jeton saisi pendant le redessin effacé');
                }
                // Aller ailleurs reste possible.
                await go('generator');
                assert(!$('.token') && $('#app').textContent.includes('Générateur'));
                answers.service_vaults = usual;
            }

            // Suite tardive d'une action quittée : elle ne touche ni la page ni la fiche ouvertes depuis.
            {
                const before = { ...answers };
                const { select } = await import(pathToFileURL(path.join(folder, 'app.js')));
                const items = ['a', 'b'].map((id) => ({ id, kind: 'login', title: 'Fiche ' + id, subtitle: '', favorite: false, trashed: false, tags: [] }));
                Object.assign(answers, { list: () => items, health: () => ({ total: 1, weak: ['a'], reused: [], insecure_url: [] }), trash: () => null, branches: () => [],
                    open: () => ({ tag: 't', kind: 'login', title: 'Fiche', trashed: false, favorite: false, tags: [], fields: [], notes: '', history: [], updated_at: '' }),
                    service_vaults: () => { throw { code: 'service_absent', message: 'x' }; } });
                const trash = async () => {
                    await go('all');
                    await select('a');
                    await settle();
                    await click('Mettre à la corbeille');
                    held = 'trash';
                    root.querySelector('#layer').querySelectorAll('button').at(-1).listeners.click({ target: null });
                    await settle();
                };
                const pick = async () => {
                    await go('health');
                    held = 'list';
                    await click('Fiche a');
                };
                for (const [name, start] of Object.entries({ trash, pick })) {
                    await start();
                    const late = release;
                    held = null;
                    $('#layer').replaceChildren();
                    await go('service');
                    const field = $('.token');
                    field.value = 'EN COURS';
                    late();
                    await settle();
                    assert(field.isConnected && field.value === 'EN COURS', `${name} : jeton effacé par une action quittée`);
                    field.value = '';
                    assert.equal(S.view, 'service');
                }
                // Chaque protection seule : une page sans liste n'est jamais remplacée par une fiche…
                await go('service');
                const alone = $('.token');
                await select('a');
                await settle();
                assert(alone.isConnected, 'fiche dessinée par-dessus une page');
                // … et une fiche demandée ailleurs ne s'ouvre pas dans la liste choisie depuis.
                await pick();
                const later = release;
                held = null;
                await go('star');
                later();
                await settle();
                assert.deepEqual([S.view, S.selected], ['star', null]);
                // Une autre fiche ouverte pendant la mise à la corbeille le reste ; la même se ferme.
                for (const [opened, left] of [['b', 'b'], ['a', null]]) {
                    await trash();
                    const late = release;
                    held = null;
                    $('#layer').replaceChildren();
                    await select(opened);
                    late();
                    await settle();
                    assert.equal(S.selected, left);
                }
                await pick();
                held = null;
                release();
                await settle();
                assert.deepEqual([S.view, S.selected], ['all', 'a'], 'témoin : le chemin direct ouvre bien la fiche');
                // Refusée : la fiche reste ouverte.
                answers.trash = () => { throw { code: 'invalid', message: 'refus' }; };
                await trash();
                held = null;
                await settle();
                assert.equal(S.selected, 'a');
                $('#layer').replaceChildren();

                // Une lecture en échec n'est jamais affichée comme une absence, et se réessaie.
                Object.assign(answers, { service_vaults: before.service_vaults, trash: () => null });
                const cases = { health: ['health', 'Aucun mot de passe faible'], proposals: ['review', 'Rien à vérifier'], service_keys: ['service', 'Aucun secret ici'] };
                for (const [command, [view, absent]] of Object.entries(cases)) {
                    S.service = { vault: 'web', prefix: '' };
                    answers[command] = () => { throw { code: 'offline', message: 'panne' }; };
                    await go(view);
                    const text = $('#app').textContent;
                    assert(text.includes('Lecture impossible') && !text.includes(absent), `${command} : échec présenté comme une absence`);
                    answers[command] = () => (command === 'health' ? { total: 0, weak: [], reused: [], insecure_url: [] } : []);
                    await click('Réessayer');
                    assert($('#app').textContent.includes(absent), `${command} : témoin`);
                }
                items[0].conflict = true;
                answers.branches = () => { throw { code: 'storage', message: 'panne' }; };
                await go('all');
                await select('a');
                await settle();
                const text = $('.detail').textContent;
                assert(text.includes('pas pu être lues') && !text.includes('0 versions'), text);
                S.service = { vault: null, prefix: '' };
                for (const name of Object.keys(answers)) if (!(name in before)) delete answers[name];
                Object.assign(answers, before);
                await go('all');
            }

            // Fenêtre demandée depuis une page quittée : rien ne s'ouvre par-dessus la suivante.
            {
                const link = { device_invite: () => ({ link: 'mcpvault://x' }) };
                Object.assign(answers, link);
                const secret = async () => { S.service = { vault: 'web', prefix: '' }; await go('service'); };
                const cases = [
                    ['service_read', secret, 'acces'],
                    ['account_key', () => go('settings'), 'Afficher'],
                    ['device_invite', () => go('settings'), 'Ajouter un poste'],
                    ['account_key', () => go('settings'), 'Ajouter un poste'],
                ];
                for (const [command, start, press] of cases) {
                    for (const leaves of [false, true]) {
                        await start();
                        held = command;
                        await click(press);
                        const late = release;
                        held = null;
                        if (leaves) await go('generator');
                        late();
                        await settle();
                        assert.equal($('#layer').children.length > 0, !leaves, `${press} (${command}) : ${leaves ? 'fenêtre ouverte sur une autre page' : 'témoin'}`);
                        $('#layer').replaceChildren();
                    }
                }
                for (const leaves of [false, true]) {
                    await go('settings');
                    await click('Choisir un fichier');
                    picked.files = [{ size: 10 }];
                    picked.listeners.change();
                    held = 'import_read';
                    reader.result = 'data:,x';
                    const reading = reader.onload();
                    await settle();
                    const late = release;
                    held = null;
                    if (leaves) await go('generator');
                    $('#toast').textContent = '';
                    late();
                    await reading;
                    assert.equal($('#layer').children.length > 0, !leaves, 'aperçu');
                    assert.equal($('#toast').textContent.includes('Import non commencé'), leaves);
                    $('#layer').replaceChildren();
                }
                delete answers.device_invite;
                S.service = { vault: null, prefix: '' };
            }

            // Réglage enregistré pendant une lecture de l'état : cette lecture ne le défait pas.
            {
                const { state, settings: usual } = answers;
                const { refresh } = await import(pathToFileURL(path.join(folder, 'app.js')));
                let theme = 'light';
                answers.state = () => { const now = state(); return { ...now, settings: { ...now.settings, theme } }; };
                answers.settings = () => ({ theme: theme = 'dark', lock_minutes: 10, clipboard_seconds: 30 });
                await refresh();
                await go('settings');
                held = 'state';
                const reading = refresh();
                await settle();
                const late = release;
                held = null;
                root.querySelectorAll('select').at(-1).listeners.change({ target: { value: 'dark' } });
                await settle();
                assert.equal(S.app.settings.theme, 'dark', 'témoin : réglage appliqué');
                late();
                await reading;
                assert.equal(S.app.settings.theme, 'dark', 'réglage défait par une lecture plus ancienne');
                // Une lecture faite ensuite, elle, fait foi.
                theme = 'light';
                await refresh();
                assert.equal(S.app.settings.theme, 'light');
                Object.assign(answers, { state, settings: usual });
                await refresh();
                await go('all');
            }

            // Import de 100 000 étiquettes : la navigation reste immédiate, et celle qui est ouverte y figure.
            {
                const { list } = answers;
                const many = Array.from({ length: 5000 }, (_, i) => ({ id: 'm' + i, kind: 'note', title: 'N' + i, subtitle: '', favorite: false, trashed: false, tags: ['Travail', ...Array.from({ length: 20 }, (_, j) => `e${i}-${j}`)] }));
                answers.list = () => many;
                const begun = process.hrtime.bigint();
                await go('tag', 'e4999-19');
                await settle();
                const took = Number(process.hrtime.bigint() - begun) / 1e6;
                const menu = $('.nav').textContent;
                const entries = $('.nav').querySelectorAll('button').filter((b) => /^\s*(e\d+-\d+|Travail)/.test(b.textContent.trim()));
                assert.equal(entries.length, 101);
                assert(/Travail\s+5000/.test(menu) && menu.includes('e4999-19') && menu.includes('100001'), 'étiquettes utiles absentes');
                assert(took < 2000, `navigation construite en ${took} ms`);
                answers.list = list;
                await go('all');
            }

            // Mot de passe maître perdu, ou oubli interrompu : l'écran d'ouverture permet d'oublier le poste.
            stage = 'locked';
            await boot();
            await click('Oublier ce poste');
            assert($('#layer').textContent.includes('pour confirmer'), 'aucune issue depuis l\'écran d\'ouverture');
            await click('Annuler');
            stage = 'unlocked';
            await boot();
            await click('Réglages');

            // Deux réglages changés, le premier traîne : au verrouillage, le second ne part plus.
            for (const locked of [false, true]) {
                const [theme] = root.querySelectorAll('select');
                asked.length = 0;
                held = 'settings';
                theme.listeners.change({ target: { value: 'dark' } });
                theme.listeners.change({ target: { value: 'light' } });
                await settle();
                const late = release;
                held = null;
                if (locked) { stage = 'locked'; await tick(); await settle(); }
                late();
                await settle();
                assert.equal(asked.filter((c) => c === 'settings').length, locked ? 1 : 2, locked ? 'réglage écrit après le verrouillage' : 'témoin : les deux partent');
            }

            // Dossier lent à s'ouvrir : l'ancienne liste, encore à l'écran, vise toujours son dossier.
            stage = 'unlocked';
            await boot();
            const { service_keys: keys } = answers;
            answers.service_keys = () => ['prod/', 'acces'];
            for (const step of ['Coffres de service', 'web']) await click(step);
            held = 'service_keys';
            await click('prod');
            sent = null;
            await click('acces');
            assert.equal(sent.path, 'acces', 'secret d\'un autre dossier que celui affiché');
            held = null;
            release();
            await settle();
            await click('Fermer');
            sent = null;
            await click('acces');
            assert.equal(sent.path, 'prod/acces', 'témoin : le dossier est ensuite ouvert');
            await click('Fermer');
            answers.service_keys = keys;
        }

        // Copie par le clavier ou le menu : toujours celle que le programme efface, jamais celle du système.
        stage = 'unlocked';
        await boot();
        const native = async (name, focused, text = '') => {
            let kept = true;
            sent = null;
            selected = text;
            document.activeElement = focused;
            await heard[name]({ preventDefault() { kept = false; } });
            selected = '';
            document.activeElement = body;
            return [kept, sent?.text];
        };
        const field = { selectionStart: 2, selectionEnd: 5, value: 'abSECde', type: 'text', events: 0,
            setRangeText(_, a, b) { this.value = this.value.slice(0, a) + this.value.slice(b); }, dispatchEvent() { this.events += 1; }, closest: () => null };
        assert.deepEqual(await native('copy', body, SECRET), [false, SECRET]);
        assert.deepEqual(await native('copy', field), [false, 'SEC']);
        assert.equal(field.value, 'abSECde');
        assert.deepEqual(await native('copy', { ...field, type: 'password' }), [false, undefined], 'une valeur masquée ne se copie pas');
        assert.deepEqual(await native('copy', body), [true, undefined], 'sans sélection, rien à faire');
        // Pendant une coupe, le formulaire attend : enregistré, il partirait avec le texte coupé.
        const around = new Node('form');
        const cutting = { ...field, value: 'abSECde', closest: () => around };
        held = 'copy_text';
        const cut = native('cut', cutting);
        await settle();
        assert.deepEqual([around.inert, cutting.value], [true, 'abSECde']);
        held = null;
        release();
        await cut;
        assert.deepEqual([around.inert, cutting.value], [false, 'abde']);
        const copies = answers.copy_text;
        answers.copy_text = () => { throw { code: 'invalid', message: 'refus' }; };
        await native('cut', field);
        assert.equal(field.value, 'abSECde', 'rien n\'est retiré si la copie a échoué');
        answers.copy_text = copies;
        assert.deepEqual([await native('cut', field), field.value, field.events], [[false, 'SEC'], 'abde', 1]);

        // Saisie pendant l'enregistrement : le formulaire est figé, puis rendu si l'enregistrement échoue.
        const card = { id: 'f', title: 'Forum', kind: 'note', subtitle: '', tags: [], favorite: false, fields: [], history: [], notes: 'v1', updated_at: '' };
        Object.assign(answers, { list: () => [card], open: () => card, edit: () => ({ item: card, tag: 't', base: null }), save: () => null });
        const { select } = await import(pathToFileURL(path.join(folder, 'app.js')));
        const editor = () => root.querySelector('form');
        const start = async () => { await boot(); await select('f'); await settle(); await click('Modifier'); };
        await start();
        held = 'save';
        const saving = editor().listeners.submit({ preventDefault() {} });
        await settle();
        const frozen = editor();
        assert.equal(frozen.inert, true, 'saisie possible pendant l\'enregistrement');
        asked.length = 0;
        await frozen.listeners.submit({ preventDefault() {} });
        assert(!asked.includes('save'), 'enregistré deux fois');
        held = null;
        release();
        await saving;
        await settle();
        assert(!editor(), 'témoin : le formulaire se ferme une fois la fiche enregistrée');
        await start();
        answers.save = () => { throw { code: 'invalid', message: 'refus' }; };
        await editor().listeners.submit({ preventDefault() {} });
        await settle();
        assert.equal(editor().inert, false, 'le formulaire doit être rendu après un échec');
        // Quitté pendant l'enregistrement : la réponse ne ferme pas la saisie suivante.
        answers.save = () => null;
        held = 'save';
        const left = editor().listeners.submit({ preventDefault() {} });
        await settle();
        const { S } = await import(pathToFileURL(path.join(folder, 'state.js')));
        S.dirty = false;
        await start();
        held = null;
        release();
        await left;
        await settle();
        assert(editor(), 'la saisie commencée ensuite a été fermée');
        S.editing = S.dirty = false;
        // Entre la fin de l'enregistrement, ou un départ, et l'écran suivant : plus de formulaire où taper.
        for (const [slow, action] of [['state', () => editor().listeners.submit({ preventDefault() {} })], ['list', () => click('Favoris')]]) {
            await start();
            held = slow;
            const leaving = action();
            await settle();
            assert.equal(asked.at(-1), slow, 'témoin : la suite attend bien cette réponse');
            assert(!root.querySelector('form.page'), `saisie encore possible, puis perdue, pendant « ${slow} »`);
            held = null;
            release();
            await leaving;
            await settle();
        }

        // Une réponse lente ne remplace jamais un formulaire ouvert entre-temps.
        const late = async (command, before, meanwhile, text) => {
            held = command;
            await before();
            const first = release;
            held = null;
            await meanwhile();
            const open = editor();
            assert(open, `témoin : formulaire ouvert (${text})`);
            first();
            await settle();
            assert.equal(editor(), open, text);
            S.editing = S.dirty = false;
        };
        const show = async () => { await boot(); await select('f'); await settle(); };
        const add = async () => { await click('Nouvelle fiche'); await click('Texte confidentiel'); };
        await show();
        await late('edit', () => click('Modifier'), async () => { await select('f'); await click('Modifier'); }, '« Modifier » redemandé après avoir resélectionné la fiche');
        await show();
        card.conflict = true;
        answers.branches = () => [];
        await late('branches', async () => { select('f'); await settle(); }, () => click('Modifier'), 'versions en conflit affichées trop tard');
        card.conflict = false;
        await show();
        await late('health', () => click('Santé'), add, 'page préparée trop tard');
        assert.equal(S.view, 'all');
        await show();
        await late('list', () => click('Favoris'), add, 'liste relue trop tard');
        // « Annuler » : le formulaire part tout de suite.
        await start();
        held = 'open';
        await click('Annuler');
        assert(!editor(), 'saisie possible après « Annuler »');
        held = null;
        release();
        await settle();
        // Une note n'a rien à copier d'un geste : ni demande, ni message d'erreur.
        Object.assign(answers, { list: () => [{ ...card, kind: 'note' }], open: () => ({ ...card, kind: 'note', tag: 'v9' }) });
        await show();
        asked.length = 0;
        heard.keydown({ metaKey: true, key: 'c', preventDefault() {} });
        root.querySelector('.row').listeners.dblclick();
        await settle();
        assert(!asked.includes('copy'), 'une note demande la copie d\'un mot de passe');
        Object.assign(answers, { list: () => [] });

        // Modifier une fiche ne montre aucun secret, même sur plusieurs lignes : une clé privée se voile et se dévoile.
        const { edit: before } = answers;
        answers.edit = () => ({ item: { ...card, kind: 'certificate', notes: '', history: [], updated_at: '', fields: [
            { name: 'certificate', label: '', kind: 'text', value: 'PUBLIC' }, { name: 'private_key', label: '', kind: 'secret', value: 'PRIVE\nSUITE' }, { name: 'password', label: '', kind: 'secret', value: 'court' }] } });
        await start();
        const entered = (name) => root.querySelectorAll('input,textarea').find((n) => n.attributes['aria-label'] === name);
        const open = (name) => (entered(name).tagName === 'TEXTAREA' ? !entered(name).classList.contains('veiled') : entered(name).type !== 'password');
        assert.deepEqual(['Certificat', 'Clé privée', 'Mot de passe'].map(open), [true, false, false], 'secret affiché dès « Modifier »');
        for (const name of ['Clé privée', 'Mot de passe']) {
            const eye = entered(name).parent.querySelector('button');
            for (const expected of [true, false]) { eye.listeners.click({ target: eye }); await settle(); assert.equal(open(name), expected, name); }
        }
        assert(fs.readFileSync(path.join(ui, 'app.css'), 'utf8').includes('textarea.veiled { -webkit-text-security: disc; }'), 'le voile doit avoir un effet');
        const key = Object.assign(entered('Clé privée'), { selectionStart: 0, selectionEnd: 5 });
        asked.length = 0;
        await native('copy', key);
        assert(!asked.includes('copy_text'), 'une valeur voilée se copie sans avoir été dévoilée');
        const drag = (node) => { let kept = true; document.activeElement = node; heard.dragstart({ target: {}, preventDefault() { kept = false; } }); return kept; };
        assert.deepEqual([drag(key), drag(entered('Certificat'))], [false, true], 'glisser : une valeur voilée reste en place, une autre non');
        document.activeElement = null;
        S.editing = S.dirty = false;
        answers.edit = before;
        Object.assign(answers, { list: () => [] });

        // Une action sur un champ désigné par sa place nomme la version affichée.
        Object.assign(answers, { list: () => [{ ...card, kind: 'login' }], open: () => ({ ...card, kind: 'login', tag: 'v7', history: ['2025-01-01T00:00:00Z'],
            fields: [{ name: 'username', kind: 'text', value: 'u' }, { name: 'password', kind: 'secret', secret: true, value: '' }, { name: 'url', kind: 'url', value: 'a.fr' }] }),
            copy: () => ({ seconds: 30 }), reveal: () => 'x', open_url: () => null });
        await show();
        for (const label of ['Copier Identifiant', 'Afficher', 'Ouvrir le site', 'Copier']) {
            sent = null;
            await click(label);
            assert.equal(sent?.tag, 'v7', `« ${label} » sans la version affichée`);
        }
        // La copie rapide vise le champ utile du type, et seuls les types présents sont dans la barre.
        for (const [kind, name, entry] of [['card', 'number', 'Cartes bancaires'], ['api', 'api_key', "Clés d'API"], ['server', 'password', 'Serveurs']]) {
            const mine = { ...card, kind };
            Object.assign(answers, { list: () => [mine], open: () => ({ ...mine, tag: 'v8', history: [], fields: [] }) });
            await show();
            const entries = root.querySelectorAll('.nav-item').map((n) => n.textContent);
            assert(entries.some((e) => e.includes(entry)) && !entries.some((e) => e.includes('Passeports')), entries.join(' | '));
            const row = root.querySelector('.row');
            for (const quick of [() => heard.keydown({ metaKey: true, key: 'c', preventDefault() {} }), () => row.listeners.dblclick()]) {
                sent = null;
                quick();
                await settle();
                assert.deepEqual(sent, { id: card.id, name }, `${kind} : copie rapide`);
            }
        }
        Object.assign(answers, { list: () => [] });

        // Deux réglages changés coup sur coup : le second ne remet pas l'ancienne valeur du premier.
        await boot();
        await click('Réglages');
        const kept = [];
        let stored = answers.state().settings;
        const { state } = answers;
        answers.state = () => ({ ...state(), settings: stored });
        answers.settings = () => { kept.push(sent.settings); return (stored = { ...stored, ...sent.settings }); };
        const choose = (name, value) => root.querySelectorAll('select').find((n) => n.attributes['aria-label'] === name).listeners.change({ target: { value } });
        choose('lock_minutes', '1');
        choose('clipboard_seconds', '15');
        await settle();
        assert.deepEqual(kept, [{ lock_minutes: 1 }, { clipboard_seconds: 15 }], 'seul le réglage changé doit partir');
        // Page quittée puis rouverte pendant l'enregistrement : elle attend, puis montre la valeur gardée.
        held = 'settings';
        choose('lock_minutes', '5');
        await settle();
        const confirm = release;
        held = null;
        await click('Générateur');
        await click('Réglages');
        confirm();
        await settle();
        const option = root.querySelectorAll('select').find((n) => n.attributes['aria-label'] === 'lock_minutes').children.find((o) => 'selected' in o.attributes);
        assert.equal(option.value, 5, 'ancienne valeur affichée');
        answers.state = state;

        // Générateur : rien à utiliser tant qu'aucun tirage n'est revenu, puis seulement le dernier demandé.
        const { generator } = await import(pathToFileURL(path.join(folder, 'item.js')));
        const used = [];
        let draw = 0;
        Object.assign(answers, { generate: () => `tirage${++draw}`, strength: () => 4 });
        held = 'generate';
        const box = generator((text) => used.push(text));
        const press = (text) => box.querySelectorAll('button').find((b) => b.textContent.includes(text)).listeners.click();
        await settle();
        const older = release;
        press('Utiliser');
        held = null;
        press('Autre');
        await settle();
        older();
        await settle();
        press('Utiliser');
        assert.deepEqual(used, ['tirage2']);

        // Recherche : une réponse ancienne n'est pas gardée pour la nouvelle question.
        await boot();
        const search = root.querySelectorAll('input').find((n) => n.attributes['aria-label'] === 'Rechercher');
        answers.list = () => [{ ...card, title: S.query || 'tout' }];
        held = 'list';
        S.query = 'an';
        const typing = search.listeners.input({ target: { value: 'an' } });
        await settle();
        release();
        await settle();          // la recherche « an » est maintenant retenue
        const old = release;
        held = null;
        await search.listeners.input({ target: { value: 'anne' } });
        old();
        await typing;
        await settle();
        assert.equal(S.items[0].title, 'anne');
        S.query = '';
        answers.list = () => [];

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

        // Fiches refusées : une fenêtre les nomme et reste ; un message fugitif n'aurait donné que leur nombre.
        for (const refused of [[], ['Banque : trop longue', 'Serveur : trop longue']]) {
            answers.import_run = () => ({ added: 1, refused });
            stage = 'unlocked';
            await boot();
            await click('Réglages');
            await click('Choisir un fichier');
            picked.files = [{ size: 10 }];
            picked.listeners.change();
            reader.result = 'data:,AAAA';
            await reader.onload();
            await settle();
            await $('#layer').querySelectorAll('button').find((b) => b.textContent.includes('Importer')).listeners.click({});
            await settle();
            for (const text of ['Banque', 'Serveur']) assert.equal($('#layer').textContent.includes(text), refused.length > 0, `fiche refusée non nommée (${text})`);
        }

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

        // Clé de compte notée : l'avis cesse. Pas avant.
        stage = 'welcome';
        await boot();
        await submit();
        asked.length = 0;
        await submit();
        await submit();
        assert(!asked.includes('notice_dismiss'), 'avis retiré sans que la clé soit notée');
        root.querySelectorAll('input').find((n) => n.type === 'checkbox').checked = true;
        await submit();
        assert(asked.includes('notice_dismiss') && root.querySelector('nav'), 'clé notée : l\'avis devait cesser et le coffre s\'ouvrir');
    } finally {
        fs.rmSync(folder, { recursive: true });
    }
    assert.deepEqual([...unknown], [], 'commandes sans réponse prévue par cet essai');
    process.exitCode = 0;
    console.log('✓ aucune réponse tardive affichée après un verrouillage');
})().catch((error) => { console.error(error); process.exit(1); });
