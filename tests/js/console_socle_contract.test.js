#!/usr/bin/env node
'use strict';
/* Contrat du socle de la console (v0.31.0), exécuté sous Node.
 *
 * Les VRAIS scripts de static/js sont chargés ensemble, dans l'ordre d'admin.html,
 * comme le fait le navigateur. On vérifie ce que la CSP sans 'unsafe-inline' et la
 * session en mémoire exigent :
 *   1. aucun code ni style en ligne, dans la page comme dans le HTML produit ;
 *   2. chaque action déclarée existe dans la liste fermée d'app.js ;
 *   3. un argument hostile reste une donnée ;
 *   4. la déconnexion efface l'affichage et neutralise les réponses tardives ;
 *   5. le jeton n'est jamais persisté ;
 *   6. les saisies qui ouvriraient trop de droits sont bloquées avant l'envoi.
 */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const STATIC = path.join(__dirname, '..', '..', 'src', 'mcp_vault', 'static');
const html = fs.readFileSync(path.join(STATIC, 'admin.html'), 'utf8');
const scripts = [...html.matchAll(/<script src="\/admin\/static\/(js\/[a-z]+\.js)" defer><\/script>/g)].map(m => m[1]);
const sources = scripts.map(f => fs.readFileSync(path.join(STATIC, f), 'utf8'));

/* ── DOM minimal : chaque id demandé existe, on observe ce qui y est écrit ── */
function makeWorld() {
    const elements = new Map();
    const listeners = {};
    const make = (id) => ({
        id, value: '', textContent: '', innerHTML: '', hidden: false, open: false, checked: false, dataset: {}, purged: 0,
        classList: { add() {}, remove() {}, contains: () => false },
        replaceChildren() { this.innerHTML = ''; this.textContent = ''; this.purged++; },
        toggleAttribute() {}, setAttribute() {}, removeAttribute() {}, focus() {}, scrollIntoView() {},
        addEventListener() {}, querySelector: () => null, querySelectorAll: () => [],
        showModal() { this.open = true; }, close() { this.open = false; },
    });
    const get = (id) => { if (!elements.has(id)) elements.set(id, make(id)); return elements.get(id); };
    const pages = ['dashboard', 'vaults', 'pki', 'tokens', 'policies', 'activity'].map(p => get(`page-${p}`));
    const storage = { writes: [], setItem(...a) { this.writes.push(a); }, getItem: () => null, removeItem() {} };
    const world = {
        console, URLSearchParams, AbortController, DOMException, TextEncoder, setTimeout: () => 0, clearTimeout() {},
        setInterval: () => 1, clearInterval() {}, sessionStorage: storage, localStorage: storage,
        navigator: { clipboard: { writeText: async () => {} } }, window: { addEventListener() {} },
        alerts: [], confirms: [], confirmAnswer: true,
        document: {
            hidden: false, getElementById: get, createElement: () => make(''),
            addEventListener: (type, fn) => { (listeners[type] = listeners[type] || []).push(fn); },
            querySelectorAll: (sel) => sel === '[data-page]' ? pages
                : sel === '#app input, #app textarea, dialog input, dialog textarea' ? [get('wsPath'), get('sgPublicKey')]
                : sel === 'dialog' ? [get('modalWriteSecret')] : [],
        },
    };
    world.alert = (m) => world.alerts.push(m);
    world.confirm = (m) => { world.confirms.push(m); return world.confirmAnswer; };
    vm.createContext(world);
    scripts.forEach((name, i) => vm.runInContext(sources[i], world, { filename: name }));
    return { world, get, pages, storage, evaluate: (code) => vm.runInContext(code, world) };
}
const tick = async () => { for (let i = 0; i < 10; i++) await new Promise(r => setImmediate(r)); };
const reply = (body, status = 200) => ({ status, json: async () => body });

(async () => {
    /* 1. Rien en ligne : la CSP refuserait ces éléments, l'écran serait muet. */
    assert.ok(scripts.length >= 10 && scripts.at(-1) === 'js/app.js', `scripts chargés : ${scripts}`);
    assert.strictEqual((html.match(/<script/g) || []).length, scripts.length, 'script en ligne ou non différé');
    const inline = /<[a-z][^>]*?\s(on[a-z]+|style)\s*=\s*["'$]/i;
    assert.ok(inline.test('<p style="x">') && inline.test('<a href="#" onclick="x()">'), 'le détecteur détecte');
    for (const [name, text] of [['admin.html', html], ...scripts.map((s, i) => [s, sources[i]])]) {
        const found = text.match(inline);
        assert.ok(!found, `code ou style en ligne dans ${name} : ${found && found[0].slice(0, 90)}`);
    }

    /* 1 bis. Le WAF ÉCRASE la CSP de l'application : deux politiques divergentes
       rendraient un écran muet en production seulement. */
    const racine = path.join(__dirname, '..', '..');
    const applicative = [...fs.readFileSync(path.join(racine, 'src', 'mcp_vault', 'admin', 'middleware.py'), 'utf8')
        .match(/CONTENT_SECURITY_POLICY = \(([\s\S]*?)\n\)/)[1].matchAll(/"([^"]*)"/g)].map(m => m[1]).join('');
    const waf = fs.readFileSync(path.join(racine, 'waf', 'Caddyfile'), 'utf8').match(/Content-Security-Policy "([^"]+)"/)[1];
    assert.strictEqual(waf, applicative, 'CSP différente entre WAF et application');
    assert.ok(/script-src 'self';/.test(waf) && !waf.includes('unsafe'), waf);

    /* 2. Toute action déclarée existe, et réciproquement aucune n'est morte. */
    const { evaluate } = makeWorld();
    const known = evaluate('Object.keys(ACTIONS)');
    const declared = new Set([...html.matchAll(/data-action="([^"]+)"/g)].map(m => m[1]));
    for (const text of sources) {
        for (const m of text.matchAll(/act\('([A-Za-z]+)'/g)) declared.add(m[1]);
        for (const m of text.matchAll(/act\([a-z]+ \? '([A-Za-z]+)' : '([A-Za-z]+)'/g)) { declared.add(m[1]); declared.add(m[2]); }
        for (const m of text.matchAll(/action: '([A-Za-z]+)'/g)) declared.add(m[1]);
    }
    for (const name of declared) assert.ok(known.includes(name), `action sans gestionnaire : ${name}`);
    for (const name of known) assert.ok(declared.has(name), `gestionnaire inutilisé : ${name}`);
    const changes = evaluate('Object.keys(CHANGES)');
    for (const m of [html, ...sources].join('').matchAll(/data-change="([^"]+)"/g)) assert.ok(changes.includes(m[1]), m[1]);

    /* 3. Un argument hostile reste une donnée, à l'octet près. */
    const hostile = `x" onmouseover="alert(1)' <img src=x onerror=alert(1)> &quot;`;
    const attributes = evaluate(`act('selectVault', ${JSON.stringify(hostile)})`);
    const value = attributes.match(/^data-action="selectVault" data-args="([^"]*)"$/);
    assert.ok(value && !/[<>']/.test(value[1]), `attribut cassé : ${attributes}`);
    const decoded = value[1].replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
    assert.deepStrictEqual(JSON.parse(decoded), [hostile]);
    assert.strictEqual(evaluate('esc(0)'), '0', 'un zéro doit rester visible');

    /* 4. Déconnexion : écran vidé, saisies vidées, réponse tardive sans effet. */
    {
        const w = makeWorld();
        let release;
        w.world.fetch = async (url) => url.endsWith('/health') ? reply({ status: 'ok', version: '9' })
            : url.endsWith('/whoami') ? reply({ status: 'ok', permissions: ['admin'], client_name: 'moi' })
            : new Promise(r => { release = () => r(reply({ status: 'ok', vaults: [{ vault_id: 'COFFRE-TARDIF' }] })); });
        assert.strictEqual(await w.world.doLogin('jeton-secret'), '');
        w.world.navigate('vaults');
        await tick();
        w.get('page-vaults').innerHTML = 'SECRET-REVELE';
        w.get('wsPath').value = 'SAISIE';
        w.world.logout();
        assert.ok(w.pages.every(p => p.innerHTML === ''), 'un écran garde son contenu après déconnexion');
        assert.strictEqual(w.get('wsPath').value, '', 'une saisie survit à la déconnexion');
        assert.strictEqual(w.evaluate('STATE.token'), '');
        release();
        await tick();
        assert.ok(!w.get('page-vaults').innerHTML.includes('COFFRE-TARDIF'), 'réponse tardive affichée après déconnexion');
        /* 5. */
        assert.deepStrictEqual(w.storage.writes, [], 'jeton persisté dans le navigateur');
    }

    /* 4 bis. Identité illisible : connexion refusée, aucun droit supposé. */
    {
        const w = makeWorld();
        w.world.fetch = async (url) => url.endsWith('/health') ? reply({ status: 'ok' }) : reply({ status: 'error', message: 'panne' }, 503);
        assert.strictEqual(await w.world.doLogin('j'), 'panne');
        assert.deepStrictEqual([...w.evaluate('STATE.perms')], []);
    }

    /* 4 ter. Un refus n'est jamais présenté comme une liste vide. */
    {
        const w = makeWorld();
        w.evaluate("STATE.perms = ['admin']");
        w.world.fetch = async () => reply({ status: 'error', message: 'Magasin <indisponible>' }, 503);
        for (const [load, page] of [['loadVaults', 'vaults'], ['loadTokens', 'tokens'], ['loadPolicies', 'policies'], ['loadPki', 'pki']]) {
            await w.world[load]();
            const shown = w.get(`page-${page}`).innerHTML;
            assert.ok(shown.includes('Magasin &lt;indisponible&gt;') && !/Aucun/.test(shown), `${load} : ${shown}`);
        }
        // Page d'erreur du WAF (HTML) : l'écran l'annonce au lieu de rester en chargement.
        w.world.fetch = async () => ({ status: 403, json: async () => { throw new SyntaxError('html'); } });
        await w.world.loadVaults();
        assert.ok(w.get('page-vaults').innerHTML.includes('HTTP 403'));
    }

    /* 6. « N'autoriser que » sans outil coché créerait une policy OUVERTE. */
    {
        const w = makeWorld();
        const sent = [];
        w.world.fetch = async (url, o) => { sent.push([url, o.method]); return reply({ status: 'created' }); };
        w.get('cpPolicyId').value = 'p';
        for (const mode of ['allow', 'deny']) {
            w.get('cpMode').value = mode;
            await w.world.doCreatePolicy();
        }
        assert.strictEqual(sent.length, 0, 'policy sans restriction envoyée');
        assert.strictEqual(w.world.alerts.length, 2);
    }

    /* 6 bis. Un secret existant n'est remplacé qu'après confirmation. */
    {
        const w = makeWorld();
        const sent = [];
        w.world.fetch = async (url, o) => {
            if (o.method !== 'POST') return reply({ status: 'ok', keys: [] });
            const body = JSON.parse(o.body);
            sent.push(body.create_only);
            return body.create_only ? reply({ status: 'conflict' }, 409) : reply({ status: 'ok' });
        };
        w.get('wsVaultId').value = 'v'; w.get('wsPath').value = 'a/b'; w.get('wsType').value = 'ssh_key';
        const pem = '-----BEGIN KEY-----\nabc\n-----END KEY-----\n';
        w.get('wsField_private_key').value = pem;
        w.world.confirmAnswer = false;
        await w.world.doWriteSecret();
        assert.deepStrictEqual(sent, [true], 'secret remplacé sans accord');
        w.world.confirmAnswer = true;
        let written;
        const inner = w.world.fetch;
        w.world.fetch = async (url, o) => { if (o.method === 'POST') written = JSON.parse(o.body); return inner(url, o); };
        await w.world.doWriteSecret();
        assert.deepStrictEqual(sent, [true, true, false]);
        assert.strictEqual(written.data.private_key, pem, 'saut de ligne final d\'une clé perdu');
    }

    /* 7. Filtre du journal : période glissante, date transmise encodée. */
    const now = Date.parse('2026-12-30T10:00:00Z');
    const query = new URLSearchParams(evaluate(`auditQuery({ status: 'denied', client: 'a@b', minutes: 5 }, ${now})`));
    assert.deepStrictEqual(Object.fromEntries(query), { limit: '200', status: 'denied', client: 'a@b', since: '2026-12-30T09:55:00.000Z' });

    console.log('console_socle_contract : OK');
})().catch((e) => { console.error(e); process.exit(1); });
