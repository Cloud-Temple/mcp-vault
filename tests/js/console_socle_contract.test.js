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
    // Fenêtre créée à la volée (showOnce) : un nœud par attribut data-… présent.
    const shown = [];
    const makeDialog = () => {
        const dialog = make('');
        const nodes = {};
        dialog.querySelectorAll = (sel) => nodes[sel] = nodes[sel]
            || Array.from({ length: dialog.innerHTML.split(sel.slice(1, -1)).length - 1 }, () => make(''));
        dialog.querySelector = (sel) => dialog.querySelectorAll(sel)[0];
        dialog.remove = () => {};
        return dialog;
    };
    const get = (id) => { if (!elements.has(id)) elements.set(id, make(id)); return elements.get(id); };
    const pages = ['dashboard', 'vaults', 'pki', 'tokens', 'policies', 'people', 'activity'].map(p => get(`page-${p}`));
    const storage = { writes: [], setItem(...a) { this.writes.push(a); }, getItem: () => null, removeItem() {} };
    const world = {
        console, URLSearchParams, AbortController, DOMException, TextEncoder, setTimeout: () => 0, clearTimeout() {},
        setInterval: () => 1, clearInterval() {}, sessionStorage: storage, localStorage: storage,
        navigator: { clipboard: { writeText: async () => {} } }, window: { addEventListener() {} },
        alerts: [], confirms: [], confirmAnswer: true,
        document: {
            hidden: false, getElementById: get, createElement: makeDialog, body: { appendChild: (el) => shown.push(el) },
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
    return { world, get, pages, storage, shown, evaluate: (code) => vm.runInContext(code, world) };
}
const tick = async () => { for (let i = 0; i < 10; i++) await new Promise(r => setImmediate(r)); };
/* Réponses retenues : le test choisit l'ordre d'arrivée. */
function held(world) {
    const pending = [];
    world.fetch = (url, o = {}) => new Promise((resolve, reject) => pending.push({ url, method: o.method || 'GET', body: o.body, resolve, reject }));
    const answer = async (match, body, status, last = false) => {
        const found = r => `${r.method} ${r.url}`.includes(match);
        const i = last ? pending.findLastIndex(found) : pending.findIndex(found);
        assert.ok(i >= 0, `requête absente : ${match} parmi ${pending.map(r => `${r.method} ${r.url}`)}`);
        const [request] = pending.splice(i, 1);
        if (body === 'PANNE') request.reject(new TypeError('réseau'));
        else request.resolve(reply(body, status));
        await tick();
        return request;
    };
    answer.last = (match, body, status) => answer(match, body, status, true);
    return answer;
}
const reply = (body, status = 200) => ({ status, json: async () => body });

/* Une promesse jamais résolue termine Node en SILENCE avec le code 0 : l'échec est la
   valeur de départ, seul le passage par la dernière ligne la lève. */
process.exitCode = 1;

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

    /* 8. Réponses tardives : elles n'écrivent rien chez un autre. */
    const start = (perms = "['admin']") => {
        const w = makeWorld();
        w.evaluate(`STATE.perms = ${perms}; STATE.requests = new AbortController();`);
        return { ...w, answer: held(w.world), policies: [{ policy_id: 'pol-a' }, { policy_id: 'pol-b' }] };
    };
    {
        // Deux jetons ouverts coup sur coup, réponses dans l'ordre inverse.
        const w = start();
        const token = (n) => ({ client_name: n, hash_prefix: `hash-${n}`, permissions: ['read'], policy_id: `pol-${n}` });
        w.world.navigate('tokens');
        await w.answer('/tokens', { status: 'ok', tokens: [token('a'), token('b')] });
        const modal = w.get('modalEditToken');
        const a = w.world.run(() => w.world.openEditTokenAt(0));
        const b = w.world.run(() => w.world.openEditTokenAt(1));
        assert.ok(!modal.open, 'formulaire ouvert avant d\'être complet');
        await w.answer.last('/policies', { status: 'ok', policies: w.policies });
        await w.answer('/policies', { status: 'ok', policies: w.policies });
        await Promise.all([a, b]);
        assert.strictEqual(w.get('etHashPrefix').value, 'hash-b');
        assert.strictEqual(w.get('etPolicy').value, 'pol-b', 'policy de A dans le formulaire de B');
        const saving = w.world.doUpdateToken();
        const sent = await w.answer('PUT', { status: 'updated' });
        assert.ok(sent.url.endsWith('/tokens/hash-b') && JSON.parse(sent.body).policy_id === 'pol-b', sent.body);
        await w.answer('/tokens', { status: 'ok', tokens: [] });
        await saving;
    }
    {
        // Policy demandée depuis les jetons, puis l'utilisateur part ailleurs.
        const w = start();
        w.world.run(() => w.world.openPolicy('pol-a'));
        w.world.navigate('vaults');
        await w.answer('/policies', { status: 'ok', policies: w.policies });
        assert.strictEqual(w.get('pageTitle').textContent, 'Coffres', 'titre d\'un autre écran');
        assert.strictEqual(w.get('page-policies').innerHTML, '');
        // Et sans départ, la policy demandée s'ouvre bien.
        const again = w.world.run(() => w.world.openPolicy('pol-a'));
        await w.answer('/admin/api/policies', { status: 'ok', policies: w.policies });
        await w.answer('/policies/pol-a', { status: 'ok', denied_tools: ['x'] });
        await again;
        assert.strictEqual(w.get('pageTitle').textContent, 'pol-a');
        assert.ok(w.get('page-policies').innerHTML.includes('1 outil(s) refusé(s)'));
    }
    {
        // Suppression confirmée après un changement d'écran : aucun retour forcé.
        const w = start();
        w.world.run(() => w.world.promptDeleteVault('v'));
        w.world.navigate('tokens');
        await w.answer('DELETE', { status: 'deleted' });
        assert.strictEqual(w.get('pageTitle').textContent, 'Jetons d’accès');
        assert.strictEqual(w.get('page-vaults').innerHTML, '');
    }
    {
        // Le journal affiché correspond toujours aux filtres affichés.
        const w = start();
        w.world.navigate('activity');
        const filtering = w.world.setAuditFilter('status', 'denied');
        const entry = (client) => ({ status: 'ok', entries: [{ ts: '', tool: 't', client, status: 'denied' }] });
        await w.answer('status=denied', entry('REFUS'));
        await w.answer('/audit?limit=200', entry('TOUT'));
        await filtering;
        const results = w.get('auditResults').innerHTML;
        assert.ok(results.includes('REFUS') && !results.includes('TOUT'), results);
        // Un rafraîchissement automatique ne double pas une lecture déjà en cours.
        const one = w.world.loadActivity();
        await w.world.loadActivity();
        await w.answer('/audit', entry('SUITE'));
        await one;
        await assert.rejects(w.answer('/audit', {}), /requête absente/);
        assert.ok(w.get('auditResults').innerHTML.includes('SUITE'));
    }

    {
        // Tous → Refusé → Tous : la première réponse « Tous » est plus vieille que la troisième.
        const w = start();
        const entry = (client) => ({ status: 'ok', entries: [{ ts: '', tool: 't', client, status: 'ok' }] });
        w.world.navigate('activity');
        w.world.run(() => w.world.setAuditFilter('status', 'denied'));
        w.world.run(() => w.world.setAuditFilter('status', ''));
        await w.answer('/audit?limit=200', entry('ANCIEN'));
        await w.answer.last('/audit?limit=200', entry('RECENT'));
        const results = w.get('auditResults').innerHTML;
        assert.ok(results.includes('RECENT') && !results.includes('ANCIEN'), `journal : ${results}`);
    }
    {
        // Panne réseau tardive d'une lecture abandonnée : l'inventaire valide reste.
        const w = start();
        w.world.navigate('policies');
        w.world.navigate('vaults');
        w.world.navigate('policies');
        await w.answer.last('/policies', { status: 'ok', policies: w.policies });
        await w.answer('/policies', 'PANNE');
        const shown = w.get('page-policies').innerHTML;
        assert.ok(shown.includes('pol-a') && !shown.includes('injoignable'), `inventaire : ${shown}`);
        // La même panne sur la lecture courante, elle, s'affiche.
        w.world.refresh();
        await w.answer('/policies', 'PANNE');
        assert.ok(w.get('page-policies').innerHTML.includes('Serveur injoignable'));
    }

    /* 8 bis. Une fenêtre survit au rechargement de la fiche du MÊME coffre. */
    {
        const w = start();
        w.world.run(() => w.world.selectVault('v'));
        const dialog = w.get('modalWriteSecret');
        const field = w.get('wsField_password');
        field.closest = () => dialog;
        field.parentElement = { querySelector: () => null };
        const generate = () => { w.world.run(() => w.world.generatePasswordFor('wsField_password', { disabled: false })); };
        const reload = () => { w.world.run(() => w.world.selectVault('v')); };
        dialog.open = true;
        generate(); reload();
        await w.answer('/generate-password', { password: 'GENERE' });
        assert.strictEqual(field.value, 'GENERE', 'mot de passe généré perdu');
        field.value = '';
        generate();
        dialog.open = false;
        await w.answer('/generate-password', { password: 'TARDIF' });
        assert.strictEqual(field.value, '', 'mot de passe écrit dans une fenêtre fermée');

        w.world.run(() => w.world.promptSshSign('v'));
        reload();
        await w.answer('/ssh/roles', { status: 'ok', roles: ['ops'] });
        assert.ok(w.get('modalSshSign').open && w.get('sgVaultId').value === 'v', 'signature SSH jamais ouverte');
        w.get('modalSshSign').open = false;
        w.world.run(() => w.world.promptSshSign('v'));
        w.world.run(() => w.world.selectVault('autre'));
        await w.answer('/ssh/roles', { status: 'ok', roles: ['ops'] });
        assert.ok(!w.get('modalSshSign').open, 'signature ouverte pour un coffre quitté');

        // Double clic : la première réponse, tardive, arrive après l'émission du certificat.
        for (let i = 0; i < 2; i++) w.world.run(() => w.world.promptSshSign('autre'));
        await w.answer.last('/ssh/roles', { status: 'ok', roles: ['ops'] });
        w.get('sgRoleName').value = 'ops'; w.get('sgPublicKey').value = 'ssh-ed25519 A';
        w.world.run(() => w.world.doSshSign());
        await w.answer('/ssh/sign', { status: 'ok', signed_key: 'CERTIFICAT' });
        await w.answer('/autre/ssh/roles', { status: 'ok', roles: ['ops'] });
        assert.ok(w.get('sgResult').innerHTML.includes('CERTIFICAT'), 'certificat émis effacé');

        // Accès JIT demandé depuis la vue d'ensemble, puis changement d'écran.
        w.world.navigate('dashboard');
        w.world.run(() => w.world.promptOperatorSshAccess('jit'));
        w.world.navigate('policies');
        await w.answer('/ssh/operator-profiles', { status: 'ok', profiles: [{ profile_id: 'jit' }] });
        assert.ok(!w.get('modalOperatorSshAccess').open, 'accès JIT ouvert sur un autre écran');
    }

    /* 9. Un jeton créé n'est jamais perdu, même si l'écran a changé. */
    {
        const w = start();
        w.get('ctName').value = 'agent'; w.get('ctExpires').value = '90'; w.get('ctPermRead').checked = true;
        w.world.navigate('tokens');
        w.world.run(() => w.world.doCreateToken());
        w.world.navigate('vaults');
        await w.answer('POST', { status: 'created', raw_token: 'JETON-UNIQUE' });
        assert.strictEqual(w.shown.length, 1);
        assert.strictEqual(w.shown[0].querySelector('[data-pem]').value, 'JETON-UNIQUE');
        assert.ok(!w.shown[0].innerHTML.includes('JETON-UNIQUE') && w.get('pageTitle').textContent === 'Coffres');
    }

    /* 10. L'inventaire dit la vérité sur les restrictions (décomptes du serveur). */
    {
        const w = start();
        w.world.navigate('policies');
        await w.answer('/policies', { status: 'ok', policies: [
            { policy_id: 'p1', allowed_tools_count: 3, denied_tools_count: 0, path_rules_count: 2 },
            { policy_id: 'p2', allowed_tools_count: 0, denied_tools_count: 0, path_rules_count: 0 }] });
        const [, first, second] = w.get('page-policies').innerHTML.split('<tr>').slice(1);
        assert.ok(first.includes('3 outil(s) autorisé(s)') && first.includes('>2</td>'), `inventaire : ${first}`);
        assert.ok(second.includes('Aucune restriction'), second);
    }

    /* 11. Le formulaire ne propose que les permissions de chemin acceptées par le serveur. */
    {
        const w = start();
        const accepted = fs.readFileSync(path.join(racine, 'src', 'mcp_vault', 'auth', 'policies.py'), 'utf8')
            .match(/_VALID_PERMISSIONS = frozenset\(\{([^}]*)\}\)/)[1].match(/[a-z]+/g);
        let form = '';
        w.get('cpPathRulesContainer').insertAdjacentHTML = (_, text) => { form += text; };
        w.world.addPathRule();
        const offered = [...form.matchAll(/id="pr_perm_([a-z]+)_0"/g)].map(m => m[1]);
        assert.ok(offered.length >= 2 && offered.every(p => accepted.includes(p)), `${offered} / ${accepted}`);
    }

    /* 12. Session expirée pendant une émission : le bouton resservira après reconnexion. */
    {
        const w = start();
        w.evaluate("STATE.clientName = 'moi'");
        w.get('pkiIssueCn').value = 'a.example.test';
        const button = { disabled: false };
        const issuing = w.world.run(() => w.world.doPkiIssue(button));
        assert.strictEqual(button.disabled, true);
        await w.answer('/pki/issue', { status: 'error' }, 401);
        await issuing;
        assert.strictEqual(button.disabled, false, 'bouton Générer bloqué après reconnexion');
    }

    /* 13. #211 : domaines de signature d'une policy. Champ absent, liste vide et règles
       ont trois sens différents côté serveur : la console envoie celui qui est choisi. */
    {
        const w = start();
        const creer = async (mode, saisies = []) => {
            w.get('cpPolicyId').value = 'p'; w.get('cpMode').value = 'allow'; w.get('cpPkiMode').value = mode;
            const forms = saisies.map(([domaine, usages], n) => {
                w.get(`pk_domain_${n}`).value = domaine;
                for (const u of ['server', 'client', 'peer']) w.get(`pk_usage_${u}_${n}`).checked = usages.includes(u);
                return { id: `pkiRule_${n}` };
            });
            w.world.document.querySelectorAll = (sel) => sel.startsWith('#cpToolsList') ? [{ value: 'pki_sign_csr' }]
                : sel.startsWith('#cpPkiRulesContainer') ? forms : [];
            const avant = w.world.alerts.length;
            w.world.doCreatePolicy();
            await tick();
            if (w.world.alerts.length > avant) return 'bloqué';
            return JSON.parse((await w.answer('POST /admin/api/policies', { status: 'error' }, 400)).body);
        };
        assert.ok(!('pki_rules' in await creer('historic', [['oublie.test', ['server']]])), 'champ envoyé sans le demander');
        assert.deepStrictEqual((await creer('rules')).pki_rules, []);
        assert.deepStrictEqual((await creer('rules', [[' prod.test ', ['server', 'peer']], ['lan.test', ['client']]])).pki_rules,
            [{ domain: 'prod.test', usages: ['server', 'peer'] }, { domain: 'lan.test', usages: ['client'] }]);
        assert.strictEqual(await creer('rules', [['', ['server']]]), 'bloqué');
        assert.strictEqual(await creer('rules', [['prod.test', []]]), 'bloqué');

        let form = '';
        w.get('cpPkiRulesContainer').insertAdjacentHTML = (_, text) => { form += text; };
        w.world.addPkiRule();
        const usages = fs.readFileSync(path.join(racine, 'src', 'mcp_vault', 'auth', 'context.py'), 'utf8')
            .match(/PKI_SIGN_USAGES = \(([^)]*)\)/)[1].match(/[a-z]+/g);
        assert.deepStrictEqual([...form.matchAll(/id="pk_usage_([a-z]+)_0"/g)].map(m => m[1]), usages);

        const affiche = (policy) => w.world.policyPkiRules(policy);
        assert.ok(affiche({}).includes('premier domaine') && affiche({ pki_rules: [] }).includes('aucune signature'));
        const detail = affiche({ pki_rules: [{ domain: '<img src=x>', usages: ['peer'] }] });
        assert.ok(detail.includes('&lt;img') && !detail.includes('<img') && detail.includes('peer'), detail);
    }

    /* 12. Coffres personnels : noms hostiles échappés, lien lisible par le client, cérémonie vérifiée. */
    {
        const w = start();
        const ORG = '11111111-1111-4111-8111-111111111111';
        w.world.navigate('people');
        await w.answer('/personal/orgs', { status: 'ok', orgs: [{ org_id: ORG, name: '<img src=x>', people: 1, escrow_threshold: 3, escrow_shares: 5, escrow_fingerprint: 'XOJ7-6GNZ-TOE5-NLPE-K7CL' }] });
        await w.answer('/personal/people', { status: 'ok', people: [{ org_id: ORG, principal_id: 'p1', display_name: '"><script>x</script>', email: '', status: 'active', enrolled: false, devices: 0 }] });
        const shown = w.get('page-people').innerHTML;
        assert.ok(shown.includes('XOJ7-6GNZ') && shown.includes('Coffre non créé'), shown);
        assert.ok(!shown.includes('<img') && !shown.includes('<script'), shown);

        // Une fiche demandée puis quittée ne repeuple pas la liste.
        w.world.selectPerson('p1').catch(() => {});
        w.world.navigate('policies');
        await w.answer('/personal/people/p1', { status: 'ok', person: { display_name: 'TARDIVE', status: 'active' }, devices: [], recoveries: [], events: [] });
        assert.ok(!w.get('page-people').innerHTML.includes('TARDIVE'));

        const link = new URL(w.world.invitationLink('https://vault.exemple.test:8443', { code: 'ABCDE-F', escrow_fingerprint: 'XOJ7-6GNZ-TOE5-NLPE-K7CL' }));
        assert.deepStrictEqual([link.protocol, link.host, ...['serveur', 'code', 'sequestre'].map(k => link.searchParams.get(k))],
            ['mcpvault:', 'rejoindre', 'https://vault.exemple.test:8443', 'ABCDE-F', 'XOJ7-6GNZ-TOE5-NLPE-K7CL']);
        for (const bad of ['', '{}', 'null', '[]', '1-ABCDEF', '{"escrow_public":"x","fingerprint":"y","threshold":"3","shares":5}']) {
            assert.strictEqual(typeof w.world.readCeremony(bad), 'string', bad);
        }
        assert.strictEqual(w.world.readCeremony('{"escrow_public":"x","fingerprint":"y","threshold":3,"shares":5}').threshold, 3);

        // Fonction désactivée : l'écran le dit, ce n'est pas une liste vide.
        w.world.navigate('people');
        await w.answer('/personal/orgs', { status: 'error', error_type: 'not_found' }, 404);
        await w.answer('/personal/people', { status: 'error', error_type: 'not_found' }, 404);
        assert.ok(w.get('page-people').innerHTML.includes('ne sont pas activés'));
    }

    process.exitCode = 0;
    console.log('console_socle_contract : OK');
})().catch((e) => { console.error(e); process.exit(1); });
