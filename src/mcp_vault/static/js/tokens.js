/* ═══════════════════════════════════════════════════════════════════════
   MCP Vault Admin — jetons d'accès
   ═══════════════════════════════════════════════════════════════════════ */

/* Lignes affichées : les boutons ne portent que leur indice. */
let _tokens = [];

const PERMISSION_KINDS = { read: 'ok', write: 'info', admin: 'warn', wrap: 'warn' };

function tokenState(t) {
    if (t.revoked) return badge('Révoqué', 'danger') + (t.revoked_at ? `<div class="help-text">${esc(fmtDate(t.revoked_at))}</div>` : '');
    if (t.expired) return badge('Expiré', 'warn', 'Connexions refusées') + `<div class="help-text">${esc(fmtDate(t.expires_at))}</div>`;
    return badge('Actif', 'ok') + `<div class="help-text">${t.expires_at ? `jusqu’au ${esc(fmtDate(t.expires_at))}` : 'sans expiration'}</div>`;
}

async function loadTokens() {
    const el = document.getElementById('page-tokens');
    el.innerHTML = '<div class="loading">Chargement…</div>';
    const data = await api('/tokens');
    const failure = apiFailure(data, 'Liste des jetons indisponible');
    if (failure) { el.innerHTML = failure; return; }
    _tokens = data.tokens || [];

    const rows = _tokens.map((t, i) => `<tr>
        <td><strong>${esc(t.client_name)}</strong>${t.email ? `<div class="help-text">${esc(t.email)}</div>` : ''}</td>
        <td>${(t.permissions || []).map(p => badge(p, PERMISSION_KINDS[p] || '', p === 'wrap' ? 'Broker JIT : limité aux 4 outils wrap' : '')).join(' ')}</td>
        <td>${(t.allowed_resources || []).length ? t.allowed_resources.map(r => `<code>${esc(r)}</code>`).join(' ') : '<span class="help-text" title="Accès uniquement aux coffres créés par ce jeton">ses propres coffres</span>'}</td>
        <td>${t.policy_id ? `<button type="button" class="link" ${act('openPolicy', t.policy_id)}>${esc(t.policy_id)}</button>` : '<span class="help-text">aucune</span>'}</td>
        <td>${esc(fmtDate(t.created_at))}</td>
        <td><code>${esc(t.hash_prefix || '')}…</code></td>
        <td>${tokenState(t)}</td>
        <td class="row-actions">${t.revoked ? '' : `<button type="button" class="small" ${act('openEditTokenAt', i)}>Modifier</button>
            <button type="button" class="small danger" ${act('revokeToken', i)}>Révoquer</button>`}</td></tr>`).join('');

    const body = _tokens.length ? `<div class="tablewrap"><table id="tokensTable">
            <thead><tr><th scope="col">Client</th><th scope="col">Permissions</th><th scope="col">Coffres</th><th scope="col">Policy</th><th scope="col">Créé le</th>
            <th scope="col" title="Empreinte du jeton, non utilisable pour se connecter">Empreinte</th><th scope="col">État</th><th scope="col">Actions</th></tr></thead>
            <tbody>${rows}</tbody></table></div>
            <footer class="tablefooter"><span><span id="tokensTableCount">${_tokens.length}</span> jeton(s)</span></footer>`
        : emptyState('Aucun jeton configuré.');
    el.innerHTML = panel('Inventaire', body,
        (_tokens.length ? searchBox('tokensTable', 'Rechercher un jeton') : '') +
        (_tokens.some(t => t.revoked) ? `<button type="button" ${act('purgeRevokedTokens')}>Purger les révoqués</button>` : '') +
        `<button type="button" class="primary" ${act('openCreateTokenModal')}>Nouveau jeton</button>`);
    setStatus(`Lu le ${fmtDate(new Date().toISOString())}`);
}

/* ─── Champs communs à la création (ct) et à la modification (et) ─── */
const TOKEN_PERMISSIONS = [['read', 'PermRead'], ['write', 'PermWrite'], ['admin', 'PermAdmin'], ['wrap', 'PermWrap']];

function readTokenForm(prefix) {
    const field = name => document.getElementById(prefix + name);
    const permissions = TOKEN_PERMISSIONS.filter(([, id]) => field(id).checked).map(([p]) => p);
    return {
        permissions,
        allowed_resources: field('Vaults').value.split(',').map(s => s.trim()).filter(Boolean),
        policy_id: field('Policy').value.trim(),
    };
}

/* #115 : `wrap` seul est un broker JIT. Combiné, il donne aussi accès aux secrets. */
function confirmPermissions(permissions) {
    if (permissions.length === 0) { alert('Sélectionnez au moins une permission.'); return false; }
    if (!permissions.includes('wrap') || permissions.length === 1) return true;
    return confirm('Ce jeton combine « wrap » avec d’autres permissions : il pourra LIRE ou MODIFIER les secrets, pas seulement les transmettre.\n\nPour un broker JIT, utilisez « wrap » SEUL.\n\nEnregistrer quand même ?');
}

/* Dernière ouverture demandée. Une réponse tardive remplissait sinon le formulaire
   d'un AUTRE jeton : l'enregistrer lui retirait sa policy. */
let _tokenFormRequest = 0;

async function policiesForLatestForm() {
    const request = ++_tokenFormRequest;
    const policies = await readPolicies();
    return request === _tokenFormRequest ? policies : null;
}

async function openCreateTokenModal() {
    const policies = await policiesForLatestForm();
    if (!policies) return;
    document.getElementById('ctName').value = '';
    document.getElementById('ctEmail').value = '';
    document.getElementById('ctExpires').value = '90';
    document.getElementById('ctVaults').value = '';
    for (const [permission, id] of TOKEN_PERMISSIONS) document.getElementById(`ct${id}`).checked = permission === 'read';
    fillPolicyOptions('ctPolicy', policies, '');
    openModal('modalCreateToken');
}

async function doCreateToken() {
    const form = readTokenForm('ct');
    const clientName = document.getElementById('ctName').value.trim();
    if (!clientName) { alert('Le nom du client est requis'); return; }
    // Issue #65 : contrat STRICT (expires.js). Vide → 90 ; « 0 » → jamais ;
    // toute saisie invalide bloque l'envoi, rien n'est converti en silence.
    const expiresDays = parseExpiresInDays(document.getElementById('ctExpires').value);
    if (expiresDays === null) {
        alert(`Expiration invalide : saisissez un nombre entier de jours entre 0 (jamais) et ${EXPIRES_MAX_DAYS}.`);
        return;
    }
    if (!confirmPermissions(form.permissions)) return;

    const body = { ...form, client_name: clientName, email: document.getElementById('ctEmail').value.trim(), expires_in_days: expiresDays };
    if (!body.policy_id) delete body.policy_id;
    const here = viewMarker();
    const data = await api('/tokens', { method: 'POST', body: JSON.stringify(body) });
    if (data.status !== 'created') { alert(`Création refusée : ${data.message || 'réponse inattendue'}`); return; }
    closeModal('modalCreateToken');
    // Dans une fenêtre, pas dans la page : un changement d'écran l'effacerait alors
    // que le serveur ne le redonnera jamais.
    if (data.status === 'created' && data.raw_token) showOnce(`Jeton créé pour ${clientName}`, [
        ['warning-banner', 'Ce jeton ne sera affiché qu’une seule fois. Copiez-le maintenant.'],
        ['success-banner', `Expire : ${data.expires_at ? fmtDate(data.expires_at) : 'jamais'}${body.policy_id ? ` · Policy : ${body.policy_id}` : ''}`],
    ], [['Jeton', data.raw_token]]);
    if (here()) return loadTokens();
}

async function openEditTokenAt(index) {
    const token = _tokens[index];
    if (!token) return;
    const policies = await policiesForLatestForm();
    if (!policies) return;
    document.getElementById('etHashPrefix').value = token.hash_prefix;
    document.getElementById('etClient').textContent = token.client_name;
    for (const [permission, id] of TOKEN_PERMISSIONS) document.getElementById(`et${id}`).checked = (token.permissions || []).includes(permission);
    document.getElementById('etVaults').value = (token.allowed_resources || []).join(', ');
    fillPolicyOptions('etPolicy', policies, token.policy_id || '');
    openModal('modalEditToken');
}

async function doUpdateToken() {
    const form = readTokenForm('et');
    if (!confirmPermissions(form.permissions)) return;
    // policy_id toujours envoyé : "" retire la policy.
    const hashPrefix = document.getElementById('etHashPrefix').value;
    const here = viewMarker();
    const data = await api(`/tokens/${encodeURIComponent(hashPrefix)}`, { method: 'PUT', body: JSON.stringify(form) });
    if (data.status !== 'updated') { alert(`Modification refusée : ${data.message || 'réponse inattendue'}`); return; }
    closeModal('modalEditToken');
    if (here()) return loadTokens();
}

async function revokeToken(index) {
    const token = _tokens[index];
    if (!token) return;
    if (!confirm(`Révoquer le jeton de « ${token.client_name} » (${token.hash_prefix}…) ?\n\nSes connexions seront refusées.`)) return;
    const here = viewMarker();
    const data = await api(`/tokens/${encodeURIComponent(token.hash_prefix)}`, { method: 'DELETE' });
    if (data.status === 'error') { alert(`Révocation NON effectuée : ${data.message || 'réponse inattendue'}`); return; }
    if (here()) return loadTokens();
}

async function purgeRevokedTokens() {
    // Décompte d'abord (la rétention est appliquée par le serveur), puis confirmation.
    const preview = await api('/tokens/purge', { method: 'POST', body: JSON.stringify({ dry_run: true }) });
    if (preview.status !== 'ok') { alert(`Purge impossible : ${preview.message || 'décompte indisponible'}`); return; }
    const count = preview.count || 0;
    const days = preview.older_than_days ?? 30;
    if (count === 0) { alert(`Aucun jeton révoqué depuis plus de ${days} jours.`); return; }
    if (!confirm(`Purger DÉFINITIVEMENT ${count} jeton(s) révoqué(s) depuis plus de ${days} jours ?\n\nCette action est irréversible.`)) return;
    const here = viewMarker();
    const result = await api('/tokens/purge', { method: 'POST', body: JSON.stringify({ dry_run: false }) });
    if (result.status !== 'ok') { alert(`Purge non effectuée : ${result.message || 'stockage indisponible'}`); return; }
    if (here()) return loadTokens();
}

/* Export pour les tests Node ; ignoré dans le navigateur. */
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { loadTokens, revokeToken, doCreateToken, doUpdateToken, openEditTokenAt };
}
