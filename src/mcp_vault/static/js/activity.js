/* ═══════════════════════════════════════════════════════════════════════
   MCP Vault Admin — journal d'audit
   ═══════════════════════════════════════════════════════════════════════ */

const AUDIT_CATEGORIES = {
    system: 'Système', vault: 'Coffres', secret: 'Secrets', ssh: 'SSH', pki: 'PKI',
    policy: 'Policies', token: 'Jetons', audit: 'Audit', personal: 'Coffres personnels', other: 'Autres',
};
const AUDIT_STATUSES = {
    ok: ['Réussi', 'ok'], created: ['Créé', 'ok'], updated: ['Modifié', 'info'],
    deleted: ['Supprimé', 'warn'], error: ['Erreur', 'danger'], denied: ['Refusé', 'danger'],
};
const AUDIT_RANGES = [['5 min', 5], ['15 min', 15], ['1 h', 60], ['24 h', 1440]];
const AUDIT_REFRESH_MS = 5000;

const TOOL_LABELS = {
    'pki_sign_csr:client': 'Signer une CSR, usage client', 'pki_sign_csr:peer': 'Signer une CSR, usage pair',
    system_health: 'Vérifier la santé', system_about: 'Informations du service',
    vault_create: 'Créer un coffre', vault_list: 'Lister les coffres', vault_info: 'Détail d’un coffre',
    vault_update: 'Modifier un coffre', vault_delete: 'Supprimer un coffre',
    secret_write: 'Écrire un secret', secret_read: 'Lire un secret',
    secret_list: 'Lister les secrets', secret_delete: 'Supprimer un secret',
    secret_types: 'Types de secrets', secret_generate_password: 'Générer un mot de passe',
    ssh_ca_setup: 'Configurer l’AC SSH', ssh_sign_key: 'Signer une clé SSH',
    ssh_ca_public_key: 'Clé publique de l’AC SSH', ssh_ca_list_roles: 'Lister les rôles SSH',
    ssh_ca_role_info: 'Détail d’un rôle SSH',
    policy_create: 'Créer une policy', policy_list: 'Lister les policies',
    policy_get: 'Détail d’une policy', policy_delete: 'Supprimer une policy',
    token_create: 'Créer un jeton', token_update: 'Modifier un jeton', audit_log: 'Consulter l’audit',
};

const emptyAuditFilter = () => ({ category: '', status: '', client: '', vault_id: '', minutes: 0 });
let auditFilter = emptyAuditFilter();
let auditReading = null;     // lecture en cours : { selection }, unique même à sélection égale

/* « 1 h » reste une fenêtre GLISSANTE : la borne est recalculée à chaque lecture. */
function auditQuery(filter, now = Date.now()) {
    const params = new URLSearchParams({ limit: '200' });
    for (const name of ['category', 'status', 'client', 'vault_id']) if (filter[name]) params.set(name, filter[name]);
    if (filter.minutes) params.set('since', new Date(now - filter.minutes * 60000).toISOString());
    return params.toString();
}

async function loadActivity() {
    const el = document.getElementById('page-activity');
    // Le cadre (filtres) n'est posé qu'une fois : le rafraîchissement automatique
    // ne ferme pas une liste ouverte et ne déplace pas le focus.
    if (!document.getElementById('auditResults')) {
        el.innerHTML = panel('Événements', '<div id="auditFilters" class="filters"></div><div id="auditResults"><div class="loading">Chargement…</div></div>',
            `<button type="button" id="btnAutoRefresh" ${act('toggleAuditRefresh')}></button>`);
        renderAuditFilters();
    }
    // Une seule lecture par sélection ; un filtre changé entre-temps en lance une autre
    // et la première, devenue fausse, n'est pas affichée.
    const selection = `${STATE.view} ${JSON.stringify(auditFilter)}`;
    if (auditReading && auditReading.selection === selection) return;
    const reading = auditReading = { selection };
    try {
        const data = await api(`/audit?${auditQuery(auditFilter)}`);
        if (auditReading === reading) renderAuditResults(data);
    } finally {
        if (auditReading === reading) auditReading = null;
    }
}

function renderAuditFilters() {
    const target = document.getElementById('auditFilters');
    if (!target) return;
    const options = (entries, selected) => entries.map(([value, label]) =>
        `<option value="${esc(value)}"${value === selected ? ' selected' : ''}>${esc(label)}</option>`).join('');
    const alerts = auditFilter.status === 'denied' || auditFilter.status === 'error';
    const filtered = auditFilter.category || auditFilter.status || auditFilter.vault_id || auditFilter.minutes;
    target.innerHTML = `
        <label for="auditCategory">Catégorie</label>
        <select id="auditCategory" data-change="auditCategory">${options([['', 'Toutes'], ...Object.entries(AUDIT_CATEGORIES)], auditFilter.category)}</select>
        <label for="auditStatus">État</label>
        <select id="auditStatus" data-change="auditStatus">${options([['', 'Tous'], ...Object.entries(AUDIT_STATUSES).map(([k, v]) => [k, v[0]])], auditFilter.status)}</select>
        <span class="group" role="group" aria-label="Période">${AUDIT_RANGES.map(([label, minutes]) =>
            `<button type="button" class="small" aria-pressed="${auditFilter.minutes === minutes}" ${act('filterAuditSince', minutes)}>${esc(label)}</button>`).join('')}</span>
        <button type="button" class="small" aria-pressed="${alerts}" ${act('filterAuditAlerts')}>Refus</button>
        ${auditFilter.vault_id ? badge(`Coffre : ${auditFilter.vault_id}`, 'info') : ''}
        ${filtered ? `<button type="button" class="link" ${act('clearAuditFilters')}>Effacer les filtres</button>` : ''}`;
    const auto = document.getElementById('btnAutoRefresh');
    if (auto) {
        auto.textContent = STATE.activityTimer ? 'Suspendre le suivi' : 'Reprendre le suivi';
        auto.setAttribute('aria-pressed', String(Boolean(STATE.activityTimer)));
    }
}

function renderAuditResults(data) {
    const target = document.getElementById('auditResults');
    if (!target) return;
    const failure = apiFailure(data, 'Journal indisponible');
    if (failure) { target.innerHTML = failure; setStatus(''); return; }
    const entries = data.entries || [];
    const rows = entries.map(e => {
        const [label, kind] = AUDIT_STATUSES[e.status] || [e.status || '?', ''];
        const tool = TOOL_LABELS[e.tool];
        return `<tr><td class="nowrap">${esc(fmtAuditDate(e.ts))}</td>
            <td>${esc(tool || e.tool || '?')}${tool ? `<div><code>${esc(e.tool)}</code></div>` : ''}</td>
            <td>${esc(e.client || '—')}</td>
            <td>${e.vault_id ? `<button type="button" class="link" ${act('filterAuditVault', e.vault_id)}>${esc(e.vault_id)}</button>` : '—'}</td>
            <td><span class="long">${esc(e.detail || '—')}</span></td>
            <td>${badge(label, kind)}</td>
            <td class="num">${e.duration_ms > 0 ? `${esc(e.duration_ms)} ms` : '—'}</td></tr>`;
    }).join('');
    const refused = entries.filter(e => e.status === 'denied' || e.status === 'error').length;
    const total = data.total_in_buffer ?? data.total;
    target.innerHTML = rows ? `<div class="tablewrap"><table>
        <thead><tr><th scope="col">Date</th><th scope="col">Action</th><th scope="col">Client</th><th scope="col">Coffre</th><th scope="col">Détail</th><th scope="col">État</th><th scope="col" class="num">Durée</th></tr></thead>
        <tbody>${rows}</tbody></table></div>
        <footer class="tablefooter"><span>${entries.length} événement(s) affiché(s)${total !== undefined ? ` sur ${esc(total)}` : ''}</span>
        ${refused ? badge(`${refused} refus ou erreur(s)`, 'danger') : ''}</footer>` : emptyState('Aucun événement pour cette sélection.');
    const lost = data.stats && data.stats.write_errors;
    setStatus(lost ? `${lost} écriture(s) d’audit en échec depuis le démarrage : le journal est incomplet.` : `Lu le ${fmtDate(new Date().toISOString())}`, Boolean(lost));
}

function fmtAuditDate(ts) {
    const date = new Date(ts || '');
    return Number.isNaN(date.getTime()) ? (ts || '—') : date.toLocaleString('fr-FR');
}

/* ─── Filtres ─── */
function setAuditFilter(name, value) {
    auditFilter[name] = value;
    renderAuditFilters();
    return loadActivity();
}
function filterAuditVault(vaultId) { return setAuditFilter('vault_id', auditFilter.vault_id === vaultId ? '' : vaultId); }
function filterAuditSince(minutes) { return setAuditFilter('minutes', auditFilter.minutes === minutes ? 0 : minutes); }
function filterAuditAlerts() { return setAuditFilter('status', auditFilter.status === 'denied' ? '' : 'denied'); }
function clearAuditFilters() {
    auditFilter = emptyAuditFilter();
    renderAuditFilters();
    return loadActivity();
}

/* ─── Suivi automatique : une seule minuterie, en pause quand l'onglet est masqué ─── */
function startAuditRefresh() {
    if (STATE.activityTimer) clearInterval(STATE.activityTimer);
    STATE.activityTimer = setInterval(() => { if (!document.hidden) run(loadActivity); }, AUDIT_REFRESH_MS);
}

function toggleAuditRefresh() {
    if (STATE.activityTimer) { clearInterval(STATE.activityTimer); STATE.activityTimer = null; }
    else startAuditRefresh();
    renderAuditFilters();
}

/* Export pour les tests Node ; ignoré dans le navigateur. */
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { auditQuery, TOOL_LABELS };
}
