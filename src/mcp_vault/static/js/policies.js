/* ═══════════════════════════════════════════════════════════════════════
   MCP Vault Admin — policies : outils et chemins accessibles à un jeton
   ═══════════════════════════════════════════════════════════════════════ */

let _selectedPolicy = null;
let _availableTools = [];
let _pathRuleCount = 0;
let _pkiRuleCount = 0;
const PKI_RULE_USAGES = ['server', 'client', 'peer'];

const TOOL_CATEGORIES = {
    system: 'Système', vault: 'Coffres', secret: 'Secrets', ssh: 'SSH', pki: 'PKI',
    policy: 'Policies', token: 'Jetons', audit: 'Audit',
};

function resetPoliciesView() { _selectedPolicy = null; }

function backToPolicies() {
    resetPoliciesView();
    newView();
    return loadPolicies();
}

/* Depuis un autre écran (liste des jetons). */
async function openPolicy(policyId) {
    const loading = navigate('policies');
    const here = viewMarker();
    await loading;
    if (here()) return selectPolicy(policyId);
}

/* La liste ne porte que des décomptes (`allowed_tools_count`), le détail les listes. */
function policyCount(policy, name) {
    return policy[`${name}_count`] ?? (policy[name] || []).length;
}

function policyMode(policy) {
    const allowed = policyCount(policy, 'allowed_tools');
    const denied = policyCount(policy, 'denied_tools');
    if (allowed && denied) return badge(`${allowed} autorisé(s), ${denied} refusé(s)`, 'info');
    if (allowed) return badge(`${allowed} outil(s) autorisé(s), le reste refusé`, 'ok');
    if (denied) return badge(`${denied} outil(s) refusé(s), le reste autorisé`, 'warn');
    return badge('Aucune restriction d’outil');
}

async function loadPolicies() {
    const el = document.getElementById('page-policies');
    if (_selectedPolicy) return selectPolicy(_selectedPolicy);
    setHeading('Policies');
    el.innerHTML = '<div class="loading">Chargement…</div>';
    const data = await api('/policies');
    const failure = apiFailure(data, 'Liste des policies indisponible');
    if (failure) { el.innerHTML = failure; return; }
    const policies = data.policies || [];
    const rows = policies.map(p => `<tr>
        <td><button type="button" class="link" ${act('selectPolicy', p.policy_id)}>${esc(p.policy_id)}</button></td>
        <td>${esc(p.description || '—')}</td>
        <td>${policyMode(p)}</td>
        <td class="num">${policyCount(p, 'path_rules') || '—'}</td></tr>`).join('');
    const body = policies.length ? `<div class="tablewrap"><table id="policiesTable">
            <thead><tr><th scope="col">Policy</th><th scope="col">Description</th><th scope="col">Outils</th><th scope="col" class="num">Règles de chemin</th></tr></thead>
            <tbody>${rows}</tbody></table></div>
            <footer class="tablefooter"><span><span id="policiesTableCount">${policies.length}</span> policy(ies)</span></footer>`
        : emptyState('Aucune policy configurée.', 'Une policy limite les outils MCP et les chemins de secrets accessibles à un jeton.');
    el.innerHTML = panel('Inventaire', body,
        (policies.length ? searchBox('policiesTable', 'Rechercher une policy') : '') +
        `<button type="button" class="primary" ${act('openCreatePolicyModal')}>Nouvelle policy</button>`);
    setStatus(`Lu le ${fmtDate(new Date().toISOString())}`);
}

async function selectPolicy(policyId) {
    _selectedPolicy = policyId;
    newView();
    const el = document.getElementById('page-policies');
    setHeading(policyId, [{ label: 'Policies', action: 'backToPolicies' }, { label: policyId }]);
    el.innerHTML = '<div class="loading">Chargement…</div>';
    const data = await api(`/policies/${encodeURIComponent(policyId)}`);
    if (_selectedPolicy !== policyId) return;
    const failure = apiFailure(data, 'Policy illisible');
    if (failure) { el.innerHTML = failure; return; }

    const chips = (items, kind) => `<div class="chips">${items.map(t => badge(t, kind)).join(' ')}</div>`;
    const allowed = data.allowed_tools || [];
    const denied = data.denied_tools || [];
    const tools = `<div class="panel-body">${policyMode(data)}
        ${allowed.length ? `<h3>Autorisés</h3>${chips(allowed, 'ok')}` : ''}
        ${denied.length ? `<h3>Refusés</h3>${chips(denied, 'warn')}` : ''}</div>`;

    const rules = (data.path_rules || []).map((rule, i) => {
        const paths = rule.allowed_paths || [];
        return `<tr><td class="num">${i + 1}</td><td><code>${esc(rule.vault_pattern || '*')}</code></td>
            <td>${(rule.permissions || []).map(p => badge(p, PERMISSION_KINDS[p] || 'warn')).join(' ') || '—'}</td>
            <td>${paths.length ? paths.map(p => `<code>${esc(p)}</code>`).join(' ') : 'tous'}</td></tr>`;
    }).join('');
    const rulesBody = rules ? `<div class="tablewrap"><table><thead><tr><th scope="col" class="num">Ordre</th><th scope="col">Coffres</th><th scope="col">Permissions</th><th scope="col">Chemins</th></tr></thead><tbody>${rules}</tbody></table></div>`
        : emptyState('Aucune règle de chemin : tous les chemins des coffres accessibles sont ouverts.');

    el.innerHTML = panel('Détails', `<dl class="panel-body">
            <dt>Description</dt><dd>${esc(data.description || '—')}</dd>
            <dt>Créée le</dt><dd>${esc(fmtDate(data.created_at))}</dd>
            <dt>Créée par</dt><dd>${esc(data.created_by || '—')}</dd></dl>`,
            `<button type="button" class="danger" ${act('deletePolicy', policyId)}>Supprimer</button>`) +
        panel('Outils', tools) + panel('Règles de chemin', rulesBody) + panel('Domaines de signature PKI', policyPkiRules(data));
}

/* Champ absent : domaine historique ; liste vide : aucun domaine. */
function policyPkiRules(policy) {
    if (!policy.pki_rules) return emptyState('Aucune règle : si l’outil pki_sign_csr est autorisé, il ne signe que pour le premier domaine de l’instance.');
    if (!policy.pki_rules.length) return emptyState('Liste vide : aucun domaine, aucune signature.');
    return `<div class="tablewrap"><table><thead><tr><th scope="col">Domaine</th><th scope="col">Usages</th></tr></thead><tbody>${
        policy.pki_rules.map(rule => `<tr><td><code>${esc(rule.domain)}</code></td>
            <td>${rule.usages.map(u => badge(u, 'ok')).join(' ')}</td></tr>`).join('')}</tbody></table></div>`;
}

/* ─── Création ─── */
async function openCreatePolicyModal() {
    if (_availableTools.length === 0) {
        const health = await api('/health');
        const tools = health.tools || [];
        // #229 : droits d'usage de pki_sign_csr — pas des outils, mais des
        // entrées que la policy doit nommer en toutes lettres.
        _availableTools = tools.includes('pki_sign_csr') ? tools.concat(['pki_sign_csr:client', 'pki_sign_csr:peer']) : tools;
    }
    if (_availableTools.length === 0) { alert('Liste des outils indisponible : policy non modifiable pour l’instant.'); return; }
    _renderToolCheckboxes();
    document.getElementById('cpPathRulesContainer').replaceChildren();
    _pathRuleCount = 0;
    document.getElementById('cpPkiRulesContainer').replaceChildren();
    _pkiRuleCount = 0;
    document.getElementById('cpPkiMode').value = 'historic';
    _updatePkiRulesVisibility();
    document.getElementById('cpPolicyId').value = '';
    document.getElementById('cpDescription').value = '';
    document.getElementById('cpMode').value = 'allow';
    _updateToolModeVisibility();
    openModal('modalCreatePolicy');
}

function _renderToolCheckboxes() {
    const categories = {};
    for (const tool of _availableTools) {
        const category = TOOL_CATEGORIES[tool.split('_')[0]] || 'Autres';
        (categories[category] = categories[category] || []).push(tool);
    }
    document.getElementById('cpToolsList').innerHTML = Object.entries(categories).map(([category, tools]) =>
        `<details open><summary>${esc(category)} <span class="help-text">${tools.length}</span></summary>
            <div class="tool-items">${tools.map(t => `<label class="check"><input type="checkbox" value="${esc(t)}">
                <span>${esc(TOOL_LABELS[t] || t)}</span> <code>${esc(t)}</code></label>`).join('')}</div></details>`).join('');
}

function _updateToolModeVisibility() {
    const mode = document.getElementById('cpMode').value;
    const texts = {
        allow: ['Outils autorisés', 'Seuls les outils cochés seront accessibles.'],
        deny: ['Outils refusés', 'Les outils cochés seront bloqués ; tous les autres, y compris ceux des prochaines versions, resteront accessibles.'],
        none: ['Outils', 'Aucune restriction : tous les outils sont accessibles.'],
    }[mode];
    document.getElementById('cpToolsLabel').textContent = texts[0];
    document.getElementById('cpToolsHelp').textContent = texts[1];
    document.getElementById('cpToolsList').hidden = mode === 'none';
}

function addPathRule() {
    const n = _pathRuleCount++;
    document.getElementById('cpPathRulesContainer').insertAdjacentHTML('beforeend', `<fieldset class="path-rule-form" id="pathRule_${n}">
        <legend>Règle ${n + 1}</legend>
        <div class="form-row">
            <div class="form-group"><label for="pr_vault_${n}">Coffres (motif)</label>
                <input type="text" id="pr_vault_${n}" placeholder="production-* ou *"></div>
            <div class="form-group"><span class="label">Permissions</span><div class="checkbox-group">
                <label class="check"><input type="checkbox" id="pr_perm_read_${n}" checked> read</label>
                <label class="check"><input type="checkbox" id="pr_perm_write_${n}"> write (écrire et supprimer)</label></div></div>
        </div>
        <div class="form-group"><label for="pr_paths_${n}">Chemins autorisés</label>
            <input type="text" id="pr_paths_${n}" placeholder="shared/*, config/public/*">
            <p class="help-text">Motifs séparés par des virgules. « * » couvre aussi les sous-dossiers. Vide : tous les chemins du coffre.</p></div>
        <button type="button" class="small" ${act('removePathRule', n)}>Retirer cette règle</button></fieldset>`);
}

function removePathRule(n) {
    const el = document.getElementById(`pathRule_${n}`);
    if (el) el.remove();
}

/* Règles saisies, ou null si l'une n'est pas exploitable. */
function _collectPathRules() {
    const rules = [];
    for (const form of document.querySelectorAll('#cpPathRulesContainer .path-rule-form')) {
        const n = form.id.replace('pathRule_', '');
        const pattern = document.getElementById(`pr_vault_${n}`).value.trim();
        const permissions = ['read', 'write'].filter(p => document.getElementById(`pr_perm_${p}_${n}`).checked);
        if (!pattern) { alert('Chaque règle de chemin doit nommer les coffres concernés (« * » pour tous).'); return null; }
        rules.push({
            vault_pattern: pattern,
            permissions,
            allowed_paths: document.getElementById(`pr_paths_${n}`).value.split(',').map(s => s.trim()).filter(Boolean),
        });
    }
    return rules;
}

function _updatePkiRulesVisibility() {
    document.getElementById('cpPkiRules').hidden = document.getElementById('cpPkiMode').value !== 'rules';
}

function addPkiRule() {
    const n = _pkiRuleCount++;
    document.getElementById('cpPkiRulesContainer').insertAdjacentHTML('beforeend', `<fieldset class="path-rule-form" id="pkiRule_${n}">
        <legend>Domaine ${n + 1}</legend>
        <div class="form-row">
            <div class="form-group"><label for="pk_domain_${n}">Domaine</label>
                <input type="text" id="pk_domain_${n}" placeholder="prod.exemple.fr"></div>
            <div class="form-group"><span class="label">Usages</span><div class="checkbox-group">${PKI_RULE_USAGES.map(u =>
        `<label class="check"><input type="checkbox" id="pk_usage_${u}_${n}"${u === 'server' ? ' checked' : ''}> ${u}</label>`).join('')}</div></div>
        </div>
        <button type="button" class="small" ${act('removePkiRule', n)}>Retirer ce domaine</button></fieldset>`);
}

function removePkiRule(n) {
    const el = document.getElementById(`pkiRule_${n}`);
    if (el) el.remove();
}

/* Domaines saisis, `undefined` pour ne pas envoyer le champ, ou null si inexploitables. */
function _collectPkiRules() {
    if (document.getElementById('cpPkiMode').value !== 'rules') return undefined;
    const rules = [];
    for (const form of document.querySelectorAll('#cpPkiRulesContainer .path-rule-form')) {
        const n = form.id.replace('pkiRule_', '');
        const domain = document.getElementById(`pk_domain_${n}`).value.trim();
        const usages = PKI_RULE_USAGES.filter(u => document.getElementById(`pk_usage_${u}_${n}`).checked);
        if (!domain || !usages.length) { alert('Chaque domaine de signature doit être nommé et porter au moins un usage.'); return null; }
        rules.push({ domain, usages });
    }
    return rules;
}

async function doCreatePolicy() {
    const policyId = document.getElementById('cpPolicyId').value.trim();
    if (!policyId) { alert('L’identifiant de la policy est requis'); return; }
    const mode = document.getElementById('cpMode').value;
    const checked = [...document.querySelectorAll('#cpToolsList input[type="checkbox"]:checked')].map(cb => cb.value);
    // Une liste vide vaut « aucune restriction » côté serveur : « n'autoriser que »
    // sans aucun outil coché créerait une policy OUVERTE.
    if (mode !== 'none' && checked.length === 0) {
        alert('Cochez au moins un outil : une liste vide n’appliquerait aucune restriction.');
        return;
    }
    const rules = _collectPathRules();
    if (rules === null) return;
    const pkiRules = _collectPkiRules();
    if (pkiRules === null) return;
    const here = viewMarker();
    const data = await api('/policies', { method: 'POST', body: JSON.stringify({
        policy_id: policyId,
        description: document.getElementById('cpDescription').value.trim(),
        allowed_tools: mode === 'allow' ? checked : [],
        denied_tools: mode === 'deny' ? checked : [],
        path_rules: rules,
        pki_rules: pkiRules,
    }) });
    if (data.status !== 'created') { alert(`Création refusée : ${data.message || 'réponse inattendue'}`); return; }
    closeModal('modalCreatePolicy');
    if (here()) return selectPolicy(policyId);
}

async function deletePolicy(policyId) {
    if (!confirm(`Supprimer la policy « ${policyId} » ?\n\nLes jetons qui l’utilisent encore seront BLOQUÉS : le serveur refuse un jeton dont la policy est introuvable.`)) return;
    const here = viewMarker();
    const data = await api(`/policies/${encodeURIComponent(policyId)}`, { method: 'DELETE' });
    if (data.status !== 'deleted') { alert(`Suppression refusée : ${data.message || 'réponse inattendue'}`); return; }
    if (here()) return backToPolicies();
}

/* Policies proposées à un jeton. `null` si la liste est illisible : ouvrir le
   formulaire laisserait croire qu'aucune policy n'est affectée. */
async function readPolicies() {
    const data = await api('/policies');
    if (data.status === 'ok') return data.policies || [];
    alert(`Policies illisibles : ${data.message || 'réponse inattendue'}`);
    return null;
}

function fillPolicyOptions(selectId, policies, selected) {
    const options = policies.map(p => [p.policy_id, p.description ? `${p.policy_id} (${p.description})` : p.policy_id]);
    if (selected && !policies.some(p => p.policy_id === selected)) options.push([selected, `${selected} (introuvable)`]);
    const select = document.getElementById(selectId);
    select.innerHTML = '<option value="">— Aucune policy —</option>' +
        options.map(([value, label]) => `<option value="${esc(value)}">${esc(label)}</option>`).join('');
    select.value = selected;
}

/* Export pour les tests Node ; ignoré dans le navigateur. */
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { loadPolicies, selectPolicy, doCreatePolicy, deletePolicy, readPolicies, fillPolicyOptions, resetPoliciesView };
}
