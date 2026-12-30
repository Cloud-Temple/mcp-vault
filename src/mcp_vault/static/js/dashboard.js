/* ═══════════════════════════════════════════════════════════════════════
   MCP Vault Admin — vue d'ensemble
   ═══════════════════════════════════════════════════════════════════════ */

/* #81 : additionne les cardinalités CONNUES ; `partial` vaut true si au moins
   une est inconnue (null). Une inconnue n'est JAMAIS comptée comme 0. */
function sumRootEntries(vaultsArr) {
    const arr = vaultsArr || [];
    const known = arr.map(v => v.root_entries_count).filter(n => typeof n === 'number');
    return { sum: known.reduce((s, n) => s + n, 0), partial: known.length < arr.length };
}

function metric(label, value, page = '', hint = '') {
    const shown = page ? `<button type="button" class="link" ${act('navigate', page)}>${value}</button>` : value;
    return `<div class="metric"><dt${hint ? ` title="${esc(hint)}"` : ''}>${esc(label)}</dt><dd>${shown}</dd></div>`;
}

async function loadDashboard() {
    const el = document.getElementById('page-dashboard');
    el.innerHTML = '<div class="loading">Chargement…</div>';
    const optional = path => api(path).catch(() => ({ status: 'error' }));
    const [health, vaults, tokens, jit, policies] = await Promise.all([
        api('/health'),
        api('/vaults'),
        isAdmin() ? api('/tokens') : null,
        // Réservé aux jetons nominatifs non administrateurs : le demander en admin
        // écrivait un faux « Refusé » au journal à chaque visite.
        isAdmin() ? null : optional('/ssh/operator-profiles'),
        isAdmin() ? api('/policies') : null,
    ]);

    // « — » = non lisible (refus ou panne) ; jamais un 0 trompeur.
    const ok = data => Boolean(data && data.status === 'ok');
    const { sum, partial } = sumRootEntries(vaults.vaults);
    const active = ok(tokens) ? (tokens.tokens || []).filter(t => !t.revoked && !t.expired).length : '—';
    const healthy = health.status === 'ok';
    const profiles = ok(jit) ? (jit.profiles || []) : [];

    const summary = `<dl class="metrics">
        ${metric('Service', healthy ? badge('Opérationnel', 'ok') : badge('Dégradé', 'danger'))}
        ${metric('Coffres', ok(vaults) ? esc((vaults.vaults || []).length) : '—', 'vaults')}
        ${metric('Entrées', ok(vaults) ? esc(sum) + (partial ? '+' : '') : '—', '', 'Entrées de premier niveau ; « + » = certains coffres ne sont pas listables')}
        ${isAdmin() ? metric('Jetons actifs', esc(active), 'tokens') : ''}
        ${isAdmin() ? metric('Policies', ok(policies) ? esc((policies.policies || []).length) : '—', 'policies') : ''}
        ${metric('Outils MCP', esc(health.tools_count ?? '—'))}
    </dl>`;

    const access = profiles.length ? panel('Accès SSH JIT opérateur', `<div class="panel-body">
            <p class="help-text">La cible, le principal et la durée sont imposés par le serveur.</p>
            <div class="actions">${profiles.map(p =>
                `<button type="button" class="primary" ${act('promptOperatorSshAccess', p.profile_id)}>${esc(p.target)} · ${esc(p.principal)} · ${esc(p.ttl_seconds)} s</button>`).join('')}</div>
        </div>`) : '';

    const info = panel('Service', `<dl class="panel-body">
        <dt>Version</dt><dd>${esc(health.version || '—')}</dd>
        <dt>Instance</dt><dd>${esc(health.service_name || '—')}</dd>
        <dt>Disponibilité</dt><dd>${esc(health.availability || '—')}${health.availability_detail ? ` — ${esc(typeof health.availability_detail === 'string' ? health.availability_detail : JSON.stringify(health.availability_detail))}` : ''}</dd>
        <dt>Stockage S3</dt><dd>${health.s3_configured ? 'configuré' : 'non configuré'}</dd>
        <dt>Python</dt><dd>${esc(health.python_version || '—')}</dd>
        <dt>Identité</dt><dd>${esc(STATE.clientName)} (${esc(STATE.perms.join(', '))})</dd></dl>`);

    const generator = panel('Générateur de mot de passe', `<div class="panel-body">
        <p class="help-text">24 caractères tirés par le serveur : majuscules, minuscules, chiffres et symboles.</p>
        <div id="dashPasswordResult"></div></div>`,
        `<button type="button" ${act('dashGeneratePassword')}>Générer</button>`);

    const tools = panel('Outils MCP', `<div class="panel-body chips">${(health.tools || []).map(t => `<code class="chip">${esc(t)}</code>`).join('') || '—'}</div>`);
    const types = panel('Types de secrets', `<div class="panel-body cards">${_renderSecretTypesReference()}</div>`);

    el.innerHTML = apiFailure(vaults, 'Coffres non lisibles') + summary + access + `<div class="columns">${info}${generator}</div>` + tools + types;
    setStatus(`Lu le ${fmtDate(new Date().toISOString())}`);
}

async function dashGeneratePassword() {
    const el = document.getElementById('dashPasswordResult');
    if (!el) return;
    const data = await api('/generate-password');
    el.innerHTML = data.password ? copyBlock('dashPwValue', data.password)
        : errorState(`Génération impossible : ${data.message || 'réponse vide'}`);
}

/* ─── Référence des types de secrets ─── */
function _renderSecretTypesReference() {
    if (typeof SECRET_TYPE_FIELDS === 'undefined') return '';
    return Object.entries(SECRET_TYPE_FIELDS).map(([type, schema]) => {
        const names = required => (schema.fields || []).filter(f => Boolean(f.required) === required)
            .map(f => `<code>${esc(f.name)}</code>`).join(', ');
        const required = names(true);
        const optional = names(false);
        return `<div class="card"><strong>${esc(schema.label || type)}</strong> <code>${esc(type)}</code>
            <p class="help-text">${esc(schema.desc || '')}</p>
            ${required ? `<p class="help-text">Requis : ${required}</p>` : ''}
            ${optional ? `<p class="help-text">Optionnel : ${optional}</p>` : ''}</div>`;
    }).join('');
}

/* Export Node pour les tests de contrat UI ; ignoré dans le navigateur. */
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { loadDashboard, sumRootEntries };
}
