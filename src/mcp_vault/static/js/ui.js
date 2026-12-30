/* ═══════════════════════════════════════════════════════════════════════
   MCP Vault Admin — éléments d'interface partagés par les écrans
   ═══════════════════════════════════════════════════════════════════════ */

/* ─── Fragments HTML ─── */
function badge(label, kind = '', title = '') {
    const cls = kind ? ` badge-${esc(kind)}` : '';
    return `<span class="badge${cls}"${title ? ` title="${esc(title)}"` : ''}>${esc(label)}</span>`;
}

function emptyState(message, hint = '') {
    return `<div class="empty-state"><p>${esc(message)}</p>${hint ? `<p class="help-text">${esc(hint)}</p>` : ''}</div>`;
}

function errorState(message) {
    return `<div class="error-banner" role="alert">${esc(message)}</div>`;
}

/* Un refus ou une panne n'est JAMAIS une liste vide : l'écran doit le dire. */
function apiFailure(data, what) {
    if (data && data.status === 'ok') return '';
    return errorState(`${what} : ${(data && data.message) || 'réponse inattendue du serveur'}`);
}

/* `title` et `body` : `title` est échappé ici ; `actions` et `body` sont du HTML
   déjà construit avec esc(). */
function panel(title, body, actions = '') {
    return `<section class="panel"><div class="panelheading"><h2>${esc(title)}</h2>` +
        `${actions ? `<div class="panel-actions">${actions}</div>` : ''}</div>${body}</section>`;
}

function searchBox(tableId, label) {
    return `<label class="sr-only" for="${esc(tableId)}Search">${esc(label)}</label>
        <input id="${esc(tableId)}Search" class="search" type="search" maxlength="254" data-filter="${esc(tableId)}" placeholder="${esc(label)}">`;
}

/* Filtre local d'un tableau ; met à jour le compteur « n sur m ». */
function filterTable(tableId, query) {
    const table = document.getElementById(tableId);
    if (!table) return;
    const needle = String(query).trim().toLocaleLowerCase('fr');
    let shown = 0;
    const rows = table.querySelectorAll('tbody tr');
    for (const row of rows) {
        const match = !needle || row.textContent.toLocaleLowerCase('fr').includes(needle);
        row.hidden = !match;
        if (match) shown++;
    }
    const count = document.getElementById(`${tableId}Count`);
    if (count) count.textContent = needle ? `${shown} sur ${rows.length}` : `${rows.length}`;
}

/* ─── Cadre de page ─── */
function setStatus(text, isError = false) {
    const target = document.getElementById('pageStatus');
    if (!target) return;
    target.textContent = text;
    target.toggleAttribute('data-error', isError);
}

/* trail : [{ label, action?, args? }] ; le dernier élément est la page courante. */
function setHeading(title, trail = []) {
    const heading = document.getElementById('pageTitle');
    if (heading) heading.textContent = title;
    const nav = document.getElementById('breadcrumbs');
    if (!nav) return;
    nav.hidden = trail.length < 2;
    nav.innerHTML = trail.map((step, i) => i === trail.length - 1
        ? `<span aria-current="page">${esc(step.label)}</span>`
        : `<button type="button" class="link" ${act(step.action, ...(step.args || []))}>${esc(step.label)}</button><span aria-hidden="true">›</span>`).join('');
}

/* ─── Fenêtres : <dialog> natif (focus piégé, Échap, fond inerte) ─── */
function openModal(id) {
    const dialog = document.getElementById(id);
    if (dialog && !dialog.open) dialog.showModal();
}

function closeModal(id) {
    const dialog = document.getElementById(id);
    if (dialog && dialog.open) dialog.close();
}

/* ─── Presse-papiers ─── */
async function copyText(text, button) {
    let label = 'Copié';
    try {
        await navigator.clipboard.writeText(text);
    } catch (e) {
        label = 'Copie refusée';      // contexte non sécurisé ou permission
    }
    if (!button) return;
    const before = button.textContent;
    button.textContent = label;
    setTimeout(() => { button.textContent = before; }, 1500);
}

/* Bloc d'une valeur à copier ; la valeur est relue dans le DOM, pas dans l'attribut. */
function copyBlock(id, value) {
    return `<div class="token-display"><code id="${esc(id)}">${esc(value)}</code>
        <button type="button" ${act('copyFrom', id)}>Copier</button></div>`;
}

function copyFrom(id, button) {
    const source = document.getElementById(id);
    if (source) return copyText(source.textContent, button);
}

/* Résultat affiché une seule fois : valeurs injectées par `.value`, jamais par innerHTML. Elle
   ne se ferme que par son bouton : Échap ferait perdre une clé non copiée. */
function showOnce(title, banners, fields) {
    const ov = document.createElement('dialog');
    ov.className = 'modal modal-lg';
    ov.innerHTML = `<h2 data-titre></h2>
        ${banners.map(b => `<div class="${b[0]}" data-banniere></div>`).join('')}
        ${fields.map(() => '<label data-libelle></label><textarea class="mono-textarea" rows="6" readonly data-pem></textarea><button type="button" class="small" data-copie>Copier</button>').join('')}
        <div class="modal-actions"><button type="button" class="primary" data-fermer>Fermer</button></div>`;
    ov.dataset.ephemeral = '1';
    ov.querySelector('[data-titre]').textContent = title;
    ov.querySelectorAll('[data-banniere]').forEach((el, i) => { el.textContent = banners[i][1]; });
    ov.querySelectorAll('[data-libelle]').forEach((el, i) => { el.textContent = fields[i][0]; });
    ov.querySelectorAll('[data-pem]').forEach((el, i) => { el.value = fields[i][1] || ''; });
    ov.querySelectorAll('[data-copie]').forEach((el, i) => { el.addEventListener('click', () => copyText(fields[i][1] || '', el)); });
    ov.querySelector('[data-fermer]').addEventListener('click', () => ov.close());
    ov.addEventListener('cancel', event => event.preventDefault());
    ov.addEventListener('close', () => ov.remove());
    document.body.appendChild(ov);
    ov.showModal();
    return ov;
}

/* Export pour les tests Node ; ignoré dans le navigateur. */
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        badge, emptyState, errorState, apiFailure, panel, searchBox, filterTable,
        setStatus, setHeading, openModal, closeModal, copyText, copyBlock, copyFrom, showOnce,
    };
}
