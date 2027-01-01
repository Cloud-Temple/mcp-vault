/* ═══════════════════════════════════════════════════════════════════════
   MCP Vault Admin — navigation, actions et démarrage
   ═══════════════════════════════════════════════════════════════════════ */

const PAGES = {
    dashboard: { title: 'Vue d’ensemble', icon: '◫', load: () => loadDashboard() },
    vaults: { title: 'Coffres', icon: '▤', load: () => loadVaults() },
    pki: { title: 'PKI et certificats', icon: '◈', load: () => loadPki(), admin: true },
    tokens: { title: 'Jetons d’accès', icon: '⚿', load: () => loadTokens(), admin: true },
    policies: { title: 'Policies', icon: '☷', load: () => loadPolicies(), admin: true },
    people: { title: 'Personnes', icon: '☺', load: () => loadPeople(), admin: true },
    activity: { title: 'Journal d’audit', icon: '≋', load: () => loadActivity() },
};
const NAV_SECTIONS = [
    ['Exploitation', ['dashboard', 'vaults', 'pki']],
    ['Administration', ['people', 'tokens', 'policies', 'activity']],
];

/* LISTE FERMÉE des actions qu'un élément de la page peut déclencher. */
const ACTIONS = {
    navigate, refresh, logout: () => logout(), openModal, closeModal, copyFrom,
    dashGeneratePassword,
    selectVault, backToVaults, promptUpdateVault, doUpdateVault, promptDeleteVault, doCreateVault,
    promptWriteSecret, doWriteSecret, toggleSecret, toggleFolder, promptDeleteSecret,
    togglePasswordVisibility, generatePasswordFor,
    promptSshSetup, doSshSetup, promptSshSign, doSshSign, showCaKey, showRoleInfo,
    promptOperatorSshAccess, doOperatorSshAccess,
    openCreateTokenModal, doCreateToken, openEditTokenAt, doUpdateToken, revokeToken, purgeRevokedTokens,
    openPolicy, selectPolicy, backToPolicies, openCreatePolicyModal, doCreatePolicy, deletePolicy, addPathRule, removePathRule,
    addPkiRule, removePkiRule,
    filterAuditVault, filterAuditSince, filterAuditAlerts, clearAuditFilters, toggleAuditRefresh,
    openPkiSetup, openPkiReplay, doPkiSetup, openPkiRotate, doPkiRotate, openPkiSignCsr, doPkiSignCsr,
    selectPerson, backToPeople, openCreatePerson, doCreatePerson, openCreateOrg, doCreateOrg, invitePerson, suspendPerson,
    resumePerson, holdPerson, closePerson, revokePersonDevice, openRecovery, doRequestRecovery, approveRecovery, cancelRecovery, exportRecovery,
    doPkiIssue, pkiRevokeAt, pkiCopyUrl, pkiPage,
};
const CHANGES = {
    secretType: value => renderSecretFields(value),
    policyMode: () => _updateToolModeVisibility(),
    pkiRulesMode: () => _updatePkiRulesVisibility(),
    auditCategory: value => setAuditFilter('category', value),
    auditStatus: value => setAuditFilter('status', value),
};

/* Une action qui échoue s'affiche ; un abandon (déconnexion) est silencieux. */
async function run(task) {
    try {
        await task();
    } catch (e) {
        if (e && e.name === 'AbortError') return;
        console.error(e);
        setStatus('Une erreur inattendue est survenue. Actualisez la page.', true);
    }
}

function buildSidebar() {
    document.getElementById('sidebarNav').innerHTML = NAV_SECTIONS.map(([title, pages]) => {
        const links = pages.filter(p => !PAGES[p].admin || isAdmin()).map(p =>
            `<button type="button" class="navlink" id="nav-${p}" ${act('navigate', p)}><span aria-hidden="true">${PAGES[p].icon}</span> ${esc(PAGES[p].title)}</button>`).join('');
        return links ? `<div class="navtitle">${esc(title)}</div>${links}` : '';
    }).join('');
}

/* Chaque écran repart de zéro : rien de l'écran quitté ne reste dans le DOM. */
function navigate(page) {
    const target = PAGES[page];
    if (!target || (target.admin && !isAdmin())) return;
    if (STATE.activityTimer) { clearInterval(STATE.activityTimer); STATE.activityTimer = null; }
    resetViews();
    newView();
    STATE.currentPage = page;
    document.querySelectorAll('[data-page]').forEach(el => {
        const current = el.id === `page-${page}`;
        el.hidden = !current;
        if (!current) el.replaceChildren();
    });
    document.querySelectorAll('.navlink').forEach(el => {
        if (el.id === `nav-${page}`) el.setAttribute('aria-current', 'page');
        else el.removeAttribute('aria-current');
    });
    document.getElementById('context').textContent = target.title;
    setHeading(target.title);
    setStatus('');
    if (page === 'activity') startAuditRefresh();
    return refresh();
}

function refresh() {
    return run(PAGES[STATE.currentPage].load);
}

function resetViews() {
    resetVaultsView();
    resetPoliciesView();
    resetPeopleView();
}

function onClick(event) {
    const target = event.target.closest('[data-action]');
    if (!target || target.disabled) return;
    const name = target.dataset.action;
    if (!Object.hasOwn(ACTIONS, name)) return;
    const args = target.dataset.args ? JSON.parse(target.dataset.args) : [];
    run(() => ACTIONS[name](...args, target));
}

document.addEventListener('DOMContentLoaded', () => {
    // Jeton laissé par une version antérieure à 0.31.0.
    sessionStorage.removeItem('vault-admin-token');

    document.getElementById('loginForm').addEventListener('submit', async (event) => {
        event.preventDefault();
        const token = document.getElementById('loginToken').value.trim();
        if (!token) return;
        const button = event.target.querySelector('button');
        button.disabled = true;
        loginMessage('Connexion…');
        const error = await doLogin(token);
        button.disabled = false;
        if (error) loginMessage(error, true);
    });

    document.addEventListener('click', onClick);
    document.addEventListener('change', (event) => {
        const name = event.target.dataset ? event.target.dataset.change : '';
        if (name && Object.hasOwn(CHANGES, name)) run(() => CHANGES[name](event.target.value));
    });
    document.addEventListener('input', (event) => {
        if (event.target.dataset && event.target.dataset.filter) filterTable(event.target.dataset.filter, event.target.value);
    });

    // Entrée valide le formulaire d'une fenêtre ; rien n'est envoyé par le navigateur.
    document.addEventListener('submit', (event) => {
        event.preventDefault();
        const submit = event.target.querySelector('[data-submit]');
        if (submit) submit.click();
    });

    // Une fenêtre fermée ne garde ni secret saisi, ni certificat affiché.
    document.querySelectorAll('dialog').forEach(dialog => dialog.addEventListener('close', () => {
        dialog.querySelectorAll('input[type="password"], textarea').forEach(f => { f.value = ''; });
        dialog.querySelectorAll('[data-volatile]').forEach(el => el.replaceChildren());
    }));

    for (const type of ['pointerdown', 'keydown']) document.addEventListener(type, touchSession, { passive: true });
    window.addEventListener('pagehide', () => { if (STATE.token) logout(); });
});
