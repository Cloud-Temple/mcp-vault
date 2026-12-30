/* ═══════════════════════════════════════════════════════════════════════
   MCP Vault Admin — client de l'API et session
   ═══════════════════════════════════════════════════════════════════════ */

const IDLE_LOCK_MS = 15 * 60 * 1000;

/* Toute réponse exploitable est un objet avec `status`. Une panne réseau ou une
   page d'erreur du WAF devient { status: 'error' } : l'écran affiche la cause au
   lieu de rester sur « Chargement ». Seul l'abandon volontaire (déconnexion)
   lève, pour qu'aucune réponse tardive ne repeuple une session fermée.

   Une lecture dont l'écran a changé est abandonnée de même. `anyView` l'évite pour
   une fenêtre, qui survit au rechargement de la fiche placée dessous : l'appelant
   vérifie alors lui-même que sa fenêtre ou son coffre est toujours le bon. */
async function api(endpoint, { anyView = false, ...opts } = {}) {
    const session = STATE.requests;
    const signal = session ? session.signal : undefined;
    const here = viewMarker();
    const stopIfSessionClosed = () => {
        if (session && (signal.aborted || session !== STATE.requests)) throw new DOMException('Session fermée', 'AbortError');
    };
    const stopIfViewLeft = () => {
        if ((opts.method || 'GET') === 'GET' && !anyView && !here()) throw new DOMException('Écran quitté', 'AbortError');
    };
    let reply;
    try {
        reply = await fetch(`${API}${endpoint}`, {
            headers: { 'Authorization': `Bearer ${STATE.token}`, 'Content-Type': 'application/json' },
            cache: 'no-store',
            redirect: 'error',
            signal,
            ...opts,
        });
    } catch (e) {
        stopIfSessionClosed();
        stopIfViewLeft();
        return { status: 'error', error_type: 'network', message: 'Serveur injoignable' };
    }
    let data;
    try {
        data = await reply.json();
    } catch (e) {
        data = { status: 'error', message: `Réponse illisible du serveur (HTTP ${reply.status})` };
    }
    stopIfSessionClosed();
    if (reply.status === 401 && STATE.clientName) {
        logout('Jeton expiré ou révoqué : reconnectez-vous.');
        throw new DOMException('Session fermée', 'AbortError');
    }
    stopIfViewLeft();
    return data;
}

/* Un coffre DÉGRADÉ doit rester administrable — c'est même le moment où la
   console est la plus utile (diagnostiquer, desceller). Depuis l'issue #103,
   /admin/api/health renvoie `degraded` quand la disponibilité ne l'est pas :
   refuser cette valeur enfermerait l'exploitant dehors pendant l'incident.
   Seule une réponse qui n'est NI `ok` NI `degraded` (jeton invalide, refus,
   corps inattendu) invalide l'authentification. */
function healthAllowsLogin(status) {
    return status === 'ok' || status === 'degraded';
}

/* ─── Connexion ─── */
async function doLogin(token) {
    if (STATE.requests) STATE.requests.abort();
    STATE.requests = new AbortController();
    STATE.token = token;
    try {
        const health = await api('/health');
        if (!healthAllowsLogin(health.status)) throw new Error(health.message || 'Jeton refusé');
        const who = await api('/whoami');
        // Identité illisible : on refuse, on ne suppose pas des droits.
        if (who.status !== 'ok') throw new Error(who.message || 'Identité illisible');
        STATE.version = health.version || 'dev';
        STATE.perms = who.permissions || [];
        STATE.clientName = who.client_name || 'inconnu';
    } catch (e) {
        STATE.token = '';
        STATE.perms = [];
        return e.message || 'Connexion refusée';
    }
    document.getElementById('loginToken').value = '';
    document.getElementById('login').hidden = true;
    document.getElementById('app').hidden = false;
    document.getElementById('headerVersion').textContent = `Version ${STATE.version}`;
    document.getElementById('headerUser').textContent = STATE.clientName;
    buildSidebar();
    navigate('dashboard');
    touchSession();
    return '';
}

/* Déconnexion : le jeton ET tout ce que la page a affiché sont effacés. Masquer
   ne suffit pas, un secret révélé resterait lisible dans le DOM. */
function logout(message = '') {
    if (STATE.requests) STATE.requests.abort();
    STATE.requests = null;
    newView();
    STATE.token = '';
    STATE.perms = [];
    STATE.clientName = '';
    if (STATE.activityTimer) clearInterval(STATE.activityTimer);
    STATE.activityTimer = null;
    clearTimeout(idleTimer);
    resetViews();
    document.querySelectorAll('dialog').forEach(d => { if (d.open) d.close(); });
    document.querySelectorAll('dialog[data-ephemeral]').forEach(d => d.remove());
    document.querySelectorAll('[data-page]').forEach(p => p.replaceChildren());
    document.querySelectorAll('#app input, #app textarea, dialog input, dialog textarea').forEach(f => { f.value = ''; });
    document.getElementById('sidebarNav').replaceChildren();
    document.getElementById('headerUser').textContent = '';
    setHeading('', []);
    setStatus('');
    document.getElementById('app').hidden = true;
    document.getElementById('login').hidden = false;
    const field = document.getElementById('loginToken');
    field.value = '';
    loginMessage(message || 'Jeton conservé en mémoire pendant cette visite.', Boolean(message));
    field.focus();
}

function loginMessage(text, isError = false) {
    const target = document.getElementById('loginStatus');
    target.textContent = text;
    target.toggleAttribute('data-error', isError);
}

/* ─── Verrouillage après inactivité ─── */
let idleTimer = null;

function touchSession() {
    if (!STATE.token) return;
    clearTimeout(idleTimer);
    idleTimer = setTimeout(() => logout('Session verrouillée après 15 minutes d’inactivité.'), IDLE_LOCK_MS);
}

/* Export pour les tests Node ; ignoré dans le navigateur (module y est undefined). */
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { healthAllowsLogin, api, doLogin, logout };
}
