/* ═══════════════════════════════════════════════════════════════════════
   MCP Vault Admin — état de la session et rendu sûr

   La page est servie avec une CSP sans 'unsafe-inline' : aucun `onclick=`,
   aucun `style=` dans le HTML produit. Un bouton DÉCLARE son action par
   `act(...)` ; app.js l'exécute depuis une liste fermée.
   ═══════════════════════════════════════════════════════════════════════ */

const API = '/admin/api';

/* Le jeton ne vit qu'ici : ni sessionStorage, ni cookie. Recharger la page
   demande de se reconnecter. */
const STATE = {
    token: '',
    perms: [],
    clientName: '',
    version: '',
    currentPage: 'dashboard',
    activityTimer: null,
    requests: null,          // AbortController de la session ouverte
    view: 0,                 // change à chaque écran, coffre ou policy ouvert
};

/* Une réponse arrivée après un changement d'écran ne doit plus rien écrire. api()
   écarte ainsi toute LECTURE tardive ; après une écriture, l'écran appelant le
   vérifie lui-même : `const here = viewMarker(); … if (here()) …`. */
function newView() { STATE.view++; }
function viewMarker() {
    const view = STATE.view;
    return () => STATE.view === view;
}

function isAdmin() { return STATE.perms.includes('admin'); }
function canWrite() { return isAdmin() || STATE.perms.includes('write'); }

const HTML_ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

/* Sûr dans un texte ET dans un attribut entre guillemets. L'ancienne version
   (textContent → innerHTML) laissait passer les guillemets. */
function esc(value) {
    if (value === null || value === undefined) return '';
    return String(value).replace(/[&<>"']/g, c => HTML_ESCAPES[c]);
}

/* Attributs d'un élément actionnable. Les arguments sont des DONNÉES (JSON
   échappé), jamais du code. */
function act(name, ...args) {
    return `data-action="${esc(name)}"` + (args.length ? ` data-args="${esc(JSON.stringify(args))}"` : '');
}

function fmtDate(iso) {
    if (!iso) return '—';
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return String(iso);
    return date.toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' });
}

/* Export pour les tests Node ; ignoré dans le navigateur. */
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { API, STATE, newView, viewMarker, isAdmin, canWrite, esc, act, fmtDate };
}
