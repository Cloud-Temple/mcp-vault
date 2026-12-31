/* ═══════════════════════════════════════════════════════════════════════
   MCP Vault Admin — coffres personnels : organisations, personnes, récupération

   Le contenu des coffres personnels n'apparaît jamais ici : le serveur ne peut
   pas le lire. Cet écran gère les accès, pas les secrets.
   ═══════════════════════════════════════════════════════════════════════ */

let _person = null;

const PERSON_STATES = { active: ['Actif', 'ok'], suspended: ['Suspendu', 'warn'], closed: ['Clos', 'danger'] };
const RECOVERY_STATES = {
    waiting: ['En attente d’approbation', 'warn'], downloadable: ['Approuvée', 'ok'],
    expired: ['Expirée', ''], cancelled: ['Annulée', ''],
};
const PERSON_EVENTS = {
    person_created: 'Personne ajoutée', invited: 'Invitation créée', suspended: 'Accès suspendu', resumed: 'Accès rétabli',
    hold_set: 'Clôture gelée', hold_released: 'Clôture dégelée', closed: 'Compte clos et coffre effacé',
    device_enrolled: 'Poste ajouté', device_invited: 'Ajout d’un poste demandé', device_revoked: 'Poste retiré',
    vault_created: 'Coffre créé', bundle_changed: 'Mot de passe maître changé', rekeyed: 'Clé du coffre changée',
    recovery_requested: 'Récupération demandée', recovery_approved: 'Récupération approuvée',
    recovery_cancelled: 'Récupération annulée', recovery_downloaded: 'Coffre chiffré exporté',
};

function resetPeopleView() { _person = null; }

function backToPeople() {
    resetPeopleView();
    newView();
    return loadPeople();
}

/* Lien ouvert par l'application de bureau. L'empreinte permet au poste de refuser
   une clé de récupération substituée entre l'invitation et l'enrôlement. */
function invitationLink(origin, invitation) {
    return 'mcpvault://rejoindre?' + new URLSearchParams({
        serveur: origin, code: invitation.code, sequestre: invitation.escrow_fingerprint,
    });
}

/* Fichier public de la cérémonie, produit par mcp-vault-sequestre. Rend l'objet ou un message. */
function readCeremony(text) {
    let value;
    try { value = JSON.parse(text); } catch (e) { return 'Collez le contenu complet de cle-publique.json'; }
    const { escrow_public: key, fingerprint, threshold, shares } = value || {};
    if (typeof key !== 'string' || typeof fingerprint !== 'string' || !Number.isInteger(threshold) || !Number.isInteger(shares)) {
        return 'Ce n’est pas le fichier cle-publique.json de la cérémonie';
    }
    return { escrow_public: key, fingerprint, threshold, shares };
}

async function loadPeople() {
    if (_person) return selectPerson(_person);
    const el = document.getElementById('page-people');
    setHeading('Personnes');
    el.innerHTML = '<div class="loading">Chargement…</div>';
    const [orgs, people] = await Promise.all([api('/personal/orgs'), api('/personal/people')]);
    if (orgs.error_type === 'not_found') {
        el.innerHTML = panel('Coffres personnels', emptyState('Les coffres personnels ne sont pas activés sur cette instance.',
            'Ils demandent PostgreSQL et PERSONAL_VAULTS_ENABLED=true. Voir docs/coffres-personnels.md.'));
        return;
    }
    const failure = apiFailure(orgs, 'Organisations illisibles') || apiFailure(people, 'Personnes illisibles');
    if (failure) { el.innerHTML = failure; return; }
    const names = Object.fromEntries(orgs.orgs.map(o => [o.org_id, o.name]));

    const orgRows = orgs.orgs.map(o => `<tr><td>${esc(o.name)}</td><td class="num">${esc(o.people)}</td>
        <td>${esc(o.escrow_threshold)} porteurs sur ${esc(o.escrow_shares)}</td><td><code>${esc(o.escrow_fingerprint)}</code></td></tr>`).join('');
    const orgBody = orgRows ? `<div class="tablewrap"><table><thead><tr><th scope="col">Organisation</th><th scope="col" class="num">Personnes</th><th scope="col">Récupération</th><th scope="col">Empreinte de la clé de récupération</th></tr></thead><tbody>${orgRows}</tbody></table></div>
        <p class="panel-body help-text">Comparez l’empreinte avec celle notée pendant la cérémonie : le serveur ne peut pas la garantir lui-même.</p>`
        : emptyState('Aucune organisation.', 'Commencez par la cérémonie de la clé de récupération, avec l’outil mcp-vault-sequestre.');

    const rows = people.people.map(p => {
        const [label, kind] = PERSON_STATES[p.status] || [p.status, ''];
        return `<tr><td><button type="button" class="link" ${act('selectPerson', p.principal_id)}>${esc(p.display_name)}</button></td>
            <td>${esc(p.email || '—')}</td><td>${esc(names[p.org_id] || '—')}</td>
            <td>${badge(label, kind)}${p.status === 'active' && !p.enrolled ? ' ' + badge('Coffre non créé') : ''}</td>
            <td class="num">${esc(p.devices)}</td><td>${esc(fmtDate(p.last_seen_at))}</td></tr>`;
    }).join('');
    const body = rows ? `<div class="tablewrap"><table id="peopleTable"><thead><tr><th scope="col">Nom</th><th scope="col">Courriel</th><th scope="col">Organisation</th><th scope="col">État</th><th scope="col" class="num">Postes</th><th scope="col">Dernière connexion</th></tr></thead><tbody>${rows}</tbody></table></div>
        <footer class="tablefooter"><span><span id="peopleTableCount">${people.people.length}</span> personne(s)</span></footer>`
        : emptyState('Aucune personne.', orgs.orgs.length ? 'Ajoutez une personne pour lui envoyer une invitation.' : '');
    el.innerHTML = panel('Personnes', body, (rows ? searchBox('peopleTable', 'Rechercher une personne') : '') +
            (orgs.orgs.length ? `<button type="button" class="primary" ${act('openCreatePerson')}>Ajouter une personne</button>` : '')) +
        panel('Organisations', orgBody, `<button type="button" ${act('openCreateOrg')}>Nouvelle organisation</button>`);
    document.getElementById('npOrg').innerHTML = orgs.orgs.map(o => `<option value="${esc(o.org_id)}">${esc(o.name)}</option>`).join('');
    setStatus(`Lu le ${fmtDate(new Date().toISOString())}`);
}

async function selectPerson(id) {
    _person = id;
    newView();
    const el = document.getElementById('page-people');
    el.innerHTML = '<div class="loading">Chargement…</div>';
    const data = await api(`/personal/people/${encodeURIComponent(id)}`);
    if (_person !== id) return;
    const failure = apiFailure(data, 'Personne illisible');
    if (failure) { setHeading('Personnes'); el.innerHTML = failure; return; }
    const { person, devices, recoveries, events } = data;
    setHeading(person.display_name, [{ label: 'Personnes', action: 'backToPeople' }, { label: person.display_name }]);
    const [label, kind] = PERSON_STATES[person.status] || [person.status, ''];
    const active = person.status === 'active';
    const suspended = person.status === 'suspended';

    const actions = (active ? `<button type="button" class="primary" ${act('invitePerson', id)}>Inviter</button>
            <button type="button" class="danger" ${act('suspendPerson', id)}>Suspendre</button>` : '') +
        (suspended ? `<button type="button" ${act('resumePerson', id)}>Rétablir</button>
            <button type="button" ${act('holdPerson', id, Boolean(person.hold_reason))}>${person.hold_reason ? 'Dégeler la clôture' : 'Geler la clôture'}</button>
            <button type="button" class="danger" ${act('closePerson', id)}>Clore et effacer</button>` : '');
    const details = `<dl class="panel-body"><dt>État</dt><dd>${badge(label, kind)}</dd><dt>Courriel</dt><dd>${esc(person.email || '—')}</dd>
        ${person.hold_reason ? `<dt>Clôture gelée</dt><dd>${esc(person.hold_reason)}</dd>` : ''}</dl>
        ${suspended && !person.hold_reason ? '<p class="panel-body help-text">Sans action de votre part, ce coffre sera effacé 90 jours après la suspension.</p>' : ''}`;

    const deviceRows = devices.map(d => `<tr><td>${esc(d.name)}</td><td>${esc(d.platform)}</td><td>${esc(fmtDate(d.created_at))}</td>
        <td>${esc(fmtDate(d.last_seen_at))}</td><td>${d.revoked_at ? badge(`Retiré le ${fmtDate(d.revoked_at)}`)
        : `<button type="button" class="small danger" ${act('revokePersonDevice', id, d.device_id)}>Retirer</button>`}</td></tr>`).join('');
    const recoveryRows = recoveries.map(r => {
        const [text, tone] = RECOVERY_STATES[r.state] || [r.state, ''];
        const open = r.state === 'waiting' || r.state === 'downloadable';
        return `<tr><td>${esc(fmtDate(r.created_at))}</td><td>${esc(r.requested_name)}</td><td>${esc(r.reason)}</td>
            <td>${badge(text, tone)} ${esc((r.approved_by || []).join(', '))}</td><td>
            ${r.state === 'waiting' ? `<button type="button" class="small" ${act('approveRecovery', id, r.recovery_id)}>Approuver</button>` : ''}
            ${r.state === 'downloadable' ? `<button type="button" class="small primary" ${act('exportRecovery', id, r.recovery_id)}>Exporter</button>` : ''}
            ${open ? `<button type="button" class="small" ${act('cancelRecovery', id, r.recovery_id)}>Annuler</button>` : ''}</td></tr>`;
    }).join('');
    const eventRows = events.map(e => `<tr><td>${esc(fmtDate(e.created_at))}</td><td>${esc(PERSON_EVENTS[e.kind] || e.kind)}</td><td><code>${esc(e.actor)}</code></td></tr>`).join('');
    const table = (heads, rows, none) => rows ? `<div class="tablewrap"><table><thead><tr>${heads.map(t => `<th scope="col">${esc(t)}</th>`).join('')}</tr></thead><tbody>${rows}</tbody></table></div>` : emptyState(none);

    el.innerHTML = panel('Compte', details, actions) +
        panel('Postes', table(['Nom', 'Système', 'Ajouté le', 'Vu le', ''], deviceRows, 'Aucun poste.')) +
        panel('Récupération', (recoveries.length >= 50 ? '<p class="panel-body help-text">Les 50 dernières demandes.</p>' : '') + table(['Demandée le', 'Par', 'Motif', 'État', ''], recoveryRows, 'Aucune demande.') +
            '<p class="panel-body help-text">Il faut deux approbations de personnes distinctes, puis les porteurs de parts. La personne est prévenue à sa prochaine synchronisation ; une personne suspendue ou sans poste ne l’est pas.</p>',
            person.status === 'closed' ? '' : `<button type="button" ${act('openRecovery', id)}>Demander une récupération</button>`) +
        panel('Historique', (events.length >= 100 ? '<p class="panel-body help-text">Les 100 derniers événements.</p>' : '') + table(['Date', 'Événement', 'Auteur'], eventRows, 'Aucun événement.'));
}

/* ─── Actions ─── */
async function _personAction(id, path, { method = 'POST', body = {}, done = '' } = {}) {
    const here = viewMarker();
    const result = await api(`/personal/${path}`, { method, body: method === 'POST' ? JSON.stringify(body) : undefined });
    if (result.status !== 'ok') { alert(result.message || 'Action refusée'); return null; }
    if (here()) await selectPerson(id);
    if (result.confirmed === false) setStatus('Fait. Sa copie de sécurité hors de la base est en attente : vérifiez l’état d’OpenBao.', true);
    else if (done) setStatus(done);
    return result;
}

async function invitePerson(id) {
    const result = await _personAction(id, `people/${id}/invitation`);
    if (!result) return;
    showOnce('Invitation', [
        ['help-text', `Valable jusqu’au ${fmtDate(result.expires_at)}, une seule fois. Transmettez le lien par un canal où vous reconnaissez la personne.`],
        ['help-text', `Empreinte de la clé de récupération de ${result.org} : ${result.escrow_fingerprint}. Vérifiez qu’elle est celle de la cérémonie.`],
    ], [['Lien à coller dans l’application MCP Vault', invitationLink(location.origin, result)]]);
}

const suspendPerson = (id) => confirm('Suspendre cette personne ? Tous ses postes sont retirés immédiatement. Son coffre sera effacé dans 90 jours, sauf rétablissement ou gel.')
    && _personAction(id, `people/${id}/suspend`, { done: 'Accès suspendu, postes retirés.' });
const resumePerson = (id) => _personAction(id, `people/${id}/resume`, { done: 'Accès rétabli. Ses postes restent retirés : envoyez une nouvelle invitation.' });
const closePerson = (id) => confirm('Clore ce compte ? Le coffre et ses clés sont effacés définitivement, sans récupération possible.')
    && _personAction(id, `people/${id}/close`, { done: 'Compte clos, coffre effacé.' });

function holdPerson(id, held) {
    const reason = held ? '' : prompt('Motif du gel (litige, passation en cours…)');
    if (!held && !(reason || '').trim()) return;
    return _personAction(id, `people/${id}/hold`, { body: { reason: reason.trim() } });
}

const revokePersonDevice = (id, device) => confirm('Retirer ce poste ? Il ne recevra plus rien. Ce qu’il a déjà lu doit être considéré comme connu.')
    && _personAction(id, `people/${id}/devices/${device}`, { method: 'DELETE', done: 'Poste retiré.' });
const approveRecovery = (id, recovery) => confirm('Approuver cette récupération ? Avec deux approbations, le coffre chiffré peut être remis aux porteurs de parts.')
    && _personAction(id, `recoveries/${recovery}/approve`);
const cancelRecovery = (id, recovery) => _personAction(id, `recoveries/${recovery}/cancel`);

async function exportRecovery(id, recovery) {
    const result = await _personAction(id, `recoveries/${recovery}/export`, { done: 'Export remis. La personne en est avertie et la clé de son coffre sera changée.' });
    if (!result) return;
    const url = URL.createObjectURL(new Blob([JSON.stringify(result.export, null, 2)], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = `recuperation-${recovery}.json`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
}

function openRecovery(id) {
    document.getElementById('rcPerson').value = id;
    document.getElementById('rcReason').value = '';
    openModal('modalRecovery');
}

async function doRequestRecovery() {
    const id = document.getElementById('rcPerson').value;
    const reason = document.getElementById('rcReason').value.trim();
    if (reason.length < 10) { alert('Indiquez un motif précis (dix caractères au moins).'); return; }
    if (await _personAction(id, `people/${id}/recovery`, { body: { reason }, done: 'Demande enregistrée. Deux autres administrateurs doivent l’approuver.' })) closeModal('modalRecovery');
}

function openCreatePerson() {
    for (const field of ['npName', 'npEmail']) document.getElementById(field).value = '';
    openModal('modalCreatePerson');
}

async function doCreatePerson() {
    const body = { org_id: document.getElementById('npOrg').value, display_name: document.getElementById('npName').value.trim(), email: document.getElementById('npEmail').value.trim() };
    if (!body.display_name) { alert('Indiquez le nom de la personne.'); return; }
    const result = await api('/personal/people', { method: 'POST', body: JSON.stringify(body) });
    if (result.status !== 'ok') { alert(result.message || 'Création refusée'); return; }
    closeModal('modalCreatePerson');
    return selectPerson(result.principal_id);
}

function openCreateOrg() {
    for (const field of ['noName', 'noCeremony']) document.getElementById(field).value = '';
    openModal('modalCreateOrg');
}

async function doCreateOrg() {
    const name = document.getElementById('noName').value.trim();
    const ceremony = readCeremony(document.getElementById('noCeremony').value);
    if (!name) { alert('Indiquez le nom de l’organisation.'); return; }
    if (typeof ceremony === 'string') { alert(ceremony); return; }
    const { fingerprint, ...key } = ceremony;
    if (!confirm(`Créer « ${name} » avec la clé de récupération ${fingerprint} (${key.threshold} porteurs sur ${key.shares}) ? Elle ne pourra plus être changée.`)) return;
    const result = await api('/personal/orgs', { method: 'POST', body: JSON.stringify({ name, ...key }) });
    if (result.status !== 'ok') { alert(result.message || 'Création refusée'); return; }
    closeModal('modalCreateOrg');
    await loadPeople();
    if (result.escrow_fingerprint !== fingerprint) alert('ATTENTION : le serveur annonce une autre empreinte que celle du fichier. N’invitez personne avant d’avoir compris pourquoi.');
}

/* Export pour les tests Node ; ignoré dans le navigateur. */
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { invitationLink, readCeremony };
}
