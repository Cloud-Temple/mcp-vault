/* ═══════════════════════════════════════════════════════════════════════
   MCP Vault Admin — coffres, secrets et autorité SSH
   ═══════════════════════════════════════════════════════════════════════ */

let _selectedVault = null;
let _vaultDescription = '';

/* ─── Types de secrets : miroir de vault/types.py ─── */
const SECRET_TYPE_FIELDS = {
    login: {
        label: 'Identifiants',
        desc: 'Login + mot de passe + URL',
        fields: [
            { name: 'username', label: 'Nom d\'utilisateur', required: true, placeholder: 'admin@example.com' },
            { name: 'password', label: 'Mot de passe', required: true, inputType: 'password', canGenerate: true },
            { name: 'url', label: 'URL', placeholder: 'https://app.example.com' },
            { name: 'totp_secret', label: 'Secret TOTP', placeholder: 'JBSWY3DPEHPK3PXP' },
            { name: 'notes', label: 'Notes', inputType: 'textarea' },
        ]
    },
    password: {
        label: 'Mot de passe',
        desc: 'Mot de passe simple',
        fields: [
            { name: 'password', label: 'Mot de passe', required: true, inputType: 'password', canGenerate: true },
            { name: 'notes', label: 'Notes', inputType: 'textarea' },
        ]
    },
    secure_note: {
        label: 'Note sécurisée',
        desc: 'Texte libre chiffré',
        fields: [
            { name: 'title', label: 'Titre', placeholder: 'Ma note confidentielle' },
            { name: 'content', label: 'Contenu', required: true, inputType: 'textarea', placeholder: 'Texte libre chiffré…' },
            { name: 'notes', label: 'Notes', inputType: 'textarea' },
        ]
    },
    api_key: {
        label: 'Clé API',
        desc: 'REST, GraphQL, services cloud',
        fields: [
            { name: 'key', label: 'Clé API', required: true, placeholder: 'sk-abc123…' },
            { name: 'secret', label: 'Secret', inputType: 'password', placeholder: 'Secret associé (optionnel)' },
            { name: 'endpoint', label: 'Endpoint', placeholder: 'https://api.example.com/v1' },
            { name: 'notes', label: 'Notes', inputType: 'textarea' },
        ]
    },
    ssh_key: {
        label: 'Clé SSH',
        desc: 'Paire de clés SSH',
        fields: [
            { name: 'private_key', label: 'Clé privée', required: true, inputType: 'textarea', placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----' },
            { name: 'public_key', label: 'Clé publique', inputType: 'textarea', placeholder: 'ssh-ed25519 AAAA…' },
            { name: 'passphrase', label: 'Passphrase', inputType: 'password' },
            { name: 'notes', label: 'Notes', inputType: 'textarea' },
        ]
    },
    database: {
        label: 'Base de données',
        desc: 'Connexion PostgreSQL, MySQL, etc.',
        fields: [
            { name: 'host', label: 'Hôte', required: true, placeholder: 'db.example.com' },
            { name: 'port', label: 'Port', placeholder: '5432', half: true },
            { name: 'database', label: 'Base de données', placeholder: 'mydb', half: true },
            { name: 'username', label: 'Utilisateur', required: true, placeholder: 'postgres' },
            { name: 'password', label: 'Mot de passe', required: true, inputType: 'password', canGenerate: true },
            { name: 'connection_string', label: 'Chaîne de connexion', placeholder: 'postgresql://user:pass@host:5432/db' },
            { name: 'notes', label: 'Notes', inputType: 'textarea' },
        ]
    },
    server: {
        label: 'Serveur',
        desc: 'Accès SSH, RDP, etc.',
        fields: [
            { name: 'host', label: 'Hôte', required: true, placeholder: '192.168.1.100' },
            { name: 'port', label: 'Port', placeholder: '22', half: true },
            { name: 'username', label: 'Utilisateur', required: true, placeholder: 'root' },
            { name: 'password', label: 'Mot de passe', inputType: 'password', canGenerate: true },
            { name: 'private_key', label: 'Clé privée SSH', inputType: 'textarea', placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----' },
            { name: 'notes', label: 'Notes', inputType: 'textarea' },
        ]
    },
    certificate: {
        label: 'Certificat TLS/SSL',
        desc: 'Certificat + clé privée',
        fields: [
            { name: 'certificate', label: 'Certificat (PEM)', required: true, inputType: 'textarea', placeholder: '-----BEGIN CERTIFICATE-----' },
            { name: 'private_key', label: 'Clé privée (PEM)', required: true, inputType: 'textarea', placeholder: '-----BEGIN PRIVATE KEY-----' },
            { name: 'chain', label: 'Chaîne CA (intermédiaires)', inputType: 'textarea', placeholder: '-----BEGIN CERTIFICATE-----' },
            { name: 'expiry', label: 'Date d\'expiration', placeholder: '2027-12-31' },
            { name: 'notes', label: 'Notes', inputType: 'textarea' },
        ]
    },
    env_file: {
        label: 'Fichier .env',
        desc: 'Variables d\'environnement',
        fields: [
            { name: 'content', label: 'Contenu', required: true, inputType: 'textarea', placeholder: 'DB_HOST=localhost\nDB_PORT=5432\nSECRET_KEY=abc123' },
            { name: 'notes', label: 'Notes', inputType: 'textarea' },
        ]
    },
    credit_card: {
        label: 'Carte bancaire',
        desc: 'Numéro, expiration, CVV',
        fields: [
            { name: 'number', label: 'Numéro de carte', required: true, placeholder: '4111 1111 1111 1111' },
            { name: 'expiry', label: 'Expiration', required: true, placeholder: '12/28', half: true },
            { name: 'cvv', label: 'CVV', required: true, inputType: 'password', placeholder: '•••', half: true },
            { name: 'cardholder', label: 'Titulaire', placeholder: 'JEAN DUPONT' },
            { name: 'notes', label: 'Notes', inputType: 'textarea' },
        ]
    },
    identity: {
        label: 'Identité',
        desc: 'Nom, email, téléphone, adresse',
        fields: [
            { name: 'name', label: 'Nom complet', required: true, placeholder: 'Jean Dupont' },
            { name: 'email', label: 'Email', placeholder: 'jean@example.com', half: true },
            { name: 'phone', label: 'Téléphone', placeholder: '+33 6 12 34 56 78', half: true },
            { name: 'company', label: 'Entreprise', placeholder: 'Cloud Temple' },
            { name: 'address', label: 'Adresse', inputType: 'textarea', placeholder: '1 rue de la Paix\n75001 Paris' },
            { name: 'notes', label: 'Notes', inputType: 'textarea' },
        ]
    },
    wifi: {
        label: 'Réseau Wi-Fi',
        desc: 'SSID + mot de passe',
        fields: [
            { name: 'ssid', label: 'Nom du réseau (SSID)', required: true, placeholder: 'MonWifi-5G' },
            { name: 'password', label: 'Mot de passe Wi-Fi', required: true, inputType: 'password', canGenerate: true },
            { name: 'security_type', label: 'Type de sécurité', placeholder: 'WPA2-PSK' },
            { name: 'notes', label: 'Notes', inputType: 'textarea' },
        ]
    },
    crypto_wallet: {
        label: 'Wallet crypto',
        desc: 'Seed phrase, clé privée, adresse',
        fields: [
            { name: 'address', label: 'Adresse du wallet', placeholder: '0xAbC123… ou bc1q…' },
            { name: 'private_key', label: 'Clé privée', inputType: 'password' },
            { name: 'seed_phrase', label: 'Seed phrase (12/24 mots)', inputType: 'textarea', placeholder: 'abandon ability able about above absent…' },
            { name: 'notes', label: 'Notes', inputType: 'textarea' },
        ]
    },
    custom: {
        label: 'Personnalisé',
        desc: 'Champs libres (JSON)',
        fields: null  // mode JSON libre
    }
};

/* ─── Formulaire d'un secret selon son type ─── */
function renderSecretFields(type) {
    const container = document.getElementById('wsFields');
    if (!container) return;
    const schema = SECRET_TYPE_FIELDS[type];
    if (!schema || !schema.fields) {
        container.innerHTML = `<p class="help-text">Champs libres, saisis en JSON.</p>
            <div class="form-group"><label for="wsData">Données (JSON)</label>
            <textarea id="wsData" rows="6" class="mono-textarea" spellcheck="false">{\n  "key": "value"\n}</textarea></div>`;
        return;
    }
    let html = `<p class="help-text">${esc(schema.desc)}</p>`;
    for (let i = 0; i < schema.fields.length; i++) {
        const field = schema.fields[i];
        const next = schema.fields[i + 1];
        if (field.half && next && next.half) {        // deux champs courts côte à côte
            html += `<div class="form-row">${_renderField(field)}${_renderField(next)}</div>`;
            i++;
        } else {
            html += _renderField(field);
        }
    }
    container.innerHTML = html;
}

function _renderField(field) {
    const id = `wsField_${field.name}`;
    const label = `<label for="${esc(id)}">${esc(field.label)}${field.required ? ' <span class="field-required">*</span>' : ''}</label>`;
    const attrs = `id="${esc(id)}" placeholder="${esc(field.placeholder || '')}" autocomplete="off" spellcheck="false"${field.required ? ' required' : ''}`;
    if (field.inputType === 'textarea') {
        return `<div class="form-group">${label}<textarea ${attrs} rows="3"></textarea></div>`;
    }
    if (field.inputType === 'password') {
        return `<div class="form-group">${label}<div class="input-with-actions">
            <input type="password" ${attrs}>
            <button type="button" ${act('togglePasswordVisibility', id)}>Afficher</button>
            ${field.canGenerate ? `<button type="button" ${act('generatePasswordFor', id)}>Générer</button>` : ''}
        </div></div>`;
    }
    return `<div class="form-group">${label}<input type="text" ${attrs}></div>`;
}

function togglePasswordVisibility(fieldId, button) {
    const el = document.getElementById(fieldId);
    if (!el) return;
    el.type = el.type === 'password' ? 'text' : 'password';
    if (button) button.textContent = el.type === 'password' ? 'Afficher' : 'Masquer';
}

async function generatePasswordFor(fieldId, button) {
    const el = document.getElementById(fieldId);
    if (!el) return;
    if (button) button.disabled = true;
    let result;
    try {
        result = await api('/generate-password', { anyView: true });
    } finally {
        if (button) button.disabled = false;
    }
    // Fenêtre fermée ou formulaire refait entre-temps : ce champ n'est plus le bon.
    const dialog = el.closest('dialog');
    if ((dialog && !dialog.open) || document.getElementById(fieldId) !== el) return;
    if (!result.password) { alert(`Génération impossible : ${result.message || 'réponse vide'}`); return; }
    el.value = result.password;
    el.type = 'text';                                 // l'utilisateur voit ce qu'il enregistre
    const reveal = el.parentElement.querySelector('[data-action="togglePasswordVisibility"]');
    if (reveal) reveal.textContent = 'Masquer';
}

/* ─── Liste des coffres ─── */
function resetVaultsView() {
    _selectedVault = null;
    _vaultDescription = '';
    _toggleGenerations.clear();
}

function backToVaults() {
    resetVaultsView();
    newView();
    return loadVaults();
}

async function loadVaults() {
    const el = document.getElementById('page-vaults');
    if (_selectedVault) {
        el.innerHTML = '<div id="vaultDetail"></div>';
        return selectVault(_selectedVault);
    }
    setHeading('Coffres');
    el.innerHTML = '<div class="loading">Chargement…</div>';
    const data = await api('/vaults');
    const failure = apiFailure(data, 'Liste des coffres indisponible');
    if (failure) { el.innerHTML = failure; return; }
    const vaults = data.vaults || [];

    const rows = vaults.map(v => {
        const mine = v.created_by === STATE.clientName;
        const owner = v.created_by
            ? badge(v.created_by, mine ? 'ok' : 'info', mine ? 'Vous êtes le propriétaire' : 'Créé par une autre identité')
            : '—';
        return `<tr>
            <td><button type="button" class="link" ${act('selectVault', v.vault_id)}>${esc(v.vault_id)}</button></td>
            <td>${esc(v.description || '—')}</td>
            <td class="num" title="Entrées de premier niveau ; « — » si non autorisé ou indisponible">${esc(v.root_entries_count ?? '—')}</td>
            <td>${owner}</td>
            <td>${esc(fmtDate(v.created_at))}</td></tr>`;
    }).join('');
    const body = vaults.length ? `<div class="tablewrap"><table id="vaultsTable">
            <thead><tr><th scope="col">Coffre</th><th scope="col">Description</th><th scope="col" class="num">Entrées</th><th scope="col">Propriétaire</th><th scope="col">Créé le</th></tr></thead>
            <tbody>${rows}</tbody></table></div>
            <footer class="tablefooter"><span><span id="vaultsTableCount">${vaults.length}</span> coffre(s)</span></footer>`
        : emptyState('Aucun coffre visible.', 'Un jeton sans coffre attribué ne voit que ceux qu’il a créés.');
    el.innerHTML = panel('Inventaire', body,
        (vaults.length ? searchBox('vaultsTable', 'Rechercher un coffre') : '') +
        (canWrite() ? `<button type="button" class="primary" ${act('openModal', 'modalCreateVault')}>Nouveau coffre</button>` : '')) +
        '<div id="vaultDetail"></div>';
    setStatus(`Lu le ${fmtDate(new Date().toISOString())}`);
}

/* ─── Fiche d'un coffre ─── */
async function selectVault(vaultId) {
    _selectedVault = vaultId;
    newView();
    const page = document.getElementById('page-vaults');
    if (page) page.innerHTML = '<div id="vaultDetail"></div>';
    const el = document.getElementById('vaultDetail');
    if (!el) return;
    setHeading(vaultId, [{ label: 'Coffres', action: 'backToVaults' }, { label: vaultId }]);
    el.innerHTML = '<div class="loading">Chargement…</div>';

    // #81 : la fiche ne renvoie pas les clés. La racine est listée par l'endpoint
    // contrôlé (check_policy secret_list + path policy).
    // Un utilisateur standard n'a volontairement pas la policy JIT : ce refus ne
    // casse pas la fiche, il signifie qu'aucun bouton opérateur n'est présenté.
    const [data, listing, jit] = await Promise.all([
        api(`/vaults/${encodeURIComponent(vaultId)}`),
        api(`/vaults/${encodeURIComponent(vaultId)}/secrets`),
        isAdmin() ? null : api('/ssh/operator-profiles').catch(() => ({ profiles: [] })),
    ]);
    if (_selectedVault !== vaultId) return;           // un autre coffre a été ouvert entre-temps
    const failure = apiFailure(data, 'Coffre indisponible');
    if (failure) { el.innerHTML = failure; return; }

    const listed = listing && listing.status === 'ok';
    const keys = listed ? (listing.keys || []) : [];
    const roles = data.ssh_ca_roles || [];
    const profiles = jit && jit.status === 'ok' ? (jit.profiles || []).filter(p => p.vault_id === vaultId) : [];
    _vaultDescription = data.description || '';

    const identity = `<dl class="panel-body">
        <dt>Description</dt><dd>${esc(data.description || '—')}</dd>
        <dt>Entrées à la racine</dt><dd>${listed ? keys.length : '—'}</dd>
        <dt>Propriétaire</dt><dd>${esc(data.created_by || '—')}</dd>
        <dt>Créé le</dt><dd>${esc(fmtDate(data.created_at))}</dd>
        <dt>Dernier changement</dt><dd>${esc(fmtDate(data.updated_at))}</dd></dl>`;
    const identityActions =
        (canWrite() ? `<button type="button" ${act('promptUpdateVault', vaultId)}>Modifier</button>` : '') +
        (isAdmin() ? `<button type="button" class="danger" ${act('promptDeleteVault', vaultId)}>Supprimer</button>` : '');

    const secrets = !listed ? errorState(`Liste des secrets indisponible : ${(listing && listing.message) || 'accès refusé'}`)
        : keys.length ? `<div class="tree">${renderSecretsList(vaultId, '', keys)}</div>` : emptyState('Aucun secret dans ce coffre.');

    const sshRoles = roles.length ? `<div class="tree">${roles.map(r => `
            <div class="tree-row"><button type="button" class="link" ${act('showRoleInfo', vaultId, r, `ri_${r}`)}>${esc(r)}</button><span class="tree-kind">rôle SSH</span></div>
            <div id="ri_${esc(r)}" class="hidden"></div>`).join('')}</div>`
        : emptyState('Aucun rôle SSH configuré.', 'Ajouter un rôle crée l’autorité de certification SSH du coffre.');
    const sshActions = !canWrite() ? '' : [
        profiles.length ? '' : `<button type="button" ${act('promptSshSetup', vaultId)}>Ajouter un rôle</button>`,
        data.has_ssh_ca ? `<button type="button" ${act('showCaKey', vaultId)}>Clé publique de l’AC</button>` : '',
        data.has_ssh_ca && !profiles.length ? `<button type="button" class="primary" ${act('promptSshSign', vaultId)}>Signer une clé</button>` : '',
        ...profiles.map(p => `<button type="button" class="primary" ${act('promptOperatorSshAccess', p.profile_id)}>Accès JIT ${esc(p.target)}</button>`),
    ].join('');

    el.innerHTML = panel('Secrets', secrets,
            canWrite() ? `<button type="button" class="primary" ${act('promptWriteSecret', vaultId)}>Ajouter un secret</button>` : '') +
        panel('Détails du coffre', identity, identityActions) +
        panel('Autorité de certification SSH', `${sshRoles}<div id="sshCaKeyDisplay"></div>`, sshActions);
}

/* ═══ Champs sensibles : masqués par défaut, rendus en nœuds DOM ═══
   Testé par tests/js/secret_visibility_contract.test.js. */
const MASKED_PLACEHOLDER = '••••••••';

// Noms de champs EXACTS (insensible à la casse) toujours considérés sensibles.
// 'key' est volontairement une correspondance EXACTE (jamais un suffixe générique
// "_key") : ça couvre le champ `key` du type api_key sans jamais matcher public_key
// ("public_key" !== "key").
const SENSITIVE_FIELD_NAMES = new Set([
    'password', 'secret', 'private_key', 'passphrase', 'token', 'access_token',
    'api_key', 'totp_secret', 'cvv', 'seed_phrase', 'connection_string', 'key',
]);
// Suffixes couvrant les variantes préfixées (ex: db_password, smtp_connection_string).
const SENSITIVE_FIELD_SUFFIXES = [
    '_password', '_secret', '_private_key', '_passphrase', '_token',
    '_access_token', '_api_key', '_totp_secret', '_connection_string',
    '_cvv', '_seed_phrase',
];
// Champs génériques dont le NOM SEUL ne suffit pas (ex: "content"/"number" existent
// aussi sur des types non sensibles, comme identity) — sensibles UNIQUEMENT pour
// le _type indiqué (métadonnée déjà renvoyée par l'API de lecture, cf. enrich_secret_data()).
const SENSITIVE_FIELD_BY_TYPE = {
    secure_note: new Set(['content']),
    env_file: new Set(['content']),
    credit_card: new Set(['number']),
};

function isSensitiveField(name, secretType) {
    const k = String(name == null ? '' : name).toLowerCase();
    if (SENSITIVE_FIELD_NAMES.has(k)) return true;
    if (SENSITIVE_FIELD_SUFFIXES.some(suf => k.endsWith(suf))) return true;
    // Type libre : aucun nom de champ n'est garanti anodin, donc tout est masqué
    // sauf les métadonnées posées par le serveur (_type, _tags, _favorite).
    if (secretType === 'custom' && !k.startsWith('_')) return true;
    const byType = secretType ? SENSITIVE_FIELD_BY_TYPE[secretType] : null;
    return !!(byType && byType.has(k));
}

/* Construit les lignes clé/valeur d'un secret DANS le conteneur DOM fourni.
   - Ne place JAMAIS une valeur sensible en clair : ni par défaut, ni dans un
     attribut DOM, ni dans du HTML. Aucun innerHTML ici : des nœuds DOM et
     textContent.
   - La valeur brute ne vit QUE dans la fermeture capturée par les listeners
     Afficher/Copier.
   - secretData : objet renvoyé par l'API de lecture, inclut aussi _type/_tags/
     _favorite (ajoutés par enrich_secret_data() côté backend). */
function renderSecretFieldsInto(container, secretData) {
    const data = secretData || {};
    const secretType = data._type;

    for (const [key, value] of Object.entries(data)) {
        const sensitive = isSensitiveField(key, secretType);
        const rawValue = value === null || value === undefined ? ''
            : typeof value === 'object' ? JSON.stringify(value) : String(value);

        const row = document.createElement('div');
        row.className = 'secret-field-row';

        const keyEl = document.createElement('span');
        keyEl.className = 'secret-field-key';
        keyEl.textContent = key;

        const valueEl = document.createElement('span');
        valueEl.className = 'secret-field-value';
        valueEl.textContent = sensitive ? MASKED_PLACEHOLDER : rawValue;
        valueEl.dataset.revealed = sensitive ? '0' : '1';

        row.appendChild(keyEl);
        row.appendChild(valueEl);

        if (sensitive) {
            const revealBtn = document.createElement('button');
            revealBtn.type = 'button';
            revealBtn.textContent = 'Afficher';
            revealBtn.title = 'Afficher';
            revealBtn.setAttribute('aria-label', 'Afficher');
            revealBtn.addEventListener('click', () => {
                const nowRevealed = valueEl.dataset.revealed !== '1';
                valueEl.textContent = nowRevealed ? rawValue : MASKED_PLACEHOLDER;
                valueEl.dataset.revealed = nowRevealed ? '1' : '0';
                const label = nowRevealed ? 'Masquer' : 'Afficher';
                revealBtn.textContent = label;
                revealBtn.title = label;
                revealBtn.setAttribute('aria-label', label);
            });

            const copyBtn = document.createElement('button');
            copyBtn.type = 'button';
            copyBtn.textContent = 'Copier';
            copyBtn.title = 'Copier';
            copyBtn.setAttribute('aria-label', 'Copier');
            copyBtn.addEventListener('click', () => copyText(rawValue, copyBtn));

            row.appendChild(revealBtn);
            row.appendChild(copyBtn);
        }

        container.appendChild(row);
    }
}

/* ─── Ouvrir ou replier un secret ───
   Compteur de génération par élément : une requête encore en vol quand
   l'utilisateur replie (ou rouvre) la fiche ne doit JAMAIS repeupler un
   conteneur refermé ou rouvert entre-temps. */
const _toggleGenerations = new Map();

function secretUrl(vaultId, path) {
    return `/vaults/${encodeURIComponent(vaultId)}/secrets/${path.split('/').map(encodeURIComponent).join('/')}`;
}

async function toggleSecret(vaultId, secretPath, elId) {
    const el = document.getElementById(elId);
    if (!el) return;
    const generation = (_toggleGenerations.get(elId) || 0) + 1;
    _toggleGenerations.set(elId, generation);

    if (!el.classList.contains('hidden')) {
        el.classList.add('hidden');
        el.replaceChildren();
        return;
    }
    el.innerHTML = '<div class="secret-detail">Chargement…</div>';
    el.classList.remove('hidden');

    const data = await api(secretUrl(vaultId, secretPath));
    if (_toggleGenerations.get(elId) !== generation) return;  // réponse tardive obsolète

    if (data.status !== 'ok') {
        el.innerHTML = `<div class="secret-detail">${errorState(`Lecture impossible : ${data.message || 'réponse inattendue'}`)}</div>`;
        return;
    }
    const detail = document.createElement('div');
    detail.className = 'secret-detail';
    const header = document.createElement('div');
    header.className = 'help-text';
    header.textContent = `Version ${data.version} — ${fmtDate(data.created_time)}`;
    detail.appendChild(header);
    renderSecretFieldsInto(detail, data.data || {});
    el.replaceChildren(detail);
}

/* ─── #81 : entrées d'un niveau (dossiers et secrets) ───
   basePrefix : préfixe complet du niveau ('' à la racine, sinon finit par '/').
   keys : clés RELATIVES renvoyées par l'API (un dossier finit par '/'). */
function renderSecretsList(vaultId, basePrefix, keys) {
    return keys.map(k => {
        const fullPath = basePrefix + k;
        const folder = k.endsWith('/');
        const elId = domId(folder ? 'fold' : 'sd', fullPath);
        const remove = !folder && isAdmin()
            ? `<button type="button" class="danger small" ${act('promptDeleteSecret', vaultId, fullPath)}>Supprimer</button>` : '';
        return `<div class="tree-row"><button type="button" class="link" ${act(folder ? 'toggleFolder' : 'toggleSecret', vaultId, fullPath, elId)}>${esc(k)}</button>
            <span class="tree-kind">${folder ? 'dossier' : 'secret'}</span>${remove}</div>
            <div id="${elId}" class="hidden"></div>`;
    }).join('');
}

/* ─── #81 : identifiant DOM bijectif (hex UTF-8) — évite la collision 'a/b' vs 'a_b' ─── */
function domId(prefix, path) {
    const bytes = new TextEncoder().encode(path);
    let hex = '';
    for (const b of bytes) hex += b.toString(16).padStart(2, '0');
    return `${prefix}_${hex}`;
}

/* ─── #81 : déplier un dossier, niveau par niveau ─── */
async function toggleFolder(vaultId, folderPath, elId) {
    const el = document.getElementById(elId);
    if (!el) return;
    const generation = (_toggleGenerations.get(elId) || 0) + 1;
    _toggleGenerations.set(elId, generation);
    if (!el.classList.contains('hidden')) {
        el.classList.add('hidden');
        el.replaceChildren();                         // les secrets ouverts dessous disparaissent aussi
        return;
    }
    el.innerHTML = '<div class="secret-detail">Chargement…</div>';
    el.classList.remove('hidden');

    // folderPath finit par '/' ; on liste via ?prefix=<chemin sans slash final>.
    const prefix = folderPath.endsWith('/') ? folderPath.slice(0, -1) : folderPath;
    const data = await api(`/vaults/${encodeURIComponent(vaultId)}/secrets?prefix=${encodeURIComponent(prefix)}`);
    if (_toggleGenerations.get(elId) !== generation) return;
    if (!data || data.status !== 'ok') {
        el.innerHTML = errorState(`Dossier illisible : ${(data && data.message) || 'accès refusé'}`);
        return;
    }
    const keys = data.keys || [];
    el.innerHTML = keys.length ? `<div class="tree-children">${renderSecretsList(vaultId, folderPath, keys)}</div>`
        : '<div class="secret-detail help-text">Dossier vide</div>';
}

/* ─── Coffres : créer, modifier, supprimer ─── */
async function doCreateVault() {
    const vaultId = document.getElementById('cvVaultId').value.trim();
    const description = document.getElementById('cvDescription').value.trim();
    if (!vaultId) { alert('L’identifiant du coffre est requis'); return; }
    const here = viewMarker();
    const result = await api('/vaults', { method: 'POST', body: JSON.stringify({ vault_id: vaultId, description }) });
    if (result.status !== 'created') { alert(`Création refusée : ${result.message || 'réponse inattendue'}`); return; }
    closeModal('modalCreateVault');
    document.getElementById('cvVaultId').value = '';
    document.getElementById('cvDescription').value = '';
    if (here()) return selectVault(vaultId);
}

function promptUpdateVault(vaultId) {
    document.getElementById('uvVaultId').value = vaultId;
    document.getElementById('uvDescription').value = _vaultDescription;
    openModal('modalUpdateVault');
}

async function doUpdateVault() {
    const vaultId = document.getElementById('uvVaultId').value;
    const description = document.getElementById('uvDescription').value.trim();
    const here = viewMarker();
    const result = await api(`/vaults/${encodeURIComponent(vaultId)}`, { method: 'PUT', body: JSON.stringify({ description }) });
    if (result.status === 'error') { alert(`Modification refusée : ${result.message || 'réponse inattendue'}`); return; }
    closeModal('modalUpdateVault');
    if (here()) return selectVault(vaultId);
}

async function promptDeleteVault(vaultId) {
    if (!confirm(`Supprimer le coffre « ${vaultId} » et TOUS ses secrets ?\n\nCette action est irréversible.`)) return;
    const here = viewMarker();
    const result = await api(`/vaults/${encodeURIComponent(vaultId)}`, { method: 'DELETE' });
    if (result.status === 'error') { alert(`Suppression refusée : ${result.message || 'réponse inattendue'}`); return; }
    if (here()) return backToVaults();
}

/* ─── Secrets : écrire, supprimer ─── */
function promptWriteSecret(vaultId) {
    document.getElementById('wsVaultId').value = vaultId;
    document.getElementById('wsPath').value = '';
    document.getElementById('wsType').value = 'login';
    renderSecretFields('login');
    openModal('modalWriteSecret');
}

async function doWriteSecret() {
    const vaultId = document.getElementById('wsVaultId').value;
    const path = document.getElementById('wsPath').value.trim();
    const type = document.getElementById('wsType').value;
    if (!path) { alert('Le chemin est requis'); document.getElementById('wsPath').focus(); return; }

    let data;
    const schema = SECRET_TYPE_FIELDS[type];
    if (!schema || !schema.fields) {
        try { data = JSON.parse(document.getElementById('wsData').value); } catch { alert('JSON invalide dans les données'); return; }
    } else {
        data = {};
        for (const field of schema.fields) {
            const input = document.getElementById(`wsField_${field.name}`);
            const raw = input ? input.value : '';
            // Une clé PEM perd sa validité sans son saut de ligne final, un mot de
            // passe peut finir par une espace : seuls les champs texte sont ajustés.
            const value = field.inputType ? raw : raw.trim();
            if (value.trim()) data[field.name] = value;
            else if (field.required) {
                alert(`Le champ « ${field.label} » est requis`);
                if (input) input.focus();
                return;
            }
        }
        if (Object.keys(data).length === 0) { alert('Remplissez au moins un champ'); return; }
    }

    const here = viewMarker();
    const send = createOnly => api(`/vaults/${encodeURIComponent(vaultId)}/secrets`, {
        method: 'POST', body: JSON.stringify({ path, type, data, create_only: createOnly }),
    });
    // Écriture en création seule d'abord : un secret existant n'est remplacé
    // qu'après confirmation.
    let result = await send(true);
    if (result.status === 'conflict') {
        if (!confirm(`« ${path} » existe déjà. Enregistrer une nouvelle version ?`)) return;
        result = await send(false);
    }
    // En cas d'échec, la fenêtre reste ouverte : la saisie n'est pas perdue.
    if (result.status !== 'ok') { alert(`Écriture refusée : ${result.message || 'réponse inattendue'}`); return; }
    closeModal('modalWriteSecret');
    if (here()) return selectVault(vaultId);
}

async function promptDeleteSecret(vaultId, path) {
    if (!confirm(`Supprimer le secret « ${path} » ?\n\nCette action est irréversible.`)) return;
    const here = viewMarker();
    const result = await api(secretUrl(vaultId, path), { method: 'DELETE' });
    if (result.status === 'error') { alert(`Suppression refusée : ${result.message || 'réponse inattendue'}`); return; }
    if (here()) return selectVault(vaultId);
}

/* ═══ Autorité de certification SSH ═══ */
function promptSshSetup(vaultId) {
    document.getElementById('ssVaultId').value = vaultId;
    document.getElementById('ssRoleName').value = '';
    document.getElementById('ssDefaultUser').value = 'ubuntu';
    document.getElementById('ssTtl').value = '30m';
    document.getElementById('ssMaxTtl').value = '';
    document.getElementById('ssAllowedUsers').value = '';
    openModal('modalSshSetup');
}

async function doSshSetup() {
    const vaultId = document.getElementById('ssVaultId').value;
    const roleName = document.getElementById('ssRoleName').value.trim();
    const allowedUsers = document.getElementById('ssAllowedUsers').value.trim();
    if (!roleName) { alert('Le nom du rôle est requis'); return; }
    if (!allowedUsers) { alert('Indiquez les utilisateurs autorisés (« * » les autorise tous, root compris).'); return; }
    const here = viewMarker();
    const data = await api(`/vaults/${encodeURIComponent(vaultId)}/ssh/setup`, {
        method: 'POST', body: JSON.stringify({
            role_name: roleName,
            default_user: document.getElementById('ssDefaultUser').value.trim() || 'ubuntu',
            ttl: document.getElementById('ssTtl').value.trim() || '30m',
            max_ttl: document.getElementById('ssMaxTtl').value.trim(),
            allowed_users: allowedUsers,
        }),
    });
    if (data.status !== 'ok') { alert(`Configuration refusée : ${data.message || 'réponse inattendue'}`); return; }
    closeModal('modalSshSetup');
    if (here()) return selectVault(vaultId);
}

/* Dernière ouverture demandée (signature ou JIT). Une réponse supplantée viderait un
   formulaire déjà rempli, certificat émis compris. */
let _sshFormRequest = 0;

function sshFormRequest() {
    const request = ++_sshFormRequest;
    const vaultId = _selectedVault;
    const page = STATE.currentPage;
    return () => request === _sshFormRequest && vaultId === _selectedVault && page === STATE.currentPage;
}

async function promptSshSign(vaultId) {
    const current = sshFormRequest();
    const data = await api(`/vaults/${encodeURIComponent(vaultId)}/ssh/roles`, { anyView: true });
    if (!current()) return;
    document.getElementById('sgVaultId').value = vaultId;
    document.getElementById('sgPublicKey').value = '';
    document.getElementById('sgTtl').value = '';
    document.getElementById('sgResult').innerHTML = '';
    document.getElementById('sgRoleName').innerHTML = (data.roles || [])
        .map(r => `<option value="${esc(r)}">${esc(r)}</option>`).join('');
    openModal('modalSshSign');
}

async function doSshSign() {
    const vaultId = document.getElementById('sgVaultId').value;
    const roleName = document.getElementById('sgRoleName').value;
    const publicKey = document.getElementById('sgPublicKey').value.trim();
    const ttl = document.getElementById('sgTtl').value.trim();
    if (!publicKey) { alert('Collez votre clé publique SSH'); return; }
    if (!roleName) { alert('Sélectionnez un rôle SSH'); return; }
    const resultEl = document.getElementById('sgResult');
    resultEl.innerHTML = '<div class="loading">Signature en cours…</div>';
    const data = await api(`/vaults/${encodeURIComponent(vaultId)}/ssh/sign`, {
        method: 'POST', body: JSON.stringify({ role_name: roleName, public_key: publicKey, ttl }),
    });
    resultEl.innerHTML = data.status === 'ok'
        ? `<div class="success-banner">Certificat signé. Numéro de série ${esc(data.serial_number || '—')}, durée ${esc(data.ttl || ttl)}.</div>
            ${copyBlock('signedKeyValue', data.signed_key || '')}
            <p class="help-text">Enregistrez-le (par exemple <code>id_ed25519-cert.pub</code>), puis : <code>ssh -i id_ed25519 -o CertificateFile=id_ed25519-cert.pub user@host</code></p>`
        : errorState(`Signature refusée : ${data.message || 'réponse inattendue'}`);
}

/* ─── Accès SSH JIT opérateur ─── */
async function promptOperatorSshAccess(profileId) {
    const current = sshFormRequest();
    const data = await api('/ssh/operator-profiles', { anyView: true });
    if (!current()) return;
    const profile = data && data.status === 'ok'
        ? (data.profiles || []).find((item) => item.profile_id === profileId)
        : null;
    if (!profile) {
        alert('Profil SSH JIT indisponible ou non autorisé');
        return;
    }
    document.getElementById('ojProfileId').value = profile.profile_id;
    document.getElementById('ojTarget').textContent = profile.target || '—';
    document.getElementById('ojPrincipal').textContent = profile.principal || '—';
    document.getElementById('ojTtl').textContent = `${profile.ttl_seconds || '?'} s`;
    document.getElementById('ojPublicKey').value = '';
    document.getElementById('ojReason').value = '';
    document.getElementById('ojResult').innerHTML = '';
    openModal('modalOperatorSshAccess');
}

async function doOperatorSshAccess() {
    const profileId = document.getElementById('ojProfileId').value;
    const publicKey = document.getElementById('ojPublicKey').value.trim();
    const reason = document.getElementById('ojReason').value.trim();
    const resultEl = document.getElementById('ojResult');
    if (!publicKey || !reason) { alert('La clé publique et le motif sont obligatoires'); return; }
    resultEl.innerHTML = '<div class="loading">Émission du certificat JIT…</div>';
    const data = await api('/ssh/operator-access', {
        method: 'POST',
        body: JSON.stringify({ profile_id: profileId, public_key: publicKey, reason: reason }),
    });
    resultEl.innerHTML = data.status === 'ok'
        ? `<div class="success-banner">Accès JIT émis. Cible ${esc(data.target || '—')}, principal ${esc(data.principal || '—')}, numéro de série ${esc(data.serial_number || '—')}.</div>
            ${copyBlock('operatorSignedKeyValue', data.signed_key || '')}
            <p class="help-text">Seule la clé publique pré-enrôlée a été transmise ; la clé privée reste chez vous.</p>`
        : errorState(`Demande refusée : ${data.message || 'réponse inattendue'}`);
}

async function showCaKey(vaultId) {
    const el = document.getElementById('sshCaKeyDisplay');
    if (!el) return;
    if (el.innerHTML) { el.innerHTML = ''; return; }
    const data = await api(`/vaults/${encodeURIComponent(vaultId)}/ssh/ca-key`);
    el.innerHTML = data.status === 'ok'
        ? `<div class="panel-body">${copyBlock('caKeyValue', data.public_key || '')}
            <p class="help-text">${esc(data.usage || 'À ajouter dans TrustedUserCAKeys sur les serveurs cibles.')}</p></div>`
        : errorState(`Clé publique indisponible : ${data.message || 'réponse inattendue'}`);
}

async function showRoleInfo(vaultId, roleName, elId) {
    const el = document.getElementById(elId);
    if (!el) return;
    if (!el.classList.contains('hidden')) { el.classList.add('hidden'); return; }
    el.innerHTML = '<div class="secret-detail">Chargement…</div>';
    el.classList.remove('hidden');
    const data = await api(`/vaults/${encodeURIComponent(vaultId)}/ssh/roles/${encodeURIComponent(roleName)}`);
    if (data.status !== 'ok') { el.innerHTML = errorState(`Rôle illisible : ${data.message || 'réponse inattendue'}`); return; }
    el.innerHTML = `<dl class="secret-detail">
        <dt>Type de clé</dt><dd>${esc(data.key_type || '—')}</dd>
        <dt>Durée par défaut</dt><dd>${esc(data.ttl || '—')}</dd>
        <dt>Durée maximale</dt><dd>${esc(data.max_ttl || '—')}</dd>
        <dt>Utilisateur par défaut</dt><dd>${esc(data.default_user || '—')}</dd>
        <dt>Utilisateurs autorisés</dt><dd>${esc(data.allowed_users || '—')}</dd>
        <dt>Certificats utilisateur</dt><dd>${data.allow_user_certificates ? 'autorisés' : 'refusés'}</dd>
        <dt>Certificats d’hôte</dt><dd>${data.allow_host_certificates ? 'autorisés' : 'refusés'}</dd></dl>`;
}

/* Export pour les tests Node ; ignoré dans le navigateur (module y est undefined). */
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        isSensitiveField,
        renderSecretFieldsInto,
        renderSecretsList,
        toggleSecret,
        toggleFolder,
        selectVault,
        loadVaults,
        resetVaultsView,
        doWriteSecret,
        promptOperatorSshAccess,
        doOperatorSshAccess,
        MASKED_PLACEHOLDER,
        SECRET_TYPE_FIELDS,
    };
}
