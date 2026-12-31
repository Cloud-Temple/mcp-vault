// Démarrage, ouverture du coffre, cadre et liste.
import { $, busy, button, confirmDialog, h, icon, iconButton, toast } from "./dom.js";
import { KINDS, S, attempt, copy, forgetAnswers, invoke, when, whenLocked } from "./state.js";
import { chooseKind, renderItem, tile } from "./item.js";
import * as pages from "./pages.js";

const app = $("#app");
const PAGES = { health: pages.health, review: pages.review, service: pages.service, generator: pages.generatorPage, settings: pages.settings };
if (/Mac/.test(navigator.platform) && window.__TAURI__) document.body.classList.add("mac");
document.body.prepend(h("div.drag", { "data-tauri-drag-region": true }));

export function applyTheme() {
  const theme = S.app?.settings.theme || "system";
  document.documentElement.dataset.theme = theme === "system" ? (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light") : theme;
}
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", applyTheme);

// ── Accueil ──────────────────────────────────────────────────────────────────

function gate(...content) {
  const point = (name, title, text) => h("li", h("span", icon(name)), h("span", h("b", title), h("br"), text));
  app.replaceChildren(h("div.gate",
    h("section.gate-side", { "data-tauri-drag-region": "deep" }, h("h1", "Vos mots de passe, chiffrés sur votre poste."), h("p", "Un coffre personnel, le même sur tous vos postes."),
      h("ul", point("lock", "Chiffré avant l'envoi", "Le serveur garde vos fiches sans pouvoir les lire."), point("device", "Disponible hors ligne", "Le coffre s'ouvre sans réseau et se met à jour ensuite."), point("shield", "Récupération encadrée", "En cas de départ, plusieurs porteurs réunis peuvent l'ouvrir. Vous en êtes averti.")),
      h("footer", "Cloud Temple")),
    h("main.gate-main", h("div.gate-box", content))));
  $("input", app)?.focus();
}

function secretInput(label, props = {}) {
  const input = h("input.input", { type: "password", autocomplete: "off", "aria-label": label, ...props });
  return [h("div.with", input, iconButton("eye", "Afficher la saisie", () => (input.type = input.type === "password" ? "text" : "password"))), input];
}

/** Formulaire avec une seule erreur et un bouton qui attend. */
function step(title, text, fields, label, action, back) {
  const error = h("p.error", { role: "alert" });
  const submit = h("button.btn.main.wide", { type: "submit" }, label);
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault();
    if (submit.disabled || form.inert) return;
    submit.disabled = true;
    error.textContent = "";
    try { await busy(form, action); } catch (problem) {
      if (problem.code === "locked") return boot(); // poste mis en veille pendant la création
      error.textContent = problem.message;
    }
    submit.disabled = false;
  } }, h("h2", title), h("p.soft", text), h("br"), fields, error, submit, back && [h("br"), button("Retour", back)]);
  return form;
}

/** `before` : lien déjà envoyé. Il ne sert qu'une fois, et ce poste est inscrit sous le nom donné avec lui. */
function welcome(before) {
  const link = h("textarea.input.mono", { rows: 3, placeholder: "mcpvault://rejoindre?…", "aria-label": "Lien d'invitation", spellcheck: "false" });
  const server = h("input.input", { placeholder: "vault.exemple.fr", "aria-label": "Adresse du serveur" });
  const name = h("input.input", { value: (/Mac/.test(navigator.platform) ? "Mac" : /Win/.test(navigator.platform) ? "PC Windows" : "Poste Linux"), "aria-label": "Nom de ce poste", maxlength: 80 });
  const more = h("label.field", { hidden: true }, h("span", "Adresse du serveur"), server);
  link.addEventListener("input", () => (more.hidden = !link.value.trim() || /^\s*mcpvault:/i.test(link.value)));
  const sent = () => !!before && link.value.trim() === before.link && server.value.trim() === before.server;
  const known = h("span.small.soft", { hidden: true }, "Déjà enregistré avec ce lien : le nom ne change plus.");
  const settle = () => { name.disabled = sent(); known.hidden = !sent(); if (sent()) name.value = before.name; };
  if (before) {
    Object.assign(link, { value: before.link });
    Object.assign(server, { value: before.server });
    more.hidden = !link.value || /^mcpvault:/i.test(link.value);
    for (const field of [link, server]) field.addEventListener("input", settle);
    settle();
  }
  gate(step("Bienvenue", "Collez le lien reçu de votre administrateur, ou celui affiché sur un autre de vos postes.",
    [h("label.field", h("span", "Lien ou code d'invitation"), link), more, h("label.field", h("span", "Nom de ce poste"), name, known)], "Continuer", async () => {
      const wanted = name.value.trim() || "Poste";
      const found = await invoke("enroll", { link: link.value, server: server.value, device_name: wanted });
      const { device_name } = found.account;
      // Même invitation écrite autrement, ou renvoyée après une panne : le poste garde son premier nom.
      if (wanted !== device_name) toast(`Poste déjà enregistré sous le nom « ${device_name} »`);
      const back = { link: link.value.trim(), server: server.value.trim(), name: device_name };
      (found.exists ? join : create)(found, () => welcome(back));
    }));
}

/** Sans empreinte dans l'invitation, un serveur malveillant pourrait présenter sa propre clé de récupération. */
function escrowNotice(found) {
  const { account } = found;
  const agree = h("input", { type: "checkbox" });
  const node = h("div", h("div.note" + (found.escrow_checked ? "" : ".warn"), icon(found.escrow_checked ? "shield" : "clash"), h("div",
    h("b", `${account.org_name} pourra récupérer ce coffre`),
    h("p.small", `Il faut ${account.escrow_threshold} porteurs sur ${account.escrow_shares} réunis, d'après le serveur. Vous serez averti. N'y mettez pas de secrets strictement personnels.`),
    h("p.small", "Serveur : ", h("span.mono.selectable", account.server), ". C'est celui qu'indique le lien : assurez-vous que ce lien vient bien de votre administrateur, ou d'un de vos postes."),
    h("p.small", found.escrow_checked ? "Clé de récupération, identique à celle du lien reçu : " : "À comparer avec l'empreinte donnée par votre administrateur : ", h("span.mono.selectable", account.escrow_fingerprint)))),
    !found.escrow_checked && h("label.check", agree, h("span", "J'ai comparé l'empreinte, elle est identique")), h("br"));
  return [node, () => { if (!found.escrow_checked && !agree.checked) throw { message: "Comparez d'abord l'empreinte de la clé de récupération" }; }];
}

function create(found, back) {
  const [first, master] = secretInput("Mot de passe maître");
  const [second, again] = secretInput("Encore une fois");
  const meter = h("div.meter", h("i"), h("i"), h("i"), h("i"));
  const [notice, check] = escrowNotice(found);
  let timer, last = 0;
  master.addEventListener("input", () => {
    const mine = ++last;
    clearTimeout(timer);
    timer = setTimeout(async () => {
      const score = master.value ? await invoke("master_strength", { password: master.value }).catch(() => 0) : "";
      if (mine === last) meter.dataset.score = score; // la jauge suit la dernière saisie, pas la dernière réponse
    }, 120);
  });
  gate(step(`Bonjour ${found.account.display_name}`, "Choisissez votre mot de passe maître. Retenez-le : ni l'administrateur ni le serveur ne peuvent vous le redonner.",
    [notice, h("label.field", h("span", "Mot de passe maître, douze caractères au moins"), first, meter), h("label.field", h("span", "Encore une fois"), second)], "Créer mon coffre", async () => {
      check();
      if (master.value !== again.value) throw { message: "Les deux saisies diffèrent" };
      const { account_key } = await invoke("enroll_create", { master: master.value });
      // Coffre ouvert : la surveillance du verrouillage retirera aussi l'écran de la clé.
      S.app = await readState();
      if (S.app.stage !== "unlocked") return boot();  // Verrouillé entre-temps, par exemple par une mise en veille.
      kit(account_key);
    }, back));
}

function kit(key) {
  const agree = h("input", { type: "checkbox" });
  gate(step("Notez votre clé de compte", "Avec le mot de passe maître, elle ouvre votre coffre sur un nouveau poste. Si vous perdez tous vos postes et cette clé, seul le dispositif de récupération de l'entreprise pourra vous aider.",
    [h("div.key.mono", key), h("p", button("Copier", () => copy("copy_text", { text: key }), "", "copy")), h("label.check", agree, h("span", "Je l'ai notée en lieu sûr, hors de ce poste")), h("br")], "Ouvrir mon coffre", async () => {
      if (!agree.checked) throw { message: "Notez la clé, puis cochez la case" };
      await invoke("notice_dismiss", { notice: "account_key" });
      await boot();
    }));
}

function join(found, back) {
  const [first, master] = secretInput("Mot de passe maître");
  const key = h("input.input.mono", { placeholder: "MV1-…", "aria-label": "Clé de compte", autocomplete: "off", spellcheck: "false" });
  const [notice, check] = escrowNotice(found);
  gate(step(`Bonjour ${found.account.display_name}`, "Votre coffre existe déjà. Ouvrez-le avec votre mot de passe maître et la clé affichée sur votre autre poste (Réglages, Clé de compte).",
    [notice, h("label.field", h("span", "Clé de compte"), key), h("label.field", h("span", "Mot de passe maître"), first)], "Ouvrir mon coffre", async () => {
      check();
      await invoke("enroll_join", { master: master.value, account_key: key.value });
      await boot();
      sync();
    }, back));
}

function unlock() {
  const [field, master] = secretInput("Mot de passe maître", { placeholder: "Mot de passe maître" });
  const error = h("p.error", { role: "alert" });
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault();
    if (form.classList.contains("busy")) return;
    form.classList.add("busy");
    error.textContent = "";
    try {
      await invoke("unlock", { master: master.value });
      // Réponse tardive : l'écran a pu être redessiné, ou passer à un autre compte où une saisie a commencé.
      if ((await boot((next) => form.isConnected || (next.stage === "unlocked" && $(".unlock")))) === false) return;
      sync();
    } catch (problem) {
      error.textContent = problem.message;
      master.select();
      field.classList.remove("shake");
      void field.offsetWidth;
      field.classList.add("shake");
    }
    form.classList.remove("busy");
  } }, h("div.dial", icon("lock")), h("h1", S.app.account.display_name), h("p", S.app.account.org_name), field, error, h("button.btn.main.wide", { type: "submit" }, "Ouvrir"),
    h("p", h("button.link.small", { type: "button", onclick: () => pages.forget(S.app.status) }, "Oublier ce poste")));
  app.replaceChildren(h("div.unlock", form));
  master.focus();
}

// ── Cadre ────────────────────────────────────────────────────────────────────

const VIEWS = [["all", "Toutes les fiches", "all"], ["star", "Favoris", "star"], ...Object.entries(KINDS).map(([k, v]) => [k, v.many, v.icon])];

const shown = () => S.items.filter((i) =>
  S.view === "trash" ? i.trashed : !i.trashed && (S.view === "all" || (S.view === "star" ? i.favorite : S.view === "tag" ? i.tags.includes(S.tag) : i.kind === S.view)));

const copyMain = (item) => item && item.kind !== "note" && copy("copy", { id: item.id, name: KINDS[item.kind]?.main || "password" });

const TAGS = 100;
function nav() {
  const { account, status, problem } = S.app;
  const all = S.catalog.filter((i) => !i.trashed);
  const count = (key) => (key === "all" ? all.length : key === "star" ? all.filter((i) => i.favorite).length : all.filter((i) => i.kind === key).length);
  const entry = (key, text, name, number, tag = null, alert = false) => h("button.nav-item", { type: "button", "aria-current": String(S.view === key && S.tag === tag), onclick: () => go(key, tag) }, icon(name), h("span", text), number ? h(alert ? "small.alert" : "small", String(number)) : null);
  // Un import peut en apporter des dizaines de milliers : un seul passage, et les plus utilisées seulement.
  const uses = new Map();
  for (const item of all) for (const tag of new Set(item.tags)) uses.set(tag, (uses.get(tag) || 0) + 1);
  const tags = [...uses].sort((a, b) => b[1] - a[1]).slice(0, TAGS);
  if (S.view === "tag" && uses.has(S.tag) && !tags.some(([tag]) => tag === S.tag)) tags.push([S.tag, uses.get(S.tag)]);
  tags.sort((a, b) => a[0].localeCompare(b[0], "fr"));
  const [dot, text] = problem ? (problem.code === "offline" ? ["off", status.pending ? `Hors ligne, ${status.pending} à envoyer` : "Hors ligne"] : ["bad", "Synchronisation arrêtée"]) : status.pending ? ["off", `${status.pending} à envoyer`] : ["", "À jour"];
  return h("nav.nav", { "aria-label": "Coffre" },
    h("div.who", { "data-tauri-drag-region": "deep" }, h("div.face", [...account.display_name][0]?.toUpperCase()), h("div", h("b", account.display_name), h("small", account.org_name))),
    h("div.nav-scroll", VIEWS.map(([key, text, name]) => [key, text, name, count(key)])
      // Vingt types : seuls ceux qui servent, et celui qui est ouvert.
      .filter(([key, , , number]) => number > 0 || !KINDS[key] || S.view === key).map((view) => entry(...view)),
      tags.length > 0 && [h("h3", "Étiquettes"), tags.map(([tag, number]) => entry("tag", tag, "tag", number, tag)),
        uses.size > tags.length && h("p.soft.small", `Les plus utilisées, sur ${uses.size}. La recherche trouve les autres.`)],
      h("h3", "Outils"), status.proposals > 0 && entry("review", "À vérifier", "clash", status.proposals, null, true),
      entry("health", "Santé", "shield"), entry("generator", "Générateur", "dice"), entry("service", "Coffres de service", "server"),
      entry("trash", "Corbeille", "trash", S.catalog.length - all.length)),
    h("div.sync", h("i.dot" + (dot ? "." + dot : "")), h("span", { title: status.last_sync ? "Dernière synchronisation : " + when(status.last_sync) : "" }, text),
      iconButton("sync", "Synchroniser", sync), iconButton("gear", "Réglages", () => go("settings")), iconButton("lock", "Verrouiller", lock)));
}

const ROW = 62;
function list() {
  const items = shown();
  const search = h("input.input", { value: S.query, placeholder: "Rechercher", type: "search", "aria-label": "Rechercher", oninput: async (e) => { S.query = e.target.value; await load(); draw(); } });
  const rows = h("div.rows", { role: "listbox", "aria-label": "Fiches", tabindex: 0 });
  const canvas = h("div");
  rows.append(canvas);
  // Seules les lignes visibles existent : un coffre de 20 000 fiches reste fluide.
  const paint = () => {
    const items = rows.items;
    const first = Math.max(0, Math.floor(rows.scrollTop / ROW) - 5);
    const last = Math.min(items.length, first + Math.ceil((rows.clientHeight || 900) / ROW) + 10);
    canvas.replaceChildren(...items.slice(first, last).map((item, i) => {
      const row = h("div.row", { role: "option", id: "f-" + item.id, "aria-selected": String(item.id === S.selected), onclick: () => select(item.id), ondblclick: () => copyMain(item) },
        tile(item), h("div", h("b", item.title), h("small", item.subtitle || KINDS[item.kind]?.one || "")),
        h("span.marks", item.error || item.conflict ? icon("clash", "clash") : item.pending ? icon("clock") : null, item.favorite && icon("star", "star")));
      row.style.top = (first + i) * ROW + "px";
      return row;
    }));
  };
  const draw = () => {
    rows.items = shown();
    canvas.style.height = rows.items.length * ROW + "px";
    rows.querySelector(".empty")?.remove();
    if (!rows.items.length) rows.append(empty());
    paint();
  };
  rows.addEventListener("scroll", paint);
  rows.items = items;
  rows.draw = draw;
  const node = h("section.list", h("header", { "data-tauri-drag-region": "deep" }, h("div.search", icon("search"), search), S.view !== "trash" && h("button.btn.main", { type: "button", title: "Nouvelle fiche", "aria-label": "Nouvelle fiche", onclick: chooseKind }, icon("plus"))), rows);
  draw();
  requestAnimationFrame(paint);
  return node;
}

function empty() {
  if (S.query) return h("div.empty", icon("search"), h("h2", "Aucun résultat"), h("p", "La recherche porte sur les titres, identifiants, sites et étiquettes."));
  if (S.view === "trash") return h("div.empty", icon("trash"), h("h2", "Corbeille vide"), h("p", "Une fiche y reste 30 jours."));
  return h("div.empty", icon("login"), h("h2", "Rien ici pour l'instant"), h("p", "Ajoutez une fiche, ou importez celles de votre ancien gestionnaire depuis les réglages."), button("Nouvelle fiche", chooseKind, "main", "plus"));
}

const NOTICES = {
  account_key: ["warn", "Avez-vous noté votre clé de compte ?", "Sans elle, votre mot de passe maître ne suffit pas pour ouvrir ce coffre sur un nouveau poste. Affichez-la dans Réglages, Clé de compte, et gardez-la hors de ce poste."],
  server_restored: ["warn", "Le serveur a été restauré", "Il a pu revenir en arrière. Vos versions plus récentes sont gardées et proposées dans « À vérifier ». Si votre administrateur ne l'a pas annoncé, prévenez-le."],
  recovered: ["bad", "Votre coffre a été récupéré par l'entreprise", "Une copie chiffrée a été remise, que les porteurs réunis peuvent ouvrir. La clé de votre coffre change à la prochaine synchronisation réussie."],
};

function notices() {
  const { status, problem } = S.app;
  const out = status.notices.map((n) => {
    const [kind, title, text] = NOTICES[n.kind] || ["warn", n.kind, ""];
    return h("div.note." + kind, icon("info"), h("div", h("b", title), h("p", `${when(n.at)}. ${text}`), button("J'ai compris", async () => { await attempt(() => invoke("notice_dismiss", { notice: n.id })); await refresh(true); })));
  });
  if (status.password_changed_elsewhere) out.push(h("div.note", icon("info"), h("div", h("b", "Mot de passe maître changé sur un autre poste"), h("p", "L'ancien ouvre encore ce poste jusqu'à la première ouverture avec le nouveau."))));
  if (problem && problem.code !== "offline") {
    out.push(h("div.note.bad", icon("clash"), h("div", h("b", problem.code === "revoked" ? "Ce poste n'est plus reconnu" : "Synchronisation arrêtée"),
      h("p", problem.code === "revoked" ? "Il a été retiré, ou ajouté après la sauvegarde qu'un serveur restauré a reprise. Vos fiches restent lisibles ici. Avant de l'oublier pour le relier de nouveau, recopiez celles qui ne sont pas sur un autre poste : l'oubli les efface." : problem.message))));
  }
  return out;
}

export function renderDetail() {
  const host = $(".detail");
  if (!host || S.editing || PAGES[S.view]) return; // une page sans liste occupe seule cette place
  if (S.selected) return renderItem(host, S.selected);
  const notes = notices();
  host.replaceChildren(notes.length ? h("div.page", notes) : h("div.empty", icon("shield"), h("h2", "Choisissez une fiche"), h("p", "Double-cliquez sur un identifiant pour copier son mot de passe.")));
}

let turn = 0;
async function render() {
  const mine = ++turn;
  const make = PAGES[S.view];
  const content = make ? await make() : null;
  if (mine !== turn) return;
  // Jeton de service commencé, même pendant la préparation : son formulaire reste, tel quel.
  if (S.view === "service" && $(".token")?.value) return $(".nav").replaceWith(nav());
  // Une fiche commencée pendant la préparation reste à l'écran : la page demandée ne la remplace pas.
  if (S.editing && make) S.view = "all";
  if (make && !S.editing) app.replaceChildren(h("div.frame.solo", nav(), h("main.detail", content)));
  else {
    app.replaceChildren(h("div.frame", nav(), list(), S.editing ? $(".detail") : h("main.detail")));
    renderDetail();
  }
}

/** Le formulaire disparaît tout de suite : ce qui y serait tapé pendant la suite serait perdu. */
export function endEditing() {
  S.editing = S.dirty = false;
  $("form.page")?.remove();
}

/** Une saisie en cours n'est jamais abandonnée sans accord, sauf au verrouillage, qui n'attend pas. */
export async function leave(action) {
  if (!S.editing || !S.dirty) return action();
  confirmDialog("Abandonner la modification ?", "Ce que vous venez de saisir n'est pas enregistré.", "Abandonner", async () => { S.dirty = false; await action(); }, "bad");
}

export const go = (view, tag = null) => leave(() => open(view, tag));
/** Suite d'une action qui a attendu : redessine cette page si la personne y est encore. */
export const again = (view) => S.view === view && go(view);
export const select = (id) => leave(() => show(id));

let moves = 0;
/** Pour une action qui ouvrira une fenêtre : la personne est-elle restée sur la page d'où elle l'a demandée ? */
export const samePlace = () => { const mine = moves; return () => mine === moves; };

async function open(view, tag) {
  if (view !== S.view || view === "service") moves += 1; // de dossier en dossier, la rubrique est la même
  endEditing();
  Object.assign(S, { view, tag, selected: null });
  await load();
  await render();
}

async function show(id) {
  endEditing();
  S.selected = id;
  const rows = $(".rows");
  if (rows) {
    const index = rows.items.findIndex((i) => i.id === id);
    if (index >= 0) {
      const top = index * ROW;
      if (top < rows.scrollTop) rows.scrollTop = top;
      else if (top + ROW > rows.scrollTop + rows.clientHeight) rows.scrollTop = top + ROW - rows.clientHeight;
    }
    rows.draw();
  }
  await renderDetail();
}

let loads = 0, loading = null;

/** Relit la liste. Dépassée par une demande plus récente, elle attend celle-ci : une ancienne réponse ferait
 *  disparaître de l'écran une fiche ajoutée depuis. */
const load = () => (loading = read(++loads));
async function read(mine) {
  const catalog = await invoke("list", { query: "" });
  const query = S.query;
  const items = query && !PAGES[S.view] ? await invoke("list", { query }) : catalog;
  if (mine !== loads) return loading;
  if (query !== S.query) return load(); // la recherche a changé entre-temps
  Object.assign(S, { catalog, items });
}

/** Relit tout. Une fiche en cours de modification n'est jamais redessinée. */
export async function refresh(page = false) {
  const service = S.app?.service;
  S.app = { ...(await readState()), service };
  if (S.app.stage !== "unlocked") return boot();
  try { await load(); } catch (error) {
    S.app.stamp = null; // liste non relue : la surveillance recommencera
    throw error;
  }
  $(".nav")?.replaceWith(nav());
  $(".rows")?.draw();
  const at = document.activeElement;
  const typing = at?.tagName === "INPUT" && at.value && at.closest(".detail");
  if (page && PAGES[S.view] && !typing) return render();
  if (S.selected && !S.catalog.some((i) => i.id === S.selected)) S.selected = null;
  if (!PAGES[S.view]) await renderDetail();
}

async function sync() {
  $(".sync .dot")?.classList.add("off");
  if ((await attempt(() => invoke("sync"))) !== undefined) await refresh(true);
}

async function lock() {
  await attempt(() => invoke("lock"));
  await boot();
}

/** Seul chemin de lecture de l'état : une fermeture retenue est dite quel que soit l'écran ou l'appelant qui
 *  l'apprend, et une fois pour chacune. */
let explained = 0;
async function readState() {
  const saved = S.saved;
  const next = await invoke("state");
  // Réglage enregistré pendant cette lecture : elle peut dater d'avant lui.
  if (saved !== S.saved) next.settings = S.app.settings;
  if (next.clipboard_stuck && next.clipboard_stuck !== explained) {
    explained = next.clipboard_stuck;
    toast("Une autre application occupe le presse-papiers : une valeur copiée y est encore. Fermer de nouveau quitte sans l'effacer.", true);
  }
  return next;
}

/** Affiche l'écran que demande l'état du coffre. `still` dit, une fois cet état connu, si l'appelant est
 *  toujours fondé à changer d'écran ; rien n'est attendu entre sa réponse et le changement. */
export async function boot(still = () => true) {
  const next = await readState();
  if (!still(next)) return false;
  S.app = { ...next, service: S.app?.service };
  if (next.stage === "unlocked" && S.editing) return; // coffre ouvert : jamais une saisie en cours n'est effacée
  applyTheme();
  S.editing = S.dirty = false;
  $("#layer").replaceChildren();
  if (S.app.stage !== "unlocked") {
    // Verrouillé, ou poste oublié : rien de ce qui a été demandé avant ne doit plus s'afficher.
    forgetAnswers();
    turn += 1; // une page en préparation ne recouvrira pas cet écran
    Object.assign(S, { view: "all", tag: null, query: "", items: [], catalog: [], selected: null, editing: false, service: { vault: null, prefix: "" } });
    S.app.service = null;
    return S.app.stage === "locked" ? unlock() : welcome();
  }
  invoke("service_vaults").then((v) => (S.app.service = v)).catch(() => {});
  await go("all");
}

whenLocked(() => S.app?.stage === "unlocked" && boot());

// ── Rythme et clavier ────────────────────────────────────────────────────────

let active = 0;
for (const name of ["pointerdown", "keydown", "wheel"]) {
  addEventListener(name, () => {
    if (S.app?.stage !== "unlocked" || Date.now() - active < 10000) return;
    active = Date.now();
    invoke("active").catch(() => {});
  }, { passive: true });
}

// Le deuxième clic d'un double clic tombe parfois sur un bouton que le premier vient de faire apparaître :
// la personne ne l'a pas choisi. Il ne compte que sur le même bouton.
let pressed = null;
for (const name of ["mousedown", "click"]) {
  addEventListener(name, (e) => {
    const target = e.target.closest?.("button, a, .veil") ?? null;
    if (e.detail < 2) return void (pressed = target);
    if (!target || target === pressed) return;
    e.preventDefault();
    e.stopImmediatePropagation();
  }, true);
}

async function watch() {
  if (!S.app) return;
  try {
    const next = await readState();
    // Sur tout écran : un compte peut être oublié, ou ne pas l'être finalement, sans que celui-ci l'ait appris.
    // Une ouverture, elle, est toujours suivie par l'écran qui l'a demandée.
    if (next.stage !== S.app.stage && next.stage !== "unlocked") return boot();
    if (S.app.stage !== "unlocked") return;
    if (next.stamp !== S.app.stamp || JSON.stringify(next.problem) !== JSON.stringify(S.app.problem)) await refresh();
  } catch { /* nouvelle tentative au prochain passage */ }
}
setInterval(watch, 3000);
// Fenêtre retrouvée, ou poste réveillé : un secret resté affiché n'attend pas le prochain passage.
addEventListener("focus", watch);
document.addEventListener("visibilitychange", watch);

addEventListener("keydown", (e) => {
  if (S.app?.stage !== "unlocked" || !$(".nav") || $("#layer").firstChild) return;
  const command = e.metaKey || e.ctrlKey;
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName);
  if (command && e.key === "f") { e.preventDefault(); if (PAGES[S.view]) go("all").then(() => $(".search input").focus()); else $(".search input").focus(); }
  else if (command && e.key === "n" && !S.editing && S.view !== "trash" && $(".rows")) { e.preventDefault(); chooseKind(); }
  else if (command && e.key === "l") { e.preventDefault(); lock(); }
  else if (command && e.key === ",") { e.preventDefault(); go("settings"); }
  else if (command && e.key === "c" && S.selected && !typing && !String(getSelection())) { e.preventDefault(); copyMain(S.catalog.find((i) => i.id === S.selected)); }
  else if ((e.key === "ArrowDown" || e.key === "ArrowUp") && $(".rows") && !S.editing && (!typing || document.activeElement.type === "search")) {
    const items = $(".rows").items;
    const at = items.findIndex((i) => i.id === S.selected);
    const next = items[Math.min(items.length - 1, Math.max(0, at + (e.key === "ArrowDown" ? 1 : -1)))];
    if (next) { e.preventDefault(); select(next.id); }
  }
});

// Ctrl+C, menu contextuel ou « Couper » sur un texte sélectionné : la même copie suivie que les boutons,
// sinon la valeur resterait dans le presse-papiers après le délai, et après la fermeture.
for (const name of ["copy", "cut"]) {
  addEventListener(name, async (e) => {
    const field = document.activeElement;
    const typed = typeof field?.selectionStart === "number";
    const [start, end] = typed ? [field.selectionStart, field.selectionEnd] : [];
    const before = typed && field.value;
    const text = typed ? before.slice(start, end) : String(getSelection());
    if (!text) return;
    e.preventDefault();
    if (typed && (field.type === "password" || field.classList?.contains("veiled"))) return; // masqué : le système non plus ne le copie pas
    if (name !== "cut" || !typed) return copy("copy_text", { text });
    // Le formulaire attend avec la coupe : enregistré entre-temps, il partirait avec le texte coupé.
    await busy(field.closest("form, .dialog") || field, async () => {
      if (!(await copy("copy_text", { text })) || field.value !== before) return;
      field.setRangeText("", start, end, "end");
      field.dispatchEvent(new Event("input", { bubbles: true }));
    });
  });
}

// Glisser une sélection voilée la déposerait en clair ailleurs.
addEventListener("dragstart", (e) => {
  if ([e.target, document.activeElement].some((n) => n?.classList?.contains("veiled"))) e.preventDefault();
});

boot().catch((error) => { app.replaceChildren(h("div.empty", icon("clash"), h("h2", "MCP Vault ne peut pas démarrer"), h("p", error.message))); toast(error.message, true); });
