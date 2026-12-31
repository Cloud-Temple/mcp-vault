// Pages sans liste : santé, à vérifier, coffres de service, générateur, réglages.
import { busy, button, confirmDialog, dialog, h, icon, iconButton, ring, toast } from "./dom.js";
import { KINDS, LABELS, S, attempt, copy, invoke, sameSession, when } from "./state.js";
import { again, applyTheme, boot, go, refresh, samePlace, select } from "./app.js";
import { generator, tile } from "./item.js";

const page = (title, lead, ...content) => h("div.page", h("h1.title", title), lead && h("p.lead", lead), ...content);

const pickItem = (id, note) => {
  const item = S.items.find((i) => i.id === id);
  return item && h("button.pick", { type: "button", onclick: async () => { await go("all"); if (S.view === "all" && !S.selected) select(id); } }, tile(item), h("div", h("b", item.title), h("span.soft.small", note || item.subtitle)), icon("next"));
};

// Une page de milliers de lignes figerait la fenêtre : les suivantes viennent quand celles-ci sont traitées.
const SHOWN = 200;
const rest = (all, shown = SHOWN) => all.length > shown && h("p.body.soft.small", `${shown} affichées sur ${all.length}. Les suivantes apparaîtront quand celles-ci seront traitées.`);

/** Une lecture qui échoue n'est jamais présentée comme une absence. */
const unread = (view) => h("div.card", h("div.empty", icon("clash"), h("h2", "Lecture impossible"), h("p", "Ce contenu existe peut-être : il n'a pas pu être lu."), button("Réessayer", () => again(view))));

export async function health() {
  const found = await attempt(() => invoke("health"));
  if (!found) return page("Santé des mots de passe", null, unread("health"));
  const reused = found.reused.flat();
  const troubled = new Set([...found.weak, ...reused]);
  const total = S.items.filter((i) => !i.trashed && i.kind === "login").length;
  const share = total ? Math.max(0, 1 - troubled.size / total) : 1;
  const block = (title, text, all, draw, rows = all.slice(0, SHOWN).map(draw)) => rows.length > 0 && h("div.card", h("h2", title), h("p.body.soft.small", text), rows, rest(all, rows.length));
  return page("Santé des mots de passe", "Calculée sur ce poste. Rien n'est envoyé, ni au serveur, ni ailleurs.",
    h("div.card.score", ring(share, share < 0.5), h("div", h("strong", troubled.size ? `${troubled.size} à changer sur ${total}` : total ? "Tout est en ordre" : "Aucun mot de passe pour l'instant"),
      h("p.soft", troubled.size ? "Commencez par les mots de passe utilisés à plusieurs endroits : une seule fuite les ouvre tous." : "Aucun mot de passe faible ni réutilisé."))),
    block("Utilisés à plusieurs endroits", "Donnez à chacun son propre mot de passe.", found.reused, (ids) => h("div.group", ids.slice(0, SHOWN).map((id) => pickItem(id, `Partagé par ${ids.length} fiches`)), rest(ids))),
    block("Trop faibles", "Faciles à deviner ou à essayer.", found.weak, (id) => pickItem(id)),
    block("Sites sans chiffrement", "L'adresse commence par http:// : le mot de passe circule en clair.", found.insecure_url, (id) => pickItem(id)));
}

const REASONS = {
  server_restored: "Le serveur a été restauré et présente une version plus ancienne",
  missing: "Cette fiche n'est plus sur le serveur",
  deleted_elsewhere: "Supprimée définitivement ailleurs, alors que ce poste en avait une version",
  refused: "Modification de ce poste refusée par le serveur, puis écartée au profit d'une autre version",
  too_large: "Version écartée lors d'un choix, dont les mots de passe ne tiennent pas tous dans l'historique de la fiche",
  trash_cut: "Effacée du serveur avant la fin de ses 30 jours en corbeille",
  unreadable: "La version du serveur est illisible",
};

export async function review() {
  const lead = "Versions que ce poste garde et que votre coffre ne contient plus. Rien n'est remis ni effacé sans vous. Une version remise remplace la fiche actuelle si seuls des mots de passe changent, gardés dans l'historique ; sinon elle est ajoutée à côté.";
  const list = await attempt(() => invoke("proposals"));
  if (!list) return page("À vérifier", lead, unread("review"));
  // Une carte déjà en cours de traitement n'accepte plus rien : ni second clic, ni l'autre choix.
  const act = (card, command, text) => async () => {
    if (card.inert) return;
    await busy(card, () => attempt(() => invoke(command, { proposal: card.proposal }), text));
    await refresh(true);
  };
  return page("À vérifier", lead,
    list.length === 0 && h("div.card", h("div.empty", icon("shield"), h("h2", "Rien à vérifier"))),
    list.map((p) => {
      const card = Object.assign(h("div.card"), { proposal: p.id });
      card.append(h("div.pick", p.item ? tile(p.item) : icon("clash"),
        h("div", h("b", p.item?.title || "Fiche illisible"), h("span.soft.small", REASONS[p.reason] || p.reason), h("br"), h("span.soft.small", when(p.created_at))),
        p.item && button("Remettre", act(card, "proposal_accept", "Fiche remise"), "main"),
        button("Écarter", () => confirmDialog("Écarter cette version ?", "Elle sera effacée de ce poste.", "Écarter", act(card, "proposal_dismiss", "Version écartée"), "bad"))));
      return card;
    }),
    rest({ length: S.app.status.proposals }, list.length));
}

export function generatorPage() {
  return page("Générateur", "Un mot de passe différent pour chaque compte.", h("div.card", h("div.body", generator())));
}

// ── Coffres de service ───────────────────────────────────────────────────────

export async function service() {
  const intro = "Coffres des agents et des applications, ouverts selon vos droits. Le serveur peut lire leur contenu et trace chaque accès.";
  let vaults;
  try {
    vaults = await invoke("service_vaults");
  } catch (error) {
    const token = h("input.input.mono.token", { type: "password", placeholder: "Jeton MCP Vault", autocomplete: "off", "aria-label": "Jeton MCP Vault" });
    if (error.code === "offline") return page("Coffres de service", intro, h("div.note.warn", icon("cloud"), h("div", error.message)));
    return page("Coffres de service", intro, h("div.card", h("form.body", { onsubmit: async (e) => {
      e.preventDefault();
      const form = e.currentTarget;
      if (form.inert) return;
      const found = await busy(form, () => attempt(() => invoke("service_connect", { token: token.value }), "Coffres de service reliés"));
      if (!found) return;
      S.app.service = found;
      token.value = ""; // enregistré ; un autre jeton, saisi depuis sur une page rouverte, est gardé
      again("service");
    } }, h("p", h("b", error.code === "service_absent" ? "Relier ce poste" : error.message)),
      h("label.field", h("span", "Jeton remis par votre administrateur, gardé dans le trousseau de ce poste"), token), h("button.btn.main", { type: "submit" }, "Relier"))));
  }
  S.app.service = vaults;
  const at = S.service; // remplacé, jamais modifié : la page affichée garde sa place quand une autre est demandée
  if (!at.vault) {
    return page("Coffres de service", intro,
      vaults.length ? h("div.card", vaults.map((v) => h("button.pick", { type: "button", onclick: () => { S.service = { vault: v.id, prefix: "" }; go("service"); } }, h("span.tile.t5", icon("server")), h("div", h("b", v.id), h("span.soft.small", v.description)), icon("next"))))
        : h("div.card", h("div.empty", icon("server"), h("h2", "Aucun coffre accessible"), h("p", "Ce jeton n'ouvre aucun coffre de service."))),
      button("Retirer le jeton de ce poste", async () => { await attempt(() => invoke("service_disconnect"), "Jeton retiré"); S.app.service = null; again("service"); }));
  }
  const open = (prefix) => { S.service = { vault: at.vault, prefix }; go("service"); };
  const parts = at.prefix.split("/").filter(Boolean);
  const keys = (await attempt(() => invoke("service_keys", { vault: at.vault, path: at.prefix })));
  return page(at.vault, null,
    h("div.crumbs", h("button.link", { type: "button", onclick: () => { S.service = { vault: null, prefix: "" }; go("service"); } }, "Coffres de service"), icon("next"),
      h("button.link", { type: "button", onclick: () => open("") }, at.vault),
      parts.map((p, i) => [icon("next"), h("button.link", { type: "button", onclick: () => open(parts.slice(0, i + 1).join("/") + "/") }, p)])),
    !keys ? unread("service") : keys.length ? h("div.card", keys.map((k) => k.endsWith("/")
      ? h("button.pick", { type: "button", onclick: () => open(at.prefix + k) }, h("span.tile.t5", icon("folder")), h("div", h("b", k.slice(0, -1))), icon("next"))
      : h("button.pick", { type: "button", onclick: () => showSecret(at.vault, at.prefix + k) }, h("span.tile.t1", icon("key")), h("div", h("b", k)), icon("next"))))
      : h("div.card", h("div.empty", icon("folder"), h("h2", "Aucun secret ici"))));
}

async function showSecret(vault, path) {
  const here = samePlace();
  const data = await attempt(() => invoke("service_read", { vault, path }));
  if (!data || !here()) return;
  const plain = ["username", "url", "host", "port", "endpoint", "database", "title"];
  const names = { ...LABELS, content: "Contenu", host: "Hôte", port: "Port", database: "Base", secret: "Secret", endpoint: "Adresse", description: "Description" };
  dialog(path.split("/").pop(), `${vault} / ${path}`, h("div.card", Object.entries(data).filter(([k, v]) => !k.startsWith("_") && v !== "").map(([k, v]) => {
    const text = typeof v === "string" ? v : JSON.stringify(v);
    const value = h("div.value.mono", plain.includes(k) ? text : "••••••••••••");
    return h("div.line", h("div", h("span.label", names[k] || k), value),
      !plain.includes(k) && iconButton("eye", "Afficher", (e) => { value.textContent = text; value.classList.add("selectable"); e.target.closest("button").remove(); }),
      iconButton("copy", "Copier", () => copy("copy_text", { text })));
  })), [["Fermer"]]);
}

// L'un après l'autre, même si la page est quittée puis rouverte entre deux changements.
let saving = Promise.resolve();

// ── Réglages ─────────────────────────────────────────────────────────────────

export async function settings() {
  await saving;
  const { account, settings: current, status, version } = S.app;
  // Sans `attempt` : une réponse périmée arrêterait la file pour de bon. Un changement qui attend encore
  // son tour au verrouillage est abandonné.
  const save = (change, same = sameSession()) => (saving = saving.then(() => same() && invoke("settings", { settings: change })).then(
    (next) => {
      if (!next) return;
      S.app.settings = next;
      S.saved += 1;
      applyTheme();
    },
    (error) => {
      if (error.code === "stale") return;
      toast(error.message, true);
      again("settings"); // sans attendre : la page attend elle-même cette file
    }));
  const choice = (name, options) => h("select.input", { "aria-label": name, onchange: (e) => save({ [name]: typeof current[name] === "number" ? Number(e.target.value) : e.target.value }) },
    options.map(([value, text]) => h("option", { value, selected: current[name] === value }, text)));
  const row = (title, text, ...action) => h("div.set", h("div", h("b", title), text && h("p.soft.small", text)), ...action);
  const devices = h("div", h("p.body.soft.small", "Chargement…"));
  invoke("devices").then((list) => devices.replaceChildren(...list.map((d) => row(d.name + (d.this_device ? " (ce poste)" : ""),
    d.revoked_at ? "Retiré le " + when(d.revoked_at) : "Ajouté le " + when(d.created_at) + (d.last_seen_at ? ", vu le " + when(d.last_seen_at) : ""),
    !d.revoked_at && !d.this_device && button("Retirer", () => revoke(d), "bad")))),
  (error) => devices.replaceChildren(h("p.body.soft.small", error.message)));

  return page("Réglages", null,
    h("div.card", h("h2", "Ce poste"),
      row("Verrouiller après", "Sans activité. Le coffre se ferme aussi au retour d'une veille de plus de 45 secondes.", choice("lock_minutes", [[1, "1 minute"], [5, "5 minutes"], [10, "10 minutes"], [30, "30 minutes"], [60, "1 heure"]])),
      row("Effacer une valeur copiée après", null, choice("clipboard_seconds", [[15, "15 secondes"], [30, "30 secondes"], [60, "1 minute"], [120, "2 minutes"]])),
      row("Apparence", null, choice("theme", [["system", "Comme le système"], ["light", "Claire"], ["dark", "Sombre"]]))),
    h("div.card", h("h2", "Vos postes"), devices, h("div.card-foot", button("Ajouter un poste", addDevice, "", "plus"))),
    h("div.card", h("h2", "Sécurité"),
      row("Mot de passe maître", "Sur vos autres postes, l'ancien ouvre encore jusqu'à la première ouverture avec le nouveau.", button("Changer", changePassword)),
      row("Clé de compte", "Nécessaire, avec le mot de passe maître, pour ouvrir votre coffre sur un nouveau poste.", button("Afficher", showKey))),
    h("div.card", h("h2", "Récupération par l'entreprise"), h("div.body",
      h("p", `${account.org_name} peut ouvrir ce coffre sans vous : il faut ${account.escrow_threshold} porteurs sur ${account.escrow_shares} réunis, d'après le serveur, et vous en êtes averti ici.`),
      h("p.soft.small", "Empreinte de la clé de récupération : ", h("span.mono.selectable", account.escrow_fingerprint)))),
    h("div.card", h("h2", "Import"), row("Depuis 1Password, Bitwarden ou un navigateur", "Fichier .1pux, .json ou .csv. Il est lu sur ce poste seulement.", button("Choisir un fichier", importFile, "", "import"))),
    h("div.card", h("h2", "Compte"),
      row(account.display_name, `${account.email ? account.email + ", " : ""}${account.server}`),
      row("Oublier ce poste", "Efface la copie locale. Ce qui est synchronisé reste sur le serveur et sur vos autres postes.", button("Oublier", () => forget(status), "bad"))),
    h("p.meta", "MCP Vault " + version));
}

function revoke(device) {
  confirmDialog(`Retirer « ${device.name} » ?`, "Il ne recevra plus rien et la clé de votre coffre sera changée. Ce qu'il a déjà lu doit être considéré comme connu : si ce poste est perdu ou volé, changez les mots de passe importants. Si quelqu'un a pu y ouvrir votre coffre, demandez-en un nouveau à votre administrateur : changer la clé ne suffit pas.", "Retirer ce poste", async () => {
    const done = await attempt(() => invoke("device_revoke", { id: device.device_id }));
    if (done) toast("Poste retiré." + (done.rekeyed ? " Clé du coffre changée." : " Le changement de la clé du coffre n'est pas encore confirmé.") + (done.confirmed ? "" : " Copie de sécurité du retrait en attente sur le serveur."));
    again("settings");
  }, "bad");
}

async function addDevice() {
  const here = samePlace();
  const invitation = await attempt(() => invoke("device_invite"));
  const key = invitation && here() && (await attempt(() => invoke("account_key")));
  if (!key || !here()) return;
  dialog("Ajouter un poste", "Installez MCP Vault sur l'autre poste, puis donnez-lui ces deux valeurs et votre mot de passe maître.", h("div",
    h("p.soft.small", "1. Lien d'ajout, valable dix minutes et une seule fois"), h("div.key.mono.small", invitation.link), h("p", button("Copier le lien", () => copy("copy_text", { text: invitation.link }), "", "copy")),
    h("p.soft.small", "2. Clé de compte, à ne jamais envoyer par courriel ou messagerie"), h("div.key.mono", key)), [["Terminé", null, "main"]]);
}

async function showKey() {
  const here = samePlace();
  const key = await attempt(() => invoke("account_key"));
  if (key && here()) keyDialog(key);
}

function keyDialog(key) {
  dialog("Votre clé de compte", "Notez-la et gardez-la loin de vos postes, comme un double de clé. Ni le serveur ni l'administrateur ne la connaissent.", h("div.key.mono", key),
    [["Copier", async () => { await copy("copy_text", { text: key }); return false; }], ["Fermer", null, "main"]]);
}

function changePassword() {
  const fields = ["Mot de passe maître actuel", "Nouveau mot de passe maître", "Encore une fois"].map((text) => [text, h("input.input", { type: "password", autocomplete: "off", "aria-label": text })]);
  const [old, next, again] = fields.map(([, input]) => input);
  dialog("Changer le mot de passe maître", null, h("div", fields.map(([text, input]) => h("label.field", h("span", text), input))), [["Annuler"], ["Changer", async () => {
    if (next.value !== again.value) { toast("Les deux saisies diffèrent", true); return false; }
    return (await attempt(() => invoke("change_password", { old: old.value, new: next.value }), "Mot de passe maître changé")) !== undefined;
  }, "main"]]);
}

function importFile() {
  // Le choix du fichier et sa lecture peuvent durer : ils ne valent que pour ce coffre.
  const same = sameSession();
  const here = samePlace();
  const input = h("input", { type: "file", accept: ".1pux,.json,.csv" });
  input.addEventListener("change", () => {
    const reader = new FileReader();
    reader.onload = async () => {
      if (!same()) return;
      const found = await attempt(() => invoke("import_read", { data: reader.result.split(",")[1] || "" }));
      if (!found) return;
      if (!here()) return toast("Import non commencé : les réglages ont été quittés. Choisissez le fichier de nouveau.", true);
      const kinds = Object.entries(found.kinds).map(([k, n]) => `${n} ${(n > 1 ? KINDS[k]?.many : KINDS[k]?.one)?.toLowerCase() || k}`).join(", ");
      dialog(found.count ? `${found.count} fiches à importer` : "Rien de nouveau", kinds, h("div",
        found.duplicates > 0 && h("p", `${found.duplicates} déjà présentes, ignorées.`),
        found.attachments > 0 && h("div.note.warn", icon("info"), h("div", `${found.attachments} pièces jointes ne sont pas reprises. Gardez-les ailleurs avant d'effacer l'ancien coffre.`)),
        found.omitted > 0 && h("div.note.warn", icon("info"), h("div", `${found.omitted} éléments ne sont pas repris : clés d'accès, types inconnus, très anciens mots de passe, fin d'un titre de section très long, ou étiquettes et favoris d'une fiche déjà présente. Gardez l'ancien coffre tant qu'ils vous servent.`)),
        found.skipped.length > 0 && h("p", `Sans contenu, non reprises : ${found.skipped.slice(0, 8).join(", ")}${found.skipped.length > 8 ? "…" : ""}`),
        h("p.soft.small", "Ne sont jamais repris : les dates (création, modification, utilisation), les cases à cocher, boutons et listes de choix des formulaires, l'empreinte d'une clé SSH, les icônes personnalisées, la description des coffres 1Password et le nom d'un coffre seul, les dossiers, collections et coffres vides, le fournisseur d'une adresse de courriel et les options propres à l'ancien gestionnaire."),
        h("p.soft.small", "Après l'import, effacez le fichier : il contient vos mots de passe en clair.")),
      found.count ? [["Annuler"], ["Importer", async () => {
        const done = await attempt(() => invoke("import_run", { import: found.import }));
        if (!done) return;
        toast(`Fiches importées : ${done.added}`);
        // À lire avant d'effacer l'ancien coffre : rien d'autre ne dira lesquelles manquent.
        if (done.refused.length) dialog(`Fiches non importées : ${done.refused.length}`, "Gardez l'ancien coffre tant que ces fiches n'ont pas été recopiées.", h("div.card", done.refused.map((text) => h("p.body.small.selectable", text))), [["J'ai compris", null, "main"]]);
        await (S.view === "settings" ? go("all") : refresh());
        invoke("sync").then(() => refresh()).catch(() => {});
      }, "main"]] : [["Fermer"]]);
    };
    reader.onerror = () => same() && toast("Fichier illisible : vérifiez qu'il est toujours accessible", true);
    const file = input.files[0];
    // Avant de le lire : un fichier démesuré remplirait la mémoire.
    if (file?.size > 64 * 1024 * 1024) return toast("Fichier trop volumineux (64 Mio au plus)", true);
    if (file) reader.readAsDataURL(file);
  });
  input.click();
}

/** Aussi depuis l'écran d'ouverture : sans mot de passe maître, ou après un oubli interrompu, c'est la seule issue. */
export function forget(status) {
  const input = h("input.input", { "aria-label": "Confirmation", placeholder: "oublier ce poste" });
  dialog("Oublier ce poste ?", null, h("div",
    status.pending > 0 && h("div.note.bad", icon("clash"), h("div", h("b", `${status.pending} modifications ne sont pas encore envoyées`), " et seraient perdues.")),
    h("p", "Une fiche présente seulement ici serait perdue. En cas de doute, vérifiez d'abord sur un autre poste."),
    h("p", "Pour revenir, il faudra un lien d'ajout ou une invitation, votre mot de passe maître et votre clé de compte."),
    h("label.field", h("span", "Tapez « oublier ce poste » pour confirmer"), input)), [["Annuler"], ["Oublier", async () => {
    if ((await attempt(() => invoke("forget", { confirm: input.value.trim() }))) === undefined) return false;
    boot();
  }, "bad"]]);
}
