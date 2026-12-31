// Une fiche : lecture, modification, conflit.
import { busy, $, button, confirmDialog, dialog, h, icon, iconButton, ring, toast } from "./dom.js";
import { EXAMPLES, FAMILIES, KINDS, LABELS, LONG, S, TEMPLATES, attempt, copy, invoke, labelOf, when } from "./state.js";
import { endEditing, leave, refresh, renderDetail, select } from "./app.js";

export function tile(item, big = false) {
  const text = item.title || "?";
  let sum = 0;
  for (const c of text) sum = (sum * 31 + c.codePointAt(0)) >>> 0;
  const mark = item.kind === "login" ? [...text.trim()][0]?.toUpperCase() || "?" : icon(KINDS[item.kind]?.icon || "clash");
  return h("div.tile.t" + (sum % 8) + (big ? ".big" : ""), { "aria-hidden": "true" }, mark);
}

/** Chiffres et symboles colorés : un mot de passe affiché se recopie sans confondre O et 0. */
function coloured(text) {
  return [...text].map((c) => (/\d/.test(c) ? h("span.d", c) : /[\p{L}\s]/u.test(c) ? c : h("span.s", c)));
}

const HINTS = ["Très faible", "Faible", "Moyen"];

function secretLine(at, field, index) {
  const value = h("div.value.mono", "••••••••••••");
  let shown = false;
  const eye = iconButton("eye", "Afficher", () => busy(eye, async () => {
    if (!shown) {
      const text = await attempt(() => invoke("reveal", { ...at, index }));
      if (text == null) return;
      value.replaceChildren(...coloured(text));
      value.classList.add("selectable");
    } else {
      value.textContent = "••••••••••••";
      value.classList.remove("selectable");
    }
    shown = !shown;
    eye.replaceChildren(icon(shown ? "hide" : "eye"));
    eye.title = shown ? "Masquer" : "Afficher";
    eye.setAttribute("aria-label", eye.title);
  }));
  const weak = field.strength != null && field.strength < 3;
  return h("div.line",
    h("div", h("span.label", labelOf(field), weak && h("span.hint", HINTS[field.strength])), value),
    eye, iconButton("copy", "Copier " + labelOf(field), () => copy("copy", { ...at, index })));
}

function totpLine(at, field, index) {
  const value = h("div.value.mono", "…");
  const dial = ring(1);
  const line = h("div.line", h("div", h("span.label", labelOf(field)), value), dial,
    iconButton("copy", "Copier le code", () => copy("totp", { ...at, index, copy: true })));
  let until = 0, period = 30;
  const tick = async () => {
    if (!line.isConnected && until) return clearInterval(timer);
    const now = Date.now();
    if (now >= until) {
      try {
        const { code, left } = await invoke("totp", { ...at, index });
        until = now + left * 1000;
        period = Math.max(30, left);
        value.textContent = code.slice(0, code.length / 2) + " " + code.slice(code.length / 2);
      } catch (error) {
        value.textContent = error.message;
        until = now + 1e9;
        return clearInterval(timer);
      }
    }
    const left = (until - now) / 1000;
    dial.set(left / period, left < 6);
  };
  const timer = setInterval(tick, 1000);
  setTimeout(tick);
  return line;
}

function plainLine(at, field, index) {
  const isUrl = field.kind === "url";
  return h("div.line", h("div", h("span.label", labelOf(field)), h("div.value.selectable", field.value)),
    isUrl && iconButton("open", "Ouvrir le site", () => attempt(() => invoke("open_url", { ...at, index }))),
    iconButton("copy", "Copier " + labelOf(field), () => copy("copy", { ...at, index })));
}

let drawing = 0;
export async function renderItem(host, id) {
  const mine = ++drawing;
  // Une réponse plus ancienne, ou un formulaire ouvert depuis : ne plus rien dessiner.
  const late = () => mine !== drawing || S.selected !== id || S.editing;
  const summary = S.items.find((i) => i.id === id);
  const item = await attempt(() => invoke("open", { id }));
  if (!item || late()) return;
  const at = { id, tag: item.tag }; // la version affichée, exigée par toute action sur un champ désigné par sa place
  const page = h("div.page");
  if (item.kind === "unreadable") {
    page.append(h("div.note.bad", icon("clash"), h("div", h("b", "Cette fiche est illisible"),
      h("p", "Son contenu a été modifié ou endommagé hors de vos postes. Si ce poste en avait une version saine, elle vous est proposée dans « À vérifier »."))));
    return host.replaceChildren(page);
  }
  page.append(h("div.tools", { "data-tauri-drag-region": "deep" },
    item.trashed
      ? button("Remettre", async () => { await attempt(() => invoke("trash", { id, trashed: false }), "Fiche remise"); await refresh(); }, "", "back")
      : [iconButton("star", "Favori", async () => { await attempt(() => invoke("favorite", { id, favorite: !item.favorite })); await refresh(); }, { "aria-pressed": String(item.favorite) }),
         S.app.service && iconButton("server", "Copier dans un coffre de service", () => copyToService(id, item)),
         iconButton("trash", "Mettre à la corbeille", () => confirmDialog("Mettre à la corbeille ?", `« ${item.title} » y restera 30 jours, puis sera effacée définitivement.${summary?.conflict ? " Tant que ses versions en conflit ne sont pas départagées, elle n'est pas effacée." : ""}`, "Mettre à la corbeille", async () => {
           if ((await attempt(() => invoke("trash", { id, trashed: true }), "Fiche mise à la corbeille")) === undefined) return;
           if (S.selected === id && !S.editing) S.selected = null; // une autre a pu être ouverte depuis
           await refresh();
         })),
         button("Modifier", () => edit(id), "", "pen")]));
  page.append(h("div.head", tile(item, true), h("div", h("h1", item.title), item.tags.length > 0 && h("div.tags", item.tags.map((t) => h("span.tag", t))))));
  if (summary?.error) {
    page.append(h("div.note.bad", icon("clash"), h("div", h("b", "Cette modification n'est pas envoyée. "), summary.error)));
  }
  if (summary?.conflict) page.append(await conflict(id, !!summary.error));
  if (late()) return;
  if (item.fields.length) {
    page.append(h("div.card", item.fields.map((f, i) => (f.kind === "totp" ? totpLine : f.secret ? secretLine : plainLine)(at, f, i))));
  }
  if (item.notes.trim()) page.append(h("div.card", h("h2", item.kind === "note" ? "Contenu" : "Notes"), h("div.notes.selectable", item.notes)));
  if (item.history.length) {
    page.append(h("div.card", h("h2", "Anciens mots de passe"), item.history.map((until, i) => {
      const value = h("div.value.mono", "••••••••••••");
      return h("div.line", h("div", h("span.label", "Jusqu'au " + when(until)), value),
        iconButton("eye", "Afficher", async (e) => { const text = await attempt(() => invoke("reveal", { ...at, history: i })); if (text != null) { value.replaceChildren(...coloured(text)); e.target.closest("button").remove(); } }),
        iconButton("copy", "Copier", () => copy("copy", { ...at, history: i })));
    })));
  }
  if (item.updated_at) page.append(h("p.meta", "Modifiée le " + when(item.updated_at) + (summary?.pending ? ", pas encore envoyée" : "")));
  host.replaceChildren(page);
  host.scrollTop = 0;
}

async function conflict(id, blocked) {
  const versions = await attempt(() => invoke("branches", { id }));
  if (!versions) return h("div.note.warn", icon("clash"), h("div", h("b", "Cette fiche a plusieurs versions"), h("p", "Elles n'ont pas pu être lues : rouvrir la fiche pour réessayer.")));
  const seen = versions.map((v) => v.tag);
  return h("div.note.warn", icon("clash"), h("div",
    h("b", `${versions.length} versions de cette fiche`),
    h("p", "Elle a été modifiée sur deux postes sans qu'ils se voient. Rien n'est perdu : choisissez celle à garder."),
    blocked && h("p", "Votre dernière modification, refusée par le serveur, n'est pas dans cette liste. Elle ira dans « À vérifier »."),
    h("div.versions", versions.map((v, i) => h("div.version",
      h("b", v.trashed ? "Mise à la corbeille" : i === 0 && !blocked ? "Version affichée" : "Autre version"),
      h("p.soft.small", (v.item?.updated_at ? `Écrite le ${when(v.item.updated_at)}` : "Date inconnue") + (v.this_device ? ", sur ce poste d'après le serveur" : ", sur un autre poste d'après le serveur")),
      v.item && h("p.small", v.item.title),
      v.differs.length > 0 && h("p.small", "Diffère : " + v.differs.map((n) => LABELS[n] || n).join(", ")),
      v.item && button("Garder celle-ci", async () => {
        await attempt(() => invoke("resolve", { id, tag: v.tag, seen }), "Version gardée");
        await refresh();
        invoke("sync").then(() => refresh()).catch(() => {});
      }))))));
}

function copyToService(id, item) {
  const vault = h("select.input", S.app.service.map((v) => h("option", { value: v.id }, v.id)));
  const path = h("input.input", { value: item.title.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") });
  const agree = h("input", { type: "checkbox" });
  dialog("Copier dans un coffre de service", null, h("div",
    h("div.note.warn", icon("info"), h("div", h("b", "Cette copie ne sera plus privée. "), "Le serveur, ses administrateurs et les agents autorisés pourront la lire. La fiche d'origine reste dans votre coffre.")),
    h("label.field", h("span", "Coffre"), vault), h("label.field", h("span", "Emplacement"), path),
    h("label.check", agree, h("span", "J'ai compris que cette copie sera lisible par le serveur"))),
  [["Annuler"], ["Copier", async () => {
    if (!agree.checked) { toast("Cochez la case pour continuer", true); return false; }
    return (await attempt(() => invoke("service_copy_item", { id, tag: item.tag, vault: vault.value, path: path.value.trim() }), "Copie faite")) !== undefined;
  }, "main"]]);
}

// ── Modification ─────────────────────────────────────────────────────────────

export const chooseKind = () => leave(pickKind);

function pickKind() {
  const close = dialog("Nouvelle fiche", null, FAMILIES.map(([name, kinds], n) => [h("h3", name), h("div.menu", kinds.map((kind) =>
    h("button", { type: "button", onclick: () => { close(); create(kind); } }, h("span.tile.t" + [1, 3, 5][n], icon(KINDS[kind].icon)), h("span", h("b", KINDS[kind].one), h("span.soft.small", KINDS[kind].hint)))))]), [["Annuler"]], "wide");
}

function create(kind) {
  const item = { kind, title: "", favorite: S.view === "star", tags: S.tag ? [S.tag] : [], notes: "", history: [], updated_at: "",
    fields: TEMPLATES[kind].map(([name, type]) => ({ name, label: "", kind: type, value: "" })) };
  form(item, async (item) => (await invoke("add", { item })).id);
}

async function edit(id) {
  const opened = await attempt(() => invoke("edit", { id }));
  // Un second clic, ou une autre fiche choisie depuis : ne pas remplacer ce qui est à l'écran.
  if (opened && !S.editing && S.selected === id) form(structuredClone(opened.item), async (item) => { await invoke("save", { id, opened, item }); return id; });
}

/** Étiquettes saisies. Celles que la fiche avait déjà restent entières, même si leur nom contient une virgule. */
function tagsOf(text, known) {
  if (text === known.join(", ")) return known;
  const cut = (t) => t.split(",").map((part) => part.trim()).filter(Boolean);
  const long = known.map((t) => [t, cut(t)]).filter(([, parts]) => parts.length > 1).sort((a, b) => b[1].length - a[1].length);
  const out = new Set();
  for (let parts = cut(text); parts.length;) {
    const at = long.findIndex(([, own]) => own.every((part, i) => part === parts[i]));
    // Reconnue une seule fois : la fiche peut aussi porter « Finance » et « France » à part.
    const [tag, { length }] = at < 0 ? [parts[0], [0]] : long.splice(at, 1)[0];
    out.add(tag);
    parts = parts.slice(length);
  }
  return [...out];
}

function form(item, save) {
  S.editing = true;
  S.dirty = false;
  const fresh = !item.title;
  const title = h("input.title-input", { value: item.title, placeholder: "Titre", "aria-label": "Titre", maxlength: 200, autocomplete: "off" });
  const lines = h("div.card");
  const notes = h("textarea.input", { value: item.notes, "aria-label": "Notes", autocomplete: "off", rows: item.kind === "note" ? 12 : 4 });
  const tags = h("input.input", { value: item.tags.join(", "), placeholder: "Travail, Banque…", autocomplete: "off" });
  const rows = [];

  const add = (field, focus) => {
    const long = LONG.includes(field.name) || field.value.includes("\n");
    const hidden = !["text", "url"].includes(field.kind);
    const input = h(long ? "textarea.input.mono" : "input.input" + (hidden ? ".mono" : ""), { value: field.value, placeholder: EXAMPLES[field.name], "aria-label": labelOf(field), autocomplete: "off", spellcheck: "false" });
    // Une zone de texte n'a pas de type « mot de passe » : une clé privée y est voilée par le style.
    const veil = (on) => (long ? input.classList.toggle("veiled", on) : (input.type = on ? "password" : "text"));
    let veiled = hidden;
    if (hidden) veil(true);
    const label = field.name ? h("span.label-input", labelOf(field)) : h("input.label-input", { value: field.label, placeholder: "Nom du champ", "aria-label": "Nom du champ", autocomplete: "off" });
    const row = { field, input, label };
    const box = h("div", hidden
      ? h("div.with", input, iconButton("eye", "Afficher", () => veil((veiled = !veiled))))
      : input);
    if (field.name === "password") {
      const open = h("button.link.small", { type: "button", onclick: () => { open.hidden = true; box.append(generator((text) => { input.value = text; veil((veiled = false)); S.dirty = true; })); } }, "Générer un mot de passe");
      box.append(open);
    }
    const line = h("div.edit-line", h("div", label, box), h("div.side", iconButton("close", "Retirer " + labelOf(field), () => { rows.splice(rows.indexOf(row), 1); line.remove(); S.dirty = true; })));
    row.line = line;
    rows.push(row);
    lines.insertBefore(line, foot);
    if (focus) (field.name ? input : label).focus();
  };
  const more = (text, field) => h("button.link", { type: "button", onclick: () => add(field(), true) }, "+ " + text);
  const foot = h("div.card-foot", item.kind !== "note" && [more("Site", () => ({ name: "url", label: "", kind: "url", value: "" })), more("Code à usage unique", () => ({ name: "totp", label: "", kind: "totp", value: "" }))],
    more("Texte", () => ({ name: "", label: "", kind: "text", value: "" })), more("Champ secret", () => ({ name: "", label: "", kind: "secret", value: "" })));
  lines.append(foot);
  item.fields.forEach((f) => add(f));

  const submit = async () => {
    if (page.inert) return;
    if (!title.value.trim()) { title.focus(); return toast("Donnez un titre à cette fiche", true); }
    const next = { ...item, title: title.value.trim(), notes: notes.value, tags: tagsOf(tags.value, item.tags),
      fields: rows.map(({ field, input, label }) => ({ ...field, value: input.value, label: field.name ? field.label : label.value.trim() })).filter((f) => f.value !== "") };
    const id = await busy(page, () => attempt(() => save(next), "Fiche enregistrée"));
    if (id === undefined) return;
    // Quittée pendant l'enregistrement : ne rien changer à ce que la personne fait maintenant.
    if (!page.isConnected) return refresh();
    endEditing();
    S.selected = id;
    await refresh();
    if (!S.editing && S.selected === id) await select(id);
    invoke("sync").then(() => refresh()).catch(() => {});
  };
  const cancel = () => leave(() => { endEditing(); renderDetail(); });
  const touch = () => (S.dirty = true);
  const page = h("form.page", { oninput: touch, onsubmit: (e) => { e.preventDefault(); submit(); }, onkeydown: (e) => {
    if (e.key === "Escape") cancel();
    if (e.key === "s" && (e.metaKey || e.ctrlKey)) { e.preventDefault(); submit(); }
  } },
    h("div.tools", { "data-tauri-drag-region": "deep" }, button("Annuler", cancel), h("button.btn.main", { type: "submit" }, "Enregistrer")),
    h("div.head", tile({ ...item, title: item.title || KINDS[item.kind]?.one || "?" }, true), h("div", { class: "grow" }, title)),
    lines,
    h("div.card", h("h2", item.kind === "note" ? "Contenu" : "Notes"), h("div.body", notes)),
    h("label.field", h("span", "Étiquettes, séparées par des virgules"), tags));
  $(".detail").replaceChildren(page);
  if (fresh) title.focus();
}

// ── Générateur ───────────────────────────────────────────────────────────────

export function generator(use) {
  const recipe = { spoken: false, length: 20, digits: true, symbols: true };
  const output = h("output.mono");
  const meter = h("div.meter", h("i"), h("i"), h("i"), h("i"));
  const range = h("input", { type: "range", min: 8, max: 64, value: 20, "aria-label": "Longueur" });
  const size = h("span.small.soft");
  let current = "", last = 0;
  const run = async () => {
    const mine = ++last;
    size.textContent = recipe.length + (recipe.spoken ? " groupes" : " caractères");
    const text = await attempt(() => invoke("generate", { recipe }));
    if (mine !== last || !text) return; // un tirage plus récent est demandé
    current = text;
    output.replaceChildren(...coloured(current));
    const score = await invoke("strength", { password: text }).catch(() => 0);
    if (mine === last) meter.dataset.score = score;
  };
  const option = (name, text) => h("label.check", h("input", { type: "checkbox", checked: true, onchange: (e) => { recipe[name] = e.target.checked; run(); } }), text);
  const symbols = option("symbols", "Symboles");
  const mode = (spoken) => {
    Object.assign(recipe, { spoken, length: spoken ? 4 : 20 });
    Object.assign(range, spoken ? { min: 3, max: 12 } : { min: 8, max: 64 });
    range.value = recipe.length;
    symbols.hidden = spoken;
    [...seg.children].forEach((b, i) => b.setAttribute("aria-pressed", String((i === 1) === spoken)));
    run();
  };
  const seg = h("div.seg", h("button", { type: "button", onclick: () => mode(false) }, "Caractères"), h("button", { type: "button", onclick: () => mode(true) }, "Prononçable"));
  range.addEventListener("input", () => { recipe.length = Number(range.value); run(); });
  mode(false);
  return h("div.gen", output, meter, h("div.opts", seg, range, size), h("div.opts", option("digits", "Chiffres"), symbols),
    h("div.opts", use ? button("Utiliser", () => current && use(current), "main") : button("Copier", () => current && copy("copy_text", { text: current }), "main", "copy"), button("Autre", run, "", "sync")));
}
