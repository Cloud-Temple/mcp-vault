// État partagé et accès au programme. L'interface ne connaît qu'une fonction : invoke.
import { toast } from "./dom.js";

export const S = { app: null, view: "all", tag: null, query: "", items: [], selected: null, editing: false, service: { vault: null, prefix: "" }, saved: 0 };

const tauri = window.__TAURI__?.core;
async function raw(command, args) {
  if (tauri) return tauri.invoke("desk", { command, args });
  const response = await fetch("/invoke", { method: "POST", headers: { "content-type": "application/json", "x-essai": "1" }, body: JSON.stringify({ command, args }) });
  const body = await response.json();
  if (!response.ok) throw body;
  return body;
}

// Chaque verrouillage périme les demandes en cours : une réponse tardive n'est jamais affichée.
let session = 0;
export const forgetAnswers = () => { session += 1; };

/** Pour une attente qui ne passe pas par `invoke` : dit si le coffre est resté ouvert depuis. */
export const sameSession = () => { const mine = session; return () => mine === session; };

let onLocked = () => {};
export const whenLocked = (fn) => (onLocked = fn);

const stale = { code: "stale", message: "Le coffre a été verrouillé" };

export async function invoke(command, args = {}) {
  const mine = session;
  try {
    const answer = await raw(command, args);
    if (mine !== session && command !== "unlock") throw stale;
    return answer;
  } catch (error) {
    // Refus d'une demande faite avant un verrouillage : il ne dit rien du coffre rouvert depuis.
    if (mine !== session && command !== "unlock") throw stale;
    const known = error && error.message ? error : { code: "internal", message: String(error) };
    if (known.code === "locked" && mine === session) onLocked();
    throw known;
  }
}

/** Lance une action et montre l'erreur ; rend `undefined` en cas d'échec. Une réponse d'avant un
 *  verrouillage ne rend jamais la main : la suite de l'action visait un écran qui n'existe plus. */
export async function attempt(action, success) {
  try {
    const result = await action();
    if (success) toast(success);
    return result ?? null;
  } catch (error) {
    if (error === stale) return new Promise(() => {});
    toast(error.message || String(error), true);
    return undefined;
  }
}

export const KINDS = {
  login: { one: "Identifiant", many: "Identifiants", icon: "login", hint: "Site, application, compte" },
  card: { one: "Carte", many: "Cartes", icon: "card", hint: "Carte bancaire ou d'accès" },
  note: { one: "Note", many: "Notes", icon: "note", hint: "Texte confidentiel" },
  key: { one: "Clé", many: "Clés", icon: "key", hint: "Clé SSH, clé d'API" },
};
export const LABELS = {
  username: "Identifiant", password: "Mot de passe", url: "Site", totp: "Code à usage unique", holder: "Titulaire", number: "Numéro",
  expiry: "Expiration", cvv: "Cryptogramme", private_key: "Clé privée", public_key: "Clé publique", passphrase: "Phrase de passe",
  title: "Titre", notes: "Notes", key: "Clé",
};
export const labelOf = (field) => field.label || LABELS[field.name] || "Champ";
export const TEMPLATES = {
  login: [["username", "text"], ["password", "secret"], ["url", "url"]],
  card: [["holder", "text"], ["number", "secret"], ["expiry", "text"], ["cvv", "secret"]],
  note: [],
  key: [["private_key", "secret"], ["public_key", "text"], ["passphrase", "secret"]],
};

export function when(text) {
  const date = new Date((text || "").replace(" ", "T").replace(/(\.\d{3})\d+/, "$1").replace(/([+-]\d\d)$/, "$1:00"));
  return Number.isNaN(+date) ? "" : date.toLocaleString("fr-FR", { dateStyle: "long", timeStyle: "short" });
}

export async function copy(command, args) {
  const done = await attempt(() => invoke(command, args));
  if (done) toast(`Copié, effacé dans ${done.seconds} s`);
  return !!done;
}
