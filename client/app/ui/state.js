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

/** Types de fiche. `main` : le champ que copient Cmd+C et le double-clic, à défaut le mot de passe. */
export const KINDS = {
  login: { one: "Identifiant", many: "Identifiants", icon: "globe", hint: "Site, application, compte" },
  card: { one: "Carte bancaire", many: "Cartes bancaires", icon: "card", hint: "Numéro, date, code", main: "number" },
  note: { one: "Note", many: "Notes", icon: "note", hint: "Texte confidentiel" },
  identity: { one: "Identité", many: "Identités", icon: "person", hint: "Coordonnées à recopier", main: "email" },
  code: { one: "Code d'accès", many: "Codes d'accès", icon: "code", hint: "Digicode, alarme, téléphone", main: "pin" },
  membership: { one: "Adhésion", many: "Adhésions", icon: "ticket", hint: "Club, fidélité, abonnement", main: "member_number" },
  bank: { one: "Compte bancaire", many: "Banque", icon: "bank", hint: "IBAN, BIC, titulaire", main: "iban" },
  passport: { one: "Passeport", many: "Passeports", icon: "passport", hint: "Numéro, dates, autorité", main: "number" },
  id_card: { one: "Carte d'identité", many: "Cartes d'identité", icon: "badge", hint: "Carte, titre de séjour", main: "number" },
  driver: { one: "Permis", many: "Permis", icon: "car", hint: "Conduite, chasse, pêche", main: "number" },
  medical: { one: "Assurance santé", many: "Assurance santé", icon: "health", hint: "Sécurité sociale, mutuelle", main: "ssn" },
  crypto: { one: "Portefeuille crypto", many: "Crypto", icon: "coin", hint: "Phrase, adresse, clé", main: "wallet_address" },
  server: { one: "Serveur", many: "Serveurs", icon: "server", hint: "SSH, RDP, console" },
  database: { one: "Base de données", many: "Bases de données", icon: "database", hint: "Hôte, base, compte" },
  api: { one: "Clé d'API", many: "Clés d'API", icon: "api", hint: "Clé, secret, jeton", main: "api_key" },
  key: { one: "Clé SSH", many: "Clés SSH", icon: "key", hint: "Clé privée et publique", main: "public_key" },
  certificate: { one: "Certificat", many: "Certificats", icon: "certificate", hint: "Certificat, clé, chaîne", main: "certificate" },
  wifi: { one: "Réseau Wi-Fi", many: "Wi-Fi", icon: "wifi", hint: "Nom et mot de passe" },
  email: { one: "Messagerie", many: "Messageries", icon: "mail", hint: "Compte et serveurs" },
  software: { one: "Licence logicielle", many: "Licences", icon: "software", hint: "Clé de licence, version", main: "license_key" },
};
export const FAMILIES = [
  ["Au quotidien", ["login", "card", "note", "identity", "code", "membership"]],
  ["Papiers et argent", ["bank", "passport", "id_card", "driver", "medical", "crypto"]],
  ["Technique", ["server", "database", "api", "key", "certificate", "wifi", "email", "software"]],
];
export const LABELS = {
  username: "Identifiant", password: "Mot de passe", url: "Site", totp: "Code à usage unique", holder: "Titulaire", number: "Numéro",
  expiry: "Expiration", cvv: "Cryptogramme", pin: "Code secret", private_key: "Clé privée", public_key: "Clé publique", passphrase: "Phrase de passe",
  first_name: "Prénom", last_name: "Nom", birthdate: "Date de naissance", birthplace: "Lieu de naissance", nationality: "Nationalité",
  email: "Adresse électronique", phone: "Téléphone", address: "Adresse postale", company: "Société", job: "Fonction",
  place: "Lieu ou appareil", organisation: "Organisme", member_number: "Numéro d'adhérent",
  bank: "Banque", iban: "IBAN", bic: "BIC", issued: "Délivré le", authority: "Autorité", classes: "Catégories",
  ssn: "Numéro de sécurité sociale", insurer: "Mutuelle", doctor: "Médecin traitant", passport_number: "Numéro de passeport", license_number: "Numéro de permis",
  seed_phrase: "Phrase de récupération", wallet_address: "Adresse du portefeuille",
  host: "Hôte", port: "Port", engine: "Moteur", database: "Base", connection_string: "Chaîne de connexion",
  api_key: "Clé d'API", api_secret: "Secret", certificate: "Certificat", chain: "Chaîne", ssid: "Nom du réseau", security: "Sécurité",
  imap: "Serveur entrant", smtp: "Serveur sortant", license_key: "Clé de licence", version: "Version",
  title: "Titre", notes: "Notes", key: "Clé",
};
export const labelOf = (field) => field.label || LABELS[field.name] || "Champ";
/** Un nom seul est un texte affiché ; un nom suivi de « ! », une valeur masquée. */
const template = (names) => names.split(" ").filter(Boolean).map((name) =>
  name.endsWith("!") ? [name.slice(0, -1), "secret"] : [name, name === "url" ? "url" : "text"]);
export const TEMPLATES = Object.fromEntries(Object.entries({
  login: "username password! url",
  card: "holder number! expiry cvv! pin!",
  note: "",
  identity: "first_name last_name email phone address birthdate company job",
  code: "place pin!",
  membership: "organisation holder member_number pin! expiry url",
  bank: "bank holder iban! bic phone",
  passport: "holder number! nationality birthdate birthplace issued expiry authority",
  id_card: "holder number! nationality birthdate birthplace issued expiry authority",
  driver: "holder number! classes birthdate issued expiry authority",
  medical: "holder ssn! insurer member_number phone doctor",
  crypto: "wallet_address seed_phrase! private_key!",
  server: "host port username password!",
  database: "engine host port database username password!",
  api: "username api_key! api_secret! url expiry",
  key: "private_key! public_key passphrase!",
  certificate: "host certificate private_key! chain expiry",
  wifi: "ssid password! security",
  email: "email password! imap smtp",
  software: "version license_key! holder email url expiry",
}).map(([kind, names]) => [kind, template(names)]));
/** Champs saisis sur plusieurs lignes. */
export const LONG = ["private_key", "public_key", "certificate", "chain", "address"];
export const EXAMPLES = { birthdate: "JJ/MM/AAAA", issued: "JJ/MM/AAAA", expiry: "MM/AAAA ou JJ/MM/AAAA" };

export function when(text) {
  const date = new Date((text || "").replace(" ", "T").replace(/(\.\d{3})\d+/, "$1").replace(/([+-]\d\d)$/, "$1:00"));
  return Number.isNaN(+date) ? "" : date.toLocaleString("fr-FR", { dateStyle: "long", timeStyle: "short" });
}

export async function copy(command, args) {
  const done = await attempt(() => invoke(command, args));
  if (done) toast(`Copié, effacé dans ${done.seconds} s`);
  return !!done;
}
