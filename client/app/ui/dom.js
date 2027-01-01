// Construction de l'affichage. Tout texte passe par textContent : aucune fiche ne peut injecter de code.
export const $ = (selector, root = document) => root.querySelector(selector);

export function h(spec, props, ...children) {
  if (props == null || typeof props !== "object" || props instanceof Node || Array.isArray(props)) {
    children.unshift(props);
    props = {};
  }
  const [tag, ...classes] = spec.split(".");
  const node = document.createElement(tag || "div");
  if (classes.length) node.className = classes.join(" ");
  for (const [key, value] of Object.entries(props)) {
    if (value == null || value === false) continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (["value", "checked", "disabled", "type"].includes(key)) node[key] = value;
    else node.setAttribute(key, value === true ? "" : value);
  }
  node.append(...children.flat(9).filter((c) => c != null && c !== false));
  return node;
}

const PATHS = {
  all: "M4 5h16M4 12h16M4 19h16", star: "m12 3 2.7 5.6 6.1.8-4.5 4.3 1.1 6.1L12 16.9l-5.4 2.9 1.1-6.1L3.2 9.4l6.1-.8z",
  login: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8M4 20c.8-3.6 4-5.5 8-5.5s7.200 1.900 8 5.500", card: "M3 6.500h18v11H3zM3 10h18M6.500 14.500h3",
  note: "M6 3h8l5 5v13H6zM14 3v5h5M9 13h7M9 17h5", key: "M15 9a4 4 0 1 0-3.500 4L13 14.500h2v2h2v2h3v-3L15.200 10.800M9.500 8.500h.01",
  globe: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18M3 12h18M12 3c2.500 2.500 3.800 5.500 3.800 9s-1.300 6.500-3.800 9c-2.500-2.500-3.800-5.500-3.800-9s1.300-6.500 3.800-9", ticket: "M3 6.500h18V10a2 2 0 0 0 0 4v3.500H3V14a2 2 0 0 0 0-4zM14.500 6.500v2M14.500 11v2M14.500 15.500v2",
  person: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8M5 20c.7-3.500 3.500-5.500 7-5.500s6.300 2 7 5.500", code: "M6 3h12v18H6zM9.500 7.500h5M9.500 12h.01M12 12h.01M14.500 12h.01M9.500 16h.01M12 16h.01M14.500 16h.01",
  badge: "M3 5.500h18v13H3zM8.500 12a2 2 0 1 0 0-4 2 2 0 0 0 0 4M5.500 16c.4-1.600 1.500-2.300 3-2.300s2.600.700 3 2.300M14.500 9.500h4M14.500 13h4", bank: "M3 9.500 12 4l9 5.500zM5.500 10v7M10 10v7M14 10v7M18.500 10v7M3 20h18",
  passport: "M5 3h14v18H5zM12 14a3.500 3.500 0 1 0 0-7 3.500 3.500 0 0 0 0 7M8.500 10.500h7M9 17.500h6", car: "M3 17v-4.500l2-1L7.500 6.500h7l3.500 5 3 1V17h-2M15 17H9M5 17H3M7 19a2 2 0 1 0 0-4 2 2 0 0 0 0 4M17 19a2 2 0 1 0 0-4 2 2 0 0 0 0 4M5 11.500h13M11 6.500v5",
  health: "M12 20S4 15 4 9.300A4.300 4.300 0 0 1 12 7a4.300 4.300 0 0 1 8 2.300C20 15 12 20 12 20M12 9.500v5M9.500 12h5", coin: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18M9.500 8h4a2 2 0 0 1 0 4h-4zM9.500 12h4.500a2 2 0 0 1 0 4H9.500zM11.500 6.500V8M11.500 16v1.500",
  database: "M12 9c4.400 0 7.500-1.200 7.500-3S16.400 3 12 3 4.500 4.200 4.500 6 7.600 9 12 9M4.500 6v12c0 1.800 3.100 3 7.500 3s7.500-1.200 7.500-3V6M4.500 12c0 1.800 3.100 3 7.500 3s7.500-1.200 7.500-3", api: "m8.500 7-5 5 5 5M15.500 7l5 5-5 5M13.500 5l-3 14",
  certificate: "M4 4h16v11h-5M9 15H4V4M8 8h8M12 17.500a3 3 0 1 0 0-6 3 3 0 0 0 0 6M10.300 17l-.8 4 2.500-1.300 2.500 1.300-.8-4", wifi: "M3 9.500a13 13 0 0 1 18 0M6 13a8.500 8.500 0 0 1 12 0M9 16.300a4.300 4.300 0 0 1 6 0M12 19.500h.01",
  mail: "M3 5.500h18v13H3zM3.500 6.500 12 13l8.500-6.500", software: "M4 4h16v12H4zM9 20h6M12 16v4M8 10l2.500 2.500L16 7.500",
  trash: "M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v5M14 11v5", tag: "M3 12V4h8l9.500 9.500-8 8zM7.500 8h.01",
  shield: "M12 3 4.500 6v5.500c0 4.600 3 7.900 7.500 9.500 4.500-1.600 7.500-4.900 7.500-9.500V6zM9 12l2 2 4-4.500", server: "M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01",
  dice: "M5 5h14v14H5zM9 9h.01M15 15h.01M15 9h.01M9 15h.01", gear: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6M12 3v2.500M12 18.500V21M3 12h2.500M18.500 12H21M5.600 5.600l1.800 1.800M16.600 16.600l1.800 1.800M5.600 18.400l1.800-1.800M16.600 7.400l1.800-1.800",
  lock: "M6 11h12v9H6zM8.500 11V8a3.500 3.500 0 0 1 7 0v3", sync: "M20 11a8 8 0 0 0-14.500-4M4 4v4h4M4 13a8 8 0 0 0 14.500 4M20 20v-4h-4",
  search: "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14M20 20l-4-4", plus: "M12 5v14M5 12h14", copy: "M9 9h11v11H9zM5 15H4V4h11v1", eye: "M2.500 12S6 5.500 12 5.500 21.500 12 21.500 12 18 18.500 12 18.500 2.500 12 2.500 12M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6",
  hide: "M4 4l16 16M9.500 5.900c.8-.300 1.600-.400 2.500-.400 6 0 9.500 6.500 9.500 6.500a17 17 0 0 1-2.900 3.600M6.200 7.800A16 16 0 0 0 2.500 12S6 18.500 12 18.500c1.500 0 2.800-.400 4-1M10 10a3 3 0 0 0 4 4",
  pen: "M4 20l1-4L16.500 4.500l3 3L8 19zM14 7l3 3", close: "M6 6l12 12M18 6 6 18", next: "m9 5 7 7-7 7", folder: "M3 6h6l2 2.500h10V19H3z", clash: "M12 4 2.500 20h19zM12 10v4.500M12 17.500h.01",
  info: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18M12 11v5M12 8h.01", device: "M4 5h16v11H4zM2 20h20", clock: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18M12 7v5l3 2", open: "M14 4h6v6M20 4l-9 9M18 14v5H5V6h5", back: "M20 12H5M11 6l-6 6 6 6", import: "M12 3v12M7 10l5 5 5-5M4 20h16", cloud: "M7 18.500a4.500 4.500 0 0 1-.500-9 6 6 0 0 1 11.500 1.500 3.800 3.800 0 0 1-.500 7.500zM4 4l16 16",
};

const SVG = "http://www.w3.org/2000/svg";
export function icon(name, extra = "") {
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "i " + extra);
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(SVG, "path");
  path.setAttribute("d", PATHS[name] || PATHS.info);
  svg.append(path);
  return svg;
}

export function ring(share, late = false) {
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 100 100");
  svg.setAttribute("class", "ring" + (late ? " late" : ""));
  svg.setAttribute("aria-hidden", "true");
  for (let i = 0; i < 2; i++) {
    const circle = document.createElementNS(SVG, "circle");
    for (const [k, v] of Object.entries({ cx: 50, cy: 50, r: 42, "stroke-linecap": "round" })) circle.setAttribute(k, v);
    circle.style.strokeWidth = "10";
    svg.append(circle);
  }
  svg.set = (value, isLate) => {
    svg.lastChild.style.strokeDasharray = "264";
    svg.lastChild.style.strokeDashoffset = String(264 * (1 - value));
    svg.classList.toggle("late", isLate);
  };
  svg.set(share, late);
  return svg;
}

/** Ce qu'un bouton lance ne se relance pas avant la fin : un second clic agirait deux fois. */
const once = (action) => {
  let running = false;
  return async (e) => {
    if (running) return;
    running = true;
    try { await action?.(e); } finally { running = false; }
  };
};

export const iconButton = (name, label, onclick, props = {}) => h("button.icon-btn", { type: "button", title: label, "aria-label": label, onclick: once(onclick), ...props }, icon(name));
export const button = (label, onclick, kind = "", name = null) => h("button.btn" + (kind ? "." + kind : ""), { type: "button", onclick: once(onclick) }, name && icon(name), label);

let toastTimer;
export function toast(message, bad = false) {
  const node = $("#toast");
  node.textContent = message;
  node.className = "on" + (bad ? " bad" : "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (node.className = ""), bad ? 6000 : 2400);
}

/** Fige `node` pendant l'action : ce qui y serait saisi entre-temps ne partirait pas et disparaîtrait avec lui. */
export async function busy(node, action) {
  const before = document.activeElement;
  node.inert = true;
  try {
    return await action();
  } finally {
    node.inert = false;
    if (document.activeElement === document.body) before?.focus?.();
  }
}

/** Ouvre une fenêtre ; rend la fonction de fermeture. */
export function dialog(title, text, body, buttons = [], size = "") {
  const before = document.activeElement;
  const close = () => { if (veil.isConnected) { veil.remove(); before?.focus?.(); } };
  const box = h("div.dialog" + (size && "." + size), { role: "dialog", "aria-modal": "true", "aria-label": title },
    h("h2", title), text && h("p", text), body,
    h("div.foot", buttons.map(([label, action, kind]) => button(label, async () => { if (!box.inert && (await busy(box, async () => action?.())) !== false) close(); }, kind))));
  const veil = h("div.veil", {
    onmousedown: (e) => e.target === veil && close(),
    onkeydown: (e) => {
      if (e.key === "Escape") { e.stopPropagation(); close(); }
      if (e.key !== "Tab") return;
      const all = [...box.querySelectorAll("button, input, select, textarea")].filter((n) => !n.disabled);
      const edge = e.shiftKey ? all[0] : all.at(-1);
      if (document.activeElement === edge) { e.preventDefault(); (e.shiftKey ? all.at(-1) : all[0]).focus(); }
    },
  }, box);
  $("#layer").append(veil);
  (box.querySelector("input, textarea, select") || box.querySelector(".foot .main") || box.querySelector("button"))?.focus();
  return close;
}

export const confirmDialog = (title, text, label, action, kind = "main") => dialog(title, text, null, [["Annuler"], [label, action, kind]]);
