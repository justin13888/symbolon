import { Refused, type Schemas } from "./api";
import { button, h } from "./page";

export type Record = Schemas["Record"];

/** What of the portal the form needs. */
export type Around = Pick<Schemas["Portal"], "apps" | "servers" | "lacking" | "lackingKeys">;

/** Makes a labelled field. */
const field = (label: string, properties: Partial<HTMLInputElement>, hint?: string) => {
  const input = h("input", { autocomplete: "off", spellcheck: false, ...properties });
  return { input, row: h("label", {}, label, input, hint !== undefined && h("small", {}, hint)) };
};

const foreign = "not an app of this server";

/** Names an app for an admin: by its ID, which is what's signed, then by what this server's configuration calls it. */
export function appLabel(id: string, apps: Schemas["AppName"][]) {
  const app = apps.find((one) => one.id === id);
  const name = app ? app.name : foreign;
  return h("span", { className: "app" }, h("code", {}, id), name.toLowerCase() !== id && h("small", {}, ` ${name}`));
}

/** Makes a box to tick, with its label beside it. */
const tick = (label: string | Node, checked: boolean, hint?: string) => {
  const input = h("input", { type: "checkbox", checked });
  return { input, row: h("label", { className: "tick" }, input, h("span", {}, label, hint !== undefined && h("small", {}, hint))) };
};

/** Makes a list of rows that can be added and taken away. read gives what the rows left in it say. */
function rows<T>(title: string, add: string, present: T[], make: (value?: T) => { cells: Node[]; below?: Node; read: () => T }) {
  const live = new Map<HTMLElement, () => T>();
  const list = h("div", { className: "rows" });
  const append = (value?: T) => {
    const { cells, below, read } = make(value);
    const row = h("div", {}, h("div", { className: "cells" }, ...cells, button("Remove", "quiet danger small", async () => {
      live.delete(row);
      row.remove();
    })), below);
    live.set(row, read);
    list.append(row);
    return row;
  };
  for (const value of present) append(value);
  // Not with button, which gives the focus back to what was pressed.
  const more = h("button", { type: "button", className: "quiet small", onclick: () => append().querySelector("input")?.focus() }, add);
  return { set: h("fieldset", {}, h("legend", {}, title), list, more), read: () => [...live.values()].map((read) => read()) };
}

/** Splits a list that's typed with commas. */
const words = (text: string) => text.split(",").map((word) => word.trim()).filter(Boolean);

/** Refuses a list that names something twice, since only the last would be kept. */
function pairs<T>(what: string, list: [string, T][]): { [name: string]: T } {
  const names = list.map(([name]) => name);
  const twice = names.find((name, i) => names.indexOf(name) !== i);
  if (twice !== undefined) throw new Refused(`${what} “${twice}” is there twice.`);
  return Object.fromEntries(list);
}

/**
 * Makes the form for an account, or for a new person or machine. read gives the account as it's filled in. The server
 * checks it again, and says what's wrong with it.
 */
export function accountForm(account: Record, isNew: boolean, { apps = [], servers = [], lacking, lackingKeys }: Around) {
  const id = field("ID", { value: account.id, required: true, maxLength: 64, readOnly: !isNew },
    isNew ? "What apps know the account by. It can never change, or be given to someone else." : "It can't change.");
  const name = field("Name", { value: account.name, required: true, autofocus: isNew });
  const username = field("Username", { value: account.username, required: true, maxLength: 64, autocapitalize: "off" });
  const email = field("Email", { type: "email", value: account.email ?? "", required: true });
  const admin = tick("Admin", account.admin ?? false, "Can change accounts, block people and end their sessions");

  // Apps that this server doesn't have are listed too: they may be another's, or no more than a name that other apps read.
  const listed = [...new Set([...apps.map(({ id }) => id), ...Object.keys(account.apps ?? {})])].sort();
  const allowed = listed.map((app) => {
    const groups = account.apps?.[app];
    const use = tick(appLabel(app, apps), groups !== undefined);
    const list = h("input", { value: groups?.join(", ") ?? "", placeholder: "Groups, with commas", ariaLabel: `Groups in ${app}`,
      autocomplete: "off", autocapitalize: "off", spellcheck: false, hidden: groups === undefined });
    use.input.onchange = () => (list.hidden = !use.input.checked);
    return { row: h("div", { className: "cells" }, use.row, list), app, use: use.input, list };
  });
  const others = rows<[string, string[]]>("", "Another app", [], () => {
    const app = h("input", { required: true, placeholder: "App ID", ariaLabel: "App ID", autocapitalize: "off", spellcheck: false });
    const groups = h("input", { placeholder: "Groups, with commas", ariaLabel: "Groups", autocapitalize: "off", spellcheck: false });
    const note = h("small", { role: "status" });
    app.oninput = () => {
      const id = app.value.trim();
      note.textContent = !id ? "Its ID, not its name" : apps.some((one) => one.id === id) ? "An app of this server" : `This is ${foreign}`;
    };
    app.dispatchEvent(new Event("input"));
    return { cells: [h("span", { className: "typed" }, app, note), groups], read: () => [app.value.trim(), words(groups.value)] };
  });

  const attributes = rows<[string, string]>("Attributes", "Add an attribute", Object.entries(account.attributes ?? {}), (value) => {
    const key = h("input", { required: true, value: value?.[0] ?? "", placeholder: "Name", ariaLabel: "Name", autocapitalize: "off", spellcheck: false });
    const text = h("input", { value: value?.[1] ?? "", placeholder: "Value", ariaLabel: "Value", autocapitalize: "off", spellcheck: false });
    return { cells: [key, text], read: () => [key.value.trim(), text.value] };
  });
  const from = field("Calls from", { value: account.from?.join(", ") ?? "", required: true, autocapitalize: "off" },
    "Addresses and networks, with commas. If it can't be said, write anywhere: then a stolen key or secret works from anywhere too.");
  // 400 days, as the server has it. A later end that was signed before stays as it is.
  const latest = new Date(Date.now() + 400 * 86_400_000).toISOString().slice(0, 10);
  const secrets = rows<Schemas["Secret"]>("Secrets", "Add a secret", account.secrets ?? [], (value) => {
    const hash = h("input", { required: true, value: value?.hash ?? "", placeholder: "Hash", ariaLabel: "Hash", pattern: "[0-9a-f]{64}",
      title: "What `symbolon keygen secret` prints", autocapitalize: "off", spellcheck: false });
    const day = value?.expires.slice(0, 10) ?? "";
    const end = h("input", { type: "date", required: true, value: day, max: day > latest ? day : latest, ariaLabel: "Last day" });
    // One from before that names none works at all of them.
    const works = [...new Set([...servers, ...(value?.servers ?? [])])].sort()
      .map((server) => ({ server, ...tick(h("code", {}, server), value ? (value.servers?.includes(server) ?? true) : servers.length === 1) }));
    // An end that wasn't touched keeps its time.
    return { cells: [hash, end], ...(!lacking && { below: h("fieldset", { className: "works" }, h("legend", {}, "Works at"), ...works.map(({ row }) => row)) }), read: () => ({
      hash: hash.value, expires: value && end.value === day ? value.expires : `${end.value}T00:00:00Z`,
      servers: lacking ? (value?.servers ?? []) : works.filter(({ input }) => input.checked).map(({ server }) => server),
    }) };
  });

  const keys = rows<string>("Keys", "Add a key", account.keys ?? [], (value) => {
    const key = h("input", { required: true, value: value ?? "", placeholder: "Public key", ariaLabel: "Public key", pattern: "\\s*\\{.*\\}\\s*",
      title: "What `symbolon keygen app` prints between the quotes", autocapitalize: "off", spellcheck: false });
    return { cells: [key], read: () => key.value.trim() };
  });
  // It has one or the other. What's hidden is disabled too, or its empty fields would keep the form from being sent.
  const bySecret = tick("It can't use a key", account.secrets !== undefined || (lackingKeys !== undefined && !account.keys),
    "Then it has secrets. Whoever sees one can be the machine, and its tokens work for whoever steals them.");
  const choose = () => {
    for (const [set, shown] of [[secrets.set, bySecret.input.checked], [keys.set, !bySecret.input.checked]] as const) set.hidden = set.disabled = !shown;
  };
  bySecret.input.onchange = choose;
  choose();
  /** Gives what a machine proves itself with. Secrets are said to be a choice once every server can read that, and stay so. */
  const proves = () => bySecret.input.checked ? { secrets: secrets.read(), ...((!lackingKeys || account.legacy_without_dpop) && { legacy_without_dpop: true }) } : { keys: keys.read() };

  const read = (): Record => ({
    id: id.input.value.trim(),
    username: username.input.value.trim(),
    name: name.input.value.trim(),
    ...(account.machine ? { machine: true, from: words(from.input.value), ...proves() } : { email: email.input.value.trim(), admin: admin.input.checked }),
    apps: pairs("The app", [...allowed.filter(({ use }) => use.checked).map(({ app, list }): [string, string[]] => [app, words(list.value)]), ...others.read()]),
    attributes: pairs("The attribute", attributes.read()),
  });
  return {
    read,
    fields: [name.row, username.row, ...(account.machine ? [] : [email.row]), id.row, ...(account.machine ? [lacking
      ? h("p", { className: "note" }, `Where it calls from, and where its secrets work, can be said once these servers are upgraded: ${lacking.join(", ")}.`)
      : from.row, lackingKeys
      ? h("p", { className: "note" }, `It can have keys in place of secrets once these servers are upgraded: ${lackingKeys.join(", ")}.`)
      : bySecret.row, keys.set, secrets.set] : [admin.row]),
      h("fieldset", {}, h("legend", {}, "Apps"), ...allowed.map(({ row }) => row), others.set), attributes.set],
  };
}
