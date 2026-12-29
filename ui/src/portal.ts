import { api, limited, ok as result, Refused, type Schemas } from "./api";
import { accountForm, appLabel, type Around, type Record as Account } from "./editor";
import { showHistory } from "./history";
import { ask, button, fill, h, join, leave, run, say, showCard, showSections } from "./page";
import { createPasskey, passkeyButton, usePasskey, type Answered } from "./passkey";
import { avatar, signIn, signOut } from "./signin";

type Session = Schemas["Session"];

/** How often this page has left the portal for its sign-in page. */
let left = 0;

/** Leaves the portal if it's open and idle, which nothing else may have noticed yet. */
let notice = () => {};

/** Waits for what the portal began. Once the portal has been left, or is idle, that never ends, so nothing goes on from it. */
function here<T>(begun: Promise<T>) {
  const before = left;
  return begun.finally(() => {
    notice();
    return before === left || new Promise(() => {});
  });
}

/** Returns a call's answer while the portal is there, or throws what went wrong. An answered call is use from when it began, unless the page called by itself. Every tab is one session, so they share when that was. */
function ok<T>(call: Parameters<typeof result<T>>[0], use = true) {
  const began = Date.now();
  return here(result(call).then((answer) => {
    const last = Number(localStorage["used"]); // another tab's may be later, but not later than now
    if (use) localStorage["used"] = String(last > began && last <= Date.now() ? last : began);
    return answer;
  }));
}

/** Fetches the prompt for a passkey that confirms exactly this action and target. */
const confirmation = (action: Schemas["Confirmation"]["action"], target = "") =>
  ok(api.POST("/api/confirm/ask", { body: { action, target } }));

const times = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

/** Shows a time in the person's own zone and language. */
const time = (at: number) => h("time", { dateTime: new Date(at).toISOString() }, times.format(at));

/** Shows from when until when. */
const range = (from: number, to: number) => {
  const text = times.formatRange(from, to);
  return h("time", { dateTime: `${new Date(from).toISOString()}/${new Date(to).toISOString()}` }, text);
};

/** Shows a count with its noun. */
const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? "" : "s"}`;

/** How often the open portal asks how the servers are, and whether anything changed. */
const interval = 5_000;

const states: Record<Schemas["Peer"]["state"], [state: string, detail: string]> = {
  checking: ["Checking", "Not tried yet"],
  unreachable: ["Unreachable", "It gets every change once it answers"],
  outdated: ["Outdated", "Upgrade it: it's too old for what the servers share"],
  unclear: ["Unclear", "Upgrade this server to see how it is"],
  behind: ["Behind", "A change is on its way"],
  waits: ["Waiting", "It needs the list of all accounts approved"],
  "in-step": ["In step", "It has every change"],
};

/** Shows one server. */
function server({ name, self, portal, state, checked }: Schemas["Peer"]) {
  const [label, detail] = self && state === "in-step" ? ["This one", "You're here"] : states[state];
  return h("li", { className: "row" },
    h("span", { className: "who" }, h("strong", {}, name, h("em", { className: ["unreachable", "outdated", "waits"].includes(state) ? "tag danger" : "tag" }, label)),
      h("small", {}, detail, ...(checked ? [" · checked ", time(checked)] : []))),
    portal !== undefined && !self && h("a", { className: "quiet", href: portal }, "Open"));
}

/** Makes a card that shows how every server is, or nothing if there's one, and what updates it. */
function servers() {
  const card = h("section", { className: "card", hidden: true });
  /** Shows an answer, or that there was none. */
  const update = (data?: Schemas["Status"]) => {
    if (data) {
      card.hidden = !data.servers.length;
      card.replaceChildren(h("header", {}, h("h2", {}, "Servers")), h("ul", {}, ...data.servers.map(server)));
    } else {
      for (const tag of card.querySelectorAll(".tag")) tag.replaceWith(h("em", { className: "tag danger" }, "Unknown"));
    }
  };
  return { card, update };
}

/** The portal's own sign-in page, in place of the portal if that was open. */
function signInPage(lead = "Passkeys, sessions and profile") {
  watching?.abort();
  left++;
  for (const dialog of document.querySelectorAll("dialog")) dialog.close();
  document.body.classList.remove("waiting"); // for what never ends now
  const use = passkeyButton("Use your passkey", "primary", () => result(api.POST("/api/sign-in/ask", limited())), async (answered) => {
    await signIn(answered);
    await portalPage();
  });
  use.autofocus = true;
  return showCard("Your account", "", h("p", { className: "lead" }, lead), use,
    h("a", { className: "quiet", href: "/line" }, "Use a signed line"));
}

/** After how long without use the page signs out. The server does the same by itself. */
const idle = 15 * 60_000;

let watching: AbortController | undefined;

/** Polls the server while the portal is open, and signs out once it's idle, or once the server says it has. Returns what aborts then, which may be at once. */
function watch({ me, version }: Schemas["Portal"], update: (data?: Schemas["Status"]) => void) {
  const { signal } = (watching = new AbortController());
  /** Takes the portal off the page before asking the server anything, which may not answer. */
  const leaveIdle = async (signedIn: boolean) => {
    await signInPage("You were signed out, since nothing happened here for a while.");
    if (signedIn) await signOut(me).catch(() => {}); // the server does the same by itself
  };
  notice = () => {
    if (!signal.aborted && !(Date.now() - Number(localStorage["used"]) < idle)) void leaveIdle(true); // also if that's gone
  };
  const check = async () => {
    notice();
    if (signal.aborted) return;
    const { data, response } = await here(api.GET("/api/status", { signal }));
    if (signal.aborted) return;
    if (response.status === 401) return leaveIdle(false);
    update(data);
    if (data && data.version !== version && !document.querySelector("dialog") && !document.body.classList.contains("waiting")) await portalPage(signal);
  };
  const run = () => void check().catch(() => signal.aborted || update());
  const timer = setInterval(run, interval);
  signal.addEventListener("abort", () => clearInterval(timer));
  document.addEventListener("visibilitychange", run, { signal }); // timers sleep with the device
  run(); // last, since it may abort
  return signal;
}

/** The accounts and devices whose lists are unfolded, which drawing the page again mustn't fold. */
const unfolded = new Set<string>();

/** The portal as one arrives there, which may be from the page of a server that has just joined this device. Beta. */
export async function arrivePage() {
  const back = new URLSearchParams(location.hash.slice(1));
  const answer = back.get("device");
  if (answer === null) return portalPage();
  history.replaceState(null, "", location.pathname);
  const { error } = await api.POST("/api/devices/joined", { body: { answer, value: back.get("value") ?? "" } });
  if (!error) await join(); // meanwhile the other server says so too
  await portalPage();
  say(error ? (error.detail ?? "Nothing was joined. Start again.") : "Joined. If its sign-ins are still on their own, the other server hasn't confirmed it yet. Reload the page to look again.", Boolean(error));
}

/** The portal, or its sign-in page. If nobody asked for it, reload is the signal of the watch that did. */
export async function portalPage(reload?: AbortSignal) {
  const { portal } = await ok(api.GET("/api/portal", reload ? { params: { query: { alone: true } } } : {}), !reload);
  if (reload?.aborted) return;
  if (!portal) return signInPage();
  watching?.abort();
  const { me, people, changes } = portal;
  const { card, update } = servers();
  const waits = h("p", { className: "warning", hidden: true }, "This server waits until the list of all accounts is approved, with ", h("code", {}, "symbolon approve --baseline"),
    ". Until then, only blocking and removing passkeys work here.");
  const signal = watch(portal, (data) => {
    if (data) waits.hidden = !data.waits;
    update(data);
  });
  if (signal.aborted) return;
  const out = button("Sign out", "quiet", async () => {
    await here(signOut(me));
    await signInPage();
  });
  await showSections("Your account", out,
    h("section", { className: "card profile" }, avatar(me.name),
      h("div", {}, h("h1", {}, me.name), h("p", {}, me.email), h("p", {}, h("small", {}, me.username)))),
    ...(people ? [waits] : []),
    ...(changes.length ? [pending(changes, people)] : []),
    passkeys(portal.passkeys, changes.some(({ account, passkey }) => passkey !== undefined && (!people || people.some(({ id, self }) => self && id === account)))),
    signIns(portal.sessions, portal.joinable),
    past(people),
    card,
    ...(people ? [section("Accounts", people.map((one) => person(one, changes, portal)),
      button("Add an account", "primary small", () => edit(undefined, portal)))] : []));
}

/** Offers what happened to one's own account, and to everyone's for an admin. */
function past(people?: Schemas["Person"][]) {
  const made = section("History", [], button("Show yours", "quiet small", () => showHistory("Your history", {}, known(people))));
  made.lastElementChild?.replaceWith(h("p", { className: "note" }, "Every sign-in, app and change here, with where it came from."));
  if (people) made.append(button("Show everyone's", "quiet small", () => showHistory("Everyone's history", { all: true }, known(people))));
  return made;
}

/** Names people by their IDs. */
const known = (people: Schemas["Person"][] = []) => new Map(people.map(({ id, name }) => [id, name]));

/** Counts down in minutes and seconds, and stops once it's off the page. */
function countdown(left: number) {
  const end = performance.now() + left; // the server's clock may differ from this one's
  const text = h("time");
  const tick = () => {
    const seconds = Math.max(0, Math.round((end - performance.now()) / 1000));
    text.textContent = `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
  };
  tick();
  const timer = setInterval(() => (text.isConnected ? tick() : clearInterval(timer)), 1000);
  return text;
}

/** Names what a change would do. */
const deeds: Record<Schemas["Change"]["purpose"], string> = {
  "set-account": "Change", "remove-account": "Remove", unblock: "Unblock", "add-passkey": "New passkey for", "start-over": "Start over for",
};

const labels: Record<string, string> = { name: "name", username: "username", email: "email", admin: "admin", apps: "apps", attributes: "attributes", from: "where it calls from", keys: "keys", secrets: "secrets", legacy_without_dpop: "that it uses no key" };

/** Names the fields that a change touches. The approver sees what they'd be. */
function touched({ record }: Schemas["Change"], old?: Account) {
  const text = (value: unknown) => JSON.stringify(value ?? null, (_, inner: unknown) =>
    inner && typeof inner === "object" && !Array.isArray(inner) ? Object.fromEntries(Object.entries(inner).sort()) : inner);
  return Object.keys(labels).filter((key) => text(record?.[key as keyof Account] || null) !== text(old?.[key as keyof Account] || null)).map((key) => labels[key]).join(", ");
}

/** Lists what waits for approval. */
function pending(changes: Schemas["Change"][], people?: Schemas["Person"][]) {
  const rows = changes.map((one) => {
    const old = people?.find(({ id }) => id === one.account)?.record;
    const deed = one.purpose === "set-account" && !old ? "Add" : deeds[one.purpose];
    const detail = one.passkey ?? (one.record && old && touched(one, old));
    return h("li", {}, h("div", { className: "row" },
      h("span", { className: "who" }, h("strong", {}, people ? `${deed} ${one.name}` : `New passkey ${one.passkey ?? ""}`),
        h("small", {}, people && detail ? `${detail} · ` : "", countdown(one.left), " left")),
      button("Cancel", "quiet danger", async () => {
        await ok(api.POST("/api/changes/cancel", { body: { change: one.id } }));
        await portalPage();
      })),
      people && byHand(async () => (await ok(api.POST("/api/changes/request", { body: { change: one.id } }))).text));
  });
  const made = section("Waiting for approval", rows);
  made.firstElementChild?.after(h("p", { className: "note" }, ...(people
    ? ["Nothing has changed yet. Run ", h("code", {}, "symbolon approve"), " where the line key is."]
    : ["It works once an admin has approved it. Ask them now."])));
  return made;
}

/** Offers the way for when `symbolon approve` can't reach this server. */
const byHand = (request: () => Promise<string>) =>
  h("details", {}, h("summary", {}, "Can't reach this server from there?"),
    h("p", { className: "note" }, "Copy the request to a file there, run ", h("code", {}, "symbolon approve --request FILE"), ", and paste the line it prints under ",
      h("a", { href: "/line" }, "signed lines"), "."),
    button("Copy the request", "quiet small", async () => {
      await navigator.clipboard.writeText(await request());
      say("Copied the request.");
    }));

/** Makes a section with a list. */
const section = (title: string, rows: Node[], corner?: Node) =>
  h("section", { className: "card" }, h("header", {}, h("h2", {}, title), corner), h("ul", {}, ...rows));

/** Lists one's own passkeys. */
function passkeys(list: Schemas["Passkey"][], waits: boolean) {
  const rows = list.map((passkey) => h("li", { className: "row" },
    h("span", { className: "who" }, h("strong", {}, passkey.name),
      h("small", {}, "Added ", time(passkey.created), ...(passkey.used ? [" · used here ", time(passkey.used)] : []))),
    button("Rename", "quiet", () => rename(passkey)),
    list.length > 2 && button("Remove", "quiet danger", () => remove(passkey))));
  const made = section("Passkeys", rows, waits ? undefined : button("Add a passkey", "primary small", add));
  if (list.length < 2 && !waits) {
    made.firstElementChild?.after(h("p", { className: "warning" }, "Add a second passkey, so that losing one device doesn't lock you out."));
  }
  return made;
}

/** Lists where one is signed in. */
function signIns(sessions: Session[], joinable: string[] = []) {
  const made = section("Devices", devices(sessions, endSession, endDevice));
  made.firstElementChild?.after(h("p", { className: "note" },
    "A device is one browser at one site, so the portal and the sign-in page each count. Cleared cookies, a private window or another browser profile make a new one."));
  if (joinable.length) {
    made.append(h("p", { className: "note" }, h("em", { className: "tag" }, "Beta"), " Show this browser's sign-ins on a server as this device's, too. You must be signed in there."),
      h("div", { className: "joinable" }, ...joinable.map((name) => button(`Join ${name}`, "quiet small", () => joinDevice(name)))));
  }
  return made;
}

/** Joins this device with the one that this browser is at a server, confirmed with a passkey here and there. */
async function joinDevice(server: string) {
  const prompt = await confirmation("join-device", server);
  const proof = await ask({ title: "Join this device?", text: `Goes to ${server}, where your passkey says yes again, and comes back. That must take less than a minute.`, accept: "Join" }, () => usePasskey(prompt));
  if (proof) await leave((await ok(api.POST("/api/devices/join", { body: { server, ...proof } }))).next);
}

/** Shows what's one browser at several sites as one device, with what it is at each. What another server says of itself is marked so. */
function devices(...given: Parameters<typeof places>) {
  const all = new Map<string, ReturnType<typeof places>>();
  for (const place of places(...given)) {
    const key = place.last.device?.one ?? place.key;
    all.set(key, [...(all.get(key) ?? []), place]);
  }
  return [...all.values()].map((same) => {
    const [{ row, last }] = same as [(typeof same)[0]];
    if (same.length === 1) return row;
    const name = same.find(({ last }) => last.device?.name !== undefined)?.last.device?.name;
    return h("li", {}, h("strong", {}, name ?? last.agent, h("em", { className: "tag" }, `One device at ${same.length} places`), h("em", { className: "tag" }, "Beta")),
      h("ul", { className: "places" }, ...same.map(({ row, last }) => {
        if (last.device?.said) row.querySelector(".who")?.append(h("small", {}, `Only ${last.where} says that it's this device`));
        return row;
      })));
  });
}

/** Shows sessions by device at one site. One without stays on its own, however alike two look. An admin sees the IDs of someone else's apps, and gives this server's. */
function places(sessions: Session[], end: (one: Session) => Promise<void>, endAll: (one: Session) => Promise<void>, apps?: Schemas["AppName"][]) {
  const groups = new Map<string, [Session, ...Session[]]>();
  for (const one of sessions) {
    const key = `${one.where} ${one.device?.id ?? one.id}`; // another server can give its own the ID of one elsewhere
    const group = groups.get(key);
    if (group) group.push(one);
    else groups.set(key, [one]);
  }
  return [...groups].map(([key, all]) => {
    const [last] = all; // they come newest first
    const { device } = last;
    const passkeys = [...new Set(all.map(({ passkey }) => passkey))].filter(Boolean);
    const more = all.length > 1 && unfolding(key, count(all.length, "sign-in"), all.map((one) => session(one, () => end(one), apps)));
    const row = h("li", {},
      h("div", { className: "row" },
        h("span", { className: "who" },
          h("strong", {}, device?.name ?? last.agent, all.some(({ current }) => current) && h("em", { className: "tag" }, "This device"),
            device?.new && h("em", { className: "tag" }, "New")),
          h("small", {}, device?.name !== undefined && `${last.agent} · `, last.where, last.address !== undefined && ` · from ${last.address}`),
          h("small", {}, ...(device ? ["First seen ", time(device.since), " · last used ", time(Math.max(...all.map(({ used }) => used)))] : [range(last.created, last.used)]),
            passkeys.length > 0 && ` · ${passkeys.length > 1 ? "passkeys" : "passkey"} ${passkeys.join(", ")}`),
          !more && opened(last, apps)),
        device?.here && button("Rename", "quiet", () => renameDevice(device, last)),
        button("End", "quiet danger", () => (device ? endAll : end)(last))),
      more);
    return { key, last, row };
  });
}

/** Names the apps that a session opened. */
const opened = ({ apps: ids }: Session, apps?: Schemas["AppName"][]) =>
  ids.length > 0 && h("small", {}, ...(apps ? ids.flatMap((id, i) => [i > 0 && ", ", appLabel(id, apps)]) : [ids.join(", ")]));

/** Shows one of a device's sessions, with a button that ends it alone. */
const session = (one: Session, end: () => Promise<void>, apps?: Schemas["AppName"][]) =>
  h("li", { className: "row" },
    h("span", { className: "who" },
      h("span", {}, range(one.created, one.used), one.current && h("em", { className: "tag" }, "This session")),
      h("small", {}, one.agent, one.address !== undefined && ` · from ${one.address}`, one.passkey && ` · passkey ${one.passkey}`),
      opened(one, apps)),
    button("End", "quiet danger", end));

/** Makes a list that unfolds, and stays so when the page is drawn again. */
function unfolding(key: string, label: string, rows: Node[]) {
  const made = h("details", { open: unfolded.has(key) }, h("summary", {}, label), h("ul", {}, ...rows));
  made.ontoggle = () => unfolded[made.open ? "add" : "delete"](key);
  return made;
}

/** Shows someone an admin looks after. */
function person(one: Schemas["Person"], changes: Schemas["Change"][], portal: Around) {
  const waits = changes.some(({ account }) => account === one.id); // only one change of an account can wait
  const theirs = devices(one.sessions, (which) => endTheirs(one, which), (which) => endTheirs(one, which, which.device), portal.apps);
  const sessions = theirs.length > 0 && unfolding(one.id, count(theirs.length, "device"), theirs);
  return h("li", {},
    h("div", { className: "row" }, avatar(one.name),
      h("span", { className: "who" },
        h("strong", {}, one.name, one.machine && h("em", { className: "tag" }, "Machine"),
          one.blocked && h("em", { className: "tag danger" }, "Blocked"), one.clash && h("em", { className: "tag danger" }, "Name taken twice")),
        h("small", {}, one.machine ? one.email : `${one.email} · ${count(one.passkeys, "passkey")}`),
        ...[...(one.keys ?? []).map((key) => ({ kind: "Key ", ...key })), ...(one.secrets ?? []).map((secret) => ({ kind: "Secret ", ...secret }))]
          .map(({ kind, name, used }) => h("small", {}, kind, h("code", {}, name), ...(used ? [" · used here ", time(used)] : [" · never used here"])))),
      button("History", "quiet", () => showHistory(`${one.name}'s history`, { of: one.id }, new Map([[one.id, one.name]]))),
      !waits && button("Edit", "quiet", () => edit(one, portal)),
      !waits && one.blocked && button("Unblock", "quiet", () => suggest({ unblock: one.id })),
      !one.blocked && !one.self && button("Block", "quiet danger", () => block(one))),
    sessions);
}

/** Has a change wait for approval. */
async function suggest(body: Schemas["Suggestion"]) {
  await ok(api.POST("/api/changes/suggest", { body }));
  await showPending();
}

/** Shows what waits. */
async function showPending() {
  await portalPage();
  scrollTo({ top: 0 }); // it's up there
}

/** Edits an account, or a new one. */
async function edit(one: Schemas["Person"] | undefined, portal: Around) {
  if (one) return editor(`Edit ${one.name}`, one.record, one, portal);
  const machine = h("input", { type: "checkbox" });
  const go = await ask({ title: "Add an account", accept: "Continue", more: [h("label", { className: "tick" }, machine,
    h("span", {}, "It's a machine", h("small", {}, "It has keys or secrets, and no passkeys")))] }, async () => true);
  // Random, so that nobody gets the ID of someone who left.
  const id = [...crypto.getRandomValues(new Uint8Array(8))].map((byte) => byte.toString(16).padStart(2, "0")).join("");
  if (go) editor(machine.checked ? "New machine" : "New person", { id, username: "", name: "", ...(machine.checked && { machine: true }) }, undefined, portal);
}

/** Opens the form for an account. */
function editor(title: string, account: Account, one: Schemas["Person"] | undefined, portal: Around) {
  const { read, fields } = accountForm(account, !one, portal);
  /** Makes a button that closes the form and does something else. */
  const instead = (label: string, look: string, task: () => Promise<unknown>) =>
    h("button", { type: "button", className: look, onclick: () => {
      dialog.close();
      void run(task);
    } }, label);
  const dialog = fill(title, fields, "Save for approval", async () => ok(api.POST("/api/changes/suggest", { body: { account: read() } })), showPending,
    ...(one && !one.machine ? [instead("Passkey link", "quiet", () => invite(one))] : []),
    ...(one && !one.self ? [instead("Remove", "quiet danger", async () => {
      const sure = await ask({ title: `Remove ${one.name}?`, text: "Once approved, the account is gone with its passkeys and sessions, everywhere.", accept: "Remove" }, async () => true);
      if (sure) await suggest({ remove: one.id });
    })] : []));
}

/** Makes a link with which someone makes a passkey, confirmed with one's own. */
async function invite({ id, name }: Schemas["Person"]) {
  const prompt = await confirmation("invite", id);
  const replace = h("input", { type: "checkbox" });
  const proof = await ask({ title: `A passkey for ${name}`, text: "Makes a link that works once, for 30 minutes. The new passkey then waits for approval.", accept: "Make the link",
    more: [h("label", { className: "tick" }, replace, h("span", {}, "Start over", h("small", {}, "It replaces all their passkeys, and lifts a block")))] },
  () => usePasskey(prompt));
  if (!proof) return;
  const { link } = await ok(api.POST("/api/invites/new", { body: { ...proof, person: id, replace: replace.checked } }));
  await ask({ title: `A link for ${name}`, text: "Send it to them alone. Whoever opens it first makes the passkey.", accept: "Copy the link", cancel: "Close",
    more: [h("code", { className: "link" }, link)] }, () => navigator.clipboard.writeText(link));
}

// Each prompt is fetched before its dialog opens, so that the dialog's button goes straight to the browser.

/** Adds a passkey, confirmed with a present one. */
async function add() {
  const prompt = await confirmation("add-passkey");
  const text = "Confirm with a passkey you have, then create the new one.";
  const confirmed = await ask({ title: "Add a passkey", text, accept: "Continue", name: "" },
    async (name) => {
      const proof = await usePasskey(prompt);
      return { proof, name };
    });
  if (!confirmed) return;
  const { name } = confirmed;
  const creation = await ok(api.POST("/api/passkeys/begin", { body: { ...confirmed.proof, name } }));
  const made = await ask({ title: `Create ${name}`, text: "Choose a password manager, phone or security key that has none of your passkeys. One that does may replace yours.", accept: "Create" },
    () => createPasskey(creation));
  if (!made) return;
  await ok(api.POST("/api/passkeys/add", { body: { ...made, name, with: confirmed.proof.answer.id } }));
  await portalPage();
}

/** Renames a passkey, confirmed with any. */
async function rename({ id, name: old }: Schemas["Passkey"]) {
  const prompt = await confirmation("rename-passkey", id);
  const renamed = await ask({ title: "Rename passkey", accept: "Rename", name: old }, async (name) => ({ ...(await usePasskey(prompt)), name }));
  if (!renamed) return;
  await ok(api.POST("/api/passkeys/rename", { body: { passkey: id, ...renamed } }));
  await portalPage();
}

/** Removes a passkey, confirmed with any. */
async function remove({ id, name }: Schemas["Passkey"]) {
  const prompt = await confirmation("remove-passkey", id);
  const proof = await ask({ title: `Remove ${name}?`, text: "It stops working for good on every server, and every session it started ends.", accept: "Remove" },
    () => usePasskey(prompt));
  if (!proof) return;
  await ok(api.POST("/api/passkeys/remove", { body: { passkey: id, ...proof } }));
  await portalPage();
}

/** Changes what one calls a device, confirmed with a passkey. */
async function renameDevice({ id, name }: Schemas["Device"], { agent }: Session) {
  const prompt = await confirmation("rename-device", id);
  const renamed = await ask({ title: "Rename device", text: "Only you see this name.", accept: "Rename", name: name ?? agent }, async (to) => ({ ...(await usePasskey(prompt)), name: to }));
  if (!renamed) return;
  await ok(api.POST("/api/devices/rename", { body: { device: id, ...renamed } }));
  await portalPage();
}

/** Ends someone else's session, or all on a device, confirmed with a passkey. */
async function endTheirs({ name }: Schemas["Person"], theirs: Session, device?: Schemas["Device"]) {
  const prompt = device ? await confirmation("end-device", `${theirs.where} ${device.id}`) : await confirmation("end-session", `${theirs.where} ${theirs.id}`);
  const proof = await ask({ title: device ? `End all of ${name}'s sessions there?` : `End ${name}'s session?`, text: `${theirs.agent}, ${theirs.where}.`, accept: "End" },
    () => usePasskey(prompt));
  if (proof) await (device ? endDevice : endSession)(theirs, proof);
}

/** Ends a session. Someone else's needs proof. */
async function endSession({ id, where }: Session, proof?: Answered) {
  await ok(api.POST("/api/sessions/end", { body: { session: id, where, ...proof } }));
  await portalPage();
}

/** Ends every session on a session's device. Someone else's needs proof. */
async function endDevice({ device, where }: Session, proof?: Answered) {
  if (device) await ok(api.POST("/api/devices/end", { body: { device: device.id, where, ...proof } }));
  await portalPage();
}

/** Blocks someone, confirmed with a passkey. */
async function block({ id, name }: Schemas["Person"]) {
  const text = "Every session of theirs ends, and they can't sign in anywhere until unblocking them is approved.";
  const prompt = await confirmation("block", id);
  const proof = await ask({ title: `Block ${name}?`, text, accept: "Block" }, () => usePasskey(prompt));
  if (!proof) return;
  await ok(api.POST("/api/people/block", { body: { person: id, ...proof } }));
  await portalPage();
}

/** The page for signed lines. The server says what a line is for, once it has checked it. */
export async function linePage() {
  const use = button("Continue", "primary", async () => {
    const { done, invite } = await ok(api.POST("/api/lines/use", { body: { line: line.value } }));
    await join();
    if (invite !== undefined) await leave(`/join#${invite}`);
    say(done);
    line.value = "";
  });
  const line = h("textarea", {
    rows: 5, spellcheck: false, autocomplete: "off", autocapitalize: "off", autofocus: true, enterKeyHint: "go",
    onkeydown: (event) => {
      if (event.key !== "Enter") return;
      event.preventDefault(); // a line has no line breaks
      use.click();
    },
  });
  await showCard("Use a signed line", "", h("p", { className: "lead" }, "Paste the line an admin gave you. It works for up to 30 minutes."),
    h("form", { onsubmit: (event) => event.preventDefault() }, h("label", {}, "Signed line", line), use),
    h("a", { className: "quiet", href: "/" }, "Back"));
}

/** The page that a link opens, where someone makes a passkey and waits for its approval. */
export async function joinPage() {
  const invite = location.hash.slice(1);
  const look = () => ok(api.POST("/api/invites/look", { body: { invite } }), false);
  /** Shows how far it has got, and asks again while it waits. */
  const show = async ({ name, state, left, request }: Schemas["InviteState"]): Promise<void> => {
    if (state === "open") {
      const creation = await ok(api.POST("/api/invites/begin", { body: { invite } }), false);
      const make = button("Create your passkey", "primary", async () => {
        const made = await ask({ title: "Create your passkey", text: "Name it after where you keep it. A password manager or key that has one of your passkeys may replace it.", accept: "Create", name: "" },
          async (label) => ({ ...(await createPasskey(creation)), name: label }));
        if (!made) return;
        await ok(api.POST("/api/invites/add", { body: { invite, ...made } }));
        await show(await look());
      });
      make.autofocus = true;
      return showCard(`Hello, ${name}`, "", h("p", { className: "lead" }, "A passkey is how you sign in."), make);
    }
    if (state === "waiting") {
      await showCard("Tell your admin now", "", h("p", { className: "lead" }, "Your passkey works once they approve it. Keep this page open."),
        h("p", {}, countdown(left), " left"), request !== undefined && byHand(async () => (await look()).request ?? request));
      let now = await look();
      while (now.state === "waiting") {
        await new Promise((done) => setTimeout(done, 3000));
        now = await look().catch((error: unknown) => {
          if (error instanceof Refused) throw error;
          return now; // the network may come back
        });
      }
      return show(now);
    }
    if (state === "refused") throw new Refused("Your passkey wasn't approved. Ask an admin for a new link.");
    await join();
    const go = h("a", { className: "primary", href: "/" }, "Go to your account");
    return showCard("Your passkey works", "joined", h("p", { className: "lead" }, `Welcome, ${name}.`), go);
  };
  await show(await look());
}
