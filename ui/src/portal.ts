import { api, ok, Refused, type Schemas } from "./api";
import { ask, button, h, join, leave, run, say, showCard, showSections } from "./page";
import { ahead, createPasskey, usePasskey, type Answered } from "./passkey";
import { avatar, signIn, signOut } from "./signin";

type Session = Schemas["Session"];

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

/** How often the open portal asks how the replica is. */
const interval = 10_000;

/** Says how the replica is. */
function describe({ reachable, inStep, checked }: Schemas["Replica"]): [state: string, detail: string] {
  if (!checked) return ["Checking", "Not tried yet"];
  if (!reachable) return ["Unreachable", inStep ? "It had every change when it last answered" : "Changes wait until it answers"];
  return inStep ? ["In step", "It has every change"] : ["Behind", "A change is on its way"];
}

/** Makes a card that shows how the replica is, or nothing if there's none, and what updates it. */
function replica() {
  const card = h("section", { className: "card", hidden: true });
  /** Shows an answer, or that there was none. */
  const update = (data?: Schemas["Status"]) => {
    const now = data?.replica;
    if (data) card.hidden = !now;
    if (now) {
      const [state, detail] = describe(now);
      card.replaceChildren(h("header", {}, h("h2", {}, "Second server")), h("ul", {}, h("li", { className: "row" },
        h("span", { className: "who" }, h("strong", {}, now.name, h("em", { className: now.reachable ? "tag" : "tag danger" }, state)),
          h("small", {}, detail, ...(now.checked ? [" · checked ", time(now.checked)] : []))))));
    } else if (!data) {
      card.querySelector(".tag")?.replaceWith(h("em", { className: "tag danger" }, "Unknown"));
    }
  };
  return { card, update };
}

/** The portal's own sign-in page. */
function signInPage(lead: string) {
  const prompt = ahead(() => ok(api.POST("/api/sign-in/ask")));
  const use = button("Use your passkey", "primary", async () => {
    await signIn(prompt());
    await portalPage();
  });
  use.autofocus = true;
  return showCard("Your account", "", h("p", { className: "lead" }, lead), use,
    h("a", { className: "quiet", href: "/line" }, "Use a signed line"));
}

/** After how long without use the page signs out. The server does the same by itself. */
const idle = 15 * 60_000;

// Use is any call but the page's own polling. Every tab of the portal is one session, so they share when that was.
api.use({
  onResponse({ request, response }) {
    if (response.ok && !request.url.endsWith("/api/status")) localStorage["used"] = String(Date.now());
  },
});

let watching: AbortController | undefined;

/** Polls the server while the portal is open, and signs out once it's idle, or once the server says it has. */
function watch(me: Schemas["Account"], update: (data?: Schemas["Status"]) => void) {
  const { signal } = (watching = new AbortController());
  const leaveIdle = () => {
    watching?.abort();
    document.querySelector("dialog")?.close();
    return signInPage("You were signed out, since nothing happened here for a while.");
  };
  const check = async () => {
    // First, and without the server, which may not answer.
    if (!(Date.now() - Number(localStorage["used"]) < idle)) { // also if that's gone
      await leaveIdle();
      await signOut(me);
      return;
    }
    const { data, response } = await api.GET("/api/status", { signal });
    if (signal.aborted) return;
    if (response.status === 401) await leaveIdle();
    else update(data);
  };
  const run = () => void check().catch(() => signal.aborted || update());
  run();
  const timer = setInterval(run, interval);
  signal.addEventListener("abort", () => clearInterval(timer));
  document.addEventListener("visibilitychange", run, { signal }); // timers sleep with the device
}

/** The portal, or its sign-in page. */
export async function portalPage() {
  const { portal } = await ok(api.GET("/api/portal"));
  watching?.abort();
  if (!portal) return signInPage("Passkeys, sessions and profile");
  const { me, people } = portal;
  const { card, update } = replica();
  watch(me, update);
  const unnamed = portal.passkeys.find(({ id }) => id === sessionStorage["unnamed"]);
  delete sessionStorage["unnamed"]; // it's offered once
  const out = button("Sign out", "quiet", async () => {
    await signOut(me);
    await portalPage();
  });
  await showSections("Your account", out,
    h("section", { className: "card profile" }, avatar(me.name),
      h("div", {}, h("h1", {}, me.name), h("p", {}, me.email), h("p", {}, h("small", {}, me.username)))),
    passkeys(portal.passkeys),
    section("Sessions", portal.sessions.map((one) => session(one, () => endSession(one)))),
    card,
    ...(people ? [section("Accounts", people.map(person))] : []));
  if (unnamed) {
    void run(() => rename(unnamed, { title: "Name your new passkey", accept: "Save name", cancel: "Not now", name: "",
      text: `It works already, as “${unnamed.name}”. A name tells you later where you keep it. Your passkey confirms the change.` }));
  }
}

/** Makes a section with a list. */
const section = (title: string, rows: Node[], corner?: Node) =>
  h("section", { className: "card" }, h("header", {}, h("h2", {}, title), corner), h("ul", {}, ...rows));

/** Lists one's own passkeys. */
function passkeys(list: Schemas["Passkey"][]) {
  const rows = list.map((passkey) => h("li", { className: "row" },
    h("span", { className: "who" }, h("strong", {}, passkey.name),
      h("small", {}, "Added ", time(passkey.created), ...(passkey.used ? [" · used here ", time(passkey.used)] : []))),
    button("Rename", "quiet", () => rename(passkey)),
    list.length > 2 && button("Remove", "quiet danger", () => remove(passkey))));
  const made = section("Passkeys", rows, button("Add a passkey", "primary small", add));
  if (list.length < 2) {
    made.firstElementChild?.after(h("p", { className: "warning" }, "Add a second passkey, so that losing one device doesn't lock you out."));
  }
  return made;
}

/** Shows one session, with a button that ends it. */
const session = (one: Session, end: () => Promise<void>) =>
  h("li", { className: "row" },
    h("span", { className: "who" },
      h("strong", {}, one.agent, one.current && h("em", { className: "tag" }, "This session")),
      h("small", {}, `${one.where} · `, range(one.created, one.used), one.passkey && ` · passkey ${one.passkey}`),
      one.apps.length > 0 && h("small", {}, one.apps.join(", "))),
    button("End", "quiet danger", end));

/** Shows someone an admin looks after. */
const person = (one: Schemas["Person"]) =>
  h("li", {},
    h("div", { className: "row" }, avatar(one.name),
      h("span", { className: "who" },
        h("strong", {}, one.name, one.machine && h("em", { className: "tag" }, "Machine"),
          one.blocked && h("em", { className: "tag danger" }, "Blocked")),
        h("small", {}, one.machine ? one.email : `${one.email} · ${count(one.passkeys, "passkey")}`)),
      button("Copy", "quiet", () => copy(one)),
      !one.blocked && !one.self && button("Block", "quiet danger", () => block(one))),
    one.sessions.length > 0 && h("details", {}, h("summary", {}, count(one.sessions.length, "session")),
      h("ul", {}, ...one.sessions.map((theirs) => session(theirs, () => endTheirs(one, theirs))))));

/** Copies an account as TOML, to edit and sign again. */
async function copy({ name, record }: Schemas["Person"]) {
  await navigator.clipboard.writeText(record);
  say(`Copied ${name}'s account.`);
}

// Each prompt is fetched before its dialog opens, so that the dialog's button goes straight to the browser.

/** Adds a passkey, confirmed with a present one. */
async function add() {
  const prompt = await confirmation("add-passkey");
  const text = "Confirm with a passkey you have, then create the new one.";
  const confirmed = await ask({ title: "Add a passkey", text, accept: "Continue", name: "" },
    async (name) => ({ proof: await usePasskey(prompt), name }));
  if (!confirmed) return;
  const { name } = confirmed;
  const creation = await ok(api.POST("/api/passkeys/begin", { body: { ...confirmed.proof, name } }));
  const made = await ask({ title: `Create ${name}`, text: "Choose a password manager, phone or security key that has none of your passkeys. One that does may replace yours.", accept: "Create" },
    () => createPasskey(creation));
  if (!made) return;
  await ok(api.POST("/api/passkeys/add", { body: { ...made, name } }));
  await portalPage();
}

/** Renames a passkey, confirmed with any. */
async function rename({ id, name: old }: Schemas["Passkey"], question: Parameters<typeof ask>[0] = { title: "Rename passkey", accept: "Rename", name: old }) {
  const prompt = await confirmation("rename-passkey", id);
  const renamed = await ask(question,
    async (name) => ({ ...(await usePasskey(prompt)), name }));
  if (!renamed) return;
  await ok(api.POST("/api/passkeys/rename", { body: { passkey: id, ...renamed } }));
  await portalPage();
}

/** Removes a passkey, confirmed with any. */
async function remove({ id, name }: Schemas["Passkey"]) {
  const prompt = await confirmation("remove-passkey", id);
  const proof = await ask({ title: `Remove ${name}?`, text: "It stops working, and every session it started ends.", accept: "Remove" },
    () => usePasskey(prompt));
  if (!proof) return;
  await ok(api.POST("/api/passkeys/remove", { body: { passkey: id, ...proof } }));
  await portalPage();
}

/** Ends someone else's session, confirmed with a passkey. */
async function endTheirs({ name }: Schemas["Person"], theirs: Session) {
  const prompt = await confirmation("end-session", theirs.id);
  const proof = await ask({ title: `End ${name}'s session?`, text: `${theirs.agent}, ${theirs.where}.`, accept: "End" },
    () => usePasskey(prompt));
  if (proof) await endSession(theirs, proof);
}

/** Ends a session. Someone else's needs proof. */
async function endSession({ id }: Session, proof?: Answered) {
  await ok(api.POST("/api/sessions/end", { body: { session: id, ...proof } }));
  await portalPage();
}

/** Blocks someone, confirmed with a passkey. */
async function block({ id, name }: Schemas["Person"]) {
  const text = "Every session of theirs ends, and they can't sign in until a signed line unblocks them.";
  const prompt = await confirmation("block", id);
  const proof = await ask({ title: `Block ${name}?`, text, accept: "Block" }, () => usePasskey(prompt));
  if (!proof) return;
  await ok(api.POST("/api/people/block", { body: { person: id, ...proof } }));
  await portalPage();
}

/** The page for signed lines. The server says what a line is for, once it has checked it. */
export async function linePage() {
  const use = button("Continue", "primary", async () => {
    const body = { line: line.value };
    const { done, prompt } = await ok(api.POST("/api/lines/use", { body }));
    if (prompt) {
      const made = await ask({ title: "Create your passkey", text: "Choose where to keep it. A password manager or key that has one of your passkeys may replace it. The line works for a few minutes.", accept: "Create" },
        () => createPasskey(prompt));
      if (!made) return; // the line isn't used up until a passkey is stored
      // The portal offers to name it, if it's there. Set first, since the answer may get lost once it's stored.
      sessionStorage["unnamed"] = made.answer.id;
      await ok(api.POST("/api/lines/add-passkey", { body: { ...body, ...made } })).catch((error: unknown) => {
        if (error instanceof Refused) throw error;
        throw new Refused("The server didn't answer. Your passkey may work already: go back and try it before you use the line again.");
      });
    }
    await join();
    say(done);
    if (prompt) await leave("/");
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
  await showCard("Use a signed line", "", h("p", { className: "lead" }, "Paste the line an admin gave you. It works once, and only for a few minutes."),
    h("form", { onsubmit: (event) => event.preventDefault() }, h("label", {}, "Signed line", line), use),
    h("a", { className: "quiet", href: "/" }, "Back"));
}
