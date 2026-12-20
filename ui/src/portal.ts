import { api, ok, type Schemas } from "./api";
import { ask, button, h, join, leave, say, showCard, showSections } from "./page";
import { createPasskey, usePasskey } from "./passkey";
import { avatar, signIn, signOut } from "./signin";

type Session = Schemas["Session"];

/** Has the person use a passkey for exactly this action and target. */
const confirm = async (action: Schemas["Confirmation"]["action"], target = "") =>
  usePasskey(await ok(api.POST("/api/confirm/ask", { body: { action, target } })));

const times = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

/** Shows a time in the person's own zone and language. */
const time = (at: number) => h("time", { dateTime: new Date(at).toISOString() }, times.format(at));

/** Shows a count with its noun. */
const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? "" : "s"}`;

/** The portal, or its sign-in page. */
export async function portalPage() {
  const { portal } = await ok(api.GET("/api/portal"));
  if (!portal) {
    const use = button("Use your passkey", "primary", async () => {
      await signIn();
      await portalPage();
    });
    use.autofocus = true;
    return showCard("Your account", "", h("p", { className: "lead" }, "Passkeys, sessions and profile"), use,
      h("a", { className: "quiet", href: "/line" }, "Use a signed line"));
  }
  const { me, people } = portal;
  const out = button("Sign out", "quiet", async () => {
    await signOut(me);
    await portalPage();
  });
  return showSections("Your account", out,
    h("section", { className: "card profile" }, avatar(me.name),
      h("div", {}, h("h1", {}, me.name), h("p", {}, me.email), h("p", {}, h("small", {}, me.username)))),
    passkeys(portal.passkeys),
    section("Sessions", portal.sessions.map((one) => session(one, () => endSession(one)))),
    ...(people ? [section("Accounts", people.map(person))] : []));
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
      h("small", {}, `${one.where} · `, time(one.created)),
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
      h("ul", {}, ...one.sessions.map((theirs) => session(theirs, async () => endSession(theirs, await confirm("end-session", theirs.id)))))));

/** Copies an account as TOML, to edit and sign again. */
async function copy({ name, record }: Schemas["Person"]) {
  await navigator.clipboard.writeText(record);
  say(`Copied ${name}'s account.`);
}

/** Adds a passkey, confirmed with a present one. */
async function add() {
  const name = await ask({ title: "Add a passkey", text: "Confirm with a passkey you have, then create the new one.", accept: "Continue", name: "" });
  if (name === null) return;
  const prompt = await ok(api.POST("/api/passkeys/begin", { body: { ...(await confirm("add-passkey")), name } }));
  await ok(api.POST("/api/passkeys/add", { body: { ...(await createPasskey(prompt)), name } }));
  await portalPage();
}

/** Renames a passkey, confirmed with any. */
async function rename({ id, name: old }: Schemas["Passkey"]) {
  const name = await ask({ title: "Rename passkey", accept: "Rename", name: old });
  if (name === null) return;
  await ok(api.POST("/api/passkeys/rename", { body: { passkey: id, name, ...(await confirm("rename-passkey", id)) } }));
  await portalPage();
}

/** Removes a passkey, confirmed with any. */
async function remove({ id, name }: Schemas["Passkey"]) {
  const sure = await ask({ title: `Remove ${name}?`, text: "It stops working, and every session it started ends.", accept: "Remove" });
  if (sure === null) return;
  await ok(api.POST("/api/passkeys/remove", { body: { passkey: id, ...(await confirm("remove-passkey", id)) } }));
  await portalPage();
}

/** Ends a session. Someone else's needs proof. */
async function endSession({ id }: Session, proof?: Schemas["Answered"]) {
  await ok(api.POST("/api/sessions/end", { body: { session: id, ...proof } }));
  await portalPage();
}

/** Blocks someone, confirmed with a passkey. */
async function block({ id, name }: Schemas["Person"]) {
  const text = "Every session of theirs ends, and they can't sign in until a signed line unblocks them.";
  if ((await ask({ title: `Block ${name}?`, text, accept: "Block" })) === null) return;
  await ok(api.POST("/api/people/block", { body: { person: id, ...(await confirm("block", id)) } }));
  await portalPage();
}

/** The page for signed lines. */
export async function linePage() {
  const line = h("textarea", { rows: 5, spellcheck: false, autocomplete: "off", autocapitalize: "off" });
  const name = h("input", { maxLength: 60, autocomplete: "off", placeholder: "iPhone" });
  const use = button("Continue", "primary", async () => {
    const body = { line: line.value, name: name.value.trim() || "New passkey" };
    const { done, prompt } = await ok(api.POST("/api/lines/use", { body }));
    if (prompt) await ok(api.POST("/api/lines/add-passkey", { body: { ...body, ...(await createPasskey(prompt)) } }));
    await join();
    say(done);
    if (prompt) await leave("/");
    line.value = "";
  });
  await showCard("Use a signed line", "", h("p", { className: "lead" }, "Paste the line an admin gave you. It works once, and only for a few minutes."),
    h("form", { onsubmit: (event) => event.preventDefault() },
      h("label", {}, "Signed line", line), h("label", {}, "Name, if it adds a passkey", name), use),
    h("a", { className: "quiet", href: "/" }, "Back"));
}
