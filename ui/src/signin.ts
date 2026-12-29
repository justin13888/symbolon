import { api, limited, ok, Refused, type Schemas } from "./api";
import { button, h, join, leave, showCard } from "./page";
import { passkeyButton, type Answered } from "./passkey";

type Account = Schemas["Account"];

/** Signs in with a passkey's answer, and returns the new session. request is the app's that the prompt was for. */
export async function signIn(answered: Answered, request?: string): Promise<string> {
  const { session } = await ok(api.POST("/api/sign-in", { body: { ...answered, ...(request && { request }) } }));
  await join();
  return session;
}

/** Signs a person out of this browser. */
export const signOut = ({ session }: Account) => ok(api.POST("/api/sign-out", { body: { session }, ...limited() }));

/** Shows a person's initial. */
export const avatar = (name: string) => h("span", { className: "avatar", ariaHidden: "true" }, [...name][0]?.toUpperCase() ?? "");

/** Shows who someone is. */
export const who = ({ name, email }: { name: string; email: string }) =>
  h("span", { className: "who" }, h("strong", {}, name), h("small", {}, email));

/** What people call the claims that an app may learn, in the order they're shown: what's short first. One that isn't here is shown last, by its own name. */
const words: Record<string, string> = {
  name: "Name", email: "Email", preferred_username: "Username", username: "Username", sub: "ID", groups: "Groups", attributes: "Attributes", apps: "Your apps",
};

/** What shows as a blank, for use in a pattern: spaces, and what Unicode has no property for. */
const blank = String.raw`\s\u115f\u1160\u2800\u3164\uffa0\u{13441}\u{13442}\u{1d159}`;

/** All that may show nothing on its own, for the same use: blanks, and what takes no room. */
const unseen = String.raw`${blank}\p{Default_Ignorable_Code_Point}\p{Cc}\ufff9-\ufffc\u{13430}-\u{1343f}\u{16fe4}`;

/**
 * Two or more blanks, and all between them that takes no room. A single blank stays, since scripts have their own. So does what takes no room
 * elsewhere, which joins letters and emoji.
 */
const gaps = new RegExp(`[${blank}][${unseen}]*[${blank}]`, "gu");

/** Shows a value of a claim. A tag stands for one that may show nothing, since no text can look like a tag. */
const shown = (value: string) => new RegExp(`^[${unseen}]*$`, "u").test(value) ? h("em", { className: "tag" }, "Blank") : value.replace(gaps, " ");

/** Lists what an app is told about someone. Each value is an element of its own, and has no gap that fills a line, so that none passes for two. */
const list = (title: string, claims: Record<string, unknown>) => [h("p", {}, title), h("dl", {}, ...Object.keys({ ...words, ...claims }).flatMap((claim) => {
  const value = claims[claim];
  if (value === undefined || claim === "email_verified") return []; // which is always true, and says nothing about them
  const all = Array.isArray(value) ? value : value instanceof Object ? Object.entries(value).map((pair) => pair.join(": ")) : [value];
  return [h("dt", {}, words[claim] ?? claim), ...all.map((one) => h("dd", {}, shown(String(one))))];
}))];

/** Shows all that apps are told about someone who goes on to one. */
const learned = ({ app, stays }: Schemas["SignInRequest"], { learns, through }: Schemas["Choice"]) => {
  const when = stays ? ", now and when it changes" : ""; // for the others too, which ask about the app's renewed tokens
  return h("div", { className: "learned" },
    ...(learns ? list(`${app} learns${when}:`, learns) : [h("p", {}, `This account has no access to ${app}.`)]),
    ...(through ?? []).flatMap((other) => list(`Through ${app}, ${other.app} learns${when}:`, { ...other.learns })));
};

/** The page an app sends people to. */
export async function loginPage() {
  const id = new URLSearchParams(location.search).get("request") ?? "";
  if (!id) throw new Refused("No app is waiting. Open the app and sign in from there.");
  const path = { params: { path: { id } } };

  /** Goes on to the app as one of the accounts. */
  const proceed = async ({ session }: Account) => {
    const { next } = await ok(api.POST("/api/requests/{id}/continue", { ...path, body: { session } }));
    await join();
    await leave(next);
  };
  /** Goes back to the app without signing in. */
  const cancel = button("Cancel", "quiet", async () => {
    const { next } = await ok(api.POST("/api/requests/{id}/cancel", path));
    await leave(next);
  });

  /** Shows the request. used is the session a passkey just started, if any. */
  async function show(used?: string) {
    const request = await ok(api.GET("/api/requests/{id}", path));
    /** Makes a button that uses a passkey, then asks to go on as its owner. */
    const signInButton = (label: string, look: string) =>
      passkeyButton(label, look, () => ok(api.POST("/api/requests/{id}/ask", { ...path, ...limited() })), async (answered) => show(await signIn(answered, id)));
    const { app, accounts } = request;
    const to = h("p", { className: "lead" }, used ? "to " : "to continue to ", h("strong", {}, app));
    const chosen = accounts.find(({ session }) => session === used);
    if (used && !chosen) throw new Refused(`${app} asked for another account.`);
    if (chosen) {
      const go = button(`Continue to ${app}`, "primary", () => proceed(chosen));
      go.autofocus = true;
      await showCard(`Continue as ${chosen.name}`, "joined", to, h("p", { className: "chosen" }, avatar(chosen.name), who(chosen)),
        learned(request, chosen), go, signInButton("Use another account", "quiet"), cancel);
    } else if (accounts.length) {
      const rows = accounts.map((account) => h("li", {}, button("", "", () => proceed(account),
        avatar(account.name), who(account), h("span", { className: "arrow", ariaHidden: "true" }, "→")), learned(request, account)));
      await showCard("Choose an account", "", to, h("ul", { className: "accounts" }, ...rows), signInButton("Use another account", "quiet"), cancel);
    } else {
      const use = signInButton("Use your passkey", "primary");
      use.autofocus = true;
      await showCard("Sign in", "", to, use, h("small", {}, "You see who learns what before you continue."), cancel);
    }
  }
  await show();
}

/** The page that a portal sends people to, who say there that it's the same device. Beta. Whoever got a link to it is told to say no. */
export async function devicePage() {
  const sent = new URLSearchParams(location.hash.slice(1)); // it stays there, for a reload
  const body = { from: sent.get("from") ?? "", person: sent.get("person") ?? "", value: sent.get("value") ?? "" };
  const ask = () => ok(api.POST("/api/device/ask", { body, ...limited() }));
  const first = await ask();
  const { portal, account } = first;
  const yes = passkeyButton("Yes, join them", "primary", ask, async (answered) => {
    const { next } = await ok(api.POST("/api/device", { body: { ...body, ...answered } }));
    await join();
    await leave(next);
  }, first);
  await showCard("Is this one device?", "", h("p", { className: "lead" }, "Your portal at ", h("strong", {}, portal), " asks to show this browser's sign-ins here as those of the device you came from."),
    h("p", { className: "chosen" }, avatar(account.name), who(account)),
    h("p", {}, "Say yes only if you pressed “Join” there just now, in this browser. If someone sent you here, say no."), yes, h("a", { className: "quiet", href: "/" }, "No"));
}

/** The issuer's own page: who is signed in on this browser. */
export async function accountsPage() {
  const { accounts } = await ok(api.GET("/api/accounts"));
  if (!accounts.length) return showCard("Signed out", "", h("p", { className: "lead" }, "Open an app to sign in."));
  const rows = accounts.map((account) => h("li", { className: "row" }, avatar(account.name), who(account),
    button("Sign out", "quiet", async () => {
      await signOut(account);
      await accountsPage();
    })));
  return showCard("Signed in here", "", h("ul", { className: "accounts" }, ...rows));
}
