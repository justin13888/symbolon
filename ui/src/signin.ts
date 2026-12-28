import { api, ok, Refused, type Schemas } from "./api";
import { button, h, join, leave, showCard } from "./page";
import { ahead, usePasskey } from "./passkey";

type Account = Schemas["Account"];

/** Signs in with a passkey, and returns the new session. request is the app's that the prompt was for. */
export async function signIn(prompt: Schemas["Question"] | Promise<Schemas["Question"]>, request?: string): Promise<string> {
  const answer = await usePasskey(prompt);
  const { session } = await ok(api.POST("/api/sign-in", { body: { ...answer, ...(request && { request }) } }));
  await join();
  return session;
}

/** Signs a person out of this browser. */
export const signOut = ({ session }: Account) => ok(api.POST("/api/sign-out", { body: { session } }));

/** Shows a person's initial. */
export const avatar = (name: string) => h("span", { className: "avatar", ariaHidden: "true" }, [...name][0]?.toUpperCase() ?? "");

/** Shows who someone is. */
export const who = ({ name, email }: { name: string; email: string }) =>
  h("span", { className: "who" }, h("strong", {}, name), h("small", {}, email));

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
  /** Uses a passkey, then asks to go on as its owner. */
  const prompt = ahead(() => ok(api.POST("/api/requests/{id}/ask", path)));
  const usePasskeyThenShow = async () => show(await signIn(prompt(), id));

  /** Shows the request. used is the session a passkey just started, if any. */
  async function show(used?: string) {
    const { app, accounts } = await ok(api.GET("/api/requests/{id}", path));
    const to = h("p", { className: "lead" }, used ? "to " : "to continue to ", h("strong", {}, app));
    const another = button("Use another account", "quiet", usePasskeyThenShow);
    const chosen = accounts.find(({ session }) => session === used);
    if (used && !chosen) throw new Refused(`${app} asked for another account.`);
    if (chosen) {
      const go = button(`Continue to ${app}`, "primary", () => proceed(chosen));
      go.autofocus = true;
      await showCard(`Continue as ${chosen.name}`, "joined", to, h("p", { className: "chosen" }, avatar(chosen.name), who(chosen)), go, another, cancel);
    } else if (accounts.length) {
      const list = accounts.map((account) => h("li", {}, button("", "", () => proceed(account),
        avatar(account.name), who(account), h("span", { className: "arrow", ariaHidden: "true" }, "→"))));
      await showCard("Choose an account", "", to, h("ul", { className: "accounts" }, ...list), another, cancel);
    } else {
      const use = button("Use your passkey", "primary", usePasskeyThenShow);
      use.autofocus = true;
      await showCard("Sign in", "", to, use, cancel);
    }
  }
  await show();
}

/** The page that a portal sends people to, who say there that it's the same device. Beta. Whoever got a link to it is told to say no. */
export async function devicePage() {
  const sent = new URLSearchParams(location.hash.slice(1)); // it stays there, for a reload
  const body = { from: sent.get("from") ?? "", person: sent.get("person") ?? "", value: sent.get("value") ?? "" };
  const question = () => ok(api.POST("/api/device/ask", { body }));
  const { portal, account } = await question();
  const prompt = ahead(question);
  const yes = button("Yes, join them", "primary", async () => {
    const { next } = await ok(api.POST("/api/device", { body: { ...body, ...(await usePasskey(prompt())) } }));
    await join();
    await leave(next);
  });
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
