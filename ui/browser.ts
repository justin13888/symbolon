// Runs the pages in Chromium, from the first signed line to an app, against a real server.
// `node browser.ts FILE.jpg` also saves the picture in the README.
import { strict as assert } from "node:assert";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium, type Page } from "playwright";

const picture = process.argv[2];
const binary = join(import.meta.dirname, "../bin/symbolon");
const dir = mkdtempSync(join(tmpdir(), "symbolon-"));
const auth = "http://auth.demo.localhost:28080";
const account = "http://account.demo.localhost:28080";
const app = "http://notes.demo.localhost:28080/callback"; // the server answers 421, which is enough to see a code arrive

const symbolon = (...args: string[]) => execFileSync(binary, args, { stdio: ["ignore", "pipe", "ignore"] }).toString();
const file = (name: string, text: string) => {
  writeFileSync(join(dir, name), text, { mode: 0o600 });
  return join(dir, name);
};
const lineKey = file("line.key", symbolon("keygen", "hybrid"));
const accounts = [
  { file: "ada.toml", text: `id = "1"\nusername = "ada"\nname = "Ada Lovelace"\nemail = "ada@example.com"\nadmin = true\napps = { notes = [] }\n` },
  { file: "grace.toml", text: `id = "2"\nusername = "grace"\nname = "Grace Hopper"\nemail = "grace@example.com"\napps = { notes = [] }\n` },
];
const line = (...args: string[]) => symbolon("line", "--key", lineKey, "--portal", account, ...args);
const publicKey = (path: string) => symbolon("public", "--key", path).trim();
const syncKey = file("sync.key", symbolon("keygen", "hybrid"));
const replicaKey = file("replica.key", symbolon("keygen", "hybrid"));
const common = `
rp_id = "demo.localhost"
session = "12h"
signing_keys = ["${file("signing.pem", symbolon("keygen", "signing"))}"]
[brand]
name = "Example"
`;
const second = file("second.toml", `
issuer = "http://auth2.demo.localhost:28081"
database = "${join(dir, "second.db")}"
listen = "127.0.0.1:28081"
internal_listen = "127.0.0.1:28091"
${common}
[replica]
listen = "127.0.0.1:28443"
key = "${replicaKey}"
portal_key = "${publicKey(syncKey)}"
`);
const config = file("config.toml", `
issuer = "${auth}"
database = "${join(dir, "symbolon.db")}"
listen = "127.0.0.1:28080"
internal_listen = "127.0.0.1:28090"
${common}
[portal]
url = "${account}"
line_key = "${publicKey(lineKey)}"
[portal.replica]
issuer = "http://auth2.demo.localhost:28081"
address = "127.0.0.1:28443"
key = "${syncKey}"
replica_key = "${publicKey(replicaKey)}"
[[app]]
id = "notes"
name = "Notes"
secret_sha256 = "${"a1".repeat(32)}"
legacy_without_par = true
legacy_without_dpop = true
id_token_algorithm = "EdDSA"
redirect_uris = ["${app}"]
legacy_without_pkce = true
`);

const serve = (path: string) => spawn(binary, ["serve", "--config", path], { stdio: ["ignore", "ignore", "inherit"] });
const server = serve(config);
const replica = serve(second);
const browser = await chromium.launch();
try {
  for (let tries = 0; !(await fetch("http://127.0.0.1:28090/healthz").catch(() => null))?.ok; tries++) {
    assert(tries < 50, "the server didn't start");
    await new Promise((done) => setTimeout(done, 100));
  }
  const context = await browser.newContext({ viewport: { width: 760, height: 720 }, colorScheme: "dark", deviceScaleFactor: 2 });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  const problems: string[] = [];
  // A busy browser may skip the motion from one page to the next, and reports that as an error.
  page.on("pageerror", (error) => error.message.includes("ViewTransition opt-in disabled") || problems.push(error.message));
  // Safari offers its own passkeys only to a call made while the click or key press is still being handled.
  await page.addInitScript(() => {
    const { credentials } = navigator;
    const watch = <T extends unknown[], R>(method: string, call: (...args: T) => R) => (...args: T) => {
      if (!["click", "submit"].includes(window.event?.type ?? "")) console.error(`credentials.${method} outside a click`);
      return call(...args);
    };
    credentials.create = watch("create", credentials.create.bind(credentials));
    credentials.get = watch("get", credentials.get.bind(credentials));
  });
  page.on("console", (message) => message.type() === "error" && !message.location().url.startsWith(app) && problems.push(message.text()));
  const devices = await context.newCDPSession(page);
  await devices.send("WebAuthn.enable");
  /** Plugs in a device that can hold passkeys. */
  const plugIn = async () => (await devices.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", transport: "internal", hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
    },
  })).authenticatorId;
  let device = await plugIn();
  /** Adds a passkey on another device. Chromium asks every device, so the first is unplugged once it has confirmed. */
  const addPasskey = async (name: string) => {
    await page.click("text=Add a passkey");
    await page.fill("dialog input", name);
    devices.once("WebAuthn.credentialAsserted", async () => {
      await devices.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: device });
      device = await plugIn();
    });
    await page.press("dialog input", "Enter");
    await page.click("dialog >> button:text-is('Create')");
    await page.waitForSelector(`strong:text-is('${name}')`);
  };
  const request = `${auth}/authorize?${new URLSearchParams({ client_id: "notes", redirect_uri: app, response_type: "code", scope: "openid", state: "s" })}`;
  const arrived = () => page.waitForURL((url) => url.href.startsWith(app) && url.searchParams.has("code"));

  // The first accounts and passkey, from signed lines.
  await page.goto(`${account}/line`);
  for (const { file: name, text } of accounts) {
    await page.fill("textarea", line("set-account", file(name, text)));
    await page.click("text=Continue");
    await page.waitForSelector("text=Saved new account");
  }
  assert.equal(await page.locator("input").count(), 0, "it asks for more than a line");
  // The passkey is stored, but the page never hears of it.
  await page.route("**/api/lines/add-passkey", async (route) => {
    await route.fetch();
    await route.abort();
  }, { times: 1 });
  await page.fill("textarea", line("add-passkey", "ada@example.com"));
  await page.press("textarea", "Enter");
  await page.click("dialog >> button:text-is('Create')");
  await page.waitForSelector("text=Your passkey may work already");
  assert(problems.pop()?.includes("ERR_FAILED"));
  await page.click("text=Back");
  await page.waitForURL(`${account}/`);
  await devices.send("WebAuthn.setUserVerified", { authenticatorId: device, isUserVerified: false });
  await page.click("text=Use your passkey");
  await page.waitForSelector("text=No passkey was used");
  await devices.send("WebAuthn.setUserVerified", { authenticatorId: device, isUserVerified: true });
  await page.click("text=Use your passkey");
  await page.waitForSelector("text=Add a second passkey");
  await page.waitForSelector("strong:text-is('New passkey')");
  await page.fill("dialog input", "Laptop");
  await page.press("dialog input", "Enter");
  await page.waitForSelector("strong:text-is('Laptop')");

  // Another, which stays unnamed.
  await devices.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: device });
  device = await plugIn();
  await page.goto(`${account}/line`);
  await page.fill("textarea", line("add-passkey", "ada"));
  await page.click("text=Continue");
  await page.click("dialog >> button:text-is('Create')");
  await page.waitForSelector("text=Name your new passkey");
  await page.click("text=Not now");
  await page.reload();
  await page.waitForSelector("strong:text-is('New passkey')");
  assert.equal(await page.locator("dialog").count(), 0, "it asks for a name again");

  // More, and one less.
  await addPasskey("Phone");
  await page.click("li:has-text('Phone') >> text=Rename");
  await page.fill("dialog input", "iPhone");
  await page.press("dialog input", "Enter");
  await page.waitForSelector("strong:text-is('iPhone')");
  const portal = await shoot(page);

  await addPasskey("Tablet");
  await page.click("li:has-text('iPhone') >> text=Remove");
  await page.click("dialog button.primary");
  await page.waitForSelector("strong:text-is('iPhone')", { state: "detached" });

  // Keeping someone out.
  await page.click("li:has-text('Grace') >> text=Block");
  await page.click("dialog >> text=Cancel");
  await page.click("li:has-text('Grace') >> text=Block");
  await page.click("dialog button.primary");
  await page.waitForSelector("li:has-text('Grace') >> text=Blocked");

  // An app: not after all, then with a passkey, then with the account it left signed in.
  await page.goto(request);
  await page.click("text=Cancel");
  await page.waitForURL((url) => url.href.startsWith(app) && url.searchParams.get("error") === "access_denied" && url.searchParams.get("state") === "s");
  await page.goto(request);
  await page.click("text=Use your passkey");
  await page.waitForSelector("text=Continue as Ada Lovelace");
  const signIn = await shoot(page);
  await page.click("text=Continue to Notes");
  await arrived();
  await page.goto(request);
  await page.waitForSelector("text=Choose an account");
  await page.click("li >> text=Ada Lovelace");
  await arrived();
  await page.goto(`${auth}/login`);
  await page.waitForSelector("text=No app is waiting");

  // The second server, as it is now.
  await page.goto(account);
  await page.waitForSelector("li:has-text('auth2.demo.localhost') >> text=In step");
  replica.kill();
  await page.waitForSelector("li:has-text('auth2.demo.localhost') >> text=Unreachable", { timeout: 40_000 });

  // Left alone, the page signs out by its own clock, though the server's says it's early. The sign-in for apps stays.
  const idle = await context.newPage();
  await idle.clock.install();
  await idle.goto(account);
  await idle.waitForSelector("text=Sign out");
  await idle.clock.fastForward("14:00");
  await idle.waitForTimeout(500);
  assert(await idle.isVisible("text=Sign out"), "signed out too early");
  const ended = idle.waitForResponse(`${account}/api/sign-out`);
  await idle.clock.fastForward("01:10");
  await idle.waitForSelector("text=nothing happened here");
  assert((await ended).ok(), "the server wasn't told");
  await idle.goto(`${auth}/`);
  await idle.waitForSelector("text=Ada Lovelace");
  await idle.close();
  // The other page finds out from the server.
  await page.waitForSelector("text=nothing happened here", { timeout: 15_000 });
  problems.splice(0, problems.length, ...problems.filter((text) => !text.includes("401")));
  await page.click("text=Use your passkey");
  await page.waitForSelector("text=Sign out");

  // Leaving: the app's session from the portal, then the portal, then the sign-in page's own list.
  await page.goto(request);
  await page.goto(account);
  await page.click("li:has-text('Notes') >> text=End");
  await page.waitForSelector("li:has-text('Notes')", { state: "detached" });
  await page.click("text=Sign out");
  await page.waitForSelector("text=Use a signed line");
  await page.goto(request);
  await page.click("text=Use your passkey");
  await page.waitForSelector("text=Continue as Ada Lovelace");
  // One that wants a fresh passkey takes only the answer to its own prompt, which a reload doesn't lose.
  await page.goto(`${request}&prompt=login`);
  await page.click("text=Use your passkey");
  await page.waitForSelector("text=Continue as Ada Lovelace");
  await page.reload();
  await page.click("li >> text=Ada Lovelace");
  await arrived();
  await page.goto(`${auth}/`);
  await page.click("text=Sign out");
  await page.waitForSelector("text=Open an app to sign in");
  assert.deepEqual(problems, []);

  if (picture) {
    const image = (bytes: Buffer) => `<img src="data:image/png;base64,${bytes.toString("base64")}" width="760">`;
    const blank = await browser.newPage({ viewport: { width: 1520, height: 720 } });
    await blank.setContent(`<body style="margin:0;display:flex">${image(signIn)}${image(portal)}`);
    await blank.screenshot({ path: picture, type: "jpeg", quality: 85 });
  }
} finally {
  await browser.close();
  server.kill();
  replica.kill();
  rmSync(dir, { recursive: true });
}

/** Takes a picture once the page has come to rest. */
async function shoot(page: Page) {
  await page.mouse.move(0, 0);
  await page.waitForTimeout(1200);
  return page.screenshot();
}
