// Runs the pages in Chromium, from a recovery line to an app, against a real server.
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
const recoveryKey = file("recovery.key", symbolon("keygen", "hybrid"));
const people = file("people.toml", `
[[person]]
id = "1"
username = "ada"
name = "Ada Lovelace"
email = "ada@example.com"
admin = true
apps = { notes = [] }
[[person]]
id = "2"
username = "grace"
name = "Grace Hopper"
email = "grace@example.com"
apps = { notes = [] }
`);
const config = file("config.toml", `
issuer = "${auth}"
rp_id = "demo.localhost"
session = "12h"
database = "${join(dir, "symbolon.db")}"
people = "${people}"
signing_keys = ["${file("signing.pem", symbolon("keygen", "signing"))}"]
listen = "127.0.0.1:28080"
internal_listen = "127.0.0.1:28090"
[brand]
name = "Example"
[portal]
url = "${account}"
recovery_key = "${symbolon("public", "--key", recoveryKey).trim()}"
[[app]]
id = "notes"
name = "Notes"
secret = "${file("notes", "a secret of at least 32 characters")}"
redirect_uris = ["${app}"]
without_pkce = true
`);

const server = spawn(binary, ["serve", "--config", config], { stdio: ["ignore", "ignore", "inherit"] });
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
  page.on("pageerror", (error) => problems.push(error.message));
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
    await page.waitForSelector(`strong:text-is('${name}')`);
  };
  const request = `${auth}/authorize?${new URLSearchParams({ client_id: "notes", redirect_uri: app, response_type: "code", scope: "openid", state: "s" })}`;
  const arrived = () => page.waitForURL((url) => url.href.startsWith(app) && url.searchParams.has("code"));

  // A first passkey, from a recovery line.
  await page.goto(`${account}/recover`);
  await page.fill("textarea", symbolon("recover", "--key", recoveryKey, "--portal", account, "--email", "ada@example.com"));
  await page.fill("input", "Laptop");
  await page.press("input", "Enter");
  await page.waitForURL(`${account}/`);
  await devices.send("WebAuthn.setUserVerified", { authenticatorId: device, isUserVerified: false });
  await page.click("text=Use your passkey");
  await page.waitForSelector("text=No passkey was used");
  await devices.send("WebAuthn.setUserVerified", { authenticatorId: device, isUserVerified: true });
  await page.click("text=Use your passkey");
  await page.waitForSelector("text=Add a second passkey");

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

  // An app: with a passkey, then with the account it left signed in.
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

  // Leaving: the app's session from the portal, then the portal, then the sign-in page's own list.
  await page.goto(request);
  await page.goto(account);
  await page.click("li:has-text('Notes') >> text=End");
  await page.waitForSelector("li:has-text('Notes')", { state: "detached" });
  await page.click("text=Sign out");
  await page.waitForSelector("text=Use a recovery line");
  await page.goto(request);
  await page.click("text=Use your passkey");
  await page.waitForSelector("text=Continue as Ada Lovelace");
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
  rmSync(dir, { recursive: true });
}

/** Takes a picture once the page has come to rest. */
async function shoot(page: Page) {
  await page.mouse.move(0, 0);
  await page.waitForTimeout(1200);
  return page.screenshot();
}
