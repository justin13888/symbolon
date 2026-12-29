// Runs the pages in Chromium, from the first signed line to an app, against a real server.
// `node browser.ts FILE.jpg` also saves the picture in the README.
import { strict as assert } from "node:assert";
import { execFileSync, spawn } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium, type Page, type Route } from "playwright";

const picture = process.argv[2];
const shots = process.env["SHOTS"]; // a directory for pictures of what changes most
const binary = join(import.meta.dirname, "../bin/symbolon");
const dir = mkdtempSync(join(tmpdir(), "symbolon-"));
const auth = "http://auth.demo.localhost:28080";
const auth2 = "http://auth2.demo.localhost:28081";
const account = "http://account.demo.localhost:28080";
const account2 = "http://account2.demo.localhost:28081";
const app = "http://notes.demo.localhost:28080/callback"; // the server answers 421, which is enough to see a code arrive

const symbolon = (...args: string[]) => execFileSync(binary, args, { stdio: ["ignore", "pipe", "ignore"] }).toString();
const file = (name: string, text: string) => {
  writeFileSync(join(dir, name), text, { mode: 0o600 });
  return join(dir, name);
};
const lineKey = file("line.key", symbolon("keygen", "hybrid"));
const accounts = [
  { file: "ada.toml", text: `id = "1"\nusername = "ada"\nname = "Ada Lovelace"\nemail = "ada@example.com"\nadmin = true\napps = { notes = ["editors", "on call"] }\nattributes = { team = "engines" }\n` },
  { file: "grace.toml", text: `id = "2"\nusername = "grace"\nname = "Grace Hopper"\nemail = "grace@example.com"\napps = { wiki = [], notes = [], lab = [] }\n` },
];
const line = (...args: string[]) => symbolon("line", "--key", lineKey, "--rp-id", "demo.localhost", ...args);
const publicKey = (path: string) => symbolon("public", "--key", path).trim();
const link = file("link.key", symbolon("keygen", "hybrid"));
const link2 = file("link2.key", symbolon("keygen", "hybrid"));
const servers = ["--server", `${account}=http://127.0.0.1:28080`, "--server", `${account2}=http://127.0.0.1:28081`];
/** Approves everything that waits, as an admin does on a machine with the line key. Returns what each change is called. */
const approve = () => {
  const args = ["approve", "--key", lineKey, ...servers];
  const changes = JSON.parse(symbolon(...args, "--show")) as { title: string; hash: string }[];
  if (changes.length) symbolon(...args, ...changes.flatMap(({ hash }) => ["--approve", hash]));
  return changes.map(({ title }) => title);
};
const common = `
rp_id = "demo.localhost"
session = "12h"
line_key = "${publicKey(lineKey)}"
beta = { device_join = true }
signing_keys = ["${file("signing.pem", symbolon("keygen", "signing"))}"]
[brand]
name = "Example"
`;
const second = file("second.toml", `
issuer = "${auth2}"
database = "${join(dir, "second.db")}"
listen = "127.0.0.1:28081"
internal_listen = "127.0.0.1:28091"
${common}
[portal]
url = "${account2}"
[link]
listen = "127.0.0.1:28444"
key = "${link2}"
[[peer]]
issuer = "${auth}"
address = "127.0.0.1:28443"
key = "${publicKey(link)}"
portal = "${account}"
[[app]]
id = "lab"
name = "Test bench"
secret_sha256 = "${"a1".repeat(32)}"
legacy_without_par = true
legacy_without_dpop = true
id_token_algorithm = "EdDSA"
redirect_uris = ["${app}"]
legacy_without_pkce = true
`);
const config = file("config.toml", `
issuer = "${auth}"
database = "${join(dir, "symbolon.db")}"
listen = "127.0.0.1:28080"
internal_listen = "127.0.0.1:28090"
${common}
[portal]
url = "${account}"
[link]
listen = "127.0.0.1:28443"
key = "${link}"
[[peer]]
issuer = "${auth2}"
address = "127.0.0.1:28444"
key = "${publicKey(link2)}"
portal = "${account2}"
[[app]]
id = "notes"
name = "Notes"
secret_sha256 = "${"a1".repeat(32)}"
legacy_without_par = true
legacy_without_dpop = true
id_token_algorithm = "EdDSA"
redirect_uris = ["${app}"]
legacy_without_pkce = true
[[app]]
id = "wiki"
name = "Team handbook"
audience = ["notes"]
secret_sha256 = "${"a1".repeat(32)}"
legacy_without_par = true
legacy_without_dpop = true
id_token_algorithm = "EdDSA"
redirect_uris = ["${app}"]
legacy_without_pkce = true
`);

const serve = (path: string) => spawn(binary, ["serve", "--config", path], { stdio: ["ignore", "ignore", "inherit"] });
const server = serve(config);
const other = serve(second);
for (const one of [server, other]) one.unref(); // or they'd keep this script from ending
// However this ends, also if Chromium doesn't start. A server that goes on, or takes its time to stop, holds the ports of the next run.
process.on("exit", () => {
  server.kill("SIGKILL");
  other.kill("SIGKILL");
  rmSync(dir, { recursive: true });
});
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => process.exit(1)); // or neither gets there
const browser = await chromium.launch();
try {
  for (let tries = 0; !(await fetch("http://127.0.0.1:28090/healthz").catch(() => null))?.ok; tries++) {
    assert(tries < 50, "the server didn't start");
    await new Promise((done) => setTimeout(done, 100));
  }
  // Motion covers the page, and a busy machine makes it last, so that clicks would wait for both. One check below has it.
  const reducedMotion = "reduce";
  const context = await browser.newContext({ reducedMotion, viewport: { width: 760, height: 720 }, colorScheme: "dark", deviceScaleFactor: 2 });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  const problems: string[] = [];
  // A busy browser may skip the motion from one page to the next, and reports that as an error.
  page.on("pageerror", (error) => error.message.includes("ViewTransition opt-in disabled") || problems.push(error.message));
  // Safari offers its own passkeys only to a call made while the click or key press is still being handled.
  await page.addInitScript(() => {
    const { credentials } = navigator;
    if (!credentials) return; // about:blank has none
    const watch = <T extends unknown[], R>(method: string, call: (...args: T) => R) => (...args: T) => {
      if (!["click", "submit"].includes(window.event?.type ?? "")) console.error(`credentials.${method} outside a click`);
      return call(...args);
    };
    credentials.create = watch("create", credentials.create.bind(credentials));
    credentials.get = watch("get", credentials.get.bind(credentials));
  });
  // No request takes too long until the test says so. A short limit would also end those that a busy machine answers late.
  await context.addInitScript(() => {
    const limits: AbortController[] = [];
    AbortSignal.timeout = () => {
      const limit = new AbortController();
      limits.push(limit);
      return limit.signal;
    };
    Object.assign(window, { expire: () => limits.splice(0).forEach((limit) => limit.abort(new DOMException("", "TimeoutError"))) });
  });
  const expire = () => page.evaluate("expire()");
  // Each problem ends with its address, and answers has what the server said there.
  const answers = new Map<string, Promise<string>>();
  page.on("response", (response) => response.status() >= 400 && answers.set(response.url(), response.text().catch(String)));
  page.on("console", (message) => {
    const { url } = message.location();
    if (message.type() === "error" && !url.startsWith(app)) problems.push(`${message.text()} ${url}`);
  });
  const devices = await context.newCDPSession(page);
  await devices.send("WebAuthn.enable");
  const internal = {
    protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
  } as const;
  /** Plugs in a device that can hold passkeys. */
  const plugIn = async () => (await devices.send("WebAuthn.addVirtualAuthenticator", { options: internal })).authenticatorId;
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
    await page.waitForSelector(`text=New passkey for Ada Lovelace`);
    assert.deepEqual(approve(), [`New passkey for "Ada Lovelace", account "1"`]);
    await page.waitForSelector(`strong:text-is('${name}')`); // the page finds out by itself
  };
  /** Fails if the page is wider than its window. */
  const fits = async (what: string) => assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${what} is too wide`);
  /** Makes the address at which an app asks a server for a sign-in. */
  const asks = (issuer: string, id: string) =>
    `${issuer}/authorize?${new URLSearchParams({ client_id: id, redirect_uri: app, response_type: "code", scope: "openid profile email offline_access", state: "s" })}`;
  const request = asks(auth, "notes");
  const prompts = "**/api/**/ask";
  /** Has a prompt come late, and the server see the cookie that the browser had when it asked, as on a busy machine. */
  const late = async (route: Route) => {
    const cookie = (await context.cookies(auth)).map(({ name, value }) => `${name}=${value}`).join("; ");
    await page.waitForTimeout(1000);
    await route.fulfill({ response: await route.fetch({ headers: { ...route.request().headers(), cookie } }) });
  };
  /** Makes a route wait until it's let go. The server answers then, or answer does. */
  const hold = (answer = (route: Route) => route.continue()) => {
    let go = () => {};
    const gone = new Promise<void>((done) => (go = done));
    return { go, route: (route: Route) => gone.then(() => answer(route)) };
  };
  const never = () => {};
  /** Has the device's passkeys work, or fail as if they were cancelled. */
  const passkeysWork = (isUserVerified: boolean) => devices.send("WebAuthn.setUserVerified", { authenticatorId: device, isUserVerified });
  /** Has the page's clock go on by minutes, but not its timers. */
  const later = (minutes = 5) => page.evaluate((minutes) => {
    const { now } = Date;
    Date.now = () => now() + minutes * 60_000;
  }, minutes);
  const lastUse = (at = page) => at.evaluate(() => localStorage["used"] as string | undefined);
  /**
   * Puts a page through all that a prompt may do, on a phone. label is its button for a passkey, which here is always
   * cancelled. Nothing else may wait for a prompt, such as other, unless needed says that the page can't be drawn without one.
   */
  const tryPrompts = async (url: string, label: string, other: string, needed = false) => {
    const use = page.locator(`button:has-text("${label}")`);
    const ready = use.and(page.locator(":enabled:not([aria-disabled='true'])"));
    const loading = use.and(page.locator("[aria-disabled='true']:has(:text-is('loading…'):visible)"));
    const rest = page.locator(`${other}:not(:disabled)`);
    const says = (text: string) => page.waitForSelector(`.status:has-text("${text}")`);
    /** Opens the page and waits until it asks. */
    const open = async () => {
      await page.goto("about:blank"); // or an address that differs in nothing would load nothing
      const asked = page.waitForRequest(prompts);
      await page.goto(url);
      await asked;
    };
    /** Presses the button, which goes straight to the browser. */
    const cancelled = async () => {
      await ready.click();
      await says("No passkey was used");
    };
    /** Presses it when there's no prompt to use, then once there is. */
    const again = async () => {
      await ready.click();
      await says("Press the button again");
      await cancelled();
    };
    const places = () => page.locator("main, main > *:not(.status)").evaluateAll((all) => all.map((one) => JSON.stringify(one.getBoundingClientRect())));
    const without = (answer: (route: Route) => unknown, text: string) => async () => {
      await page.route(prompts, answer);
      await open();
      if (needed) {
        if (answer === never) await expire();
        return void await page.waitForSelector(`.lead:has-text("${text}")`);
      }
      await rest.waitFor();
      if (answer === never) await expire();
      await ready.click();
      await rest.waitFor();
      if (answer === never) await expire();
      await says(text);
      await page.unroute(prompts);
      await again();
    };
    const cases: Record<string, () => Promise<void>> = {
      late: async () => {
        const { go, route } = hold();
        await page.route(prompts, never); // a second one
        await page.route(prompts, route, { times: 1 });
        await open();
        if (needed) go();
        else {
          await rest.waitFor();
          await loading.waitFor();
          if (shots) await page.screenshot({ path: join(shots, `late-${label}.png`) });
          const before = await places();
          await use.click({ force: true }); // which does nothing yet
          await page.mouse.move(0, 0); // or the button rises to it once it's ready
          go();
          await ready.waitFor();
          assert.deepEqual(await places(), before, "the page jumps");
        }
        await fits(label);
        await cancelled();
      },
      failing: without((route) => route.abort(), "The server didn't answer"),
      refused: without((route) => route.fulfill({ status: 429, json: { detail: "Not now." } }), "Not now."),
      unanswered: without(never, "The server didn't answer"),
      "unanswered after a cancelled passkey": async () => {
        await open();
        await ready.waitFor();
        await page.route(prompts, never);
        await cancelled();
        await loading.waitFor();
        await rest.waitFor();
        await expire();
        await ready.click();
        await expire();
        await says("The server didn't answer");
      },
      "too old": async () => {
        await open();
        await ready.waitFor();
        await later();
        await again();
      },
      "too old, but looked at again": async () => {
        await open();
        await ready.waitFor();
        await later();
        const used = await lastUse();
        const answered = page.waitForResponse(prompts);
        await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
        await (await answered).finished();
        await cancelled();
        if (url === account) assert.equal(await lastUse(), used, "asking for a prompt is use");
      },
    };
    // Only between pages, since a new size ends the motion from one to the next, which is reported as an error.
    await page.goto("about:blank");
    await page.setViewportSize({ width: 360, height: 720 });
    await passkeysWork(false);
    for (const [name, attempt] of Object.entries(cases)) {
      await attempt().catch((error: unknown) => assert.fail(`${url}, a prompt that's ${name}: ${String(error)}`));
      await page.unrouteAll();
    }
    await passkeysWork(true);
    await page.goto("about:blank");
    await page.setViewportSize({ width: 760, height: 720 });
    problems.splice(0, problems.length, ...problems.filter((text) => !/ERR_FAILED|429/.test(text)));
  };
  const arrived = (at = page) => at.waitForURL((url) => url.href.startsWith(app) && url.searchParams.has("code"));

  // The first accounts and passkey, from signed lines.
  await page.goto(`${account}/line`);
  // Text can't become part of the page, nor script.
  const refused = await page.evaluate(() => {
    try {
      document.createElement("p").innerHTML = "<b>";
    } catch (error) {
      return String(error);
    }
    return "";
  });
  assert.match(refused, /TrustedHTML/);
  assert(problems.pop()?.includes("TrustedHTML"));
  for (const { file: name, text } of accounts) {
    await page.fill("textarea", line("set-account", file(name, text)));
    await page.click("text=Continue");
    await page.waitForSelector("text=Done.");
  }
  await page.fill("textarea", line("invite", "ada@example.com"));
  await page.press("textarea", "Enter");
  await page.click("text=Create your passkey");
  await page.fill("dialog input", "Laptop");
  await page.press("dialog input", "Enter");
  await page.waitForSelector("text=Tell your admin now");
  await page.reload();
  await page.waitForSelector("text=Tell your admin now");
  assert.deepEqual(approve(), [`New passkey for "Ada Lovelace", account "1"`]);
  await page.waitForSelector("text=Go to your account"); // once the page has asked again
  await page.click("text=Go to your account");
  await page.waitForURL(`${account}/`);
  await tryPrompts(account, "Use your passkey", "a:text-is('Use a signed line')");
  await page.goto(account);
  await page.click("text=Use your passkey");
  // "Sign out" waits a while for the server to say that it's so, and for no prompt.
  await page.route("**/api/sign-out", never, { times: 1 });
  await page.click("text=Sign out");
  await expire();
  await page.waitForSelector("text=The server didn't answer");
  await page.route(prompts, never);
  await page.click("text=Sign out");
  await page.waitForSelector("text=Use a signed line");
  await page.unroute(prompts);
  await page.reload();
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

  // Changing an account, on a phone. A refusal keeps the form as it is.
  await page.setViewportSize({ width: 360, height: 720 });
  await page.click("li:has-text('Grace') >> text=Edit");
  await page.fill("dialog >> label:has-text('Username') >> input", "ada");
  await page.fill("dialog >> label:has-text('Name') >> nth=0 >> input", "Rear Admiral Grace Hopper");
  await page.fill("dialog >> [aria-label='Groups in notes']", "readers, on call");
  await page.click("text=Add an attribute");
  await page.fill("dialog >> [aria-label='Name']", "team");
  await page.fill("dialog >> [aria-label='Value']", "compilers");
  // Apps go by their ID, then by their name here if it says more. A typed one that isn't here says so at once.
  assert.deepEqual(await page.locator("dialog .app").allTextContents(), ["lab not an app of this server", "notes", "wiki Team handbook"]);
  await page.click("text=Another app");
  const typed = page.locator("dialog .typed");
  assert.equal(await typed.textContent(), "Its ID, not its name");
  await page.fill("dialog >> [aria-label='App ID']", "wiki");
  assert.equal(await typed.textContent(), "An app of this server");
  await page.fill("dialog >> [aria-label='App ID']", "wikki");
  assert.equal(await typed.textContent(), "This is not an app of this server");
  if (shots) await typed.scrollIntoViewIfNeeded();
  if (shots) await page.screenshot({ path: join(shots, "form-phone.png") });
  await fits("the form");
  await page.click("dialog .rows button:text-is('Remove') >> nth=0");
  await page.click("text=Save for approval");
  await page.waitForSelector("text=Another account has that username");
  assert(problems.pop()?.includes("409"));
  await page.fill("dialog >> label:has-text('Username') >> input", "grace");
  await page.click("text=Save for approval");
  await page.waitForSelector("text=name, apps, attributes");
  if (shots) await page.waitForTimeout(800);
  if (shots) await page.screenshot({ path: join(shots, "pending-phone.png") });
  await fits("the portal");
  await page.setViewportSize({ width: 760, height: 720 });
  await page.click("li:has-text('Change Grace') >> text=Cancel");
  await page.waitForSelector("text=Waiting for approval", { state: "detached" });
  assert.deepEqual(approve(), []);
  await page.click("li:has-text('Grace') >> text=Edit");
  await page.click("dialog >> text=Admin");
  if (shots) await page.screenshot({ path: join(shots, "form.png") });
  await page.click("text=Save for approval");
  await page.waitForSelector("text=Change Grace Hopper");
  if (shots) await page.waitForTimeout(800);
  if (shots) await page.screenshot({ path: join(shots, "pending.png") });
  assert.deepEqual(approve(), [`Change "Grace Hopper", account "2"`]);
  await page.waitForSelector("text=Waiting for approval", { state: "detached" });

  // A machine, which has other fields.
  await page.click("text=Add an account");
  await page.click("dialog >> text=It's a machine");
  await page.click("text=Continue");
  // It has keys, unless someone chooses secrets. While the fields above are still empty, a row can be added, and typed in at once.
  await page.waitForSelector("text=Add a key");
  assert(!await page.isVisible("text=Add a secret"), "a secret is as good as a key");
  await page.click("text=Add a key");
  assert.equal(await page.evaluate(() => document.activeElement?.ariaLabel), "Public key");
  await page.click("dialog >> text=It can't use a key"); // the empty key doesn't keep the form from being sent
  await page.waitForSelector("text=Add a secret");
  assert(!await page.isVisible("text=Add a key"), "it can have both");
  await page.click("text=Add a secret");
  assert.equal(await page.evaluate(() => document.activeElement?.ariaLabel), "Hash");
  await page.fill("dialog >> label:has-text('Username') >> input", "backup");
  await page.fill("dialog >> label:has-text('Name') >> nth=0 >> input", "Backup");
  await page.fill("dialog >> [aria-label='Hash']", "b2".repeat(32));
  const lastDay = page.locator("dialog >> [aria-label='Last day']");
  await lastDay.fill("2099-01-01");
  assert(await lastDay.evaluate((input: HTMLInputElement) => input.validity.rangeOverflow), "a secret may last for ever");
  await lastDay.fill(new Date(Date.now() + 86_400_000).toISOString().slice(0, 10));
  await page.fill("dialog >> label:has-text('Calls from') >> input", "192.0.2.0/24, 2001:db8::1");
  await page.press("dialog >> label:has-text('Calls from') >> input", "Enter"); // it saves, and takes no row away
  await page.waitForSelector("text=must name the servers it works at");
  assert(problems.pop()?.includes("400"));
  await page.click("dialog >> .works >> text=auth2.demo.localhost:28081");
  if (shots) await page.screenshot({ path: join(shots, "machine.png") });
  if (shots) {
    await page.setViewportSize({ width: 360, height: 720 });
    await page.locator("dialog .works").scrollIntoViewIfNeeded();
    await fits("the machine's form");
    await page.screenshot({ path: join(shots, "machine-phone.png") });
    await page.setViewportSize({ width: 760, height: 720 });
  }
  await page.click("text=Save for approval");
  await page.waitForSelector("text=Add Backup");
  assert.equal(approve().length, 1);
  await page.waitForSelector("li:has-text('Backup') >> text=Machine");
  await page.waitForSelector("li:has-text('Backup') >> text=Secret b2b2b2b2b2b2 · never used here");
  if (shots) await page.locator("li:has-text('Backup')").screenshot({ path: join(shots, "machine-row.png") });
  await page.click("li:has-text('Backup') >> text=Edit");
  assert.equal(await page.inputValue("dialog >> label:has-text('Calls from') >> input"), "192.0.2.0/24, 2001:db8::1");
  assert.deepEqual(await page.locator("dialog .works label:has(:checked)").allTextContents(), ["auth2.demo.localhost:28081"]);

  // It gets a key in place of the secret, which goes.
  const publicly = `{"kty":"OKP","crv":"Ed25519","x":"${generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" }).x}"}`;
  await page.click("dialog >> text=It can't use a key");
  await page.click("text=Add a key");
  await page.fill("dialog >> [aria-label='Public key']", publicly);
  if (shots) await page.screenshot({ path: join(shots, "machine-key.png") });
  await page.click("text=Save for approval");
  await page.waitForSelector("text=keys, secrets, that it uses no key");
  assert.equal(approve().length, 1);
  await page.waitForSelector("li:has-text('Backup') >> text=/^Key .{12} · never used here$/");
  if (shots) await page.locator("li:has-text('Backup')").screenshot({ path: join(shots, "machine-key-row.png") });
  await page.click("li:has-text('Backup') >> text=Edit");
  assert.equal(await page.inputValue("dialog >> [aria-label='Public key']"), publicly);
  await page.click("dialog >> text=It can't use a key");
  await page.click("text=Add a secret");
  await page.fill("dialog >> [aria-label='Hash']", "b2".repeat(32));
  await lastDay.fill(new Date(Date.now() + 86_400_000).toISOString().slice(0, 10));
  await page.click("dialog >> .works >> text=auth2.demo.localhost:28081");
  await page.click("text=Save for approval");
  await page.waitForSelector("text=Change Backup");
  assert.equal(approve().length, 1);
  await page.waitForSelector("li:has-text('Backup') >> text=Secret b2b2b2b2b2b2");
  await page.click("li:has-text('Backup') >> text=Edit");

  // A server that joined since can't read what a machine's account says. So the form can't say it anew, and keeps what's there.
  const known = "**/api/portal*";
  await page.route(known, async (route) => {
    const response = await route.fetch();
    const { portal, ...rest } = await response.json() as { portal?: object };
    await route.fulfill({ response, json: { ...rest, portal: { ...portal, lacking: ["auth3.demo.localhost"], lackingKeys: ["auth3.demo.localhost"] } } });
  });
  await page.reload();
  await page.click("li:has-text('Backup') >> text=Edit");
  await page.waitForSelector("dialog >> text=can be said once these servers are upgraded: auth3.demo.localhost.");
  assert.equal(await page.locator("dialog >> label:has-text('Calls from')").count(), 0);
  assert.equal(await page.locator("dialog .works").count(), 0);
  await page.waitForSelector("dialog >> text=can have keys in place of secrets once these servers are upgraded: auth3.demo.localhost.");
  assert.equal(await page.locator("dialog >> text=It can't use a key").count(), 0);
  if (shots) await page.screenshot({ path: join(shots, "machine-lacking.png") });
  await page.fill("dialog >> label:has-text('Name') >> nth=0 >> input", "Nightly backup");
  const suggested = page.waitForRequest("**/api/changes/suggest");
  await page.click("text=Save for approval");
  const { account: kept } = (await suggested).postDataJSON() as { account: { from: string[]; secrets: { servers: string[] }[]; legacy_without_dpop?: boolean } };
  assert.deepEqual([kept.from, kept.secrets.map(({ servers }) => servers)], [["192.0.2.0/24", "2001:db8::1"], [["auth2.demo.localhost:28081"]]]);
  assert.equal(kept.legacy_without_dpop, true);
  await page.waitForSelector("text=Change Backup");
  await page.click("li:has-text('Change Backup') >> text=Cancel");
  await page.waitForSelector("text=Waiting for approval", { state: "detached" });
  await page.unroute(known);
  await page.reload();
  await page.click("li:has-text('Backup') >> text=Edit");
  await page.click("dialog >> button:text-is('Remove') >> nth=-1");
  await page.click("dialog >> button.primary");
  await page.waitForSelector("text=Remove Backup");
  assert.equal(approve().length, 1);
  await page.waitForSelector("li:has-text('Backup')", { state: "detached" });

  // A link for someone else.
  await page.click("li:has-text('Grace') >> text=Edit");
  await page.click("text=Passkey link");
  await page.click("text=Make the link");
  const invitation = await page.textContent("dialog code");
  await page.click("dialog >> text=Close");
  const guests = await browser.newContext({ reducedMotion });
  const guest = await guests.newPage();
  guest.setDefaultTimeout(10_000);
  const theirs = await guests.newCDPSession(guest);
  await theirs.send("WebAuthn.enable");
  await theirs.send("WebAuthn.addVirtualAuthenticator", { options: internal });
  await guest.goto(invitation ?? "");
  await guest.waitForSelector("text=Hello, Grace Hopper");
  assert.equal(await lastUse(guest), undefined, "opening a link is use");
  await guest.click("text=Create your passkey");
  await guest.fill("dialog input", "Desk");
  await guest.press("dialog input", "Enter");
  await guest.waitForSelector("text=Tell your admin now");
  const made = await lastUse(guest);
  assert.deepEqual(approve(), [`New passkey for "Grace Hopper", account "2"`]);
  await guest.waitForSelector("text=Go to your account"); // once the page has asked again
  assert.equal(await lastUse(guest), made, "waiting for approval is use");

  // They use an app of each server. They see its name, and the admin sees its ID first.
  for (const [issuer, id, name] of [[auth, "wiki", "Team handbook"], [auth2, "lab", "Test bench"]] as const) {
    await guest.goto(asks(issuer, id));
    await guest.click("text=Use your passkey");
    await guest.waitForSelector("text=Continue as Grace Hopper");
    const told = "NameGrace HopperEmailgrace@example.comUsernamegraceID2";
    const through = id === "wiki" ? `Through ${name}, Notes learns, now and when it changes:${told}` : "";
    assert.equal(await guest.locator(".learned").textContent(), `${name} learns, now and when it changes:${told}${through}`);
    if (shots && through) await guest.screenshot({ path: join(shots, "through.png"), fullPage: true });
    await guest.click(`text=Continue to ${name}`);
    await arrived(guest);
  }
  await guest.goto(account);
  await guest.click("text=Use your passkey");
  await guest.waitForSelector("small:text-is('Team handbook')");
  await guests.close();
  const used = page.locator("li:has-text('Grace') details li .app");
  for (let tries = 0; (await used.count()) < 2; tries++) {
    assert(tries < 60, "the other server's session didn't arrive");
    await page.waitForTimeout(1000);
    await page.reload();
    await page.waitForSelector("text=Add an account");
  }
  assert.deepEqual((await used.allTextContents()).sort(), ["lab not an app of this server", "wiki Team handbook"]);
  if (shots) {
    await page.setViewportSize({ width: 360, height: 720 });
    await page.click("summary:has-text('device')");
    await used.last().scrollIntoViewIfNeeded();
    await page.waitForTimeout(800);
    await fits("the list of devices");
    await page.screenshot({ path: join(shots, "devices-phone.png") });
    await page.setViewportSize({ width: 760, height: 720 });
    await page.screenshot({ path: join(shots, "devices.png") });
  }

  // Keeping someone out, and letting them in again.
  await page.click("li:has-text('Grace') >> text=Block");
  await page.click("dialog >> text=Cancel");
  await page.click("li:has-text('Grace') >> text=Block");
  await page.click("dialog button.primary");
  await page.waitForSelector("li:has-text('Grace') >> text=Blocked");
  await page.click("li:has-text('Grace') >> text=Unblock");
  await page.waitForSelector("text=Waiting for approval");
  assert.deepEqual(approve(), [`Unblock "Grace Hopper", account "2"`]);
  await page.waitForSelector("li:has-text('Grace') >> text=Blocked", { state: "detached" });

  // An app: not after all, then with a passkey, then with the account it left signed in.
  await page.goto(request);
  await page.waitForSelector("text=You see who learns what before you continue.");
  if (shots) await page.screenshot({ path: join(shots, "sign-in.png") });
  await page.click("text=Cancel");
  await page.waitForURL((url) => url.href.startsWith(app) && url.searchParams.get("error") === "access_denied" && url.searchParams.get("state") === "s");
  await tryPrompts(request, "Use your passkey", "button:text-is('Cancel')");
  await page.goto(request);
  await page.waitForSelector("text=Use your passkey");
  await page.route(prompts, late);
  await page.click("text=Use your passkey");
  await page.waitForSelector("text=Continue as Ada Lovelace");
  const learned = ["Notes learns, now and when it changes:", "NameAda Lovelace", "Emailada@example.com", "Usernameada", "ID1", "Groupseditorson call", "Attributesteam: engines"].join("");
  assert.equal(await page.locator(".learned").textContent(), learned);
  assert.equal(await page.locator(".learned dd:text-is('on call')").count(), 1);
  const signIn = await shoot(page);
  await page.unroute(prompts);
  if (shots) await page.screenshot({ path: join(shots, "continue.png"), fullPage: true });
  await page.click("text=Continue to Notes");
  await arrived();
  await tryPrompts(request, "Use another account", "li button");
  await page.goto(request);
  await page.waitForSelector("text=Choose an account");
  assert.equal(await page.locator("li .learned").textContent(), learned); // since the next click goes on at once
  if (shots) await page.waitForTimeout(800);
  if (shots) await page.screenshot({ path: join(shots, "choose.png"), fullPage: true });
  await page.click("li button >> text=Ada Lovelace");
  await arrived();
  // On a phone, someone in many groups sees who they are first, and all of the rest. Blanks in a name don't make it look like two, and one that shows nothing is seen to be there.
  const blanks = [..." \t\u00a0\u2003\u2028\u3000\ufeff\u115f\u1160\u2800\u3164\uffa0\u{13441}\u{13442}\u{1d159}"];
  const hidden = [..."\0\u00ad\u200b\u200d\u202e\ufe0f\ufff9\ufffc\u{13430}\u{16fe4}\u{e0020}"];
  const wide = [...blanks.map((blank) => blank.repeat(22)), ...hidden.map((one) => `\u2003${one}`.repeat(22) + " ")];
  const plain = ["on call", "山田\u3000太郎", "می\u200cخواهم", "क्\u200dष", "\u2764\ufe0f\u200d🔥 crew", "\u{1f3f4}\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f} team", "1\u202f000", "Blank"];
  const unseen = ["", ...blanks, ...wide.slice(0, blanks.length), ...hidden, ...hidden.map((one) => `${one}\u2003${one}`), hidden.join("")];
  await page.setViewportSize({ width: 390, height: 720 });
  await page.route("**/api/requests/*", async (route) => {
    const answer = await (await route.fetch()).json() as { stays: boolean; accounts: { learns: { groups: string[] }; through: object[] }[] };
    answer.stays = false;
    answer.accounts[0]!.learns.groups = Array.from({ length: 40 }, (_, i) => `group ${i} of the people who look after ${"engines".repeat(i % 7)}`).concat(wide.map((gap) => `editors${gap}administrators`), plain, unseen);
    answer.accounts[0]!.through = [{ app: "Mail", learns: { username: "ada" } }];
    await route.fulfill({ json: answer });
  }, { times: 1 });
  await page.goto(request);
  await page.waitForSelector("text=Choose an account");
  const box = page.locator("li .learned");
  assert.match(await box.textContent() ?? "", /^Notes learns:NameAda LovelaceEmailada@example.comUsernameadaID1Groupsgroup 0 .*group 39 .*Attributesteam: enginesThrough Notes, Mail learns:Usernameada$/);
  assert(await box.evaluate((all) => all.scrollHeight <= all.clientHeight), "what an app learns is cut");
  assert(await box.locator("dt:text-is('ID')").evaluate((id) => id.getBoundingClientRect().bottom < innerHeight), "a list hides who they are");
  await fits("what an app learns");
  const values = await box.locator("dd").evaluateAll((all) => all.map((value) => ({ text: value.textContent, height: value.clientHeight })));
  const signs = values.splice(-2 - unseen.length, unseen.length);
  assert(signs.every(({ text, height }) => text === "Blank" && height > 0), "a value that shows nothing has no sign");
  assert.equal(await box.locator("dd > em.tag:text-is('Blank')").count(), unseen.length, "a real value has the sign of one that shows nothing");
  const height = values.find(({ text }) => text === "ada")!.height;
  assert.deepEqual(values.slice(44, 44 + wide.length), wide.map(() => ({ text: "editors administrators", height })));
  assert.deepEqual(values.slice(44 + wide.length, -2).map(({ text }) => text), plain);
  // The next value starts further below a line than the same value goes on.
  const lines = await box.evaluate((all) => [...all.querySelectorAll("dd")].map((value) => {
    const text = document.createRange();
    text.selectNodeContents(value);
    return [...text.getClientRects()].map(({ top }) => top);
  }));
  const within = lines.flatMap((tops) => tops.slice(1).map((top, i) => top - tops[i]!));
  const between = lines.slice(1).map((tops, i) => tops[0]! - lines[i]!.at(-1)!);
  assert(within.length > 0, "no value wraps");
  assert(Math.min(...between) >= Math.max(...within) + 4, "a value that wraps looks like two");
  // A heading is as close to its own list as rows are to each other, and further from the one before.
  const edges = (all: Element[]) => all.map((one) => one.getBoundingClientRect()).map(({ top, bottom }) => ({ top, bottom }));
  const [title, list, through, last] = await box.locator("> *").evaluateAll(edges);
  const [above, below] = await box.locator("dd").evaluateAll(edges);
  const row = below!.top - above!.bottom;
  for (const gap of [list!.top - title!.bottom, last!.top - through!.bottom]) assert(Math.abs(gap - row) < 1, "a heading isn't as close to its list as rows are");
  assert(through!.top - list!.bottom >= row + 4, "a heading looks like part of the list before it");
  if (shots) await page.waitForTimeout(800);
  if (shots) await page.screenshot({ path: join(shots, "learns-phone.png") });
  if (shots) await page.screenshot({ path: join(shots, "learns-phone-all.png"), fullPage: true });
  // Someone without access learns that, and the app nothing.
  await page.goto(asks(auth, "wiki"));
  await page.waitForSelector("text=Choose an account");
  assert.equal(await box.textContent(), "This account has no access to Team handbook.");
  if (shots) await page.waitForTimeout(800);
  if (shots) await page.screenshot({ path: join(shots, "no-access-phone.png") });
  await page.setViewportSize({ width: 760, height: 720 });
  await page.goto(`${auth}/login`);
  await page.waitForSelector("text=No app is waiting");

  // The servers, by name. Every one has a portal that knows all of this.
  await page.goto(account);
  await page.waitForSelector("li:has-text('auth2.demo.localhost') >> text=In step");
  assert.deepEqual(await page.locator("section:has(h2:text-is('Servers')) li strong").allTextContents(), ["auth.demo.localhost:28080This one", "auth2.demo.localhost:28081In step"]);
  if (shots) await page.screenshot({ path: join(shots, "servers.png"), fullPage: true });
  const there = await context.newPage();
  await there.goto(account2);
  await there.waitForSelector("text=Use your passkey");
  await there.close();

  // One browser at two servers is one device, once its owner's passkey has said so at both. It says which server's word that is.
  await page.click("text=Join auth2.demo.localhost:28081");
  await page.click("dialog button.primary");
  await page.waitForSelector("text=The account that you came from isn't signed in here");
  assert(problems.pop()?.includes("409"));
  await page.goto(asks(auth2, "lab"));
  await page.waitForSelector("button:has-text('Use your passkey'):not([aria-disabled='true'])");
  await page.route(prompts, never); // someone who's signed in can go on without another
  await page.click("text=Use your passkey");
  await page.waitForSelector("button:enabled:has-text('Continue to Test bench')");
  await page.waitForSelector("text=Continue as Ada Lovelace");
  await page.unroute(prompts);
  await page.goto(account);
  await page.click("text=Join auth2.demo.localhost:28081");
  await page.click("dialog button.primary");
  await page.waitForSelector("text=Is this one device?");
  await page.reload(); // which asks the same again
  await page.waitForSelector("text=Your portal at account.demo.localhost:28080 asks");
  await page.waitForSelector(".chosen:has-text('Ada Lovelace')");
  const joining = page.url();
  await tryPrompts(joining, "Yes, join them", "a:text-is('No')", true);
  await page.goto(joining);
  // A passkey that's refused uses up its prompt, and the next try gets another.
  await page.route("**/api/device", async (route) => {
    const sent = route.request().postDataJSON() as { answer: { response: { signature: string } } };
    sent.answer.response.signature = "AAAA";
    await route.continue({ postData: JSON.stringify(sent) });
  }, { times: 1 });
  await page.click("text=Yes, join them");
  await page.waitForSelector("text=That passkey wasn't accepted");
  assert(problems.pop()?.includes("403"));
  if (shots) await page.screenshot({ path: join(shots, "join.png") });
  await page.click("text=Yes, join them");
  await page.waitForSelector("text=Joined.");
  // The portal hears of it from the other server, which may take a moment.
  for (let tries = 0; !(await page.isVisible("text=One device at 2 places")); tries++) {
    assert(tries < 20, "the other server's end never came");
    await page.waitForTimeout(500);
    await page.reload();
    await page.waitForSelector("h2:text-is('Devices')");
  }
  const one = page.locator("section:has(h2:text-is('Devices')) > ul > li:has-text('One device at 2 places')");
  await one.locator("text=Only auth2.demo.localhost:28081 says that it's this device").waitFor();
  assert.equal(await one.locator(".places > li").count(), 2);
  assert.equal(new URL(page.url()).hash, "");
  if (shots) {
    await page.waitForTimeout(800);
    await one.scrollIntoViewIfNeeded();
    await page.screenshot({ path: join(shots, "joined.png") });
    await page.setViewportSize({ width: 360, height: 720 });
    await fits("a joined device");
    await one.scrollIntoViewIfNeeded();
    await page.screenshot({ path: join(shots, "joined-phone.png") });
    await page.setViewportSize({ width: 760, height: 720 });
  }
  // The answer works once, and nothing that someone was sent does.
  await page.goto(`${account}/#device=x`);
  await page.reload();
  await page.waitForSelector("text=Nothing was joined");
  assert(problems.pop()?.includes("409"));
  await one.locator(".places > li:has-text('auth2.demo.localhost:28081') >> text=End").click();
  await one.waitFor({ state: "detached" });
  other.kill();
  await page.waitForSelector("li:has-text('auth2.demo.localhost') >> text=Unreachable", { timeout: 40_000 });

  // Left alone, the page signs out by its own clock, though the server's says it's early. The sign-in for apps stays.
  const idle = await context.newPage();
  await idle.clock.install();
  await idle.goto(account);
  await idle.waitForSelector("text=Sign out");
  await idle.clock.fastForward("14:00");
  await idle.waitForTimeout(500);
  assert(await idle.isVisible("text=Sign out"), "signed out too early");
  // It's hidden without the server, and can be signed in to again without the end of the old sign-in.
  const [ask, end] = [hold(), hold()];
  await idle.route(prompts, ask.route);
  await idle.route("**/api/sign-out", end.route);
  const ended = idle.waitForResponse(`${account}/api/sign-out`);
  await idle.clock.fastForward("01:10");
  await idle.waitForSelector("text=nothing happened here");
  assert(!await idle.isVisible("text=Sign out"));
  await idle.waitForSelector("text=Use a signed line");
  await idle.waitForSelector("button:has-text('Use your passkey')[aria-disabled='true']");
  ask.go();
  await idle.waitForSelector("button:has-text('Use your passkey'):not([aria-disabled='true'])");
  end.go();
  assert((await ended).ok(), "the server wasn't told");
  if (shots) await idle.screenshot({ path: join(shots, "idle.png") });
  await idle.goto(`${auth}/`);
  await idle.waitForSelector("text=Ada Lovelace");
  await idle.close();
  // The other page finds out from the server.
  await page.waitForSelector("text=nothing happened here", { timeout: 15_000 });
  await page.waitForSelector("text=Use your passkey");
  if (shots) await page.screenshot({ path: join(shots, "signed-out.png") });
  problems.splice(0, problems.length, ...problems.filter((text) => !text.includes("401")));
  await page.click("text=Use your passkey");
  await page.waitForSelector("text=Sign out");

  // Once the page has left the portal, no answer to what it asked before brings that back, or is use from later than when it was asked. The server keeps the session here, or it would refuse.
  const stays = "**/api/sign-out";
  let signOuts = 0;
  await page.route(stays, (route) => {
    signOuts++;
    return route.fulfill({ json: {} });
  });
  /** Has an answer that was held come now, and leaves the page time for it. */
  const arrives = async (path: string, go: () => void) => {
    const answer = page.waitForResponse(path);
    go();
    await (await answer).finished();
    await page.waitForTimeout(500);
  };
  /** Does that, and fails if it changes anything on the sign-in page. If asked is a time, the answer must be use, but from no later than that. */
  const comesLate = async (what: string, path: string, go: () => void, asked?: number) => {
    const before = await lastUse();
    await arrives(path, go);
    assert(await page.isVisible("text=Use a signed line"), `${what} brings the portal back`);
    assert.equal(await page.locator("dialog").count(), 0, `${what} opens a dialog`);
    assert.equal(await page.textContent(".status"), "", `${what} says something`);
    const used = await lastUse();
    if (asked === undefined) assert.equal(used, before, `${what} is use`);
    else assert(Number(used) > Number(before) && Number(used) <= asked, `${what} isn't use from when it began`);
  };
  /** Has the portal find that something changed, and reload itself. Returns what lets the answer go. */
  const reloads = async (answer?: (route: Route) => Promise<void>) => {
    const { go, route } = hold(answer);
    await page.route("**/api/portal?alone=true", route, { times: 1 });
    await page.route("**/api/status", async (route) => {
      const response = await route.fetch();
      await route.fulfill({ response, json: { ...await response.json() as object, version: "another" } });
    }, { times: 1 });
    const asked = page.waitForRequest("**/api/portal?alone=true");
    await page.reload();
    await asked;
    await page.waitForSelector("text=Sign out");
    return go;
  };
  // One that comes after something newer was drawn doesn't take its place.
  const outrun = await reloads();
  const mark = () => page.evaluate(() => void (document.querySelector("main > *")!.id = "newer"));
  await mark();
  await page.route("**/api/devices/end", (route) => route.fulfill({ json: {} }), { times: 1 });
  await page.click("button:text-is('End') >> nth=0");
  await page.waitForSelector("#newer", { state: "detached" });
  await mark();
  await arrives("**/api/portal?alone=true", outrun);
  assert.equal(await page.locator("#newer").count(), 1, "an older answer takes the place of a newer one");
  const reloaded = await reloads();
  await page.click("text=Sign out");
  await page.waitForSelector("text=Use a signed line");
  await comesLate("the portal's own reload", "**/api/portal?alone=true", reloaded);
  // If that says that nobody is signed in, a dialog that was opened meanwhile goes too.
  const nobody = await reloads((route) => route.fulfill({ json: {} }));
  await page.click("button:text-is('Rename') >> nth=0");
  await page.waitForSelector("dialog");
  await comesLate("the end of the session", "**/api/portal?alone=true", nobody);
  // The idle time ends what someone began before it, whether the timer has noticed or not, also if another tab was used since.
  const done = (route: Route) => route.fulfill({ json: {} });
  const fails = (route: Route) => route.fulfill({ status: 500, json: { detail: "Not now." } });
  for (const [label, path, answer, elsewhere] of [
    ["End", "**/api/devices/end", done, false], ["End", "**/api/devices/end", done, true], ["End", "**/api/devices/end", fails, true], ["Rename", "**/api/confirm/ask", undefined, true],
  ] as const) {
    for (const noticed of [true, false]) {
      const { go, route } = hold(answer);
      await page.route(path, route, { times: 1 });
      await page.reload();
      const asked = page.waitForRequest(path);
      await page.click(`button:text-is('${label}') >> nth=0`);
      await asked;
      const now = await page.evaluate(() => Date.now());
      if (elsewhere) await page.evaluate((now) => void (localStorage["used"] = String(now)), now);
      if (noticed) {
        await page.clock.fastForward("15:10");
        await page.waitForSelector("text=nothing happened here");
        assert(!await page.evaluate(() => document.body.classList.contains("waiting")), "the sign-in page waits for the portal");
      } else await later(16);
      await comesLate(`"${label}"${answer === fails ? ", which failed," : ""}${noticed ? "" : " before the timer"}`, path, go, elsewhere ? undefined : now);
      if (answer === fails) assert(problems.pop()?.includes("500"));
    }
  }
  // Nor does a sign-out take the place of the next sign-in.
  const { go: signedOut, route: slowly } = hold(done);
  await page.route(stays, slowly, { times: 1 });
  await page.reload();
  await page.click("text=Sign out");
  await page.evaluate(() => {
    localStorage["used"] = "0"; // and not by the clock, which would end the wait for the answer too
    document.dispatchEvent(new Event("visibilitychange"));
    localStorage["used"] = String(Date.now() + 3_600_000); // as by a clock that was wrong
  });
  await page.click("text=Use your passkey");
  await page.waitForSelector("text=Sign out");
  assert(await page.evaluate(() => Number(localStorage["used"]) <= Date.now()), "a time to come is use");
  await arrives(stays, signedOut);
  assert(await page.isVisible("text=Sign out"), "an earlier sign-out takes the place of the portal");
  // Nor does what the page asks by itself show anything after that time, before the timer has noticed.
  const { go: polled, route: poll } = hold();
  await page.route("**/api/status", poll, { times: 1 });
  const polls = page.waitForRequest("**/api/status");
  await page.reload();
  await polls;
  await page.waitForSelector("text=Sign out");
  await later(16);
  await comesLate("the servers' state", "**/api/status", polled);
  const unnoticed = await reloads();
  signOuts = 0;
  await later(16);
  await comesLate("a reload after the idle time", "**/api/portal?alone=true", unnoticed);
  await page.waitForSelector("text=nothing happened here");
  await page.clock.fastForward("00:11");
  await page.waitForTimeout(500);
  assert.equal(signOuts, 1, "the page left the portal more than once");
  await page.unroute(stays);
  await page.reload();
  await page.waitForSelector("text=Sign out");

  // One browser is one device, however often it signs in, but the portal counts apart.
  await page.goto(`${request}&prompt=login`);
  await page.click("text=Use your passkey");
  await page.waitForSelector("text=Continue as Ada Lovelace");
  await page.click("text=Continue to Notes");
  await arrived();
  await page.goto(account);
  const mine = page.locator("section:has(h2:text-is('Devices')) > ul > li");
  const desk = mine.filter({ hasText: "· from 127.0.0.1" }).filter({ hasText: "2 sign-ins" });
  await desk.waitFor(); // counting waits for nothing
  assert.deepEqual([await mine.count(), await desk.count(), await mine.locator(".tag:text-is('New')").count()], [2, 1, 2]);
  await desk.locator("text=Rename").click();
  await page.fill("dialog input", "Desk");
  await page.press("dialog input", "Enter");
  await desk.locator("strong:has-text('Desk')").waitFor();
  await desk.locator("summary").click();
  assert.equal(await desk.locator("li:has-text('Notes')").count(), 2);
  if (shots) {
    await page.waitForTimeout(800);
    await mine.last().scrollIntoViewIfNeeded();
    await page.screenshot({ path: join(shots, "own-devices.png") });
    await page.setViewportSize({ width: 360, height: 720 });
    await fits("one's own devices");
    await desk.scrollIntoViewIfNeeded();
    await page.screenshot({ path: join(shots, "own-devices-phone.png") });
    await page.setViewportSize({ width: 760, height: 720 });
  }
  await desk.locator("li").last().locator("text=End").click();
  await desk.waitFor({ state: "detached" });
  await page.click("li:has-text('Desk') >> text=Notes");

  // Sessions from before the servers knew devices have a row each, however alike. What another server says is its own is never joined with
  // one from elsewhere, though it has the same ID, and ending it asks no other.
  const where = "auth2.demo.localhost:28081";
  await page.route(known, async (route) => {
    const response = await route.fetch();
    const { portal } = await response.json() as { portal: { sessions: { device?: object }[] } };
    const { device, ...alike } = { ...portal.sessions[0], current: false };
    const sessions = [{ ...alike, id: "one" }, { ...alike, id: "two" }, { ...alike, id: "one", where }, { ...alike, id: "three", device }, { ...alike, id: "four", device: { ...device, one: "alone", said: true }, where }];
    await route.fulfill({ response, json: { portal: { ...portal, sessions } } });
  });
  await page.reload();
  await mine.nth(4).waitFor();
  assert.deepEqual([await mine.count(), await mine.locator("summary").count()], [5, 0]);
  assert.equal(await mine.locator("text=says that it's this device").count(), 0, "one that's alone is no other");
  assert.equal(await mine.nth(0).locator(".who").textContent(), await mine.nth(1).locator(".who").textContent());
  for (const [row, path, named] of [[1, "sessions", "two"], [2, "sessions", "one"], [4, "devices", ""]] as const) {
    await page.route(`**/api/${path}/end`, (route) => route.fulfill({ json: {} }), { times: 1 });
    const asked = page.waitForRequest(`**/api/${path}/end`);
    const drawn = page.waitForResponse(known);
    await mine.nth(row).locator("text=End").click();
    const said = (await asked).postDataJSON() as { session?: string; where: string };
    assert.deepEqual([said.session ?? "", said.where === where], [named, row > 1]);
    await drawn;
  }
  await page.unroute(known);
  await page.reload();

  // What happened is there within a second or so, a page at a time.
  const history = page.locator("dialog.history");
  await page.click("text=Show yours");
  await history.locator("li:has-text('App opened') >> text=app notes").first().waitFor();
  if (shots) await page.screenshot({ path: join(shots, "history.png") });
  await page.setViewportSize({ width: 390, height: 780 });
  await fits("the history");
  if (shots) await page.screenshot({ path: join(shots, "history-phone.png") });
  await page.setViewportSize({ width: 760, height: 720 });
  await history.locator("text='Close'").click();
  await history.waitFor({ state: "detached" });
  // What a stranger's browser calls itself stays one value, whatever it looks like.
  const agent = "x · client 192.0.2.1 client 192.0.2.1 · person 1 · reason approved \u202e1.2.0.291";
  await page.route("**/api/history*", (route) => route.fulfill({ json: { entries: [
    { number: 1, before: "", id: "a", time: "2026-10-01T00:00:00Z", server: "auth.demo.localhost", event: "sign_in_failed", client: "203.0.113.9", agent, reason: "wrong_answer" }] } }), { times: 1 });
  await page.click("text=Show yours");
  await history.locator("li:has-text('Sign in failed')").waitFor();
  assert.deepEqual(await history.locator("li bdi").allTextContents(), ["203.0.113.9", agent, "wrong_answer"]);
  if (shots) await page.screenshot({ path: join(shots, "history-stranger.png") });
  await history.locator("text='Close'").click();
  await history.waitFor({ state: "detached" });
  // An app may have the ID of an account. Then it keeps that, and doesn't get the person's name.
  await page.route("**/api/history*", (route) => route.fulfill({ json: { entries: [
    { number: 1, before: "", id: "a", time: "2026-10-01T00:00:00Z", server: "auth.demo.localhost", event: "token_used", person: "1", by: "1", app: "1" },
    { number: 2, before: "", id: "b", time: "2026-10-01T00:00:00Z", server: "auth.demo.localhost", event: "person_blocked", person: "1", by: "1" }] } }), { times: 1 });
  await page.click("text=Show everyone's");
  await history.locator("li:has-text('Token used')").waitFor();
  assert.deepEqual(await history.locator("li bdi").allTextContents(), ["Ada Lovelace", "1", "1", "Ada Lovelace", "Ada Lovelace"]);
  await history.locator("text='Close'").click();
  await history.waitFor({ state: "detached" });
  await page.click("text=Show everyone's");
  await history.locator("li").first().waitFor();
  const older = history.locator("text=Show older");
  while (await older.isVisible()) {
    const before = await history.locator("li").count();
    await older.click();
    await history.locator("li").nth(before).waitFor();
  }
  assert.equal(await history.locator("li:has-text('Server started')").count(), 1);
  assert.match(await history.locator("li:has-text('Account saved'):has-text('person Ada Lovelace')").last().textContent() ?? "", /Is: name: "Ada/);
  await history.locator("text='Close'").click();
  await history.waitFor({ state: "detached" });

  // Leaving: the app's device from the portal, then the portal, then the sign-in page's own list.
  await page.click("li:has-text('Notes') >> text=End");
  await page.waitForSelector("li:has-text('Notes')", { state: "detached" });
  await page.emulateMedia({ reducedMotion: "no-preference" }); // as most people have it
  await page.click("text=Sign out");
  await page.waitForSelector("text=Use a signed line");
  await page.goto(request);
  await page.click("text=Use your passkey");
  await page.waitForSelector("text=Continue as Ada Lovelace");
  await page.emulateMedia({ reducedMotion });
  // One that wants a fresh passkey takes only the answer to its own prompt, which a reload doesn't lose.
  await page.goto(`${request}&prompt=login`);
  await page.click("text=Use your passkey");
  await page.waitForSelector("text=Continue as Ada Lovelace");
  await page.reload();
  await page.click("li button >> text=Ada Lovelace");
  await arrived();
  await page.goto(`${auth}/`);
  await page.click("text=Sign out");
  await page.waitForSelector("text=Open an app to sign in");
  assert.deepEqual(await Promise.all(problems.map(async (problem) => `${problem} ${await answers.get(problem.split(" ").at(-1) ?? "") ?? ""}`.trim())), []);

  if (picture) {
    const image = (bytes: Buffer) => `<img src="data:image/png;base64,${bytes.toString("base64")}" width="760">`;
    const blank = await browser.newPage({ viewport: { width: 1520, height: 720 } });
    await blank.setContent(`<body style="margin:0;display:flex">${image(signIn)}${image(portal)}`);
    await blank.screenshot({ path: picture, type: "jpeg", quality: 85 });
  }
} finally {
  await browser.close();
}

/** Takes a picture once the page has come to rest. */
async function shoot(page: Page) {
  await page.mouse.move(0, 0);
  await page.waitForTimeout(1200);
  return page.screenshot();
}
