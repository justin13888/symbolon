const $ = (selector) => document.querySelector(selector);
const main = $("main");
const status = $(".status");
const token = $(".token");
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;

async function post(path, body = {}) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const answer = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(answer.error ?? "The server didn't answer. Try again.");
  return answer;
}

// The browser's own JSON helpers are missing in older versions, and broken by some password managers.
const toBytes = (text) =>
  Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
const toText = (buffer) =>
  btoa(String.fromCharCode(...new Uint8Array(buffer))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const withBytes = (list) => list?.map((item) => ({ ...item, id: toBytes(item.id) }));

async function usePasskey({ id, options }) {
  const credential = await navigator.credentials.get({
    publicKey: { ...options, challenge: toBytes(options.challenge), allowCredentials: withBytes(options.allowCredentials) },
  });
  const { authenticatorData, clientDataJSON, signature, userHandle } = credential.response;
  return {
    id,
    answer: envelope(credential, {
      authenticatorData: toText(authenticatorData),
      clientDataJSON: toText(clientDataJSON),
      signature: toText(signature),
      userHandle: userHandle ? toText(userHandle) : undefined,
    }),
  };
}

async function createPasskey({ id, options }) {
  const credential = await navigator.credentials.create({
    publicKey: {
      ...options,
      challenge: toBytes(options.challenge),
      user: { ...options.user, id: toBytes(options.user.id) },
      excludeCredentials: withBytes(options.excludeCredentials),
    },
  });
  const { attestationObject, clientDataJSON } = credential.response;
  return {
    id,
    answer: envelope(credential, {
      attestationObject: toText(attestationObject),
      clientDataJSON: toText(clientDataJSON),
      transports: credential.response.getTransports?.() ?? [],
    }),
  };
}

const envelope = (credential, response) => ({
  id: credential.id,
  rawId: toText(credential.rawId),
  type: credential.type,
  clientExtensionResults: credential.getClientExtensionResults(),
  response,
});

const confirmWith = async (action, target = "") => usePasskey(await post("/passkey/ask", { action, target }));

function say(text, failed = false) {
  status.textContent = text;
  status.classList.toggle("failed", failed);
}

const explain = (error) => {
  if (error.name === "NotAllowedError") return "No passkey was used. Try again.";
  if (error.name === "InvalidStateError") return "This device already has a passkey for this account.";
  return error.message;
};

// run does one thing at a time, with the token showing that it's waiting.
async function run(task) {
  const focused = document.activeElement;
  const buttons = [...document.querySelectorAll("button:not(dialog *)")].filter((button) => !button.disabled);
  buttons.forEach((button) => (button.disabled = true));
  main.classList.remove("broken");
  main.classList.add("waiting");
  say("");
  try {
    await task();
  } catch (error) {
    main.classList.add("broken");
    say(explain(error), true);
  } finally {
    main.classList.remove("waiting");
    buttons.forEach((button) => (button.disabled = false));
    focused.focus();
  }
}

// go leaves the page. It never finishes, so nothing can be pressed while the next one loads.
function go(to) {
  if (to) location.replace(to);
  else location.reload();
  return new Promise(() => {});
}

async function join() {
  main.classList.replace("waiting", "joined") || main.classList.add("joined");
  if (token && !calm) await new Promise((done) => setTimeout(done, 750));
}

// ask opens the dialog and returns the name typed, true if there was none to type, or null if cancelled.
function ask({ title, text = "", button, name }) {
  const dialog = $("dialog");
  const input = dialog.querySelector("input");
  dialog.querySelector("h2").textContent = title;
  dialog.querySelector("p").textContent = text;
  dialog.querySelector("p").hidden = !text;
  dialog.querySelector(".primary").textContent = button;
  input.parentElement.hidden = name === undefined;
  input.required = name !== undefined;
  input.value = name ?? "";
  dialog.returnValue = "";
  dialog.showModal();
  return new Promise((done) => {
    dialog.addEventListener("close", () => {
      if (dialog.returnValue !== "ok") return done(null);
      done(name === undefined ? true : input.value);
    }, { once: true });
  });
}

const actions = {
  async passkey() {
    const { session } = await post("/passkey/sign-in", await usePasskey(await post("/passkey/ask")));
    await join();
    const { request } = main.dataset;
    await go(request ? `/login?request=${request}&as=${session}` : "/");
  },

  async continue(session) {
    const { next } = await post("/continue", { request: main.dataset.request, session });
    await join();
    await go(next);
  },

  async signOut(session) {
    await post("/sign-out", { session });
    await go();
  },

  async addPasskey() {
    const name = await ask({ title: "Add a passkey", text: "Confirm with a passkey you have, then create the new one.", button: "Continue", name: "" });
    if (name === null) return;
    const prompt = await post("/passkeys/begin", { ...(await confirmWith("add-passkey")), name });
    await post("/passkeys/add", { ...(await createPasskey(prompt)), name });
    await go();
  },

  async rename(passkey, { name: old }) {
    const name = await ask({ title: "Rename passkey", button: "Rename", name: old });
    if (name === null) return;
    await post("/passkeys/rename", { passkey, name });
    await go();
  },

  async remove(passkey, { name }) {
    const text = "It stops working, and every session it started ends.";
    if (!(await ask({ title: `Remove ${name}?`, text, button: "Remove" }))) return;
    await post("/passkeys/remove", { passkey, ...(await confirmWith("remove-passkey", passkey)) });
    await go();
  },

  async end(session, { confirm }) {
    const proof = confirm === undefined ? {} : await confirmWith("end-session", session);
    await post("/sessions/end", { session, ...proof });
    await go();
  },

  async block(person, { name }) {
    const text = "Every session of theirs ends, and they can't sign in until a recovery line unblocks them.";
    if (!(await ask({ title: `Block ${name}?`, text, button: "Block" }))) return;
    await post("/people/block", { person, ...(await confirmWith("block", person)) });
    await go();
  },

  async useLine() {
    const line = $("textarea").value;
    const passkey = $("input").value.trim() || "Recovery passkey";
    const { name, prompt } = await post("/recover", { line, name: passkey });
    if (prompt) await post("/recover/add", { line, ...(await createPasskey(prompt)), name: passkey });
    await join();
    say(prompt ? `Passkey added for ${name}.` : `${name} is unblocked.`);
    if (prompt) await go("/");
  },
};

document.addEventListener("click", (event) => {
  const button = event.target.closest("button");
  const action = Object.keys(actions).find((name) => button?.dataset[name] !== undefined);
  if (action) run(() => actions[action](button.dataset[action], button.dataset));
});

// Buttons do the work. The dialog's form only closes it.
document.addEventListener("submit", (event) => {
  if (event.target.method !== "dialog") event.preventDefault();
});

// A page the browser kept may show what's no longer true.
addEventListener("pageshow", (event) => {
  if (event.persisted) location.reload();
});

const formatter = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
for (const time of document.querySelectorAll("time")) time.textContent = formatter.format(new Date(time.dateTime));
