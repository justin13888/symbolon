import { Refused } from "./api";

type Child = Node | string | false | undefined;

/** Finds an element that index.html has. */
function find<E extends Element>(selector: string): E {
  const found = document.querySelector<E>(selector);
  if (!found) throw new Error(`index.html has no ${selector}`);
  return found;
}

const main = find<HTMLElement>("main");
const bar = find<HTMLElement>("header");
const token = find<SVGElement>(".token");
const brand = document.title;
const status = h("p", { className: "status", role: "status" });

/** Makes an element. Text is only ever text, never HTML. */
export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  properties: Partial<HTMLElementTagNameMap[K]> = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const element = Object.assign(document.createElement(tag), properties);
  element.append(...children.filter((child) => child !== undefined && child !== false));
  return element;
}

/** Makes a button that runs one task at a time. In a form, it never submits. */
export const button = (label: string, className: string, task: () => Promise<unknown>, ...children: Child[]) =>
  h("button", { type: "button", className, onclick: () => void run(task) }, ...(children.length ? children : [label]));

/** Puts new content on the page, moving smoothly where the browser can. */
async function change(update: () => void) {
  if (!document.startViewTransition) return update();
  const transition = document.startViewTransition(update);
  transition.ready.catch(() => {}); // it may skip the motion, but not the update
  await transition.updateCallbackDone;
}

/** Moves the focus into new content, so that keyboards and screen readers follow: to its main button, or its title. */
function focus() {
  const target = main.querySelector<HTMLElement>("[autofocus]") ?? main.querySelector("h1");
  if (target?.tagName === "H1") target.tabIndex = -1;
  target?.focus({ preventScroll: true });
}

/** Shows a card in the middle of the page. */
export const showCard = (title: string, look: "" | "joined" | "broken", ...content: Child[]) =>
  change(() => {
    document.title = `${title} · ${brand}`;
    main.className = `card sign-in ${look}`;
    bar.hidden = true;
    main.replaceChildren(token, h("h1", {}, title), ...content.filter((child) => child !== undefined && child !== false), status);
    focus();
  });

/** Shows sections under a bar. */
export const showSections = (title: string, corner: Child, ...sections: Node[]) =>
  change(() => {
    document.title = `${title} · ${brand}`;
    main.className = "portal";
    bar.hidden = false;
    bar.replaceChildren(token, h("strong", {}, brand), ...(corner ? [corner] : []));
    main.replaceChildren(...sections, status);
    focus();
  });

/** Says what happened. */
export function say(text: string, failed = false) {
  status.textContent = text;
  status.classList.toggle("failed", failed);
}

/** Puts an error in words for the person. */
export function explain(error: unknown): string {
  if (error instanceof DOMException && error.name === "NotAllowedError") return "No passkey was used. Try again.";
  if (error instanceof DOMException && error.name === "InvalidStateError") return "This device already has a passkey for this account.";
  if (error instanceof Refused) return error.message;
  console.error(error);
  return "Something went wrong. Try again.";
}

/** Runs one task at a time, with the token showing that it waits. */
export async function run(task: () => Promise<unknown>) {
  const focused = document.activeElement;
  const buttons = [...document.querySelectorAll("button")].filter((button) => !button.disabled);
  for (const button of buttons) button.disabled = true;
  document.body.classList.remove("broken");
  document.body.classList.add("waiting");
  say("");
  try {
    await task();
  } catch (error) {
    document.body.classList.add("broken");
    say(explain(error), true);
  } finally {
    document.body.classList.remove("waiting");
    for (const button of buttons) button.disabled = false;
    if (focused instanceof HTMLElement && focused.isConnected) focused.focus();
  }
}

/** Joins the token's halves, then lets the person see it. */
export async function join() {
  document.body.classList.remove("waiting");
  main.classList.add("joined");
  const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!calm) await new Promise((done) => setTimeout(done, 750));
}

/** Leaves for another page. It never finishes, so nothing can be pressed while that one loads. */
export function leave(to: string): Promise<never> {
  location.replace(to);
  return new Promise(() => {});
}

/**
 * Opens a dialog, and calls act with what was typed, if a name was asked for, when it's accepted. act runs in the click
 * or key press itself, so that it can call the browser's passkeys before awaiting anything: Safari offers its own only
 * then. Returns what act gave, or null if the dialog was cancelled.
 */
export function ask<T>(question: { title: string; text?: string; accept: string; cancel?: string; name?: string; more?: Node[] }, act: (name: string) => Promise<T>) {
  const input = h("input", { maxLength: 60, autocomplete: "off", required: true, value: question.name ?? "" });
  const dialog = h("dialog", {}, h("form", { method: "dialog", onsubmit: (event: SubmitEvent) => {
    event.preventDefault();
    done((event.submitter as HTMLButtonElement | null)?.value === "ok" ? act(input.value) : null);
    dialog.close();
  } },
    h("h2", {}, question.title),
    question.text !== undefined && h("p", {}, question.text),
    question.name !== undefined && h("label", {}, "Name ", input),
    ...(question.more ?? []),
    h("menu", {},
      h("button", { className: "primary", value: "ok" }, question.accept),
      h("button", { className: "quiet", value: "", formNoValidate: true }, question.cancel ?? "Cancel"))));
  let done: (result: T | null | Promise<T | null>) => void = () => {};
  const result = new Promise<T | null>((resolve) => (done = resolve));
  dialog.addEventListener("close", () => {
    dialog.remove();
    done(null); // Escape, or after a submit, which has already decided
  });
  document.body.append(dialog);
  dialog.showModal();
  return result;
}

/** Opens a form in a dialog, which stays open until save has worked, or until it's closed. Then comes what's next. */
export function fill(title: string, fields: Node[], accept: string, save: () => Promise<unknown>, next: () => Promise<unknown>, ...corner: Node[]) {
  const failure = h("p", { className: "status failed", role: "alert" });
  const submit = h("button", { className: "primary" }, accept);
  const dialog = h("dialog", { className: "form" }, h("form", { method: "dialog", onsubmit: (event) => {
    event.preventDefault();
    submit.disabled = true;
    failure.textContent = "";
    save().then(() => {
      dialog.close();
      void run(next);
    }, (error: unknown) => (failure.textContent = explain(error))).finally(() => (submit.disabled = false));
  } },
    h("h2", {}, title), ...fields, corner.length > 0 && h("div", { className: "cells" }, ...corner), failure,
    h("menu", {}, submit, h("button", { type: "button", className: "quiet", onclick: () => dialog.close() }, "Close"))));
  dialog.addEventListener("close", () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
  return dialog;
}
