import { api, ok, type Schemas } from "./api";
import { button, explain, h } from "./page";

type Entry = Schemas["Entry"];

const times = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium" });

/** Shows a time to the second, since what follows what matters here. */
const time = (at: string) => h("time", { dateTime: at }, times.format(new Date(at)));

/** What the rows show in their own way, or not at all. The rest of an entry is shown under its own name. */
const apart = ["number", "server", "before", "id", "time", "event", "cause", "times", "first", "last", "portal", "new_device", "synced", "verified", "was", "is"];

/** Shows a value under its name, in a box of its own: a stranger chooses some, which may look like more names and values, or turn text around. */
const fact = (name: string, value: string) => h("span", {}, `${name} `, h("bdi", {}, value));

/** Shows an entry. names has whom an admin knows, by ID. */
function row(one: Entry, names: Map<string, string>) {
  const words = one.event.replaceAll("_", " ");
  const said = Object.entries(one).filter(([key]) => !apart.includes(key))
    .map(([key, value]) => fact(key, names.get(key === "person" || key === "by" && one.app === undefined ? String(value) : "") ?? String(value)));
  return h("li", {}, h("span", { className: "who" },
    h("strong", {}, words.charAt(0).toUpperCase() + words.slice(1),
      one.new_device && h("em", { className: "tag" }, "New device"), one.times !== undefined && h("em", { className: "tag" }, `${one.times} more`)),
    h("small", {}, ...(one.first !== undefined && one.last !== undefined ? [time(one.first), " to ", time(one.last)] : [time(one.time)])),
    h("small", { className: "facts" }, ...said),
    one.was !== undefined && h("small", { className: "side" }, fact("Was:", one.was)), one.is !== undefined && h("small", { className: "side" }, fact("Is:", one.is))));
}

/** Opens what's in the trail about one's own account, or as an admin about another or everyone's, newest first. */
export async function showHistory(title: string, query: { of?: string; all?: boolean }, names = new Map<string, string>()) {
  const list = h("ul"), failure = h("p", { className: "status failed", role: "alert" });
  let before: number | undefined;
  /** Adds what comes before what's there. */
  const more = async () => {
    const page = await ok(api.GET("/api/history", { params: { query: { ...query, ...(before === undefined ? {} : { before }) } } }));
    list.append(...page.entries.map((one) => row(one, names)));
    before = page.before;
    older.hidden = before === undefined;
  };
  const older = button("Show older", "quiet", () => more().catch((error: unknown) => (failure.textContent = explain(error))));
  await more();
  const dialog = h("dialog", { className: "form history", onclose: () => dialog.remove() }, h("h2", {}, title),
    h("p", { className: "note" }, "As this server wrote it down. Others keep their own."), list, failure,
    h("menu", {}, h("button", { type: "button", className: "primary", onclick: () => dialog.close() }, "Close"), older));
  document.body.append(dialog);
  dialog.showModal();
}
