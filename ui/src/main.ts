import { explain, h, showCard } from "./page";
import { arrivePage, joinPage, linePage } from "./portal";
import { accountsPage, devicePage, loginPage } from "./signin";

const pages: Record<string, () => Promise<void>> = {
  accounts: accountsPage,
  login: loginPage,
  device: devicePage,
  portal: arrivePage,
  join: joinPage,
  line: linePage,
};

// A page the browser kept may show what's no longer true.
addEventListener("pageshow", (event) => {
  if (event.persisted) location.reload();
});

try {
  await pages[document.body.dataset["page"] ?? ""]?.();
} catch (error) {
  await showCard("That didn't work", "broken", h("p", { className: "lead" }, explain(error)));
}
