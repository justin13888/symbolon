import { explain, h, showCard } from "./page";
import { joinPage, linePage, portalPage } from "./portal";
import { accountsPage, loginPage } from "./signin";

const pages: Record<string, () => Promise<void>> = {
  accounts: accountsPage,
  login: loginPage,
  portal: () => portalPage(),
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
