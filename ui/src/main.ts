import { explain, h, showCard } from "./page";
import { portalPage, recoverPage } from "./portal";
import { accountsPage, loginPage } from "./signin";

const pages: Record<string, () => Promise<void>> = {
  accounts: accountsPage,
  login: loginPage,
  portal: portalPage,
  recover: recoverPage,
};

// A page the browser kept may show what's no longer true.
addEventListener("pageshow", (event) => {
  if (event.persisted) location.reload();
});

try {
  await pages[document.body.dataset["page"] ?? ""]?.();
} catch (error) {
  await showCard("Can't sign in", "broken", h("p", { className: "lead" }, explain(error)));
}
