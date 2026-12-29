import "./styles/deploymatic.css";
import App from "./App.html";
import { ignoreDragsOutside } from "./lib/outside.js";

ignoreDragsOutside();
App.mount("#app");

// Secret fields are text inputs masked with -webkit-text-security (see
// .secret-mask). A browser without it would show them in clear: give those
// inputs type="password" back, and text while revealed.
if (typeof CSS !== "undefined" && !CSS.supports("-webkit-text-security", "disc")) {
  const remask = () => {
    for (const el of document.querySelectorAll("input.secret-mask")) {
      const type = el.classList.contains("revealed") ? "text" : "password";
      if (el.type !== type) el.type = type;
    }
  };
  remask();
  new MutationObserver(remask).observe(document.body, {
    subtree: true,
    childList: true,
    attributes: true,
    attributeFilter: ["class"],
  });
}
