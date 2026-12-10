import { createRoot } from "react-dom/client";
import { registerSW } from "virtual:pwa-register";
import App from "./App.tsx";
import "./index.css";

if (import.meta.env.PROD) {
  registerSW({ immediate: true });
} else if ("serviceWorker" in navigator) {
  navigator.serviceWorker
    .getRegistrations()
    .then((regs) => {
      let unregisteredActiveDevSw = false;
      for (const reg of regs) {
        const scriptUrl = reg.active?.scriptURL || reg.installing?.scriptURL || reg.waiting?.scriptURL || "";
        if (scriptUrl.includes("dev-sw")) {
          if (navigator.serviceWorker.controller) {
            unregisteredActiveDevSw = true;
          }
          void reg.unregister();
        }
      }
      if (unregisteredActiveDevSw) {
        window.location.reload();
      }
    })
    .catch(() => {
      // ignore service worker cleanup errors
    });
}

createRoot(document.getElementById("root")!).render(<App />);
