import { useEffect, useState } from "react";
import { resetStandaloneInstallationId } from "../utils/deviceId";

interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: "accepted" | "dismissed"; platform: string }>;
}

export type ClientPlatformOS = "android" | "ios" | "windows" | "macos" | "linux" | "other";

export function usePWAInstall() {
  const [deferredPrompt, setDeferredPrompt] = useState<BeforeInstallPromptEvent | null>(
    null
  );
  const [isInstalled, setIsInstalled] = useState(false);
  const [platformOS, setPlatformOS] = useState<ClientPlatformOS>("other");

  useEffect(() => {
    const isStandalone =
      window.matchMedia("(display-mode: standalone)").matches ||
      window.matchMedia("(display-mode: window-controls-overlay)").matches ||
      (window.navigator as unknown as { standalone?: boolean }).standalone === true;
    setIsInstalled(isStandalone);

    const ua = window.navigator.userAgent.toLowerCase();
    const plat = (window.navigator.platform || "").toLowerCase();

    if (/iphone|ipad|ipod/.test(ua) || (plat === "macintel" && navigator.maxTouchPoints > 1)) {
      setPlatformOS("ios");
    } else if (/android/.test(ua)) {
      setPlatformOS("android");
    } else if (/win/.test(plat) || /windows/.test(ua)) {
      setPlatformOS("windows");
    } else if (/mac/.test(plat) || /macintosh/.test(ua)) {
      setPlatformOS("macos");
    } else if (/linux|x11/.test(plat) || /linux/.test(ua)) {
      setPlatformOS("linux");
    } else {
      setPlatformOS("other");
    }

    const handleBeforeInstallPrompt = (e: Event) => {
      e.preventDefault();
      setDeferredPrompt(e as BeforeInstallPromptEvent);
    };

    const handleAppInstalled = () => {
      resetStandaloneInstallationId();
      setIsInstalled(true);
      setDeferredPrompt(null);
    };

    window.addEventListener("beforeinstallprompt", handleBeforeInstallPrompt);
    window.addEventListener("appinstalled", handleAppInstalled);

    return () => {
      window.removeEventListener("beforeinstallprompt", handleBeforeInstallPrompt);
      window.removeEventListener("appinstalled", handleAppInstalled);
    };
  }, []);

  const install = async () => {
    if (!deferredPrompt) return false;
    await deferredPrompt.prompt();
    const { outcome } = await deferredPrompt.userChoice;
    if (outcome === "accepted") {
      resetStandaloneInstallationId();
      setIsInstalled(true);
      setDeferredPrompt(null);
      return true;
    }
    return false;
  };

  const isDesktop =
    platformOS === "windows" || platformOS === "macos" || platformOS === "linux";

  return {
    isInstallable: Boolean(deferredPrompt),
    isInstalled,
    isIOS: platformOS === "ios",
    isDesktop,
    platformOS,
    install,
  };
}

export function useOnlineStatus(): boolean {
  const [isOnline, setIsOnline] = useState(
    typeof navigator !== "undefined" ? navigator.onLine : true
  );

  useEffect(() => {
    const onOnline = () => setIsOnline(true);
    const onOffline = () => setIsOnline(false);

    window.addEventListener("online", onOnline);
    window.addEventListener("offline", onOffline);

    return () => {
      window.removeEventListener("online", onOnline);
      window.removeEventListener("offline", onOffline);
    };
  }, []);

  return isOnline;
}
