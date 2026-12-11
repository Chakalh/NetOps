import { createContext, ReactNode, useCallback, useContext, useState } from "react";

const LEARNING_MODE_STORAGE_KEY = "netops_learning_mode_enabled";

interface LearningModeContextValue {
  learningModeEnabled: boolean;
  setLearningModeEnabled: (enabled: boolean) => void;
  toggleLearningMode: () => void;
}

const LearningModeContext = createContext<LearningModeContextValue>({
  learningModeEnabled: true,
  setLearningModeEnabled: () => {},
  toggleLearningMode: () => {},
});

function readStoredLearningMode(): boolean {
  try {
    const saved = localStorage.getItem(LEARNING_MODE_STORAGE_KEY);
    if (saved === "false") return false;
    if (saved === "true") return true;
  } catch {
    // ignore storage errors
  }
  return true;
}

export function LearningModeProvider({ children }: { children: ReactNode }) {
  const [learningModeEnabled, setLearningModeState] = useState<boolean>(readStoredLearningMode);

  const setLearningModeEnabled = useCallback((enabled: boolean) => {
    setLearningModeState(enabled);
    try {
      localStorage.setItem(LEARNING_MODE_STORAGE_KEY, String(enabled));
    } catch {
      // ignore storage errors
    }
  }, []);

  const toggleLearningMode = useCallback(() => {
    setLearningModeState((prev) => {
      const next = !prev;
      try {
        localStorage.setItem(LEARNING_MODE_STORAGE_KEY, String(next));
      } catch {
        // ignore storage errors
      }
      return next;
    });
  }, []);

  return (
    <LearningModeContext.Provider
      value={{ learningModeEnabled, setLearningModeEnabled, toggleLearningMode }}
    >
      {children}
    </LearningModeContext.Provider>
  );
}

export function useLearningMode(): LearningModeContextValue {
  return useContext(LearningModeContext);
}
