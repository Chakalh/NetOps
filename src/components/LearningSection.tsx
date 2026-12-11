import { useState } from "react";
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  EyeOff,
  GraduationCap,
  HelpCircle,
  RotateCcw,
  XCircle,
} from "lucide-react";
import { ModuleId } from "../types/netops";
import { MODULE_LEARNING_GUIDES } from "../data/learningContent";
import { useLearningMode } from "../contexts/LearningModeContext";

interface LearningSectionProps {
  moduleId: ModuleId;
}

type LearningTab = "concepts" | "pitfalls" | "quiz";

export function LearningSection({ moduleId }: LearningSectionProps) {
  const { learningModeEnabled, setLearningModeEnabled } = useLearningMode();
  const guide = MODULE_LEARNING_GUIDES[moduleId];
  const [open, setOpen] = useState(true);
  const [activeTab, setActiveTab] = useState<LearningTab>("concepts");
  const [answers, setAnswers] = useState<Record<string, number>>({});

  if (!learningModeEnabled) {
    return null;
  }

  const answeredCount = Object.keys(answers).length;
  const correctCount = guide.quiz.reduce(
    (acc, q) => (answers[q.id] === q.correctIndex ? acc + 1 : acc),
    0
  );

  return (
    <section className="rounded-xl border border-slate-800 bg-[#0F172A] overflow-hidden">
      {/* Header */}
      <div className="px-5 py-3.5 border-b border-slate-800 bg-[#131C31] flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <div className="w-8 h-8 rounded-lg bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center shrink-0">
            <GraduationCap className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-slate-100 truncate">
              {guide.title}
            </h3>
            <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
              <span>{guide.level}</span>
              <span aria-hidden="true">·</span>
              <span className="truncate">{guide.objective}</span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <span>{open ? "Réduire le cours" : "Ouvrir l'apprentissage"}</span>
            {open ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
          </button>
          <button
            type="button"
            onClick={() => setLearningModeEnabled(false)}
            title="Désactiver le mode apprentissage (réactivable dans la barre supérieure)"
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-slate-800/80 hover:bg-slate-700 text-slate-400 hover:text-slate-200 border border-slate-700 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <EyeOff className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">Désactiver</span>
          </button>
        </div>
      </div>

      {open && (
        <div className="p-5 space-y-4">
          {/* Sub-tabs */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5 p-1 rounded-lg bg-[#080D1A] border border-slate-800">
              <button
                type="button"
                onClick={() => setActiveTab("concepts")}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  activeTab === "concepts"
                    ? "bg-cyan-500 text-slate-950"
                    : "text-slate-300 hover:text-white"
                }`}
              >
                <BookOpen className="w-3.5 h-3.5" />
                <span>Notions clés & Méthode</span>
              </button>

              <button
                type="button"
                onClick={() => setActiveTab("pitfalls")}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  activeTab === "pitfalls"
                    ? "bg-cyan-500 text-slate-950"
                    : "text-slate-300 hover:text-white"
                }`}
              >
                <AlertTriangle className="w-3.5 h-3.5" />
                <span>Erreurs fréquentes ({guide.pitfalls.length})</span>
              </button>

              <button
                type="button"
                onClick={() => setActiveTab("quiz")}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  activeTab === "quiz"
                    ? "bg-cyan-500 text-slate-950"
                    : "text-slate-300 hover:text-white"
                }`}
              >
                <HelpCircle className="w-3.5 h-3.5" />
                <span>
                  Quiz Apprenti ({answeredCount}/{guide.quiz.length})
                </span>
              </button>
            </div>

            {activeTab === "quiz" && answeredCount > 0 && (
              <div className="flex items-center gap-3 text-xs font-mono tabular-nums">
                <span className="text-emerald-400 font-semibold">
                  Score : {correctCount} / {guide.quiz.length}
                </span>
                <button
                  type="button"
                  onClick={() => setAnswers({})}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 font-sans cursor-pointer"
                >
                  <RotateCcw className="w-3 h-3" />
                  <span>Recommencer</span>
                </button>
              </div>
            )}
          </div>

          {/* Tab 1: Concepts */}
          {activeTab === "concepts" && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
              {guide.concepts.map((c) => (
                <div
                  key={c.title}
                  className="rounded-lg border border-slate-800 bg-[#080D1A] p-4 space-y-2.5"
                >
                  <div className="text-xs font-semibold text-cyan-300">{c.title}</div>
                  <p className="text-xs text-slate-300 leading-relaxed">{c.summary}</p>
                  <div className="rounded bg-[#0B1222] border border-slate-800 px-3 py-2 font-mono text-[11px] text-emerald-300 break-words">
                    {c.formulaOrCli}
                  </div>
                  <p className="text-[11px] text-slate-400 leading-relaxed">
                    <span className="text-slate-200 font-medium">Astuce terrain : </span>
                    {c.fieldTip}
                  </p>
                </div>
              ))}
            </div>
          )}

          {/* Tab 2: Pitfalls */}
          {activeTab === "pitfalls" && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
              {guide.pitfalls.map((p, idx) => (
                <div
                  key={idx}
                  className="rounded-lg border border-slate-800 bg-[#080D1A] p-4 space-y-2.5"
                >
                  <div className="text-xs font-semibold text-amber-300">
                    Piège {idx + 1} · {p.mistake}
                  </div>
                  <div className="text-[11px] text-rose-300/90 leading-relaxed">
                    <span className="font-semibold">Impact : </span>
                    {p.consequence}
                  </div>
                  <div className="text-[11px] text-emerald-300/90 leading-relaxed pt-1 border-t border-slate-800/80">
                    <span className="font-semibold">Réflexe TSSR : </span>
                    {p.fix}
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Tab 3: Interactive Quiz */}
          {activeTab === "quiz" && (
            <div className="space-y-3.5">
              {guide.quiz.map((q, qIdx) => {
                const chosen = answers[q.id];
                const hasAnswered = chosen !== undefined;
                return (
                  <div
                    key={q.id}
                    className="rounded-lg border border-slate-800 bg-[#080D1A] p-4 space-y-3"
                  >
                    <div className="text-xs font-semibold text-slate-100">
                      Question {qIdx + 1}. {q.question}
                    </div>
                    <div className="grid grid-cols-1 gap-2">
                      {q.options.map((opt, optIdx) => {
                        const isSelected = chosen === optIdx;
                        const isCorrectOpt = optIdx === q.correctIndex;
                        let style =
                          "bg-[#0F172A] border-slate-800 text-slate-300 hover:border-slate-600";
                        if (hasAnswered) {
                          if (isCorrectOpt) {
                            style =
                              "bg-emerald-500/15 border-emerald-500/45 text-emerald-200";
                          } else if (isSelected && !isCorrectOpt) {
                            style = "bg-rose-500/15 border-rose-500/45 text-rose-200";
                          } else {
                            style = "bg-[#0F172A] border-slate-800/60 text-slate-500";
                          }
                        }
                        return (
                          <button
                            key={optIdx}
                            type="button"
                            onClick={() =>
                              setAnswers((prev) => ({ ...prev, [q.id]: optIdx }))
                            }
                            className={`flex items-center justify-between gap-3 px-3.5 py-2.5 rounded-lg border text-left text-xs transition-colors cursor-pointer ${style}`}
                          >
                            <span>{opt}</span>
                            {hasAnswered && isCorrectOpt && (
                              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                            )}
                            {hasAnswered && isSelected && !isCorrectOpt && (
                              <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                            )}
                          </button>
                        );
                      })}
                    </div>

                    {hasAnswered && (
                      <div className="rounded-lg border border-cyan-500/25 bg-cyan-500/10 px-3 py-2 text-[11px] text-cyan-200 leading-relaxed">
                        <span className="font-semibold">Explication : </span>
                        {q.explanation}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
