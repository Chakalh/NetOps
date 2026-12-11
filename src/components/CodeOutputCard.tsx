import { useState } from "react";
import { Check, CheckSquare, Copy, Download, Square } from "lucide-react";

interface CodeOutputCardProps {
  title: string;
  subtitle?: string;
  code: string;
  filename: string;
  checklist?: string[];
  altDownloadText?: string;
}

function sanitizeDownloadFilename(raw: string): string {
  const leaf = (raw || "").split(/[/\\]/).pop() || "";
  const cleaned = leaf
    .replace(/\.{2,}/g, ".")
    .replace(/[^a-zA-Z0-9._-]/g, "_")
    .replace(/^\.+/, "");
  return cleaned || "export-netops.txt";
}

export function triggerFileDownload(content: string, filename: string, mime = "text/plain;charset=utf-8") {
  const safeFilename = sanitizeDownloadFilename(filename);
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = safeFilename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function CodeOutputCard({
  title,
  subtitle,
  code,
  filename,
  checklist = [],
}: CodeOutputCardProps) {
  const [copied, setCopied] = useState(false);
  const [checkedItems, setCheckedItems] = useState<Record<number, boolean>>({});

  const lines = code.split("\n");

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Fallback
    }
  };

  const toggleCheck = (idx: number) => {
    setCheckedItems((prev) => ({ ...prev, [idx]: !prev[idx] }));
  };

  const completedCount = checklist.filter((_, i) => checkedItems[i]).length;

  return (
    <div className="rounded-xl border border-slate-800 bg-[#0F172A] overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-b border-slate-800 bg-[#131C31]">
        <div className="min-w-0">
          <h3 className="text-sm font-semibold text-slate-100 truncate">{title}</h3>
          {subtitle && (
            <p className="text-xs text-slate-400 mt-0.5 truncate">{subtitle}</p>
          )}
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {copied ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-400" />
                <span className="text-emerald-300">Copié</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5 text-cyan-400" />
                <span>Copier</span>
              </>
            )}
          </button>
          <button
            type="button"
            onClick={() => triggerFileDownload(code, filename)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Exporter {filename.split(".").pop()?.toUpperCase()}</span>
          </button>
        </div>
      </div>

      <div className="max-h-[440px] overflow-auto bg-[#080D1A] p-3 font-mono text-xs leading-6 tabular-nums">
        <table className="w-full border-collapse">
          <tbody>
            {lines.map((line, idx) => (
              <tr key={idx} className="hover:bg-slate-900/60">
                <td className="select-none pr-4 text-right text-slate-600 w-10 align-top">
                  {idx + 1}
                </td>
                <td className="text-slate-200 whitespace-pre">{line || " "}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {checklist.length > 0 && (
        <div className="border-t border-slate-800 bg-[#11192C] px-4 py-3">
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-semibold text-slate-200">
              Checklist de vérification post-déploiement
            </span>
            <span className="text-xs font-mono tabular-nums text-slate-400">
              {completedCount}/{checklist.length} validés
            </span>
          </div>
          <div className="grid grid-cols-1 gap-1.5">
            {checklist.map((item, idx) => {
              const checked = !!checkedItems[idx];
              return (
                <button
                  key={idx}
                  type="button"
                  onClick={() => toggleCheck(idx)}
                  className={`flex items-start gap-2.5 text-left px-2.5 py-1.5 rounded-lg text-xs transition-colors cursor-pointer ${
                    checked
                      ? "bg-emerald-500/10 text-emerald-300"
                      : "hover:bg-slate-800/70 text-slate-300"
                  }`}
                >
                  {checked ? (
                    <CheckSquare className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  ) : (
                    <Square className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
                  )}
                  <span className={checked ? "line-through opacity-80" : ""}>{item}</span>
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
