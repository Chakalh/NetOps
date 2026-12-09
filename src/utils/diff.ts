export type DiffLineType = "unchanged" | "added" | "removed" | "modified";

export interface SplitDiffRow {
  type: DiffLineType;
  leftLineNumber: number | null;
  rightLineNumber: number | null;
  leftText: string;
  rightText: string;
}

export interface DiffStats {
  added: number;
  removed: number;
  modified: number;
  unchanged: number;
}

export interface DiffResult {
  rows: SplitDiffRow[];
  stats: DiffStats;
  unifiedPatch: string;
}

type RawOp =
  | { kind: "equal"; leftIdx: number; rightIdx: number; text: string }
  | { kind: "remove"; leftIdx: number; text: string }
  | { kind: "add"; rightIdx: number; text: string };

function computeLcsOps(leftLines: string[], rightLines: string[]): RawOp[] {
  const m = leftLines.length;
  const n = rightLines.length;

  // Guard against extreme pathological files by trimming only if > 2500 lines
  if (m * n > 2500000) {
    // Fallback linear matching for ultra-large files
    const ops: RawOp[] = [];
    const max = Math.max(m, n);
    for (let i = 0; i < max; i++) {
      if (i < m && i < n) {
        if (leftLines[i] === rightLines[i]) {
          ops.push({ kind: "equal", leftIdx: i, rightIdx: i, text: leftLines[i] });
        } else {
          ops.push({ kind: "remove", leftIdx: i, text: leftLines[i] });
          ops.push({ kind: "add", rightIdx: i, text: rightLines[i] });
        }
      } else if (i < m) {
        ops.push({ kind: "remove", leftIdx: i, text: leftLines[i] });
      } else if (i < n) {
        ops.push({ kind: "add", rightIdx: i, text: rightLines[i] });
      }
    }
    return ops;
  }

  // Standard DP LCS table using flat Int32Array for speed
  const cols = n + 1;
  const dp = new Int32Array((m + 1) * cols);

  for (let i = m - 1; i >= 0; i--) {
    const rowOffset = i * cols;
    const nextRowOffset = (i + 1) * cols;
    for (let j = n - 1; j >= 0; j--) {
      if (leftLines[i] === rightLines[j]) {
        dp[rowOffset + j] = dp[nextRowOffset + j + 1] + 1;
      } else {
        const down = dp[nextRowOffset + j];
        const right = dp[rowOffset + j + 1];
        dp[rowOffset + j] = down >= right ? down : right;
      }
    }
  }

  const ops: RawOp[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (leftLines[i] === rightLines[j]) {
      ops.push({ kind: "equal", leftIdx: i, rightIdx: j, text: leftLines[i] });
      i++;
      j++;
    } else if (dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)]) {
      ops.push({ kind: "remove", leftIdx: i, text: leftLines[i] });
      i++;
    } else {
      ops.push({ kind: "add", rightIdx: j, text: rightLines[j] });
      j++;
    }
  }
  while (i < m) {
    ops.push({ kind: "remove", leftIdx: i, text: leftLines[i] });
    i++;
  }
  while (j < n) {
    ops.push({ kind: "add", rightIdx: j, text: rightLines[j] });
    j++;
  }

  return ops;
}

export function computeLineDiff(originalText: string, correctedText: string): DiffResult {
  const leftLines = originalText.replace(/\r\n/g, "\n").split("\n");
  const rightLines = correctedText.replace(/\r\n/g, "\n").split("\n");
  const ops = computeLcsOps(leftLines, rightLines);

  const rows: SplitDiffRow[] = [];
  const stats: DiffStats = {
    added: 0,
    removed: 0,
    modified: 0,
    unchanged: 0,
  };

  // Group consecutive remove/add hunks to pair into "modified" rows cleanly
  let idx = 0;
  const unifiedLines: string[] = [
    "--- configuration_origine",
    "+++ configuration_corrigee",
  ];

  while (idx < ops.length) {
    const op = ops[idx];
    if (op.kind === "equal") {
      rows.push({
        type: "unchanged",
        leftLineNumber: op.leftIdx + 1,
        rightLineNumber: op.rightIdx + 1,
        leftText: op.text,
        rightText: op.text,
      });
      stats.unchanged++;
      unifiedLines.push(` ${op.text}`);
      idx++;
      continue;
    }

    const removes: Array<Extract<RawOp, { kind: "remove" }>> = [];
    const adds: Array<Extract<RawOp, { kind: "add" }>> = [];

    while (idx < ops.length && ops[idx].kind !== "equal") {
      const current = ops[idx];
      if (current.kind === "remove") {
        removes.push(current);
      } else if (current.kind === "add") {
        adds.push(current);
      }
      idx++;
    }

    for (const r of removes) {
      unifiedLines.push(`-${r.text}`);
    }
    for (const a of adds) {
      unifiedLines.push(`+${a.text}`);
    }

    const pairedCount = Math.min(removes.length, adds.length);
    for (let k = 0; k < pairedCount; k++) {
      rows.push({
        type: "modified",
        leftLineNumber: removes[k].leftIdx + 1,
        rightLineNumber: adds[k].rightIdx + 1,
        leftText: removes[k].text,
        rightText: adds[k].text,
      });
      stats.modified++;
    }

    for (let k = pairedCount; k < removes.length; k++) {
      rows.push({
        type: "removed",
        leftLineNumber: removes[k].leftIdx + 1,
        rightLineNumber: null,
        leftText: removes[k].text,
        rightText: "",
      });
      stats.removed++;
    }

    for (let k = pairedCount; k < adds.length; k++) {
      rows.push({
        type: "added",
        leftLineNumber: null,
        rightLineNumber: adds[k].rightIdx + 1,
        leftText: "",
        rightText: adds[k].text,
      });
      stats.added++;
    }
  }

  return {
    rows,
    stats,
    unifiedPatch: unifiedLines.join("\n"),
  };
}

export function filterDiffRowsWithContext(
  rows: SplitDiffRow[],
  contextRadius = 2
): Array<SplitDiffRow | { type: "ellipsis"; hiddenCount: number }> {
  const changedIndices = new Set<number>();
  rows.forEach((row, index) => {
    if (row.type !== "unchanged") {
      for (
        let c = Math.max(0, index - contextRadius);
        c <= Math.min(rows.length - 1, index + contextRadius);
        c++
      ) {
        changedIndices.add(c);
      }
    }
  });

  if (changedIndices.size === 0) {
    return rows;
  }

  const output: Array<SplitDiffRow | { type: "ellipsis"; hiddenCount: number }> = [];
  let hiddenRun = 0;

  rows.forEach((row, index) => {
    if (changedIndices.has(index)) {
      if (hiddenRun > 0) {
        output.push({ type: "ellipsis", hiddenCount: hiddenRun });
        hiddenRun = 0;
      }
      output.push(row);
    } else {
      hiddenRun++;
    }
  });

  if (hiddenRun > 0) {
    output.push({ type: "ellipsis", hiddenCount: hiddenRun });
  }

  return output;
}
