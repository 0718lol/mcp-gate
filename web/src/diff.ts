export interface DiffLine {
  kind: 'same' | 'add' | 'del';
  text: string;
}

/**
 * Lightweight Myers/LCS-style line diff for crisp Before -> After snapshot previews.
 */
export function computeLineDiff(before: string | null, after: string | null): DiffLine[] {
  const a = (before ?? '').split('\n');
  const b = (after ?? '').split('\n');

  if (before === null && after !== null) {
    return b.map((text) => ({ kind: 'add', text }));
  }
  if (before !== null && after === null) {
    return a.map((text) => ({ kind: 'del', text }));
  }

  // Guard against huge files in the browser
  if (a.length * b.length > 40000) {
    return [
      ...a.map((text) => ({ kind: 'del' as const, text })),
      ...b.map((text) => ({ kind: 'add' as const, text })),
    ];
  }

  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));

  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }

  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      out.push({ kind: 'same', text: a[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      out.push({ kind: 'del', text: a[i] });
      i++;
    } else {
      out.push({ kind: 'add', text: b[j] });
      j++;
    }
  }
  while (i < m) {
    out.push({ kind: 'del', text: a[i++] });
  }
  while (j < n) {
    out.push({ kind: 'add', text: b[j++] });
  }
  return out;
}
