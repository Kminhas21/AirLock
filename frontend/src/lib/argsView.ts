// argsView.ts — the arguments of a held call as text, and whether that text is EXACTLY what will run. A human must not approve what
// the page could not show: then Approve is off (Deny stays).

export interface ArgsView {
  text: string;
  /** Why the text is not exactly what will run; null: it is. */
  inexact: string | null;
}

/** 1 followed by 400 zeros is Infinity after JSON.parse, and printed as null. */
function hasInfiniteNumber(root: unknown): boolean {
  const todo: unknown[] = [root];
  while (todo.length > 0) {
    const v = todo.pop();
    if (typeof v === "number") {
      if (!Number.isFinite(v)) return true;
    } else if (typeof v === "object" && v !== null) {
      for (const x of Object.values(v)) todo.push(x);
    }
  }
  return false;
}

/** exact: the hub's `args_text`, sent only when JSON.parse rounds an integer in `args` (beyond 2^53): it has the real digits. */
export function argsView(args: unknown, exact?: string | null): ArgsView {
  if (typeof exact === "string") return { text: exact, inexact: null };
  try {
    const text = JSON.stringify(args, null, 2) ?? "";
    return { text, inexact: hasInfiniteNumber(args) ? "it has a number too large for the browser" : null };
  } catch {
    return { text: "(arguments could not be displayed)", inexact: "the browser could not display it" };
  }
}
