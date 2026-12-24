// argsView.ts — the arguments of a held call as text, and whether that text is EXACTLY what will run. A human must not approve what
// the page could not show: then Approve is off (Deny stays).

export interface ArgsView {
  text: string;
  /** Why the text is not exactly what will run; null: it is. */
  inexact: string | null;
}

/** JSON.parse turns 9007199254740993 into 9007199254740992 and 1e999 into Infinity (printed as null). */
function hasInexactNumber(root: unknown): boolean {
  const todo: unknown[] = [root];
  while (todo.length > 0) {
    const v = todo.pop();
    if (typeof v === "number") {
      if (!Number.isFinite(v) || (Number.isInteger(v) && !Number.isSafeInteger(v))) return true;
    } else if (typeof v === "object" && v !== null) {
      for (const x of Object.values(v)) todo.push(x);
    }
  }
  return false;
}

export function argsView(args: unknown): ArgsView {
  try {
    const text = JSON.stringify(args, null, 2) ?? "";
    return { text, inexact: hasInexactNumber(args) ? "it has a number too large for the browser to show exactly" : null };
  } catch {
    return { text: "(arguments could not be displayed)", inexact: "the browser could not display it" };
  }
}
