// Display-safety helpers for text an agent (or a tool result) controls. The server already cleans alert strings
// (server/safe_text.py); these protect the Kill Chain DETAIL drawer, whose labelled panels (Tool, Reasoning, Result,
// Agent Response) used to render raw text with preserved newlines, so an agent could forge "Decision: APPROVE" lines.

// Every character that can hide or reorder text, except \n and \t (kept, see `panelLines`):
// - \p{Cc} C0/C1 controls; \p{Cf} format characters (bidi controls and isolates, U+061C Arabic letter mark, zero-width space/joiners,
//   U+00AD soft hyphen, U+180E, U+206A-206F, U+FEFF, U+FFF9-FFFB interlinear annotation, the tag characters U+E0001/E0020-E007F, ...);
//   \p{Zl} \p{Zp} line / paragraph separators; \p{Variation_Selector} (U+180B-180F, U+FE00-FE0F, U+E0100-E01EF);
// - U+E0000-E007F explicitly (the unassigned tag-block code points are not Cf);
// - invisible graphic characters: U+034F combining grapheme joiner, U+115F/1160/3164/FFA0 Hangul fillers, U+17B4/17B5, U+2800 braille blank.
// The `u` flag makes astral characters (tags, supplementary variation selectors) match as ONE character, so countUnsafe agrees with stripUnsafe.
// Cost: an emoji written with a presentation selector (U+FE0F) loses it and may render in text style; the character itself stays.
// (U+034F, U+1160 and U+17B4/17B5 combine with the previous character, so they sit outside the class: no-misleading-character-class)
const UNSAFE = /(?![\n\t])(?:[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Variation_Selector}\u{E0000}-\u{E007F}\u115f\u2800\u3164\uffa0]|\u034f|\u1160|\u17b4|\u17b5)/gu;

export const MAX_FIELD = 120;
export const MAX_PANEL = 20_000;

const cut = (s: string, max: number): string => (s.length > max ? `${s.slice(0, max - 1)}…` : s);

/** Remove the characters that can hide or reorder text. Newlines and tabs stay (see `panelLines`). */
export function stripUnsafe(text: unknown): string {
  return String(text ?? "").replace(UNSAFE, "");
}

/** ONE line, bounded: for labelled single-value fields (tool name, node id, decision). */
export function singleLine(text: unknown, max = MAX_FIELD): string {
  return cut(stripUnsafe(text).replace(/\s+/g, " ").trim(), max);
}

/** Lines of a multi-line agent text panel: unsafe characters removed, bounded, never empty. */
export function panelLines(text: unknown, max = MAX_PANEL): string[] {
  const t = cut(stripUnsafe(text), max).replace(/\t/g, "  ");
  return t.split("\n");
}

/** Like panelLines, plus how many characters were cut off (0 = everything is shown). A human deciding on this text must know. */
export function panelView(text: unknown, max = MAX_PANEL): { lines: string[]; hiddenChars: number } {
  const len = stripUnsafe(text).length;
  return { lines: panelLines(text, max), hiddenChars: len > max ? len - (max - 1) : 0 };
}

/** How many characters `stripUnsafe` removes: a panel that drops them says so, so a human knows the agent's text carried hidden ones. */
export function countUnsafe(text: unknown): number {
  return String(text ?? "").match(UNSAFE)?.length ?? 0;
}
