/**
 * Inert-text helpers for the Fleet roster.
 *
 * Every string that reaches the screen (agent titles, labels, error text) comes from agents, other tools or
 * GitHub and is untrusted. It is only ever rendered as a plain <Text> child, never as markup, a link target,
 * a style or a navigation target. This module strips what could disguise or reorder it (control and bidi
 * characters) and clamps its length.
 *
 * The stripped set is written as numeric code-point ranges, not as a regex literal, so no invisible
 * character ever appears in this source file.
 */

export const MAX_TITLE = 80;
export const MAX_LABEL = 48;
export const MAX_ID = 128;

// [low, high] inclusive code-point ranges that are removed:
const STRIPPED_RANGES = [
  [0x0000, 0x001f], // C0 controls (tab, CR, LF included: output is single-line)
  [0x007f, 0x009f], // DEL and C1 controls
  [0x00ad, 0x00ad], // soft hyphen
  [0x034f, 0x034f], // combining grapheme joiner
  [0x061c, 0x061c], // Arabic letter mark (bidi)
  [0x115f, 0x1160], // Hangul choseong/jungseong fillers (blank)
  [0x180e, 0x180e], // Mongolian vowel separator
  [0x200b, 0x200f], // zero-width space/joiners, LRM, RLM
  [0x2028, 0x202e], // line/paragraph separators, bidi embeddings and overrides
  [0x2060, 0x206f], // word joiner, invisible operators, bidi isolates, deprecated formatting
  [0x3164, 0x3164], // Hangul filler (blank)
  [0xd800, 0xdfff], // lone surrogates (for..of yields them singly)
  [0xfe00, 0xfe0f], // variation selectors
  [0xfeff, 0xfeff], // BOM / zero-width no-break space
  [0xffa0, 0xffa0], // halfwidth Hangul filler (blank)
  [0xfff9, 0xfffc], // interlinear annotation, object replacement
  [0x1d173, 0x1d17a], // musical invisible formatting
  [0xe0000, 0xe007f], // Unicode tag characters (invisible text smuggling)
  [0xe0100, 0xe01ef], // variation selectors supplement
];

function isStripped(codePoint) {
  for (const [low, high] of STRIPPED_RANGES) {
    if (codePoint >= low && codePoint <= high) return true;
  }
  return false;
}

/** Unicode-safe clamp by code points, with a one-character ellipsis. */
export function clamp(text, max) {
  const points = Array.from(text);
  if (points.length <= max) return text;
  return `${points.slice(0, Math.max(0, max - 1)).join("")}…`;
}

/**
 * Remove stripped characters (each becomes a space so words do not fuse) and collapse whitespace.
 * Does not clamp. Non-strings become "": objects are never stringified, since their toString could be
 * attacker-chosen.
 */
export function stripText(value) {
  if (typeof value !== "string") return "";
  let out = "";
  for (const ch of value) {
    out += isStripped(ch.codePointAt(0)) ? " " : ch;
  }
  return out.replace(/\s+/g, " ").trim();
}

/** A safe single-line string clamped to `max` code points. */
export function sanitizeText(value, max = MAX_TITLE) {
  return clamp(stripText(value), max);
}

const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

/** An identifier used only as a key or navigation argument. Returns "" when it is not a plain id. */
export function sanitizeId(value) {
  if (typeof value !== "string") return "";
  return ID_PATTERN.test(value) ? value : "";
}

/** True when a string carries no character the sanitizer would strip. Test helper. */
export function isInert(text) {
  if (typeof text !== "string") return false;
  for (const ch of text) {
    if (isStripped(ch.codePointAt(0))) return false;
  }
  return true;
}

/**
 * Roster-only preview: keep the head and the tail of a long title, so titles that share a long common
 * prefix still differ after clamping. Short titles pass through unchanged.
 */
export function previewText(value, max = MAX_TITLE) {
  const text = stripText(value);
  const points = Array.from(text);
  if (points.length <= max) return text;
  const tail = Math.max(8, Math.floor(max / 3));
  const head = Math.max(1, max - tail - 1);
  return `${points.slice(0, head).join("")}…${points.slice(points.length - tail).join("")}`;
}

/**
 * Make labels unique for display: an entry whose preview collides with another gets its short id appended.
 * `items` is [{ id, text }]; returns Map<id, label>. Preview text is for display only; navigation always
 * uses the full sanitized id, never a label.
 */
export function uniqueLabels(items, max = MAX_TITLE) {
  const previews = items.map((item) => ({ id: item.id, label: previewText(item.text, max) }));
  const counts = new Map();
  for (const entry of previews) counts.set(entry.label, (counts.get(entry.label) ?? 0) + 1);
  const result = new Map();
  for (const entry of previews) {
    const collides = (counts.get(entry.label) ?? 0) > 1 || entry.label === "";
    result.set(entry.id, collides ? `${entry.label || "(untitled)"} [${entry.id.slice(0, 7)}]` : entry.label);
  }
  return result;
}
