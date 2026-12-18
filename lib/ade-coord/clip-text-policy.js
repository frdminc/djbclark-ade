// Clipboard text policy for the ADE NATS clipboard relay (`ADE_CLIP_V1`). Dependency-free on purpose: the Python
// tests load it with plain `node` to prove that `bin/ade_clip.py` refuses exactly the same set (issues #1573, #1603).
// Code-point comparisons, no regex literals (oxlint no-control-regex). Refuse, never strip.

// Refuses NUL (0x00), C0 controls except TAB/LF/CR (0x01-0x08, 0x0B-0x0C, 0x0E-0x1F including ESC 0x1B),
// DEL (0x7F), and C1 controls (U+0080-U+009F).
export function isForbiddenClipControlCodeUnit(cp) {
  return (cp < 0x20 && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) || cp === 0x7f || (cp >= 0x80 && cp <= 0x9f);
}

// Refuses Unicode bidi controls and zero-width characters (operator ruling 2026-12-18, #1573 Part 2) plus
// invisible Unicode tag characters U+E0000-U+E007F (#1603: language tag U+E0001, ASCII tag block U+E0020-U+E007E,
// cancel tag U+E007F, and reserved code points in the block):
// U+061C, U+200B-U+200F, U+202A-U+202E, U+2060, U+2066-U+2069, U+FEFF, U+E0000-U+E007F.
// This also refuses ZWJ (U+200D) and ZWNJ (U+200C). `bin/ade_clip.py` FORBIDDEN_FORMAT_RE keeps the same set.
export function isForbiddenClipFormatCodePoint(cp) {
  return (
    cp === 0x061c ||
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x202a && cp <= 0x202e) ||
    cp === 0x2060 ||
    (cp >= 0x2066 && cp <= 0x2069) ||
    cp === 0xfeff ||
    (cp >= 0xe0000 && cp <= 0xe007f)
  );
}

export const isForbiddenClipFormatCodeUnit = isForbiddenClipFormatCodePoint;

export function hasForbiddenClipControlChar(text) {
  if (typeof text !== "string") return false;
  for (let i = 0; i < text.length; i++) {
    if (isForbiddenClipControlCodeUnit(text.charCodeAt(i))) return true;
  }
  return false;
}

export function hasForbiddenClipFormatChar(text) {
  if (typeof text !== "string") return false;
  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i);
    if (isForbiddenClipFormatCodePoint(cp)) return true;
    i += cp > 0xffff ? 2 : 1;
  }
  return false;
}

// Every BMP UTF-16 code unit refused (control + format), ascending. Pinned by both test suites.
export function refusedClipCodeUnits() {
  const out = [];
  for (let cp = 0; cp <= 0xffff; cp++) {
    if (isForbiddenClipControlCodeUnit(cp) || isForbiddenClipFormatCodePoint(cp)) out.push(cp);
  }
  return out;
}

// Every Unicode scalar value refused across U+0000-U+10FFFF (control + format + Unicode tags), ascending.
export function refusedClipCodePoints() {
  const out = [];
  for (let cp = 0; cp <= 0x10ffff; cp++) {
    if (cp >= 0xd800 && cp <= 0xdfff) continue;
    if (isForbiddenClipControlCodeUnit(cp) || isForbiddenClipFormatCodePoint(cp)) out.push(cp);
  }
  return out;
}
