#!/usr/bin/env node
/**
 * Zero-dependency ESM bundler & safe minifier for `sdk/ts/wsp-codec.mjs` -> `sdk/ts/wsp.min.mjs`.
 *
 * Performs lexically-aware JavaScript minification:
 *   - Strips all single-line (`//`) and block/JSDoc (`/* ... *\/`) comments
 *   - Preserves string literals, regex literals (contextual division vs regex lexer),
 *     and nested template literals (`...${expr}...`) verbatim
 *   - Removes redundant whitespace and indentation while strictly preserving
 *     ASI (Automatic Semicolon Insertion) boundaries and token separation
 *   - Preserves 100% of ESM named exports identically
 *   - Reports raw and gzip-9 byte sizes before & after minification
 *   - Verifies export parity and executes the full `sdk/ts/test-codec.mjs` conformance
 *     suite directly against `sdk/ts/wsp.min.mjs`!
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import zlib from "node:zlib";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SRC_PATH = path.join(__dirname, "wsp-codec.mjs");
const OUT_PATH = path.join(__dirname, "wsp.min.mjs");
const TEST_PATH = path.join(__dirname, "test-codec.mjs");

const REGEX_PRECEDING_KEYWORDS = new Set([
  "return",
  "throw",
  "case",
  "in",
  "of",
  "typeof",
  "void",
  "delete",
  "new",
  "yield",
  "await",
  "else",
  "do",
  "instanceof",
]);

const CONTINUATION_PREV_PUNCT = new Set([
  ";",
  "{",
  ",",
  "(",
  "[",
  "?",
  ":",
  "=",
  "+=",
  "-=",
  "*=",
  "/=",
  "%=",
  "&=",
  "|=",
  "^=",
  "<<=",
  ">>=",
  ">>>=",
  "**=",
  "&&=",
  "||=",
  "??=",
  "&&",
  "||",
  "??",
  "=>",
  "+",
  "-",
  "*",
  "/",
  "%",
  "**",
  "&",
  "|",
  "^",
  "<",
  ">",
  "<=",
  ">=",
  "==",
  "!=",
  "===",
  "!==",
  "<<",
  ">>",
  ">>>",
  ".",
  "?.",
  "...",
  "!",
  "~",
]);

const CONTINUATION_PREV_KW = new Set([
  "new",
  "typeof",
  "void",
  "delete",
  "in",
  "of",
  "instanceof",
  "case",
  "else",
  "do",
  "export",
  "import",
  "async",
  "static",
  "class",
  "function",
  "const",
  "let",
  "var",
  "if",
  "for",
  "while",
  "switch",
  "try",
  "catch",
  "finally",
  "extends",
  "from",
]);

const CONTINUATION_NEXT_PUNCT = new Set([
  ";",
  "}",
  ")",
  "]",
  ",",
  ".",
  "?.",
  ":",
  "?",
  "&&",
  "||",
  "??",
  "==",
  "===",
  "!=",
  "!==",
  "<=",
  ">=",
  "<",
  ">",
  "*",
  "%",
  "**",
  "&",
  "|",
  "^",
  "<<",
  ">>",
  ">>>",
  "=",
  "+=",
  "-=",
  "*=",
  "/=",
  "%=",
  "&=",
  "|=",
  "^=",
  "<<=",
  ">>=",
  ">>>=",
  "**=",
  "&&=",
  "||=",
  "??=",
]);

const RESTRICTED_LINE_BREAK_KW = new Set([
  "return",
  "throw",
  "break",
  "continue",
  "yield",
  "debugger",
]);

const MULTI_CHAR_OPS = [
  ">>>=",
  "===",
  "!==",
  ">>>",
  "<<=",
  ">>=",
  "**=",
  "&&=",
  "||=",
  "??=",
  "...",
  "=>",
  "<=",
  ">=",
  "==",
  "!=",
  "<<",
  ">>",
  "**",
  "&&",
  "||",
  "??",
  "?.",
  "++",
  "--",
  "+=",
  "-=",
  "*=",
  "/=",
  "%=",
  "&=",
  "|=",
  "^=",
];

function isIdentStart(ch) {
  const c = ch.charCodeAt(0);
  return (
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    c === 95 ||
    c === 36 ||
    c >= 0x80
  );
}

function isIdentPart(ch) {
  const c = ch.charCodeAt(0);
  return (
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    (c >= 48 && c <= 57) ||
    c === 95 ||
    c === 36 ||
    c >= 0x80
  );
}

function isDigit(ch) {
  const c = ch.charCodeAt(0);
  return c >= 48 && c <= 57;
}

function canStartRegex(prevToken, parenStack) {
  if (!prevToken) return true;
  if (prevToken.type === "ident") {
    return REGEX_PRECEDING_KEYWORDS.has(prevToken.value);
  }
  if (prevToken.type === "punct") {
    const v = prevToken.value;
    if (v === ")" && parenStack.length > 0 && parenStack[parenStack.length - 1]) {
      return true;
    }
    if (v === ")" || v === "]" || v === "}" || v === "++" || v === "--") {
      return false;
    }
    return true;
  }
  return false;
}

/**
 * Tokenize JS/ESM source code accurately for comment/whitespace stripping.
 */
function tokenizeJs(src) {
  const tokens = [];
  const len = src.length;
  let i = 0;
  let hadNewline = false;
  let prevSig = null;

  // Stack for nested template literal `${...}` brace depths
  const templateBraceDepths = [];
  let braceDepth = 0;

  // Track whether `(...)` belongs to `if`/`while`/`for`/`with` so `) /re/` is lexed as regex
  const parenIsControlStack = [];
  let lastClosedParenWasControl = false;

  function pushToken(type, value) {
    const tok = { type, value, hadNewline };
    tokens.push(tok);
    prevSig = tok;
    hadNewline = false;
    return tok;
  }

  function scanTemplateTail(startPos) {
    let j = startPos;
    let out = "";
    while (j < len) {
      const ch = src[j];
      if (ch === "\\") {
        out += src.slice(j, j + 2);
        j += 2;
        continue;
      }
      if (ch === "`") {
        out += "`";
        j += 1;
        return { text: out, nextPos: j, ended: true };
      }
      if (ch === "$" && src[j + 1] === "{") {
        out += "${";
        j += 2;
        return { text: out, nextPos: j, ended: false };
      }
      out += ch;
      j += 1;
    }
    throw new SyntaxError("Unterminated template literal");
  }

  while (i < len) {
    const ch = src[i];

    // Whitespace
    if (ch === " " || ch === "\t" || ch === "\r" || ch === "\f" || ch === "\v" || ch === "\uFEFF") {
      i += 1;
      continue;
    }
    if (ch === "\n") {
      hadNewline = true;
      i += 1;
      continue;
    }

    // Single-line comment
    if (ch === "/" && src[i + 1] === "/") {
      i += 2;
      while (i < len && src[i] !== "\n") i += 1;
      continue;
    }

    // Multi-line comment
    if (ch === "/" && src[i + 1] === "*") {
      i += 2;
      while (i < len && !(src[i] === "*" && src[i + 1] === "/")) {
        if (src[i] === "\n") hadNewline = true;
        i += 1;
      }
      i += 2;
      continue;
    }

    // Closing brace of template interpolation `${ ... }`
    if (
      ch === "}" &&
      templateBraceDepths.length > 0 &&
      braceDepth === templateBraceDepths[templateBraceDepths.length - 1]
    ) {
      templateBraceDepths.pop();
      braceDepth -= 1;
      const tail = scanTemplateTail(i + 1);
      i = tail.nextPos;
      if (!tail.ended) {
        braceDepth += 1;
        templateBraceDepths.push(braceDepth);
        pushToken("template_mid", "}" + tail.text);
      } else {
        pushToken("template_tail", "}" + tail.text);
      }
      continue;
    }

    // Template literal start
    if (ch === "`") {
      const part = scanTemplateTail(i + 1);
      i = part.nextPos;
      if (!part.ended) {
        braceDepth += 1;
        templateBraceDepths.push(braceDepth);
        pushToken("template_head", "`" + part.text);
      } else {
        pushToken("template", "`" + part.text);
      }
      continue;
    }

    // String literal ('...' or "...")
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1;
      while (j < len) {
        if (src[j] === "\\") {
          j += 2;
          continue;
        }
        if (src[j] === quote) {
          j += 1;
          break;
        }
        j += 1;
      }
      pushToken("string", src.slice(i, j));
      i = j;
      continue;
    }

    // Regex literal vs `/` division
    if (
      ch === "/" &&
      (canStartRegex(prevSig, []) ||
        (prevSig?.type === "punct" && prevSig.value === ")" && lastClosedParenWasControl))
    ) {
      let j = i + 1;
      let inClass = false;
      while (j < len) {
        const c = src[j];
        if (c === "\\") {
          j += 2;
          continue;
        }
        if (c === "[") {
          inClass = true;
        } else if (c === "]") {
          inClass = false;
        } else if (c === "/" && !inClass) {
          j += 1;
          while (j < len && isIdentPart(src[j])) j += 1;
          break;
        }
        j += 1;
      }
      pushToken("regex", src.slice(i, j));
      i = j;
      continue;
    }

    // Number literal (hex, bin, oct, decimal, float, exponent, numeric separator, bigint `n`)
    if (isDigit(ch) || (ch === "." && i + 1 < len && isDigit(src[i + 1]))) {
      let j = i;
      if (ch === "0" && (src[j + 1] === "x" || src[j + 1] === "X" || src[j + 1] === "b" || src[j + 1] === "B" || src[j + 1] === "o" || src[j + 1] === "O")) {
        j += 2;
        while (j < len && /[0-9a-fA-F_]/.test(src[j])) j += 1;
        if (src[j] === "n") j += 1;
      } else {
        while (j < len && /[0-9_]/.test(src[j])) j += 1;
        if (src[j] === "." && src[j + 1] !== ".") {
          j += 1;
          while (j < len && /[0-9_]/.test(src[j])) j += 1;
        }
        if (src[j] === "e" || src[j] === "E") {
          j += 1;
          if (src[j] === "+" || src[j] === "-") j += 1;
          while (j < len && /[0-9_]/.test(src[j])) j += 1;
        }
        if (src[j] === "n") j += 1;
      }
      pushToken("number", src.slice(i, j));
      i = j;
      continue;
    }

    // Identifier / keyword
    if (isIdentStart(ch)) {
      let j = i + 1;
      while (j < len && isIdentPart(src[j])) j += 1;
      pushToken("ident", src.slice(i, j));
      i = j;
      continue;
    }

    // Multi-character operator
    let matchedOp = null;
    for (const op of MULTI_CHAR_OPS) {
      if (src.startsWith(op, i)) {
        // Avoid parsing `?.0` as `?.` when followed by digit (ternary `? .5 : 0`)
        if (op === "?." && i + 2 < len && isDigit(src[i + 2])) continue;
        matchedOp = op;
        break;
      }
    }
    if (matchedOp) {
      pushToken("punct", matchedOp);
      i += matchedOp.length;
      continue;
    }

    // Single-character punctuator
    if (ch === "{") braceDepth += 1;
    else if (ch === "}") braceDepth = Math.max(0, braceDepth - 1);
    else if (ch === "(") {
      const isCtrl =
        prevSig?.type === "ident" &&
        (prevSig.value === "if" ||
          prevSig.value === "while" ||
          prevSig.value === "for" ||
          prevSig.value === "with");
      parenIsControlStack.push(isCtrl);
    } else if (ch === ")") {
      lastClosedParenWasControl = Boolean(parenIsControlStack.pop());
    }

    pushToken("punct", ch);
    i += 1;
  }

  return tokens;
}

function isWordLike(tok) {
  return tok.type === "ident" || tok.type === "number";
}

function needsSeparator(prev, cur) {
  if (!prev) return "";

  // Never insert whitespace directly inside template literal boundaries
  if (prev.type === "template_head" || prev.type === "template_mid") return "";
  if (cur.type === "template_mid" || cur.type === "template_tail") return "";

  // Preserve ASI newlines where required
  if (cur.hadNewline) {
    if (prev.type === "ident" && RESTRICTED_LINE_BREAK_KW.has(prev.value)) {
      return "\n";
    }
    if (cur.type === "punct" && (cur.value === "++" || cur.value === "--")) {
      return "\n";
    }
    const prevContinues =
      (prev.type === "punct" && CONTINUATION_PREV_PUNCT.has(prev.value)) ||
      (prev.type === "ident" && CONTINUATION_PREV_KW.has(prev.value));
    const curContinues =
      (cur.type === "punct" && CONTINUATION_NEXT_PUNCT.has(cur.value)) ||
      (cur.type === "ident" &&
        (cur.value === "else" ||
          cur.value === "catch" ||
          cur.value === "finally" ||
          cur.value === "instanceof" ||
          cur.value === "in"));
    if (!prevContinues && !curContinues) {
      return "\n";
    }
  }

  // Mandatory horizontal space to prevent token merging
  if (isWordLike(prev) && isWordLike(cur)) return " ";
  if (prev.type === "ident" && cur.type === "regex") return " ";
  if (prev.type === "number" && cur.type === "punct" && cur.value === ".") return " ";
  if (prev.type === "punct" && cur.type === "punct") {
    const a = prev.value;
    const b = cur.value;
    if ((a === "+" || a === "++") && (b === "+" || b === "++")) return " ";
    if ((a === "-" || a === "--") && (b === "-" || b === "--")) return " ";
    if (a === "/" && (b === "/" || b === "*")) return " ";
    if (a === "<" && b === "!") return " ";
  }
  return "";
}

function minifyJs(source) {
  const tokens = tokenizeJs(source);
  const parts = [];
  let prev = null;
  for (const tok of tokens) {
    const sep = needsSeparator(prev, tok);
    if (sep) parts.push(sep);
    parts.push(tok.value);
    prev = tok;
  }
  return parts.join("") + "\n";
}

function fmtBytes(n) {
  return `${n.toLocaleString("en-US")} B (${(n / 1024).toFixed(2)} KiB)`;
}

async function main() {
  const rawSource = fs.readFileSync(SRC_PATH, "utf8");
  const minified = minifyJs(rawSource);
  fs.writeFileSync(OUT_PATH, minified, "utf8");

  const rawBuf = Buffer.from(rawSource, "utf8");
  const minBuf = Buffer.from(minified, "utf8");
  const rawGzip = zlib.gzipSync(rawBuf, { level: 9 });
  const minGzip = zlib.gzipSync(minBuf, { level: 9 });

  const rawReduction = ((1 - minBuf.byteLength / rawBuf.byteLength) * 100).toFixed(1);
  const gzipReduction = ((1 - minGzip.byteLength / rawGzip.byteLength) * 100).toFixed(1);

  console.log("=== WSP/1 TypeScript/ESM SDK Minifier ===");
  console.log(`  Source:   ${path.relative(process.cwd(), SRC_PATH)}`);
  console.log(`  Output:   ${path.relative(process.cwd(), OUT_PATH)}`);
  console.log(`  Raw size: ${fmtBytes(rawBuf.byteLength)} -> ${fmtBytes(minBuf.byteLength)} (-${rawReduction}%)`);
  console.log(`  Gzip-9:   ${fmtBytes(rawGzip.byteLength)} -> ${fmtBytes(minGzip.byteLength)} (-${gzipReduction}%)`);

  // 1. Verify 100% ESM export parity between wsp-codec.mjs and wsp.min.mjs
  const origMod = await import(pathToFileURL(SRC_PATH).href);
  const minMod = await import(pathToFileURL(OUT_PATH).href);
  const origExports = Object.keys(origMod).sort();
  const minExports = Object.keys(minMod).sort();
  if (JSON.stringify(origExports) !== JSON.stringify(minExports)) {
    throw new Error(
      `ESM export mismatch! orig=${origExports.length}, min=${minExports.length}`
    );
  }
  console.log(`  [PASS] ESM export parity verified (${minExports.length} named exports preserved)`);

  // 2. Run the entire `sdk/ts/test-codec.mjs` conformance suite against `sdk/ts/wsp.min.mjs`
  //    using a Node.js ESM module resolution hook (zero temp files).
  const minHref = pathToFileURL(OUT_PATH).href;
  const hookCode = [
    `export async function resolve(specifier, context, nextResolve) {`,
    `  if (specifier === "./wsp-codec.mjs") {`,
    `    return { url: ${JSON.stringify(minHref)}, shortCircuit: true };`,
    `  }`,
    `  return nextResolve(specifier, context);`,
    `}`,
  ].join("\n");
  const registerCode = `import { register } from "node:module"; register(${JSON.stringify(
    "data:text/javascript;base64," + Buffer.from(hookCode, "utf8").toString("base64")
  )});`;
  const registerUrl =
    "data:text/javascript;base64," + Buffer.from(registerCode, "utf8").toString("base64");

  console.log("\n=== Running sdk/ts/test-codec.mjs against sdk/ts/wsp.min.mjs ===");
  const res = spawnSync(process.execPath, ["--import", registerUrl, TEST_PATH], {
    stdio: "inherit",
    cwd: path.resolve(__dirname, "..", ".."),
  });
  if (res.status !== 0) {
    console.error(`[FAIL] test-codec.mjs against wsp.min.mjs exited with code ${res.status}`);
    process.exit(res.status ?? 1);
  }
  console.log("\n[PASS] sdk/ts/wsp.min.mjs passed 100% of test-codec.mjs assertions!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
