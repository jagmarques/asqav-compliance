// Reads Python source well enough to tell code from strings and comments

export interface PythonSource {
  // Newlines are \n, strings and comments are still in place
  text: string;
  // As long as text, one statement line per line, contents blanked
  code: string;
}

export interface Token {
  text: string;
  isString: boolean;
}

interface Piece {
  end: number;
  code: string;
}

// Plain code, the text of an f-string, or the format after a field's colon
interface Frame {
  part: 'code' | 'text' | 'format';
  quote: string;
  raw: boolean;
  depth: number;
}

interface NameRead {
  name: string;
  next: number;
}

type ImportReader = (tokens: Token[], start: number, modules: string[]) => number;

const TOKEN_RE: RegExp =
  /"""[^"]*"""|'''[^']*'''|"[^"\n]*"|'[^'\n]*'|[\p{ID_Start}_]\p{ID_Continue}*|\n|\S/gu;
const NAME_RE: RegExp = /^[\p{ID_Start}_]/u;
const QUOTE_RE: RegExp = /^(?:"""|'''|"|')/;
const F_PREFIX_RE: RegExp = /(?:^|[^\p{ID_Continue}])([rR]?[fFtT]|[fFtT][rR])$/u;
const NAMED_CHARACTER_RE: RegExp = /\\N\{[^{}\\'"\n]*\}?/y;
const CLAUSE_RE: RegExp =
  /^([ \t\f]*)(?:(try)[ \t\f]*:|(except)(?!\p{ID_Continue})|\S)/gmu;
const IMPORT_KEYWORDS: ReadonlySet<string> = new Set(['import', 'as', 'from']);

function quoteAt(text: string, start: number): string {
  const triple: string = text[start].repeat(3);
  return text.startsWith(triple, start) ? triple : text[start];
}

// Offset of the closing quote, or of the place where the string breaks off
function stringStop(text: string, start: number, quote: string): number {
  let i: number = start;
  while (i < text.length && !text.startsWith(quote, i)) {
    if (quote.length === 1 && text[i] === '\n') return i;
    i += text[i] === '\\' ? 2 : 1;
  }
  return Math.min(i, text.length);
}

function stringPiece(text: string, start: number): Piece {
  const quote: string = quoteAt(text, start);
  const stop: number = stringStop(text, start + quote.length, quote);
  if (!text.startsWith(quote, stop)) {
    return { end: stop, code: ' '.repeat(stop - start) };
  }
  const blank: string = ' '.repeat(stop - start - quote.length);
  return { end: stop + quote.length, code: quote + blank + quote };
}

function nextPiece(text: string, start: number): Piece {
  const ch: string = text[start];
  if (ch === '#') {
    const newline: number = text.indexOf('\n', start);
    const end: number = newline < 0 ? text.length : newline;
    return { end, code: ' '.repeat(end - start) };
  }
  if (ch === '"' || ch === "'") return stringPiece(text, start);
  if (text.startsWith('\\\n', start)) return { end: start + 2, code: '  ' };
  return { end: start + 1, code: ch };
}

function bracketStep(code: string): number {
  if (code === '(' || code === '[' || code === '{') return 1;
  return code === ')' || code === ']' || code === '}' ? -1 : 0;
}

function blankPiece(text: string, start: number, length: number): Piece {
  const end: number = Math.min(start + length, text.length);
  return { end, code: ' '.repeat(end - start) };
}

// The f-string or t-string whose opening quote stands here
function fStringAt(text: string, start: number): Frame | null {
  if (text[start] !== '"' && text[start] !== "'") return null;
  const prefix: string | undefined =
    text.slice(Math.max(0, start - 3), start).match(F_PREFIX_RE)?.[1];
  if (prefix === undefined) return null;
  return { part: 'text', quote: quoteAt(text, start), raw: /r/i.test(prefix), depth: 0 };
}

function codePiece(text: string, start: number, frames: Frame[]): Piece {
  const opened: Frame | null = fStringAt(text, start);
  if (opened) {
    frames.push(opened);
    return blankPiece(text, start, opened.quote.length);
  }
  const frame: Frame = frames[frames.length - 1];
  const inField: boolean = frames.length > 1;
  if (inField && frame.depth === 0 && text[start] === ':') {
    frames.push({ ...frames[frames.length - 2], part: 'format' });
    return blankPiece(text, start, 1);
  }
  if (inField && frame.depth === 0 && text[start] === '}') {
    frames.pop();
    return { end: start + 1, code: '}' };
  }
  const piece: Piece = nextPiece(text, start);
  frame.depth = Math.max(0, frame.depth + bracketStep(piece.code));
  // A newline inside brackets does not end the statement
  const joins: boolean = piece.code === '\n' && (inField || frame.depth > 0);
  return joins ? { end: piece.end, code: ' ' } : piece;
}

// A backslash never hides a brace, only \N{name} has braces of its own
function escapeLength(text: string, start: number, raw: boolean): number {
  if (text[start + 1] === '{' || text[start + 1] === '}') return 1;
  NAMED_CHARACTER_RE.lastIndex = start;
  return raw ? 2 : NAMED_CHARACTER_RE.exec(text)?.[0].length ?? 2;
}

function textPiece(text: string, start: number, frames: Frame[]): Piece {
  const { part, quote, raw }: Frame = frames[frames.length - 1];
  const ch: string = text[start];
  if (ch === '\\') return blankPiece(text, start, escapeLength(text, start, raw));
  if (ch === '{') {
    if (part === 'text' && text[start + 1] === '{') return blankPiece(text, start, 2);
    frames.push({ part: 'code', quote, raw, depth: 0 });
    return { end: start + 1, code: '{' };
  }
  if (part === 'format') {
    if (ch !== '}') return blankPiece(text, start, 1);
    frames.splice(-2);
    return { end: start + 1, code: '}' };
  }
  const closes: boolean = text.startsWith(quote, start);
  const breaksOff: boolean = quote.length === 1 && ch === '\n';
  if (closes || breaksOff) frames.pop();
  return blankPiece(text, start, closes ? quote.length : Number(!breaksOff));
}

export function readPython(source: string): PythonSource {
  // Strip a leading UTF-8 BOM before normalizing line endings so both text and code match Python
  const withoutBom: string = source.startsWith('\uFEFF') ? source.slice(1) : source;
  const text: string = withoutBom.replace(/\r\n?/g, '\n');
  const out: string[] = [];
  const frames: Frame[] = [{ part: 'code', quote: '', raw: false, depth: 0 }];
  let i: number = 0;
  while (i < text.length) {
    const inCode: boolean = frames[frames.length - 1].part === 'code';
    const piece: Piece = (inCode ? codePiece : textPiece)(text, i, frames);
    out.push(piece.code);
    i = piece.end;
  }
  return { text, code: out.join('') };
}

export function pythonTokens(source: PythonSource): Token[] {
  const tokens: Token[] = [];
  for (const match of source.code.matchAll(TOKEN_RE)) {
    const raw: string = match[0];
    const quote: string = raw.match(QUOTE_RE)?.[0] ?? '';
    const isString: boolean = quote !== '' && raw.length >= 2 * quote.length;
    const start: number = (match.index ?? 0) + quote.length;
    const end: number = start + raw.length - 2 * quote.length;
    tokens.push({ text: isString ? source.text.slice(start, end) : raw, isString });
  }
  return tokens;
}

function isCode(token: Token | undefined, text: string): boolean {
  return token !== undefined && !token.isString && token.text === text;
}

function isNamePart(token: Token | undefined): boolean {
  if (token === undefined || token.isString) return false;
  if (IMPORT_KEYWORDS.has(token.text)) return false;
  return token.text === '.' || NAME_RE.test(token.text);
}

// A relative name keeps its leading dot, so it matches no package
function readDotted(tokens: Token[], start: number): NameRead {
  let next: number = start;
  while (isNamePart(tokens[next])) next++;
  const name: string = tokens.slice(start, next).map((t: Token) => t.text).join('');
  return { name, next };
}

// Reads "a, b.c as d" with or without brackets and adds a and b.c
function readNames(tokens: Token[], start: number, names: string[]): number {
  let i: number = isCode(tokens[start], '(') ? start + 1 : start;
  for (;;) {
    const item: NameRead = readDotted(tokens, i);
    if (item.name !== '') names.push(item.name);
    i = isCode(tokens[item.next], 'as') ? item.next + 2 : item.next;
    if (!isCode(tokens[i], ',')) return i;
    i++;
  }
}

function readFrom(tokens: Token[], start: number, modules: string[]): number {
  const source: NameRead = readDotted(tokens, start);
  // "yield from" and "raise from" take an expression that is read on its own
  if (!isCode(tokens[source.next], 'import')) return start;
  const names: string[] = [];
  const next: number = readNames(tokens, source.next + 1, names);
  modules.push(source.name);
  for (const name of names) modules.push(`${source.name}.${name}`);
  return next;
}

function readDynamic(tokens: Token[], start: number, modules: string[]): number {
  const argument: Token | undefined = tokens[start + 1];
  if (isCode(tokens[start], '(') && argument?.isString) modules.push(argument.text);
  return start;
}

const IMPORT_READERS: ReadonlyMap<string, ImportReader> = new Map([
  ['from', readFrom],
  ['import', readNames],
  ['import_module', readDynamic],
  ['__import__', readDynamic],
]);

// Modules named by import statements, import_module("x") and __import__("x")
// A loader that the code gives another name is not followed
export function importedModules(source: PythonSource): string[] {
  const tokens: Token[] = pythonTokens(source);
  const modules: string[] = [];
  let i: number = 0;
  while (i < tokens.length) {
    const token: Token = tokens[i];
    const reader: ImportReader | undefined =
      token.isString ? undefined : IMPORT_READERS.get(token.text);
    i = reader ? reader(tokens, i + 1, modules) : i + 1;
  }
  return modules;
}

// True when an except line closes a try of the same indentation
export function hasExceptClause(source: PythonSource): boolean {
  const open: string[] = [];
  for (const [, rawIndent, isTry, isExcept] of source.code.matchAll(CLAUSE_RE)) {
    // Python resets column to 0 at a form feed in leading indentation
    const indent: string = rawIndent.slice(rawIndent.lastIndexOf('\f') + 1);
    while (open.length > 0) {
      const last: string = open[open.length - 1];
      if (indent !== last && indent.startsWith(last)) break;
      if (isExcept && indent === last) return true;
      open.pop();
    }
    if (isTry) open.push(indent);
  }
  return false;
}
