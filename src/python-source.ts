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

interface NameRead {
  name: string;
  next: number;
}

type ImportReader = (tokens: Token[], start: number, modules: string[]) => number;

const TOKEN_RE: RegExp =
  /"""[^"]*"""|'''[^']*'''|"[^"\n]*"|'[^'\n]*'|[\p{ID_Start}_]\p{ID_Continue}*|\n|\S/gu;
const NAME_RE: RegExp = /^[\p{ID_Start}_]/u;
const QUOTE_RE: RegExp = /^(?:"""|'''|"|')/;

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

export function readPython(source: string): PythonSource {
  const text: string = source.replace(/\r\n?/g, '\n');
  const out: string[] = [];
  let depth: number = 0;
  let i: number = 0;
  while (i < text.length) {
    const piece: Piece = nextPiece(text, i);
    depth = Math.max(0, depth + bracketStep(piece.code));
    // A newline inside brackets does not end the statement
    out.push(depth > 0 && piece.code === '\n' ? ' ' : piece.code);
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
  if (token.text === 'import' || token.text === 'as') return false;
  return token.text === '.' || NAME_RE.test(token.text);
}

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
  if (!isCode(tokens[source.next], 'import')) return source.next;
  const names: string[] = [];
  const next: number = readNames(tokens, source.next + 1, names);
  modules.push(source.name, ...names.map((name: string) => `${source.name}.${name}`));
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

// Full names of every module the code imports, in source order
// A relative name keeps its leading dot, so it matches no package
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

// Python allows except only as a clause of a try, so the line proves both
export function hasExceptClause(source: PythonSource): boolean {
  return /^[ \t\f]*except\b/m.test(source.code);
}
