// Writes text from the scanned repository to the job log

import * as core from '@actions/core';

// The runner trims a line before it looks for "::", finds "##[" anywhere,
// and its text comparison can ignore invisible characters
const COMMAND_RE: RegExp = /^[\s\p{C}]*:\p{C}*:/u;
const LEGACY_COMMAND_RE: RegExp = /#\p{C}*#\p{C}*\[/gu;

// Breaks every workflow command; line ends become \n, other text stays
export function sanitizeLogText(text: string): string {
  return text
    .split(/\r\n|\r|\n/)
    .map((line: string) => (COMMAND_RE.test(line) ? `\\${line}` : line))
    .map((line: string) => line.replace(LEGACY_COMMAND_RE, '##\\['))
    .join('\n');
}

export function logText(text: string): void {
  core.info(sanitizeLogText(text));
}
