'use server';

import fs from 'node:fs/promises';
import path from 'node:path';

export async function readNote(name: string) {
  return fs.readFile(path.join(process.cwd(), 'notes', path.basename(name)), 'utf8');
}
