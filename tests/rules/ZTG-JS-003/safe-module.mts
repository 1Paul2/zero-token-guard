import { execFile } from "node:child_process";

export function convert(file: string): void {
  execFile("convert", [file, "out.png"]);
}
