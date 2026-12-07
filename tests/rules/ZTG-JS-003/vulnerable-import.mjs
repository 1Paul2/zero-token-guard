import { execSync } from "node:child_process";

export const size = (dir) => execSync("du -sh " + dir).toString();
