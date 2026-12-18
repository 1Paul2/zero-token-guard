const { execFile } = require("child_process");

function convert(file: string): void {
  execFile("convert", [file, "out.png"]);
}
