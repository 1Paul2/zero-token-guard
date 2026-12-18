const { exec } = require("child_process");

function convert(file: string): void {
  exec("convert " + file + " out.png");
}
