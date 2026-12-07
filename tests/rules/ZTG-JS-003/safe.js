const { execFile, exec } = require("child_process");

function convert(file) {
  execFile("convert", [file, "out.png"], (err) => console.log(err));
  exec("git status");
  const match = /(\d+)px/.exec(file);
  return match;
}
