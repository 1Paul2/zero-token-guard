const { spawn } = require("child_process");

function list(folder) {
  return spawn("ls", ["--", folder]);
}

function build() {
  return spawn("npm run build", { shell: true });
}
