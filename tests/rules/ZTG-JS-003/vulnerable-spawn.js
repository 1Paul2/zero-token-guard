const { spawn } = require("child_process");

function list(folder) {
  return spawn("ls " + folder, { shell: true });
}
