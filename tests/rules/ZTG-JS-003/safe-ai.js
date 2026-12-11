const { execFile } = require('child_process');

const { text } = await generateText({ model, prompt: `Name of the folder for ${task}` });
execFile('ls', ['--', text]);
