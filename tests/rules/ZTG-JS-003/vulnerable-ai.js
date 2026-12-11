const { exec } = require('child_process');

const { text } = await generateText({ model, prompt: `Shell command to ${task}` });
exec(text);
