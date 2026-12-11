const crypto = require('crypto');

const IV = Buffer.alloc(16, 0);

function encrypt(key, text) {
  const cipher = crypto.createCipheriv('aes-256-cbc', key, IV);
  return Buffer.concat([cipher.update(text), cipher.final()]);
}
