const CryptoJS = require('crypto-js');

function encrypt(text) {
  return CryptoJS.AES.encrypt(text, 'my passphrase').toString();
}
