const CryptoJS = require('crypto-js');

function encrypt(text) {
  return CryptoJS.AES.encrypt(text, process.env.DATA_KEY).toString();
}
