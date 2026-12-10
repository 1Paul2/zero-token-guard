const crypto = require('crypto');

exports.etag = (body) => crypto.createHash('md5').update(body).digest('hex');
exports.store = (password, salt) => crypto.scryptSync(password, salt, 64).toString('hex');
