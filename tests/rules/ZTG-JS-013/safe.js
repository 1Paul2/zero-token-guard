const jwt = require('jsonwebtoken');

exports.session = (user) =>
  jwt.sign({ sub: user.id }, process.env.JWT_SECRET, { expiresIn: '15m' });
