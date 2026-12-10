const jwt = require('jsonwebtoken');

app.get('/me', (req, res) => {
  const user = jwt.verify(req.headers.authorization, publicKey, { algorithms: ['RS256'] });
  res.json(user);
});
