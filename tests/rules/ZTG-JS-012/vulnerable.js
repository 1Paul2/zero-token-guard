const jwt = require('jsonwebtoken');

app.get('/me', (req, res) => {
  const user = jwt.decode(req.headers.authorization);
  res.json(user);
});
