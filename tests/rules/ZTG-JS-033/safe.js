app.get('/login/google', (req, res) => {
  const state = crypto.randomUUID();
  req.session.state = state;
  res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id=${CLIENT_ID}&state=${state}`);
});
