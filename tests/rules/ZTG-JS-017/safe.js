app.post('/settings', (req, res) => {
  const { theme, language } = req.body;
  Object.assign(settings, { theme, language });
  res.end();
});
