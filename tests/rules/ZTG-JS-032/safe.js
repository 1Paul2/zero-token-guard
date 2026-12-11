app.post('/users', async (req, res) => {
  const { email, name } = req.body;
  res.json(await User.create({ email, name }));
});
