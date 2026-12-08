app.get("/users/:id", async (req, res) => {
  const response = await fetch(`https://api.example.com/users/${req.params.id}`);
  res.json(await response.json());
});
