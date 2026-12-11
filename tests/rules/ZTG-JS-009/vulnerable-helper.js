async function load(address) {
  const answer = await fetch(address);
  return answer.json();
}

app.get('/preview', async (req, res) => {
  res.json(await load(req.query.url));
});
