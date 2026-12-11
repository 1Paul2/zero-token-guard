async function load(address) {
  const answer = await fetch(address);
  return answer.json();
}

app.get('/status', async (req, res) => {
  res.json(await load('https://status.example.com/'));
});
