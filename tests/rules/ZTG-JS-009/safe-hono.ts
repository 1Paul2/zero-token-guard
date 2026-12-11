import { Hono } from 'hono';

const app = new Hono();

app.get('/status', async (c) => {
  const answer = await fetch('https://status.example.com/');
  return c.json(await answer.json());
});
