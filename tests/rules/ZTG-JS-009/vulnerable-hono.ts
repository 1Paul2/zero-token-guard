import { Hono } from 'hono';

const app = new Hono();

app.get('/preview', async (c) => {
  const answer = await fetch(c.req.query('url'));
  return c.json(await answer.json());
});
