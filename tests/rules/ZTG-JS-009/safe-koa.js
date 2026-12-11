const Router = require('@koa/router');

const router = new Router();

router.get('/status', async (ctx) => {
  const answer = await fetch('https://status.example.com/');
  ctx.body = await answer.json();
});
