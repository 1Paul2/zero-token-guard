const Router = require('@koa/router');

const router = new Router();

router.get('/preview', async (ctx) => {
  const answer = await fetch(ctx.query.url);
  ctx.body = await answer.json();
});
