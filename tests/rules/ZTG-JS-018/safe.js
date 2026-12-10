function requireUser(req, res, next) {
  try {
    verifyToken(req.headers.authorization);
  } catch (error) {
    return res.sendStatus(401);
  }
  next();
}
