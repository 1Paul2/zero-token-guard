function requireUser(req, res, next) {
  try {
    verifyToken(req.headers.authorization);
  } catch (error) {
    console.error(error);
  }
  next();
}
