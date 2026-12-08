async function login(req, res) {
  const { email, password } = req.body;
  console.log("login attempt", email, `(password length ${password.length})`);
  res.json(await auth.check(email, password));
}
