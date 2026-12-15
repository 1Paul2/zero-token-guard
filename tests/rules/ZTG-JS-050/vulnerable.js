const ldap = require("ldapjs");

const client = ldap.createClient({ url: "ldaps://directory.example.com" });

app.get("/people", (req, res) => {
  const options = { scope: "sub", filter: `(uid=${req.query.name})` };
  client.search("dc=example,dc=com", options, (error, found) => send(res, error, found));
});
