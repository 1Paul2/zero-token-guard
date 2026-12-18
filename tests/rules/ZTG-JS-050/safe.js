const ldap = require("ldapjs");

const client = ldap.createClient({ url: "ldaps://directory.example.com" });

app.get("/people", (req, res) => {
  const filter = new ldap.EqualityFilter({ attribute: "uid", value: req.query.name });
  client.search("dc=example,dc=com", { scope: "sub", filter }, (error, found) =>
    send(res, error, found),
  );
});
