// eval(req.body.expression) was removed: parse instead
const data = JSON.parse(req.body);
const label = "never call eval(input)";
const same = eval("2 + 2");
model.eval();
