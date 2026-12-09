// Sample file with deliberate security mistakes. Do not copy this code.
const { exec } = require("child_process");
const crypto = require("crypto");

const apiKey = "sk_test_1234567890abcdef";

function findUser(db, id) {
  return db.query("SELECT * FROM users WHERE id = " + id);
}

function findByName(db, name) {
  return db.query(`SELECT * FROM users WHERE name = '${name}'`);
}

function ping(host) {
  exec("ping " + host);
}

function calculate(expression) {
  return eval(expression);
}

function showMessage(text) {
  document.getElementById("message").innerHTML = text;
}

function fingerprint(data) {
  return crypto.createHash("md5").update(data).digest("hex");
}
