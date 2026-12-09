// Sample file showing the safe way to do what samples/vulnerable/app.js does.
const { execFile } = require("child_process");
const crypto = require("crypto");

const apiKey = process.env.API_KEY;

function findUser(db, id) {
  return db.query("SELECT * FROM users WHERE id = ?", [id]);
}

function ping(host) {
  execFile("ping", [host]);
}

function showMessage(text) {
  document.getElementById("message").textContent = text;
}

function fingerprint(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}
