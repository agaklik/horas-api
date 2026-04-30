import express from "express";
import cors from "cors";
import pkg from "pg";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

const { Pool } = pkg;

const app = express();
app.use(cors());
app.use(express.json());

const pool = new Pool({
  connectionString: process.env.DATABASE_URL
});

const SECRET = process.env.JWT_SECRET || "123";

// TESTE
app.get("/", (req, res) => {
  res.send("API funcionando 🚀");
});

// REGISTER
app.post("/register", async (req, res) => {
  const { nome, email, senha, role } = req.body;

  const hash = await bcrypt.hash(senha, 10);

  await pool.query(
    "INSERT INTO users(nome,email,senha,role) VALUES($1,$2,$3,$4)",
    [nome, email, hash, role]
  );

  res.json({ ok: true });
});

// LOGIN
app.post("/login", async (req, res) => {
  const { email, senha } = req.body;

  const result = await pool.query(
    "SELECT * FROM users WHERE email=$1",
    [email]
  );

  if (!result.rows.length) {
    return res.status(401).json({ erro: "Login inválido" });
  }

  const user = result.rows[0];

  const valid = await bcrypt.compare(senha, user.senha);

  if (!valid) {
    return res.status(401).json({ erro: "Senha inválida" });
  }

  const token = jwt.sign({ id: user.id, role: user.role }, SECRET);

  res.json({ token });
});

app.listen(3000, () => console.log("API rodando"));