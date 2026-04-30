import express from "express";
import cors from "cors";
import pkg from "pg";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

const { Pool } = pkg;
const app = express();

// ===== CORS CORRIGIDO =====
app.use(cors({
  origin: "*",
  methods: ["GET","POST","PUT","DELETE"],
  allowedHeaders: ["Content-Type","Authorization"]
}));
app.options("*", cors());

app.use(express.json());

const pool = new Pool({
  connectionString: process.env.DATABASE_URL
});

const SECRET = process.env.JWT_SECRET || "123";

// TESTE
app.get("/", (req,res)=>res.send("API OK"));

// ===== REGISTER =====
app.post("/register", async (req,res)=>{
  const { nome, senha, role } = req.body;

  const hash = await bcrypt.hash(senha,10);

  await pool.query(
    "INSERT INTO users(nome,senha,role) VALUES($1,$2,$3)",
    [nome,hash,role]
  );

  res.json({ok:true});
});

// ===== LOGIN =====
app.post("/login", async (req,res)=>{
  const { nome, senha } = req.body;

  const r = await pool.query(
    "SELECT * FROM users WHERE nome=$1",
    [nome]
  );

  if(!r.rows.length) return res.status(401).json({erro:"Login inválido"});

  const user = r.rows[0];

  const ok = await bcrypt.compare(senha,user.senha);

  if(!ok) return res.status(401).json({erro:"Senha inválida"});

  const token = jwt.sign({id:user.id,role:user.role},SECRET);

  res.json({token});
});

// ===== AUTH =====
function auth(req,res,next){
  const token = req.headers.authorization;
  if(!token) return res.sendStatus(401);

  try{
    req.user = jwt.verify(token,SECRET);
    next();
  }catch{
    res.sendStatus(403);
  }
}

// ===== USERS =====
app.get("/users",auth, async (req,res)=>{
  const r = await pool.query("SELECT id,nome,role FROM users");
  res.json(r.rows);
});

app.delete("/users/:id",auth, async (req,res)=>{
  await pool.query("DELETE FROM users WHERE id=$1",[req.params.id]);
  res.json({ok:true});
});

// ===== RECORDS =====
app.post("/records",auth, async (req,res)=>{
  const { data, mins, descricao } = req.body;

  await pool.query(
    "INSERT INTO records(user_id,data,mins,descricao) VALUES($1,$2,$3,$4)",
    [req.user.id,data,mins,descricao]
  );

  res.json({ok:true});
});

app.get("/records",auth, async (req,res)=>{
  let r;

  if(req.user.role==="aprovador"){
    r = await pool.query(`
      SELECT r.*, u.nome 
      FROM records r
      JOIN users u ON u.id = r.user_id
      ORDER BY r.id DESC
    `);
  }else{
    r = await pool.query(
      "SELECT * FROM records WHERE user_id=$1 ORDER BY id DESC",
      [req.user.id]
    );
  }

  res.json(r.rows);
});

app.put("/records/:id",auth, async (req,res)=>{
  const { status } = req.body;

  await pool.query(
    "UPDATE records SET status=$1 WHERE id=$2",
    [status,req.params.id]
  );

  res.json({ok:true});
});

app.listen(3000,()=>console.log("API rodando 🚀"));
