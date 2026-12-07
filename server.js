const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const pool = require('./db');
require('dotenv').config();

const app = express();
app.use(cors());
// Limite aumentado para suportar envio de imagens em Base64
app.use(express.json({ limit: '25mb' }));

const JWT_SECRET = process.env.JWT_SECRET || 'chave_secreta_super_segura';

// --- MIDDLEWARE DE AUTENTICAÇÃO ---
function autenticar(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ erro: 'Acesso negado.' });

  try {
    req.usuario = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ erro: 'Token inválido.' });
  }
}

function apenasAdmin(req, res, next) {
  if (req.usuario.tipo !== 'admin') {
    return res.status(403).json({ erro: 'Acesso restrito a administradores.' });
  }
  next();
}

// --- ROTAS DE USUÁRIO ---
// --- ROTAS DE USUÁRIO ---
app.post('/api/cadastro', async (req, res) => {
  const nome = req.body.nome?.trim();
  const email = req.body.email?.trim().toLowerCase();
  const senha = req.body.senha;

  if (!nome || !email || !senha) {
    return res.status(400).json({ erro: 'Preencha nome, e-mail e senha.' });
  }

  try {
    const hash = await bcrypt.hash(senha, 10);
    const result = await pool.query(
      'INSERT INTO usuarios (nome, email, senha, tipo) VALUES ($1, $2, $3, $4) RETURNING id, nome, email, tipo',
      [nome, email, hash, 'turista']
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    if (err.code === '23505') {
      return res.status(400).json({ erro: 'E-mail já cadastrado.' });
    }
    console.error('Erro no cadastro:', err);
    res.status(400).json({ erro: 'Dados inválidos no cadastro.' });
  }
});

app.post('/api/login', async (req, res) => {
  const email = req.body.email?.trim().toLowerCase();
  const senha = req.body.senha;

  if (!email || !senha) {
    return res.status(400).json({ erro: 'Informe e-mail e senha.' });
  }

  try {
    const result = await pool.query('SELECT * FROM usuarios WHERE email = $1', [email]);
    const usuario = result.rows[0];

    if (!usuario || !(await bcrypt.compare(senha, usuario.senha))) {
      return res.status(401).json({ erro: 'Credenciais inválidas.' });
    }

    const token = jwt.sign(
      { id: usuario.id, nome: usuario.nome, tipo: usuario.tipo },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({
      token,
      usuario: { id: usuario.id, nome: usuario.nome, tipo: usuario.tipo }
    });
  } catch (err) {
    console.error('Erro no login:', err);
    res.status(500).json({ erro: 'Erro interno no servidor.' });
  }
});

// --- ROTAS DE EVENTOS ---

// 1. Listar TODOS os eventos (Programação Geral)
app.get('/api/eventos', autenticar, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT * FROM eventos WHERE data_evento >= (CURRENT_TIMESTAMP AT TIME ZONE \'America/Sao_Paulo\')::date ORDER BY data_evento ASC, horario ASC'
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ erro: 'Erro ao buscar eventos.' });
  }
});

// 2. Listar APENAS eventos de HOJE (Aba Novidades de Hoje)
app.get('/api/eventos/hoje', autenticar, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT * FROM eventos 
       WHERE data_evento = (CURRENT_TIMESTAMP AT TIME ZONE 'America/Sao_Paulo')::date 
       ORDER BY horario ASC`
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ erro: 'Erro ao filtrar novidades de hoje.' });
  }
});

// 3. Criar novo evento (Somente Admin)
app.post('/api/eventos', autenticar, apenasAdmin, async (req, res) => {
  const {
    titulo,
    descricao,
    data_evento,
    horario,
    local,
    imagem_url,
    instagram_url,
    maps_url,
    imagem_extra_1,
    imagem_extra_2,
    imagem_extra_3
  } = req.body;

  try {
    const result = await pool.query(
      `INSERT INTO eventos (
        titulo, descricao, data_evento, horario, local, imagem_url,
        instagram_url, maps_url, imagem_extra_1, imagem_extra_2, imagem_extra_3, criado_por
      )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING *`,
      [
        titulo,
        descricao,
        data_evento,
        horario,
        local,
        imagem_url,
        instagram_url || null,
        maps_url || null,
        imagem_extra_1 || null,
        imagem_extra_2 || null,
        imagem_extra_3 || null,
        req.usuario.id
      ]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    console.error('Erro ao publicar evento:', err);
    res.status(500).json({ erro: 'Erro ao publicar evento.' });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Servidor rodando na porta ${PORT}`));