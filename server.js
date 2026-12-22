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

// 1. Listar TODOS os eventos ativos (sem repetir recorrentes!)
app.get('/api/eventos', autenticar, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT * FROM eventos
       WHERE recorrente = TRUE
          OR data_evento >= (CURRENT_TIMESTAMP AT TIME ZONE 'America/Sao_Paulo')::date
       ORDER BY recorrente DESC, data_evento ASC, horario ASC`
    );
    res.json(result.rows);
  } catch (err) {
    console.error('Erro ao buscar eventos:', err);
    res.status(500).json({ erro: 'Erro ao buscar eventos.' });
  }
});

// 2. Listar APENAS eventos de HOJE (data de hoje OU recorrente que abre hoje)
app.get('/api/eventos/hoje', autenticar, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT * FROM eventos
       WHERE (recorrente = FALSE AND data_evento = (CURRENT_TIMESTAMP AT TIME ZONE 'America/Sao_Paulo')::date)
          OR (
            recorrente = TRUE
            AND EXTRACT(DOW FROM (CURRENT_TIMESTAMP AT TIME ZONE 'America/Sao_Paulo'))::text = ANY(string_to_array(COALESCE(dias_semana, ''), ','))
          )
       ORDER BY horario ASC`
    );
    res.json(result.rows);
  } catch (err) {
    console.error('Erro ao filtrar novidades de hoje:', err);
    res.status(500).json({ erro: 'Erro ao filtrar novidades de hoje.' });
  }
});

// 3. Listar TODOS para o Admin (para poder editar/excluir até os antigos)
app.get('/api/admin/eventos', autenticar, apenasAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT * FROM eventos ORDER BY id DESC'
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ erro: 'Erro ao carregar eventos do admin.' });
  }
});

// 4. Criar novo evento (Somente Admin)
app.post('/api/eventos', autenticar, apenasAdmin, async (req, res) => {
  const {
    titulo,
    descricao,
    data_evento,
    horario,
    horario_fim,
    recorrente,
    dias_semana,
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
        titulo, descricao, data_evento, horario, horario_fim, recorrente, dias_semana,
        local, imagem_url, instagram_url, maps_url, imagem_extra_1, imagem_extra_2, imagem_extra_3, criado_por
      )
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING *`,
      [
        titulo,
        descricao,
        data_evento || null,
        horario,
        horario_fim || null,
        Boolean(recorrente),
        recorrente ? (dias_semana || '') : null,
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

// 5. Editar evento existente (Somente Admin)
app.put('/api/eventos/:id', autenticar, apenasAdmin, async (req, res) => {
  const { id } = req.params;
  const {
    titulo,
    descricao,
    data_evento,
    horario,
    horario_fim,
    recorrente,
    dias_semana,
    local,
    imagem_url,
    instagram_url,
    maps_url,
    imagem_extra_1,
    imagem_extra_2,
    imagem_extra_3
  } = req.body;

  try {
    const atual = await pool.query('SELECT * FROM eventos WHERE id = $1', [id]);
    if (atual.rows.length === 0) {
      return res.status(404).json({ erro: 'Evento não encontrado.' });
    }
    const antigo = atual.rows[0];

    const result = await pool.query(
      `UPDATE eventos SET
        titulo = $1,
        descricao = $2,
        data_evento = $3,
        horario = $4,
        horario_fim = $5,
        recorrente = $6,
        dias_semana = $7,
        local = $8,
        imagem_url = $9,
        instagram_url = $10,
        maps_url = $11,
        imagem_extra_1 = $12,
        imagem_extra_2 = $13,
        imagem_extra_3 = $14
       WHERE id = $15 RETURNING *`,
      [
        titulo,
        descricao,
        data_evento || null,
        horario,
        horario_fim || null,
        Boolean(recorrente),
        recorrente ? (dias_semana || '') : null,
        local,
        imagem_url || antigo.imagem_url,
        instagram_url || null,
        maps_url || null,
        imagem_extra_1 !== undefined ? imagem_extra_1 : antigo.imagem_extra_1,
        imagem_extra_2 !== undefined ? imagem_extra_2 : antigo.imagem_extra_2,
        imagem_extra_3 !== undefined ? imagem_extra_3 : antigo.imagem_extra_3,
        id
      ]
    );
    res.json(result.rows[0]);
  } catch (err) {
    console.error('Erro ao editar evento:', err);
    res.status(500).json({ erro: 'Erro ao editar evento.' });
  }
});

// 6. Excluir evento (Somente Admin)
app.delete('/api/eventos/:id', autenticar, apenasAdmin, async (req, res) => {
  try {
    await pool.query('DELETE FROM eventos WHERE id = $1', [req.params.id]);
    res.json({ mensagem: 'Evento excluído com sucesso.' });
  } catch (err) {
    console.error('Erro ao excluir evento:', err);
    res.status(500).json({ erro: 'Erro ao excluir evento.' });
  }
});
// --- ROTAS DE USUÁRIOS (SOMENTE ADMIN) ---

// 1. Listar todos os usuários (sem expor senha)
app.get('/api/admin/usuarios', autenticar, apenasAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT id, nome, email, tipo FROM usuarios ORDER BY id DESC'
    );
    res.json(result.rows);
  } catch (err) {
    console.error('Erro ao buscar usuários:', err);
    res.status(500).json({ erro: 'Erro ao buscar usuários.' });
  }
});

// 2. Editar nome, e-mail, cargo e (opcionalmente) senha
app.put('/api/admin/usuarios/:id', autenticar, apenasAdmin, async (req, res) => {
  const { id } = req.params;
  const nome = req.body.nome?.trim();
  const email = req.body.email?.trim().toLowerCase();
  const tipo = req.body.tipo;
  const senha = req.body.senha;

  if (!nome || !email || !['admin', 'turista'].includes(tipo)) {
    return res.status(400).json({ erro: 'Dados inválidos para atualização.' });
  }

  if (Number(req.usuario.id) === Number(id) && tipo !== 'admin') {
    return res.status(400).json({ erro: 'Você não pode remover o seu próprio cargo de admin.' });
  }

  try {
    const emailExiste = await pool.query(
      'SELECT id FROM usuarios WHERE LOWER(email) = $1 AND id <> $2',
      [email, id]
    );
    if (emailExiste.rows.length > 0) {
      return res.status(400).json({ erro: 'E-mail já cadastrado por outro usuário.' });
    }

    let result;
    if (senha && senha.trim().length > 0) {
      if (senha.trim().length < 6) {
        return res.status(400).json({ erro: 'A nova senha deve ter pelo menos 6 caracteres.' });
      }
      const hash = await bcrypt.hash(senha.trim(), 10);
      result = await pool.query(
        `UPDATE usuarios
         SET nome = $1, email = $2, tipo = $3, senha = $4
         WHERE id = $5
         RETURNING id, nome, email, tipo`,
        [nome, email, tipo, hash, id]
      );
    } else {
      result = await pool.query(
        `UPDATE usuarios
         SET nome = $1, email = $2, tipo = $3
         WHERE id = $4
         RETURNING id, nome, email, tipo`,
        [nome, email, tipo, id]
      );
    }

    if (result.rows.length === 0) {
      return res.status(404).json({ erro: 'Usuário não encontrado.' });
    }

    res.json(result.rows[0]);
  } catch (err) {
    console.error('Erro ao atualizar usuário:', err);
    res.status(500).json({ erro: 'Erro ao atualizar usuário.' });
  }
});

// 3. Excluir usuário
app.delete('/api/admin/usuarios/:id', autenticar, apenasAdmin, async (req, res) => {
  const { id } = req.params;

  if (Number(req.usuario.id) === Number(id)) {
    return res.status(400).json({ erro: 'Você não pode excluir a própria conta logada.' });
  }

  try {
    const result = await pool.query(
      'DELETE FROM usuarios WHERE id = $1 RETURNING id',
      [id]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ erro: 'Usuário não encontrado.' });
    }
    res.json({ mensagem: 'Usuário excluído com sucesso.' });
  } catch (err) {
    console.error('Erro ao excluir usuário:', err);
    res.status(500).json({ erro: 'Erro ao excluir usuário.' });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Servidor rodando na porta ${PORT}`));