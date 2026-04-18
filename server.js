const express = require('express');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();
app.use(express.json());


// --- MOCK DE USUÁRIOS (Requisito do Exercício) ---
const usuarios = [
    { id: 1, nome: 'Kaique', user: 'admin_user', pass: 'ads123', role: 'admin' },
    { id: 2, nome: 'Jose', user: 'comum_user', pass: 'ads123', role: 'usuario' }
];

let refreshTokensAtivos = [];

// --- ROTA DE LOGIN (POST /login) ---
app.post('/login', (req, res) => {
    const { username, password } = req.body;
    const user = usuarios.find(u => u.user === username && u.pass === password);

    if (!user) return res.status(401).json({ error: "Credenciais inválidas" });

    // Access Token (15 min)
    const accessToken = jwt.sign(
        { id: user.id, nome: user.nome, role: user.role },
        JWT_SECRET, 
        { expiresIn: '15m' }
    );

    // Refresh Token (7 dias)
    const refreshToken = jwt.sign({ id: user.id }, JWT_REFRESH_SECRET, { expiresIn: '7d' });
    
    refreshTokensAtivos.push(refreshToken);
    res.json({ accessToken, refreshToken });
});

// --- ROTA DE RENOVAÇÃO (POST /refresh) ---
app.post('/refresh', (req, res) => {
    const { token } = req.body;
    if (!token || !refreshTokensAtivos.includes(token)) return res.status(403).json({ error: "Token inválido" });

    jwt.verify(token, JWT_REFRESH_SECRET, (err, userPayload) => {
        if (err) return res.status(403).json({ error: "Token expirado" });

        const user = usuarios.find(u => u.id === userPayload.id);
        const newAccessToken = jwt.sign(
            { id: user.id, nome: user.nome, role: user.role },
            JWT_SECRET,
            { expiresIn: '15m' }
        );
        res.json({ accessToken: newAccessToken });
    });
});

// --- MIDDLEWARE ---
const verificarToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) return res.status(401).json({ error: "Não autorizado" });

    jwt.verify(token, JWT_SECRET, (err, decoded) => {
        if (err) return res.status(403).json({ error: "Token expirado" });
        req.user = decoded;
        next();
    });
};

// --- ROTA PROTEGIDA ---
app.get('/usuarios', verificarToken, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: "Apenas admin" });
    res.json(usuarios);
});

app.listen(PORT, () => console.log(`Servidor pronto na porta ${PORT}`));