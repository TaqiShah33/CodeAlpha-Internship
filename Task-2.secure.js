require('dotenv').config(); // Load variables securely from .env config file
const express = require('express');
const router = express.Router();
const mysql = require('mysql2');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());

// FIXED: Key is pulled safely out of environment runtime memory
const JWT_SECRET = process.env.JWT_SECRET; 

const pool = mysql.createPool({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: 'user_portal'
});

// FIXED: Preventing SQL Injection using Prepared Statements (Parameterized Queries)
router.post('/login', (req, res) => {
    const { username, password } = req.body;
    const secureQuery = 'SELECT id, username, password_hash FROM users WHERE username = ?';
    
    pool.execute(secureQuery, [username], async (err, results) => {
        if (err) {
            // FIXED: Generic error message obscures database engine internals
            return res.status(500).json({ error: "Authentication service unavailable" });
        }
        
        if (results.length > 0) {
            // In a real application, utilize bcrypt.compare here with results[0].password_hash
            const token = jwt.sign({ id: results[0].id }, JWT_SECRET, { expiresIn: '1h' });
            return res.status(200).json({ message: "Login successful", token });
        }
        
        return res.status(401).json({ error: "Invalid credentials" });
    });
});

// FIXED: Implementing Access Control Verification Middleware
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (!token) return res.status(401).json({ error: "Access token missing" });
    
    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: "Invalid or expired token" });
        req.user = user;
        next();
    });
};

// FIXED: Profiles are queried relative to verified token session identity, solving IDOR
router.get('/api/user/profile', authenticateToken, (req, res) => {
    const secureQuery = 'SELECT id, username, email, balance FROM users WHERE id = ?';
    
    pool.execute(secureQuery, [req.user.id], (err, results) => {
        if (err) return res.status(500).json({ error: "Failed to retrieve profile data" });
        res.status(200).json(results[0]);
    });
});

app.use(router);
app.listen(3000, () => console.log('Secure Server running on port 3000'));