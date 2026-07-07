const express = require('express');
const router = express.Router();
const mysql = require('mysql2');
const bodyParser = require('body-parser');

const app = express();
app.use(bodyParser.json());

// VULNERABILITY 1: Hardcoded Sensitive JWT Secret Key
const JWT_SECRET = "super_secret_key_123456!_dont_share"; 

const db = mysql.createConnection({
    host: 'localhost',
    user: 'root',
    password: 'password123',
    database: 'user_portal'
});

// VULNERABILITY 2: SQL Injection (A03:2021-Injection)
router.post('/login', (req, res) => {
    const { username, password } = req.body;
    // Input is concatenated directly into the query string string string
    const query = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
    
    db.query(query, (err, result) => {
        if (err) throw err; // VULNERABILITY 3: Verbose Error Handling Leaking DB Internals
        if (result.length > 0) {
            res.status(200).json({ message: "Login successful!", user: result[0] });
        } else {
            res.status(401).json({ message: "Invalid credentials" });
        }
    });
});

// VULNERABILITY 4: Broken Object Level Authorization / IDOR (A01:2021-Broken Access Control)
router.get('/api/user/profile', (req, res) => {
    const userId = req.query.id; // Directly trusting user input parameter without token verification
    const query = `SELECT id, username, email, balance FROM users WHERE id = ${userId}`;
    
    db.query(query, (err, result) => {
        if (err) res.status(500).send(err);
        res.status(200).json(result[0]);
    });
});

app.use(router);
app.listen(3000, () => console.log('Server running on port 3000'));