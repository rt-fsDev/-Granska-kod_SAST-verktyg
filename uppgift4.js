const express = require('express');
const bodyParser = require('body-parser');
const mysql = require('mysql');
const bcrypt = require('bcrypt');
const { escape } = require('html-escaper'); // npm install html-escaper

const db = mysql.createConnection({
    host: 'localhost',
    user: 'app_user', // Använd specifik användare, inte root
    password: process.env.DB_PASSWORD, // Använd miljövariabel
    database: 'SalonBooking'
});

const app = express();
app.use(bodyParser.urlencoded({ extended: false }));
app.use(bodyParser.json());

// XSS-escaping hjälpfunktion
function safeHTML(text) {
    return escape(String(text || ''));
}

app.post('/login', async (req, res) => {
    const username = req.body.username;
    const password = req.body.password;
    
    // Validera input
    if (!username || !password) {
        return res.status(400).send("Användarnamn och lösenord krävs.");
    }
    
    try {
        // Parametriserad query för SQL Injection-skydd
        const query = "SELECT id, username, password_hash FROM users WHERE username = ?";
        db.query(query, [username], async (err, rows) => {
            if (err) {
                console.error("Databasfel:", err);
                return res.status(500).send("Ett tekniskt fel inträffade.");
            }
            
            if (rows.length === 0) {
                return res.status(401).send("Ogiltiga användaruppgifter.");
            }
            
            const user = rows[0];
            
            // Jämför hashade lösenord
            const match = await bcrypt.compare(password, user.password_hash);
            
            if (match) {
                // XSS-safe output
                res.send(`Välkommen <b>${safeHTML(user.username)}</b>, du är inloggad!`);
            } else {
                res.status(401).send("Ogiltiga användaruppgifter.");
            }
        });
    } catch (error) {
        console.error("Fel vid inloggning:", error);
        res.status(500).send("Ett tekniskt fel inträffade.");
    }
});

app.get('/messages', (req, res) => {
    const msg = req.query.msg || "Inget meddelande";
    // XSS-safe output
    res.send(`<h1>Dina meddelanden</h1><p>${safeHTML(msg)}</p>`);
});

// Starta servern
app.listen(3000, () => {
    console.log("Server kör på http://localhost:3000");
});