const mysql = require('mysql2');

const db = mysql.createConnection({
  host:     '127.0.0.1',  // ← changed from 'localhost' to '127.0.0.1'
  port:     3306,
  user:     'root',
  password: 'Amr@123Amr',
  database: 'omanmed'
});

db.connect((err) => {
  if (err) {
    console.log('❌ Database connection failed:', err.message);
    console.log('❌ Error code:', err.code);
    return;
  }
  console.log('✅ Connected to MySQL database!');
});

module.exports = db;