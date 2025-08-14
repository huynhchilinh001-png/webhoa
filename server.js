const express = require('express');
const mysql = require('mysql2');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const bodyParser = require('body-parser');

const app = express();
app.use(cors());
app.use(bodyParser.json());

// Kết nối MySQL
const db = mysql.createConnection({
  host: 'localhost',
  user: 'root',
  password: '123456', // <-- sửa đúng mật khẩu root của bạn
  database: 'shop_hoa',
  port: 3306
});


db.connect(err => {
    if (err) throw err;
    console.log('✅ MySQL connected...');
});

// Middleware xác thực token
function verifyToken(req, res, next) {
    const bearerHeader = req.headers['authorization'];
    if (!bearerHeader) return res.sendStatus(403);
    const token = bearerHeader.split(' ')[1];
    jwt.verify(token, 'secret_key', (err, authData) => {
        if (err) return res.sendStatus(403);
        req.user = authData;
        next();
    });
}

// API đăng ký
app.post('/register', async (req, res) => {
    const { username, password, role } = req.body;
    const hashedPassword = await bcrypt.hash(password, 10);
    const sql = 'INSERT INTO users (username, password, role) VALUES (?, ?, ?)';
    db.query(sql, [username, hashedPassword, role || 'user'], (err) => {
        if (err) return res.status(500).json({ error: 'Tên đăng nhập đã tồn tại' });
        res.json({ success: true });
    });
});

// API đăng nhập
app.post('/login', (req, res) => {
    const { username, password } = req.body;
    db.query('SELECT * FROM users WHERE username = ?', [username], async (err, results) => {
        if (err) return res.status(500).json({ error: 'Lỗi server' });
        if (results.length === 0) return res.status(400).json({ error: 'Sai tên đăng nhập hoặc mật khẩu' });

        const user = results[0];
        const match = await bcrypt.compare(password, user.password);
        if (!match) return res.status(400).json({ error: 'Sai tên đăng nhập hoặc mật khẩu' });

        const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, 'secret_key', { expiresIn: '1h' });
        res.json({ token, username: user.username, role: user.role });
    });
});

// API lấy sản phẩm
app.get('/products', (req, res) => {
    db.query('SELECT * FROM products', (err, results) => {
        if (err) throw err;
        res.json(results);
    });
});

// API thêm sản phẩm (chỉ admin)
app.post('/products', verifyToken, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Không có quyền' });

    const { name, price, image } = req.body;
    const sql = 'INSERT INTO products (name, price, image) VALUES (?, ?, ?)';
    db.query(sql, [name, price, image], (err, result) => {
        if (err) return res.status(500).json({ error: 'Lỗi thêm sản phẩm' });
        res.json({ success: true, id: result.insertId });
    });
});

// API xóa sản phẩm (chỉ admin)
app.delete('/products/:id', verifyToken, (req, res) => {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Không có quyền' });

    db.query('DELETE FROM products WHERE id = ?', [req.params.id], (err) => {
        if (err) return res.status(500).json({ error: 'Lỗi xóa sản phẩm' });
        res.json({ success: true });
    });
});

// API thanh toán
// ===== CHECKOUT (User) =====
app.post('/checkout', verifyToken, (req, res) => {
  const { cart, fullname, phone, address, note } = req.body;

  // Validate cơ bản
  if (!Array.isArray(cart) || cart.length === 0) {
    return res.status(400).json({ error: 'Giỏ hàng trống' });
  }
  if (!fullname || !phone || !address) {
    return res.status(400).json({ error: 'Thiếu thông tin giao hàng' });
  }

  // Tính tổng tiền
  const total = cart.reduce((sum, it) => {
    const price = Number(it.price) || 0;
    const qty = Number(it.quantity) || 1;
    return sum + price * qty;
  }, 0);

  // Bắt đầu transaction
  db.beginTransaction(err => {
    if (err) {
      console.error('BEGIN TX error:', err);
      return res.status(500).json({ error: 'Không bắt đầu được giao dịch' });
    }

    // Tạo đơn hàng
    const sqlOrder = `
      INSERT INTO orders (user_id, total_amount, fullname, phone, address, note)
      VALUES (?, ?, ?, ?, ?, ?)
    `;
    db.query(
      sqlOrder,
      [req.user.id, total, fullname, phone, address, note || null],
      (err1, result) => {
        if (err1) {
          console.error('INSERT orders error:', err1);
          return db.rollback(() =>
            res.status(500).json({ error: 'Tạo đơn hàng thất bại (orders)' })
          );
        }

        const orderId = result.insertId;

        // Chuẩn bị dữ liệu items
        const values = cart.map(it => [
          orderId,
          it.id || it.product_id || null,           // product_id (cho phép null)
          String(it.name || '').slice(0, 255),      // product_name
          Number(it.price) || 0,                    // price
          Number(it.quantity) || 1,                 // quantity
          it.image || null                          // image
        ]);

        const sqlItems = `
          INSERT INTO order_items (order_id, product_id, product_name, price, quantity, image)
          VALUES ?
        `;

        db.query(sqlItems, [values], (err2) => {
          if (err2) {
            console.error('INSERT order_items error:', err2);
            return db.rollback(() =>
              res.status(500).json({ error: 'Tạo đơn hàng thất bại (order_items)' })
            );
          }

          // Commit
          db.commit(err3 => {
            if (err3) {
              console.error('COMMIT error:', err3);
              return db.rollback(() =>
                res.status(500).json({ error: 'Commit thất bại' })
              );
            }
            res.json({ success: true, orderId });
          });
        });
      }
    );
  });
});


// Chạy server
app.listen(3000, () => {
    console.log('🚀 Server đang chạy tại http://localhost:3000');
});
