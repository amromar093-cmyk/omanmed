const express = require('express');
const bcrypt  = require('bcryptjs');
const jwt     = require('jsonwebtoken');
const db      = require('./db');

const app = express();

// ─────────────────────────────────────
// SECRET KEY
// Used to sign JWT tokens
// Keep this secret in a real app!
// ─────────────────────────────────────
const JWT_SECRET = 'omanmed_secret_key_2026';

app.use(express.json());

app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE');
  next();
});

// ─────────────────────────────────────
// HOME
// ─────────────────────────────────────
app.get('/', (req, res) => {
  res.json({ message: 'OMANMED API is running!' });
});

// ─────────────────────────────────────
// REGISTER
// Creates a new user account
// ─────────────────────────────────────
app.post('/register', (req, res) => {
  console.log('REGISTER ROUTE HIT!');

  // get data sent from the form
  const { name, email, password, role } = req.body;

  // check all fields are filled
  if (!name || !email || !password) {
    return res.status(400).json({
      success: false,
      message: 'Please fill in all fields'
    });
  }

  // check if email already exists
  const checkEmail = 'SELECT * FROM users WHERE email = ?';
  db.query(checkEmail, [email], (err, results) => {

    if (err) {
      return res.status(500).json({ success: false, error: err.message });
    }

    if (results.length > 0) {
      return res.status(400).json({
        success: false,
        message: 'Email already registered'
      });
    }

    // hash the password — never store plain text!
    // 10 = how strong the hashing is
    const hashedPassword = bcrypt.hashSync(password, 10);

    // insert new user into database
    const insertUser = `
      INSERT INTO users (name, email, password, role) 
      VALUES (?, ?, ?, ?)
    `;

    db.query(insertUser, [name, email, hashedPassword, role || 'student'], (err, result) => {

      if (err) {
        return res.status(500).json({ success: false, error: err.message });
      }

      // create a JWT token for the new user
      const token = jwt.sign(
        { id: result.insertId, email, role: role || 'student' },
        JWT_SECRET,
        { expiresIn: '7d' }  // token expires in 7 days
      );

      res.status(201).json({
        success: true,
        message: 'Account created successfully!',
        token,
        user: {
          id:    result.insertId,
          name,
          email,
          role:  role || 'student'
        }
      });

    });
  });
});

// ─────────────────────────────────────
// LOGIN
// Checks credentials and returns token
// ─────────────────────────────────────
app.post('/login', (req, res) => {

  const { email, password } = req.body;

  // check fields are filled
  if (!email || !password) {
    return res.status(400).json({
      success: false,
      message: 'Please enter email and password'
    });
  }

  // find user by email
  const query = 'SELECT * FROM users WHERE email = ?';
  db.query(query, [email], (err, results) => {

    if (err) {
      return res.status(500).json({ success: false, error: err.message });
    }

    // no user found with that email
    if (results.length === 0) {
      return res.status(401).json({
        success: false,
        message: 'Invalid email or password'
      });
    }

    const user = results[0];

    // compare entered password with hashed password
    const passwordMatch = bcrypt.compareSync(password, user.password);

    if (!passwordMatch) {
      return res.status(401).json({
        success: false,
        message: 'Invalid email or password'
      });
    }

    // create JWT token
    const token = jwt.sign(
      { id: user.id, email: user.email, role: user.role },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({
      success: true,
      message: 'Login successful!',
      token,
      user: {
        id:    user.id,
        name:  user.name,
        email: user.email,
        role:  user.role
      }
    });

  });
});

// ─────────────────────────────────────
// MIDDLEWARE — VERIFY TOKEN
// Protects routes that need login
// ─────────────────────────────────────
function verifyToken(req, res, next) {

  const token = req.headers['authorization'];

  if (!token) {
    return res.status(401).json({
      success: false,
      message: 'No token provided — please login'
    });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;  // attach user info to request
    next();
  } catch (err) {
    return res.status(401).json({
      success: false,
      message: 'Invalid or expired token'
    });
  }
}

// ─────────────────────────────────────
// GET ALL COURSES
// ─────────────────────────────────────
app.get('/courses', (req, res) => {
  const query = 'SELECT * FROM courses';
  db.query(query, (err, results) => {
    if (err) {
      return res.status(500).json({ success: false, error: err.message });
    }
    res.json({ success: true, count: results.length, courses: results });
  });
});

// ─────────────────────────────────────
// GET SINGLE COURSE
// ─────────────────────────────────────
app.get('/courses/:id', (req, res) => {
  const query = 'SELECT * FROM courses WHERE id = ?';
  db.query(query, [req.params.id], (err, results) => {
    if (err) {
      return res.status(500).json({ success: false, error: err.message });
    }
    if (results.length === 0) {
      return res.status(404).json({ success: false, message: 'Course not found' });
    }
    res.json({ success: true, course: results[0] });
  });
});

// ─────────────────────────────────────
// GET DASHBOARD — PROTECTED ROUTE
// Only logged in users can access this
// ─────────────────────────────────────
app.get('/dashboard', verifyToken, (req, res) => {

  const query = 'SELECT id, name, email, role, created_at FROM users WHERE id = ?';
  db.query(query, [req.user.id], (err, results) => {

    if (err) {
      return res.status(500).json({ success: false, error: err.message });
    }

    res.json({
      success: true,
      user: results[0]
    });

  });
});

// ─────────────────────────────────────
// ENROLL IN A COURSE
// ─────────────────────────────────────
app.post('/enroll', verifyToken, (req, res) => {

  const userId        = req.user.id;
  const { course_id } = req.body;

  if (!course_id) {
    return res.status(400).json({
      success: false,
      message: 'Course ID is required'
    });
  }

  const checkEnroll = 'SELECT * FROM enrollments WHERE user_id = ? AND course_id = ?';
  db.query(checkEnroll, [userId, course_id], (err, results) => {

    if (err) {
      return res.status(500).json({ success: false, error: err.message });
    }

    if (results.length > 0) {
      return res.status(400).json({
        success: false,
        message: 'Already enrolled in this course'
      });
    }

    const insertEnroll = 'INSERT INTO enrollments (user_id, course_id) VALUES (?, ?)';
    db.query(insertEnroll, [userId, course_id], (err, result) => {

      if (err) {
        return res.status(500).json({ success: false, error: err.message });
      }

      res.status(201).json({
        success: true,
        message: 'Enrolled successfully!',
        enrollment_id: result.insertId
      });

    });
  });
});

// ─────────────────────────────────────
// GET MY COURSES
// ─────────────────────────────────────
app.get('/my-courses', verifyToken, (req, res) => {

  const userId = req.user.id;

  const query = `
    SELECT 
      e.id         AS enrollment_id,
      e.progress,
      e.enrolled_at,
      c.id         AS course_id,
      c.title,
      c.description,
      c.duration,
      c.price,
      c.certified
    FROM enrollments e
    JOIN courses c ON e.course_id = c.id
    WHERE e.user_id = ?
    ORDER BY e.enrolled_at DESC
  `;

  db.query(query, [userId], (err, results) => {

    if (err) {
      return res.status(500).json({ success: false, error: err.message });
    }

    res.json({
      success: true,
      count:   results.length,
      courses: results
    });

  });
});

// ─────────────────────────────────────
// UPDATE PROGRESS
// ─────────────────────────────────────
app.put('/progress', verifyToken, (req, res) => {

  const userId = req.user.id;
  const { course_id, progress } = req.body;

  if (!course_id || progress === undefined) {
    return res.status(400).json({
      success: false,
      message: 'Course ID and progress are required'
    });
  }

  const query = `
    UPDATE enrollments 
    SET progress = ? 
    WHERE user_id = ? AND course_id = ?
  `;

  db.query(query, [progress, userId, course_id], (err, result) => {

    if (err) {
      return res.status(500).json({ success: false, error: err.message });
    }

    res.json({
      success: true,
      message: `Progress updated to ${progress}%`
    });

  });
});

// ─────────────────────────────────────
// GET EXAM FOR A COURSE
// ─────────────────────────────────────
app.get('/exam/:courseId', verifyToken, (req, res) => {

  const courseId = req.params.courseId;

  // get exam details
  const examQuery = 'SELECT * FROM exams WHERE course_id = ?';
  db.query(examQuery, [courseId], (err, exams) => {

    if (err) {
      return res.status(500).json({ success: false, error: err.message });
    }

    if (exams.length === 0) {
      return res.status(404).json({
        success: false,
        message: 'No exam found for this course'
      });
    }

    const exam = exams[0];

    // get questions for this exam
    // shuffle and limit to 5 questions
    const questionsQuery = `
      SELECT id, question, option_a, option_b, option_c, option_d
      FROM questions
      WHERE exam_id = ?
      ORDER BY RAND()
      LIMIT 5
    `;

    db.query(questionsQuery, [exam.id], (err, questions) => {

      if (err) {
        return res.status(500).json({ success: false, error: err.message });
      }

      res.json({
        success:   true,
        exam:      exam,
        questions: questions
      });

    });
  });
});

// ─────────────────────────────────────
// SUBMIT EXAM
// ─────────────────────────────────────
app.post('/exam/submit', verifyToken, (req, res) => {

  const userId  = req.user.id;
  const { exam_id, answers } = req.body;

  if (!exam_id || !answers) {
    return res.status(400).json({
      success: false,
      message: 'Exam ID and answers are required'
    });
  }

  // get correct answers from database
  const query = 'SELECT id, correct FROM questions WHERE exam_id = ?';
  db.query(query, [exam_id], (err, questions) => {

    if (err) {
      return res.status(500).json({ success: false, error: err.message });
    }

    // calculate score
    let correct = 0;
    questions.forEach(q => {
      if (answers[q.id] === q.correct) {
        correct++;
      }
    });

    const score  = Math.round((correct / questions.length) * 100);

    // get pass score for this exam
    const examQuery = 'SELECT pass_score, course_id FROM exams WHERE id = ?';
    db.query(examQuery, [exam_id], (err, exams) => {

      if (err) {
        return res.status(500).json({ success: false, error: err.message });
      }

      const passed    = score >= exams[0].pass_score;
      const courseId  = exams[0].course_id;

      // save result
      const insertResult = `
        INSERT INTO exam_results (user_id, exam_id, score, passed)
        VALUES (?, ?, ?, ?)
      `;

      db.query(insertResult, [userId, exam_id, score, passed], (err) => {

        if (err) {
          return res.status(500).json({ success: false, error: err.message });
        }

        // if passed update course progress to 100%
        if (passed) {
          const updateProgress = `
            UPDATE enrollments 
            SET progress = 100 
            WHERE user_id = ? AND course_id = ?
          `;
          db.query(updateProgress, [userId, courseId]);
        }

        res.json({
          success:    true,
          score:      score,
          passed:     passed,
          correct:    correct,
          total:      questions.length,
          pass_score: exams[0].pass_score,
          message:    passed ? '🎉 Congratulations! You passed!' : '❌ You did not pass. Please try again.'
        });

      });
    });
  });
});

// ─────────────────────────────────────
// STRIPE SETUP
// ─────────────────────────────────────
const stripe = require('stripe')('sk_test_YOUR_SECRET_KEY_HERE');

// ─────────────────────────────────────
// CREATE PAYMENT SESSION
// ─────────────────────────────────────
app.post('/create-payment', verifyToken, async (req, res) => {

  const { course_id } = req.body;
  const userId        = req.user.id;

  // get course details
  const query = 'SELECT * FROM courses WHERE id = ?';
  db.query(query, [course_id], async (err, results) => {

    if (err || results.length === 0) {
      return res.status(404).json({
        success: false,
        message: 'Course not found'
      });
    }

    const course = results[0];

    try {
      // create Stripe checkout session
      const session = await stripe.checkout.sessions.create({
        payment_method_types: ['card'],
        line_items: [{
          price_data: {
            currency:     'omr',
            product_data: {
              name:        course.title,
              description: course.description,
            },
            unit_amount: Math.round(course.price * 100), // in smallest currency unit
          },
          quantity: 1,
        }],
        mode: 'payment',
        success_url: `http://127.0.0.1:5500/payment-success.html?course=${course_id}&session={CHECKOUT_SESSION_ID}`,
        cancel_url:  `http://127.0.0.1:5500/courses.html`,
        metadata: {
          user_id:   String(userId),
          course_id: String(course_id)
        }
      });

      res.json({
        success:    true,
        sessionUrl: session.url
      });

    } catch (err) {
      res.status(500).json({
        success: false,
        error:   err.message
      });
    }
  });
});

// ─────────────────────────────────────
// PAYMENT SUCCESS
// Called after successful payment
// ─────────────────────────────────────
app.get('/payment-success', verifyToken, async (req, res) => {

  const { course_id, session_id } = req.query;
  const userId                    = req.user.id;

  try {
    // verify payment with Stripe
    const session = await stripe.checkout.sessions.retrieve(session_id);

    if (session.payment_status === 'paid') {

      // enroll user in course
      const checkEnroll = 'SELECT * FROM enrollments WHERE user_id = ? AND course_id = ?';
      db.query(checkEnroll, [userId, course_id], (err, results) => {

        if (results.length === 0) {
          const insertEnroll = 'INSERT INTO enrollments (user_id, course_id) VALUES (?, ?)';
          db.query(insertEnroll, [userId, course_id]);
        }

      });

      res.json({ success: true, message: 'Payment verified and enrolled!' });

    } else {
      res.json({ success: false, message: 'Payment not completed' });
    }

  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

// ─────────────────────────────────────
// START SERVER
// ─────────────────────────────────────
const PORT = 3000;
app.listen(PORT, () => {
  console.log(`✅ OMANMED server running at http://localhost:${PORT}`);
});