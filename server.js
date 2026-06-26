const express = require('express');
const passport = require('passport');
const Strategy = require('passport-local').Strategy;
const ensureLoggedIn = require('connect-ensure-login').ensureLoggedIn;
const bcrypt = require('bcryptjs');

// In-memory user store with hashed passwords
const users = [
  { id: 1, username: 'alice', password: bcrypt.hashSync('password123', 10), role: 'admin' },
  { id: 2, username: 'bob', password: bcrypt.hashSync('mypassword', 10), role: 'user' }
];

function findById(id, cb) {
  const user = users.find(u => u.id === id);
  user ? cb(null, user) : cb(new Error('User not found'));
}

function findByUsername(username, cb) {
  const user = users.find(u => u.username === username);
  cb(null, user || null);
}

// Passport local strategy with bcrypt password check
passport.use(new Strategy(function(username, password, cb) {
  findByUsername(username, function(err, user) {
    if (err) { return cb(err); }
    if (!user) { return cb(null, false); }
    if (!bcrypt.compareSync(password, user.password)) { return cb(null, false); }
    return cb(null, user);
  });
}));

passport.serializeUser(function(user, cb) { cb(null, user.id); });
passport.deserializeUser(function(id, cb) { findById(id, cb); });

const app = express();

app.set('view engine', 'ejs');
app.set('views', __dirname + '/views');

app.use(require('morgan')('dev'));
app.use(express.urlencoded({ extended: true }));
app.use(require('express-session')({
  secret: process.env.SESSION_SECRET || 'my-secret-key',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, maxAge: 1000 * 60 * 60 }
}));

app.use(passport.initialize());
app.use(passport.session());

// Routes
app.get('/', (req, res) => res.render('home', { user: req.user }));

app.get('/login', (req, res) => res.render('login', { error: null }));

app.post('/login',
  passport.authenticate('local', { failureRedirect: '/login-fail' }),
  (req, res) => res.redirect('/profile')
);

app.get('/login-fail', (req, res) => res.render('login', { error: 'Invalid username or password.' }));

app.get('/profile', ensureLoggedIn('/login'), (req, res) => res.render('profile', { user: req.user }));

app.get('/logout', (req, res) => {
  req.logout();
  res.redirect('/');
});

app.listen(3000, () => console.log('Auth app running on http://localhost:3000'));
