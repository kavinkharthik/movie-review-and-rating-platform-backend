require('dotenv').config();
const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const mongoose = require('mongoose');
const cors = require('cors');

const app = express();
app.use(express.json());
app.use(cors());

// -------------------- MONGODB CONNECT --------------------
mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log("MongoDB Connected"))
  .catch(err => console.log("MongoDB Error:", err));

// -------------------- USER SCHEMA --------------------
const userSchema = new mongoose.Schema({
  username: { type: String, unique: true, required: true },
  password: String
});
const User = mongoose.model("User", userSchema);

// -------------------- MOVIE SCHEMA --------------------
const movieSchema = new mongoose.Schema({
  title: { type: String, required: true },
  year: Number,
  genre: String,
  description: String,
  createdBy: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
  createdAt: { type: Date, default: Date.now }
});
const Movie = mongoose.model("Movie", movieSchema);

// -------------------- REVIEW SCHEMA --------------------
const reviewSchema = new mongoose.Schema({
  movie: { type: mongoose.Schema.Types.ObjectId, ref: "Movie", required: true },
  user: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  rating: { type: Number, min: 1, max: 5, required: true },
  comment: { type: String, default: "" },
  createdAt: { type: Date, default: Date.now }
});
// Ensure one review per user per movie
reviewSchema.index({ movie: 1, user: 1 }, { unique: true });

const Review = mongoose.model("Review", reviewSchema);

// -------------------- TOKEN VERIFY MIDDLEWARE --------------------
const verifyToken = (req, res, next) => {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).send("Token missing");

  const token = auth.replace("Bearer ", "");
  jwt.verify(token, process.env.JWT_SECRET, (err, decoded) => {
    if (err) return res.status(403).send("Invalid token");
    req.userId = decoded.userId;
    next();
  });
};

// -------------------- REGISTER --------------------
app.post('/api/register', async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).send("Username and password required");

    const existing = await User.findOne({ username });
    if (existing) return res.status(400).send("User already exists");

    const hashed = await bcrypt.hash(password, 10);
    const user = new User({ username, password: hashed });
    await user.save();
    res.send("User registered");
  } catch (err) {
    console.error("Registration error:", err);
    res.status(500).send(err.message);
  }
});

// -------------------- LOGIN --------------------
app.post('/api/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    const user = await User.findOne({ username });
    if (!user) return res.status(400).send("Invalid creds");

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(400).send("Invalid creds");

    const token = jwt.sign({ userId: user._id }, process.env.JWT_SECRET);
    res.json({ token });
  } catch (err) {
    console.error("Login error:", err);
    res.status(500).send("Server error");
  }
});

// -------------------- CURRENT USER --------------------
app.get('/api/me', verifyToken, async (req, res) => {
  try {
    const user = await User.findById(req.userId).select('_id username');
    if (!user) return res.status(404).send('User not found');
    res.json({ id: user._id, username: user.username });
  } catch (err) {
    console.error('Get me error:', err);
    res.status(500).send('Server error');
  }
});

// -------------------- CREATE MOVIE --------------------
app.post('/api/movies', verifyToken, async (req, res) => {
  try {
    const { title, year, genre, description } = req.body;
    if (!title) return res.status(400).send("Title required");

    const movie = new Movie({
      title,
      year,
      genre,
      description,
      createdBy: req.userId
    });
    await movie.save();
    res.json(movie);
  } catch (err) {
    console.error("Create movie error:", err);
    res.status(500).send("Error creating movie");
  }
});

// -------------------- GET ALL MOVIES --------------------
app.get('/api/movies', async (req, res) => {
  try {
    // Public endpoint: anyone can list movies
    const movies = await Movie.find().sort({ createdAt: -1 });
    res.json(movies);
  } catch (err) {
    console.error("Get movies error:", err);
    res.status(500).send("Error fetching movies");
  }
});

// -------------------- GET SINGLE MOVIE --------------------
app.get('/api/movies/:id', async (req, res) => {
  try {
    const movie = await Movie.findById(req.params.id);
    if (!movie) return res.status(404).send("Movie not found");
    res.json(movie);
  } catch (err) {
    res.status(500).send("Error fetching movie");
  }
});

// -------------------- UPDATE MOVIE --------------------
app.put('/api/movies/:id', verifyToken, async (req, res) => {
  try {
    // Only creator can update
    const updated = await Movie.findOneAndUpdate(
      { _id: req.params.id, createdBy: req.userId },
      req.body,
      { new: true }
    );
    if (!updated) return res.status(404).send("Movie not found or not allowed");
    res.json(updated);
  } catch (err) {
    console.error("Update movie error:", err);
    res.status(500).send("Error updating movie");
  }
});

// -------------------- DELETE MOVIE --------------------
app.delete('/api/movies/:id', verifyToken, async (req, res) => {
  try {
    // Only creator can delete
    const deleted = await Movie.findOneAndDelete({ _id: req.params.id, createdBy: req.userId });
    if (!deleted) return res.status(404).send("Movie not found or not allowed");

    // Also delete its reviews
    await Review.deleteMany({ movie: req.params.id });

    res.json({ message: "Movie deleted" });
  } catch (err) {
    console.error("Delete movie error:", err);
    res.status(500).send("Error deleting movie");
  }
});

// -------------------- ADD REVIEW (one per user per movie) --------------------
app.post('/api/reviews/:movieId', verifyToken, async (req, res) => {
  try {
    const { rating, comment } = req.body;
    if (!rating) return res.status(400).send("Rating required");

    const movie = await Movie.findById(req.params.movieId);
    if (!movie) return res.status(404).send("Movie not found");

    // Try to create review (index enforces uniqueness). If exists, return error.
    const review = new Review({
      movie: req.params.movieId,
      user: req.userId,
      rating,
      comment
    });

    await review.save();
    res.json(review);
  } catch (err) {
    // If duplicate key error (user already reviewed)
    if (err.code === 11000) return res.status(400).send("You already reviewed this movie");
    console.error("Add review error:", err);
    res.status(500).send("Error adding review");
  }
});

// -------------------- GET REVIEWS FOR MOVIE --------------------
app.get('/api/reviews/:movieId', async (req, res) => {
  try {
    const reviews = await Review.find({ movie: req.params.movieId })
      .populate('user', 'username')
      .sort({ createdAt: -1 });
    res.json(reviews);
  } catch (err) {
    console.error("Get reviews error:", err);
    res.status(500).send("Error fetching reviews");
  }
});

// -------------------- UPDATE REVIEW --------------------
app.put('/api/reviews/:id', verifyToken, async (req, res) => {
  try {
    const updated = await Review.findOneAndUpdate(
      { _id: req.params.id, user: req.userId },
      { rating: req.body.rating, comment: req.body.comment },
      { new: true }
    );
    if (!updated) return res.status(404).send("Review not found or not allowed");
    res.json(updated);
  } catch (err) {
    console.error("Update review error:", err);
    res.status(500).send("Error updating review");
  }
});

// -------------------- DELETE REVIEW --------------------
app.delete('/api/reviews/:id', verifyToken, async (req, res) => {
  try {
    const deleted = await Review.findOneAndDelete({ _id: req.params.id, user: req.userId });
    if (!deleted) return res.status(404).send("Review not found or not allowed");
    res.json({ message: "Review deleted" });
  } catch (err) {
    console.error("Delete review error:", err);
    res.status(500).send("Error deleting review");
  }
});

// -------------------- AVERAGE RATING FOR MOVIE --------------------
app.get('/api/movies/:movieId/rating', async (req, res) => {
  try {
    const stats = await Review.aggregate([
      { $match: { movie: new mongoose.Types.ObjectId(req.params.movieId) } },
      { $group: { _id: "$movie", avgRating: { $avg: "$rating" }, count: { $sum: 1 } } }
    ]);
    res.json(stats[0] || { avgRating: 0, count: 0 });
  } catch (err) {
    console.error("Avg rating error:", err);
    res.status(500).send("Error getting rating");
  }
});

// -------------------- HEALTH CHECK --------------------
app.get('/api/health', (req, res) => {
  res.json({ ok: true });
});

// -------------------- START SERVER --------------------
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on ${PORT}`));
