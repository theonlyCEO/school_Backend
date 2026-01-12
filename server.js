const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const dotenv = require('dotenv');

dotenv.config();
const app = express();

// Middleware
app.use(cors());
app.use(express.json());

// Connect to MongoDB Atlas
const MONGODB_URI = process.env.MONGODB_URI + 'School_Demo?retryWrites=true&w=majority';

mongoose.connect(MONGODB_URI)
  .then(() => {
    console.log('✅ Connected to MongoDB Atlas: School_Demo database');
    initializeAdmin();
  })
  .catch((err) => {
    console.error('❌ MongoDB connection error:', err.message);
  });

// User Schema
const userSchema = new mongoose.Schema({
  firstName: { type: String, required: true },
  lastName: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { 
    type: String, 
    enum: ['admin', 'teacher', 'student', 'parent'],
    default: 'teacher'
  },
  isApproved: { type: Boolean, default: true },
  createdAt: { type: Date, default: Date.now }
});

const User = mongoose.model('User', userSchema);

// News Schema
const newsSchema = new mongoose.Schema({
  title: { type: String, required: true },
  content: { type: String, required: true },
  category: { 
    type: String, 
    enum: ['announcement', 'event', 'achievement', 'academic', 'sports', 'important'],
    default: 'announcement'
  },
  author: { type: String, required: true },
  authorEmail: { type: String, required: true },
  date: { type: Date, default: Date.now },
  time: String,
  views: { type: Number, default: 0 },
  comments: { type: Number, default: 0 },
  isPublic: { type: Boolean, default: true },
  targetAudience: [{ type: String }],
  attachments: [{ type: String }],
  createdAt: { type: Date, default: Date.now }
});

const News = mongoose.model('News', newsSchema);

// Assignment Schema (for dashboard stats)
const assignmentSchema = new mongoose.Schema({
  title: { type: String, required: true },
  description: { type: String, required: true },
  course: String,
  dueDate: { type: Date, required: true },
  assignedBy: { type: String, required: true },
  status: {
    type: String,
    enum: ['pending', 'submitted', 'graded'],
    default: 'pending'
  },
  createdAt: { type: Date, default: Date.now }
});

const Assignment = mongoose.model('Assignment', assignmentSchema);

// Initialize Admin User from .env
async function initializeAdmin() {
  try {
    const adminEmail = process.env.ADMIN_EMAIL;
    const adminPassword = process.env.ADMIN_PASSWORD;
    
    if (!adminEmail || !adminPassword) {
      console.warn('⚠️  ADMIN_EMAIL or ADMIN_PASSWORD not set in .env file');
      return;
    }
    
    const adminExists = await User.findOne({ email: adminEmail });
    
    if (!adminExists) {
      const hashedPassword = await bcrypt.hash(adminPassword, 10);
      
      const admin = new User({
        firstName: 'Admin',
        lastName: 'User',
        email: adminEmail,
        password: hashedPassword,
        role: 'admin',
        isApproved: true
      });
      
      await admin.save();
      console.log('✅ Default admin created!');
    }
    
    console.log('\n🔑 ADMIN LOGIN:');
    console.log(`   📧 Email: ${adminEmail}`);
    console.log('   🔑 Password: [HIDDEN - from .env file]');
  } catch (error) {
    console.error('❌ Error initializing admin:', error.message);
  }
}

// Authentication Middleware
const authenticate = (req, res, next) => {
  const token = req.header('Authorization')?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Access denied' });

  try {
    const verified = jwt.verify(token, process.env.JWT_SECRET);
    req.user = verified;
    next();
  } catch (err) {
    res.status(400).json({ error: 'Invalid token' });
  }
};

const requireRole = (...roles) => {
  return (req, res, next) => {
    if (!req.user) return res.status(401).json({ error: 'Not authenticated' });
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Insufficient permissions' });
    }
    next();
  };
};

// ============= AUTH ROUTES =============

// Admin Login
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    if (mongoose.connection.readyState !== 1) {
      return res.status(500).json({ 
        error: 'Database not connected.' 
      });
    }
    
    const user = await User.findOne({ email });
    
    if (!user) {
      return res.status(400).json({ error: 'Invalid credentials' });
    }
    
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      return res.status(400).json({ error: 'Invalid credentials' });
    }
    
    const token = jwt.sign(
      { 
        id: user._id, 
        email: user.email, 
        role: user.role,
        firstName: user.firstName,
        lastName: user.lastName
      },
      process.env.JWT_SECRET,
      { expiresIn: '7d' }
    );
    
    res.json({
      message: 'Login successful',
      token,
      user: {
        id: user._id,
        firstName: user.firstName,
        lastName: user.lastName,
        email: user.email,
        role: user.role
      }
    });
  } catch (error) {
    console.error('Login error:', error.message);
    res.status(500).json({ error: error.message });
  }
});

// Get User Profile
app.get('/api/profile', authenticate, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select('-password');
    if (!user) return res.status(404).json({ error: 'User not found' });
    
    res.json({
      id: user._id,
      firstName: user.firstName,
      lastName: user.lastName,
      email: user.email,
      role: user.role,
      isApproved: user.isApproved,
      createdAt: user.createdAt
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Check database status
app.get('/api/status', (req, res) => {
  res.json({
    database: mongoose.connection.readyState === 1 ? 'Connected to Atlas' : 'Disconnected',
    databaseName: 'School_Demo',
    message: mongoose.connection.readyState === 1 
      ? '✅ Connected to MongoDB Atlas' 
      : '❌ Not connected to MongoDB Atlas'
  });
});

// ============= USER ROUTES =============

// Get all users (admin only)
app.get('/api/users', authenticate, requireRole('admin'), async (req, res) => {
  try {
    const users = await User.find({}).select('-password').sort({ createdAt: -1 });
    res.json(users);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Get user by ID
app.get('/api/users/:id', authenticate, requireRole('admin'), async (req, res) => {
  try {
    const user = await User.findById(req.params.id).select('-password');
    if (!user) return res.status(404).json({ error: 'User not found' });
    res.json(user);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Create user (admin only)
app.post('/api/users', authenticate, requireRole('admin'), async (req, res) => {
  try {
    const { firstName, lastName, email, password, role, isApproved } = req.body;
    
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ error: 'User already exists' });
    }
    
    const hashedPassword = await bcrypt.hash(password || 'password123', 10);
    
    const user = new User({
      firstName,
      lastName,
      email,
      password: hashedPassword,
      role: role || 'teacher',
      isApproved: isApproved !== false
    });
    
    await user.save();
    
    res.status(201).json({
      message: 'User created successfully',
      user: {
        id: user._id,
        firstName: user.firstName,
        lastName: user.lastName,
        email: user.email,
        role: user.role,
        isApproved: user.isApproved,
        createdAt: user.createdAt
      }
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Update user (admin only)
app.put('/api/users/:id', authenticate, requireRole('admin'), async (req, res) => {
  try {
    const { firstName, lastName, email, role, isApproved } = req.body;
    
    const updateData = { firstName, lastName, email, role, isApproved };
    Object.keys(updateData).forEach(key => 
      updateData[key] === undefined && delete updateData[key]
    );
    
    const user = await User.findByIdAndUpdate(
      req.params.id,
      updateData,
      { new: true }
    ).select('-password');
    
    if (!user) return res.status(404).json({ error: 'User not found' });
    
    res.json(user);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Delete user (admin only)
app.delete('/api/users/:id', authenticate, requireRole('admin'), async (req, res) => {
  try {
    const user = await User.findById(req.params.id);
    if (!user) return res.status(404).json({ error: 'User not found' });
    
    await user.deleteOne();
    res.json({ message: 'User deleted successfully' });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Approve user (admin only)
app.put('/api/users/:id/approve', authenticate, requireRole('admin'), async (req, res) => {
  try {
    const user = await User.findByIdAndUpdate(
      req.params.id,
      { isApproved: true },
      { new: true }
    ).select('-password');
    
    if (!user) return res.status(404).json({ error: 'User not found' });
    
    res.json(user);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Get user statistics (admin only)
app.get('/api/users/stats', authenticate, requireRole('admin'), async (req, res) => {
  try {
    const totalUsers = await User.countDocuments();
    const pendingApprovals = await User.countDocuments({ isApproved: false });
    const activeUsers = await User.countDocuments({ isApproved: true });
    
    const usersByRole = await User.aggregate([
      {
        $group: {
          _id: '$role',
          count: { $sum: 1 }
        }
      }
    ]);
    
    const lastWeek = new Date();
    lastWeek.setDate(lastWeek.getDate() - 7);
    
    const recentRegistrations = await User.countDocuments({
      createdAt: { $gte: lastWeek }
    });
    
    res.json({
      totalUsers,
      pendingApprovals,
      activeUsers,
      usersByRole,
      recentRegistrations,
      lastUpdated: new Date()
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ============= NEWS ROUTES =============

// Get all public news
app.get('/api/news', async (req, res) => {
  try {
    const news = await News.find({
      $or: [
        { isPublic: true },
        { isPublic: { $exists: false } } // Include news items that don't have isPublic field
      ]
    }).sort({ createdAt: -1 });
    res.json(news);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Get all news (admin only)
app.get('/api/admin/news', authenticate, requireRole('admin'), async (req, res) => {
  try {
    const news = await News.find().sort({ createdAt: -1 });
    res.json(news);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Create news (admin only)
app.post('/api/news', authenticate, requireRole('admin'), async (req, res) => {
  try {
    const { title, content, category, author, authorEmail, date, time, isPublic, targetAudience } = req.body;
    
    const news = new News({
      title,
      content,
      category,
      author: author || req.user.email,
      authorEmail: authorEmail || req.user.email,
      date: date || new Date(),
      time: time || new Date().toLocaleTimeString(),
      isPublic: isPublic !== false,
      targetAudience: targetAudience || ['all']
    });
    
    await news.save();
    res.status(201).json(news);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Update news (admin only)
app.put('/api/news/:id', authenticate, requireRole('admin'), async (req, res) => {
  try {
    const news = await News.findByIdAndUpdate(
      req.params.id,
      req.body,
      { new: true }
    );
    
    if (!news) {
      return res.status(404).json({ error: 'News not found' });
    }
    
    res.json(news);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Delete news (admin only)
app.delete('/api/news/:id', authenticate, requireRole('admin'), async (req, res) => {
  try {
    const news = await News.findById(req.params.id);
    if (!news) return res.status(404).json({ error: 'News not found' });
    
    await news.deleteOne();
    res.json({ message: 'News deleted successfully' });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Search news
app.get('/api/news/search/:query', async (req, res) => {
  try {
    const news = await News.find({
      $or: [
        { title: { $regex: req.params.query, $options: 'i' } },
        { content: { $regex: req.params.query, $options: 'i' } },
        { author: { $regex: req.params.query, $options: 'i' } }
      ],
      isPublic: true
    }).sort({ createdAt: -1 });
    
    res.json(news);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Get news by category
app.get('/api/news/category/:category', async (req, res) => {
  try {
    const news = await News.find({ 
      category: req.params.category,
      isPublic: true 
    }).sort({ createdAt: -1 });
    res.json(news);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Get news by ID
app.get('/api/news/:id', async (req, res) => {
  try {
    const news = await News.findById(req.params.id);
    if (!news) return res.status(404).json({ error: 'News not found' });
    
    // Increment views
    news.views = (news.views || 0) + 1;
    await news.save();
    
    res.json(news);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ============= ASSIGNMENT ROUTES =============

// Get all assignments (admin only)
app.get('/api/assignments', authenticate, requireRole('admin'), async (req, res) => {
  try {
    const assignments = await Assignment.find().sort({ dueDate: 1 });
    res.json(assignments);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Create assignment (admin only)
app.post('/api/assignments', authenticate, requireRole('admin'), async (req, res) => {
  try {
    const { title, description, course, dueDate, assignedBy } = req.body;
    
    const assignment = new Assignment({
      title,
      description,
      course,
      dueDate,
      assignedBy: assignedBy || req.user.email,
      status: 'pending'
    });
    
    await assignment.save();
    res.status(201).json(assignment);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Get assignment count
app.get('/api/assignments/count', authenticate, requireRole('admin'), async (req, res) => {
  try {
    const count = await Assignment.countDocuments();
    res.json({ count });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ============= DASHBOARD ROUTES =============

// Get dashboard stats
app.get('/api/dashboard/stats', authenticate, requireRole('admin'), async (req, res) => {
  try {
    const [totalUsers, pendingApprovals, totalNews, totalAssignments, users, news, events] = await Promise.all([
      User.countDocuments(),
      User.countDocuments({ isApproved: false }),
      News.countDocuments(),
      Assignment.countDocuments(),
      User.find({}).select('-password').sort({ createdAt: -1 }).limit(5),
      News.find().sort({ createdAt: -1 }).limit(5),
      News.find({ 
        category: 'event',
        date: { $gte: new Date() }
      }).sort({ date: 1 }).limit(3)
    ]);
    
    res.json({
      totalUsers,
      pendingApprovals,
      totalNews,
      totalAssignments,
      recentUsers: users,
      recentNews: news,
      upcomingEvents: events,
      systemHealth: {
        server: 'operational',
        database: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected',
        security: 'protected'
      }
    });
  } catch (error) {
    console.error('Dashboard stats error:', error);
    res.status(500).json({ error: error.message });
  }
});

// Get quick dashboard data
app.get('/api/dashboard/quick', authenticate, requireRole('admin'), async (req, res) => {
  try {
    const totalUsers = await User.countDocuments();
    const pendingApprovals = await User.countDocuments({ isApproved: false });
    const totalNews = await News.countDocuments();
    const totalAssignments = await Assignment.countDocuments();
    
    res.json({
      totalUsers,
      pendingApprovals,
      totalNews,
      totalAssignments,
      lastUpdated: new Date()
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ============= PUBLIC ROUTES =============

app.get('/api/school/info', (req, res) => {
  res.json({
    name: "Riverview High School",
    address: "123 Education Street, Riverview, RV 12345",
    phone: "(555) 123-4567",
    email: "info@riverviewhigh.edu",
    principal: "Dr. Sarah Johnson",
    established: 1952,
    mission: "To provide exceptional education that empowers students to achieve their full potential and become responsible global citizens.",
    vision: "To be a leading institution recognized for academic excellence, innovation, and community engagement."
  });
});

// Note: This is the news events calendar, not the removed calendar feature
app.get('/api/calendar', async (req, res) => {
  try {
    const events = await News.find({ 
      category: 'event',
      isPublic: true 
    }).select('title date time author').sort({ date: 1 });
    
    res.json(events);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/academics/info', (req, res) => {
  res.json({
    departments: [
      { name: 'Mathematics', courses: 12, teachers: 8 },
      { name: 'Science', courses: 15, teachers: 10 },
      { name: 'English', courses: 10, teachers: 6 },
      { name: 'Social Studies', courses: 8, teachers: 5 },
      { name: 'Arts', courses: 6, teachers: 4 }
    ],
    programs: ['AP Program', 'Honors Program', 'STEM Academy', 'Arts Conservatory'],
    stats: {
      apCourses: 18,
      graduationRate: '98%',
      collegeAcceptance: '95%'
    }
  });
});

// ============= START SERVER =============
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`🚀 Server running on port ${PORT}`);
  console.log(`🌐 MongoDB Atlas: ${mongoose.connection.readyState === 1 ? 'Connected' : 'Disconnected'}`);
  
  // Don't show credentials in console
  console.log(`\n🔑 Admin credentials loaded from .env file`);
});