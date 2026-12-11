import User from '../models/User.js';
import { generateToken, generateRefreshToken, verifyRefreshToken } from '../utils/tokenUtils.js';
import ErrorHandler from '../utils/ErrorHandler.js';
import { catchAsyncErrors } from '../utils/errorUtils.js';

// Creates both tokens, saves the refresh token on the user, and sends the response
const sendTokens = async (user, statusCode, res) => {
  const token = generateToken(user._id);
  const refreshToken = generateRefreshToken(user._id);

  user.refreshToken = refreshToken;
  await user.save({ validateBeforeSave: false });

  res.status(statusCode).json({ success: true, token, refreshToken, user });
};

// @desc    Register user
// @route   POST /api/auth/register
export const register = catchAsyncErrors(async (req, res, next) => {
  const { name, email, password, phone } = req.body;

  // Check if user already exists
  let user = await User.findOne({ email });
  if (user) {
    return next(new ErrorHandler('User already exists', 400));
  }

  // Create user
  user = await User.create({
    name,
    email,
    password,
    phone,
    role: 'USER',
  });

  await sendTokens(user, 201, res);

});



// @desc    Login user
// @route   POST /api/auth/login
export const login = catchAsyncErrors(async (req, res, next) => {
  const { email, password } = req.body;

  // Check for user
  const user = await User.findOne({ email }).select('+password');

  if (!user) {
    return next(new ErrorHandler('Invalid email or password', 401));
  }

  // Check password
  const isMatch = await user.comparePassword(password);

  if (!isMatch) {
    return next(new ErrorHandler('Invalid email or password', 401));
  }

  await sendTokens(user, 200, res);
});



// @desc    Admin login
// @route   POST /api/auth/admin-login
export const adminLogin = catchAsyncErrors(async (req, res, next) => {
  const { email, password } = req.body;

  // Check for user
  const user = await User.findOne({ email }).select('+password');

  if (!user) {
    return next(new ErrorHandler('Invalid email or password', 401));
  }

  if (user.role !== 'ADMIN') {
    return next(new ErrorHandler('Only admins can login here', 401));
  }

  // Check password
  const isMatch = await user.comparePassword(password);

  if (!isMatch) {
    return next(new ErrorHandler('Invalid email or password', 401));
  }

  await sendTokens(user, 200, res);
});




// @desc    Get current logged in user
// @route   GET /api/auth/me
export const getMe = catchAsyncErrors(async (req, res, next) => {
  const user = await User.findById(req.user.id);

  res.status(200).json({
    success: true,
    user,
  });
});



// @desc    Logout user
// @route   GET /api/auth/logout
export const logout = catchAsyncErrors(async (req, res, next) => {
  await User.findByIdAndUpdate(req.user.id, { $unset: { refreshToken: 1 } });

  res.status(200).json({
    success: true,
    message: 'Logged out successfully',
  });
});



// @desc    Get a new access token using the refresh token
// @route   POST /api/auth/refresh
export const refresh = catchAsyncErrors(async (req, res, next) => {
  const { refreshToken } = req.body;

  if (!refreshToken) {
    return next(new ErrorHandler('Refresh token required', 401));
  }

  const decoded = verifyRefreshToken(refreshToken);
  if (!decoded) {
    return next(new ErrorHandler('Invalid or expired refresh token', 401));
  }

  const user = await User.findById(decoded.id).select('+refreshToken');
  if (!user || user.refreshToken !== refreshToken) {
    return next(new ErrorHandler('Refresh token not recognised', 401));
  }

  const token = generateToken(user._id);
  res.status(200).json({ success: true, token });
});
