const BaseRepository = require('./BaseRepository');
const { User, getNextSequence } = require('../models');

class UserRepository extends BaseRepository {
  constructor() {
    super(User);
  }

  async createUser(userData, rawPassword) {
    const user_id = await getNextSequence('user_id');
    const user = new User({
      user_id,
      username: userData.username,
      email: userData.email,
      created_at: userData.created_at || new Date()
    });
    if (rawPassword) {
      await user.setPassword(rawPassword);
    } else if (userData.password_hash) {
      user.password_hash = userData.password_hash;
    }
    await user.save();
    return user.toObject();
  }

  async findByUserId(user_id) {
    return this.findOne({ user_id });
  }

  async findByUsername(username) {
    return this.findOne({ username });
  }

  async findByEmail(email) {
    return this.findOne({ email });
  }
}

module.exports = new UserRepository();
