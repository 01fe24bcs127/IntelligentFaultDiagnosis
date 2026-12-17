class BaseRepository {
  constructor(model) {
    this.model = model;
  }

  async findById(id) {
    return this.model.findById(id).lean();
  }

  async findOne(query) {
    return this.model.findOne(query).lean();
  }

  async find(query = {}, sort = {}, skip = 0, limit = 50) {
    return this.model.find(query).sort(sort).skip(skip).limit(limit).lean();
  }

  async create(data) {
    const doc = new this.model(data);
    return doc.save();
  }

  async update(query, updateData) {
    return this.model.findOneAndUpdate(query, updateData, { new: true }).lean();
  }

  async delete(query) {
    return this.model.findOneAndDelete(query).lean();
  }

  async count(query = {}) {
    return this.model.countDocuments(query);
  }
}

module.exports = BaseRepository;
