// File B: Business Logic Service Layer
const { findUsersInDb } = require('./repository');

async function searchUsersService(searchTerm) {
  // Intermediate business normalization wrapper
  const trimmed = searchTerm.trim();
  return findUsersInDb(trimmed);
}

module.exports = { searchUsersService };
