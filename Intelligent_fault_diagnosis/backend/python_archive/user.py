"""
USER Model
Represents registered users/analysts in the network diagnosis platform.
"""
import hashlib
import os
import datetime
from sqlalchemy import Column, Integer, String, DateTime
from sqlalchemy.orm import relationship
from .base import Base, BaseModelMixin

class User(Base, BaseModelMixin):
    __tablename__ = "users"

    user_id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(50), unique=True, nullable=False, index=True)
    email = Column(String(100), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=datetime.datetime.utcnow, nullable=False)

    # 1:N Relationship with CAPTURE_FILE
    capture_files = relationship("CaptureFile", back_populates="user", cascade="all, delete-orphan")

    def set_password(self, password: str):
        """Hashes the password with PBKDF2-HMAC-SHA256 and salt."""
        salt = os.urandom(16).hex()
        pwd_hash = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            salt.encode('utf-8'),
            100000
        ).hex()
        self.password_hash = f"{salt}${pwd_hash}"

    def verify_password(self, password: str) -> bool:
        """Verifies candidate password against stored salt and hash."""
        if not self.password_hash or '$' not in self.password_hash:
            return False
        salt, expected_hash = self.password_hash.split('$', 1)
        actual_hash = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            salt.encode('utf-8'),
            100000
        ).hex()
        return actual_hash == expected_hash

    def __repr__(self):
        return f"<User(user_id={self.user_id}, username='{self.username}', email='{self.email}')>"
