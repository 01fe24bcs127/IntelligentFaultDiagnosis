"""
Base ORM Model and Serialization Mixin
"""
import datetime
from sqlalchemy.orm import declarative_base, declared_attr

Base = declarative_base()

class BaseModelMixin:
    """Helper mixin to convert SQLAlchemy models to Python dictionaries and set MySQL engine."""
    
    @declared_attr
    def __table_args__(cls):
        return {
            'mysql_engine': 'InnoDB',
            'mysql_charset': 'utf8'
        }

    def to_dict(self):
        result = {}
        for col in self.__table__.columns:
            val = getattr(self, col.name)
            if isinstance(val, (datetime.datetime, datetime.date)):
                result[col.name] = val.isoformat()
            else:
                result[col.name] = val
        return result
