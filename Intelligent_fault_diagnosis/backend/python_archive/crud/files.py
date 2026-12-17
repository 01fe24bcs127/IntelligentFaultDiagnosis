"""
Capture Files CRUD Operations
Operations 1 & 2: Insert and retrieve uploaded file information.
"""
from typing import Optional, List
from sqlalchemy.orm import Session
from models import CaptureFile, User

def insert_capture_file(
    session: Session,
    user_id: int,
    file_name: str,
    file_format: str,
    file_size: int,
    processing_status: str = "PENDING"
) -> CaptureFile:
    """Inserts a new capture file record."""
    capture_file = CaptureFile(
        user_id=user_id,
        file_name=file_name,
        file_format=file_format,
        file_size=file_size,
        processing_status=processing_status
    )
    session.add(capture_file)
    session.flush()  # Populates capture_file.file_id without committing
    return capture_file

def get_capture_file(session: Session, file_id: int) -> Optional[CaptureFile]:
    """Retrieves a capture file by its primary key ID."""
    return session.query(CaptureFile).filter(CaptureFile.file_id == file_id).first()

def list_capture_files(
    session: Session,
    user_id: Optional[int] = None,
    limit: int = 50,
    offset: int = 0
) -> List[CaptureFile]:
    """Retrieves a paginated list of capture files, optionally filtered by user."""
    query = session.query(CaptureFile)
    if user_id is not None:
        query = query.filter(CaptureFile.user_id == user_id)
    return query.order_by(CaptureFile.upload_time.desc()).offset(offset).limit(limit).all()

def update_file_status(session: Session, file_id: int, new_status: str) -> Optional[CaptureFile]:
    """Updates the processing status of a capture file."""
    cap = get_capture_file(session, file_id)
    if cap:
        cap.processing_status = new_status
        session.flush()
    return cap
