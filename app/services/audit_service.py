from datetime import datetime
from typing import Optional
from app.database import get_audit_logs_collection
from app.models.session import AuditLog, AuditAction


async def log_audit_event(
    action: str,
    status: str,
    user_id: Optional[str] = None,
    email: Optional[str] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    details: Optional[str] = None
) -> None:
    """Log an audit event to the database"""
    audit_log = AuditLog(
        user_id=user_id,
        email=email,
        action=action,
        status=status,
        details=details,
        ip_address=ip_address,
        user_agent=user_agent,
        created_at=datetime.utcnow()
    )
    
    collection = get_audit_logs_collection()
    await collection.insert_one(audit_log.model_dump(exclude={"id"}))


async def get_user_audit_logs(user_id: str, limit: int = 50) -> list:
    """Get audit logs for a specific user"""
    collection = get_audit_logs_collection()
    cursor = collection.find(
        {"user_id": user_id}
    ).sort("created_at", -1).limit(limit)
    
    logs = []
    async for log in cursor:
        log["_id"] = str(log["_id"])
        logs.append(log)
    
    return logs


async def get_failed_login_attempts(email: str, minutes: int = 15) -> int:
    """Count failed login attempts in the last X minutes"""
    collection = get_audit_logs_collection()
    since = datetime.utcnow().replace(
        minute=datetime.utcnow().minute - minutes
    )
    
    count = await collection.count_documents({
        "email": email,
        "action": AuditAction.LOGIN_FAILED,
        "created_at": {"$gte": since}
    })
    
    return count