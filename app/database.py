from motor.motor_asyncio import AsyncIOMotorClient
from pymongo.errors import ConnectionFailure
from app.config import settings
from typing import Optional


class Database:
    client: Optional[AsyncIOMotorClient] = None
    
    @classmethod
    async def connect(cls):
        """Connect to MongoDB"""
        try:
            cls.client = AsyncIOMotorClient(settings.MONGODB_URL)
            # Verify connection
            await cls.client.admin.command("ping")
            print(f"✅ Connected to MongoDB: {settings.DATABASE_NAME}")
        except ConnectionFailure as e:
            print(f"❌ MongoDB connection failed: {e}")
            raise e
    
    @classmethod
    async def disconnect(cls):
        """Disconnect from MongoDB"""
        if cls.client:
            cls.client.close()
            print("🔌 Disconnected from MongoDB")
    
    @classmethod
    def get_database(cls):
        """Get database instance"""
        if cls.client is None:
            raise ConnectionFailure("Database not connected")
        return cls.client[settings.DATABASE_NAME]
    
    @classmethod
    def get_collection(cls, collection_name: str):
        """Get collection instance"""
        return cls.get_database()[collection_name]


# Collection names
USERS_COLLECTION = "users"
SESSIONS_COLLECTION = "sessions"
AUDIT_LOGS_COLLECTION = "audit_logs"


# Helper functions
def get_users_collection():
    return Database.get_collection(USERS_COLLECTION)


def get_sessions_collection():
    return Database.get_collection(SESSIONS_COLLECTION)


def get_audit_logs_collection():
    return Database.get_collection(AUDIT_LOGS_COLLECTION)