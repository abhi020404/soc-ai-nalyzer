import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from backend.database.session import engine, Base, SessionLocal
from backend.database.models import User
from backend.api.auth import get_password_hash, router as auth_router
from backend.api.ioc import router as ioc_router
from backend.api.dashboard import router as dashboard_router

# Initialize Database tables
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="AI IOC Analyzer Backend",
    description="Intelligent Threat Correlation & Investigation Platform (AITCIP) API",
    version="1.0.0"
)

# CORS Configuration
origins = [
    "http://localhost:5173",  # React Vite dev server
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    "*"                       # Allow all for local demo portability
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Create folders if not exist
os.makedirs(os.path.join(os.path.dirname(__file__), "uploads"), exist_ok=True)
os.makedirs(os.path.join(os.path.dirname(__file__), "reports"), exist_ok=True)

# Mount Uploads folder as static files
app.mount("/uploads", StaticFiles(directory=os.path.join(os.path.dirname(__file__), "uploads")), name="uploads")

# Register Routers
app.include_router(auth_router)
app.include_router(ioc_router)
app.include_router(dashboard_router)

@app.on_event("startup")
def create_default_user():
    """Creates a default analyst user admin/admin123 if no users exist."""
    db = SessionLocal()
    try:
        user_count = db.query(User).count()
        if user_count == 0:
            hashed_pwd = get_password_hash("admin123")
            default_admin = User(username="admin", hashed_password=hashed_pwd)
            db.add(default_admin)
            db.commit()
            print("====================================================")
            print("  Created default analyst user:")
            print("  Username: admin")
            print("  Password: admin123")
            print("====================================================")
    except Exception as e:
        print(f"Error creating default admin: {e}")
    finally:
        db.close()

@app.get("/")
def read_root():
    return {
        "status": "online",
        "service": "AI IOC Analyzer - Intelligent Threat Correlation & Investigation Platform",
        "documentation": "/docs"
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host="0.0.0.0", port=8000, reload=True)
